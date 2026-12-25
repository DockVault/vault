"""A server in front of the vault that answers for it, except for the files a test names: for those it does what a
network does to them. ``leave_out(match, how)``, with ``match`` a function of the path (or a list of file names), and
``how`` one of WAYS. Everything else, the page's WebSocket too, goes through as it is.
"""
import contextlib
import http.client
import select
import socket
import struct
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WAYS = ("closed", "reset", "hangs", "cut", "half", "broken", "refused", "unknown", "late")
#: closed   the connection ends without an answer         hangs    no answer, and the connection stays
#: reset    the same, torn down                           half     half the file, and then nothing more
#: cut      half the file, and the connection ends        broken   the whole file, one letter another one
#: refused  a 503                                         unknown  a 404
#: late     the whole file, three seconds later
_PER_HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "upgrade", "host", "origin"}


class LeavingOut:
    def __init__(self, vault: str):
        at = urllib.parse.urlsplit(vault)
        self.vault = (at.hostname, at.port or 80)
        self.ways: list = []                # (matches, how)
        self.asked: list = []               # every path asked for
        self.other = None                   # (path, headers, data) -> (headers, data): answers something else
        self.over = threading.Event()       # ends what hangs
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_GET(self):
                outer._answer(self)

            do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_GET

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 128

            def handle_error(self, *_):     # a browser that went away
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def leave_out(self, match, how: str) -> None:
        assert how in WAYS, how
        names = match if callable(match) else None
        listed = () if names else tuple(match)
        self.ways.append((names or (lambda path: path.rsplit("/", 1)[-1] in listed), how))

    def nothing_more(self) -> None:
        """From now on every file comes; what hangs is let go."""
        self.ways = []
        self.asked = []
        self.over.set()
        self.over = threading.Event()

    def close(self) -> None:
        self.over.set()
        self.server.shutdown()
        self.server.server_close()

    def _way(self, path: str):
        return next((how for matches, how in self.ways if matches(path)), None)

    def _answer(self, h) -> None:
        path = h.path.split("?", 1)[0]
        self.asked.append(path)
        if "websocket" in (h.headers.get("Upgrade") or "").lower():
            return self._through(h)
        way, over = self._way(path), self.over
        if way in ("closed", "reset", "hangs"):
            if way == "hangs":
                over.wait(120)
            return self._end(h, torn=way == "reset")
        if way in ("refused", "unknown"):
            return self._send(h, 503 if way == "refused" else 404, [("Content-Type", "text/plain")], b"no")
        if way == "late":
            over.wait(3)
        body = h.rfile.read(int(h.headers.get("Content-Length") or 0)) or None
        up = http.client.HTTPConnection(*self.vault, timeout=60)
        try:
            headers = {k: v for k, v in h.headers.items() if k.lower() not in _PER_HOP}
            here = f"{self.vault[0]}:{self.vault[1]}"
            headers["Host"] = here
            if h.headers.get("Origin"):
                headers["Origin"] = f"http://{here}"
            if way or self.other:                       # the file itself, not "you have it already"
                for name in ("If-None-Match", "If-Modified-Since", "Accept-Encoding"):
                    headers.pop(name, None)
            up.request(h.command, h.path, body=body, headers=headers)
            got = up.getresponse()
            data = got.read()
            kept = [(k, v) for k, v in got.getheaders() if k.lower() not in _PER_HOP]
        finally:
            up.close()
        if self.other:
            kept, data = self.other(path, kept, data)
        if way == "broken":
            data = data.replace(b"e", b"o", 1)
        if way in ("cut", "half"):
            self._head(h, got.status, kept, len(data))
            h.wfile.write(data[: len(data) // 2])
            h.wfile.flush()
            if way == "half":
                over.wait(120)
            return self._end(h)
        self._send(h, got.status, kept, data)

    @staticmethod
    def _head(h, status, headers, length) -> None:
        h.send_response_only(status)
        for k, v in headers:
            h.send_header(k, v)
        h.send_header("Content-Length", str(length))
        h.end_headers()

    def _send(self, h, status, headers, data) -> None:
        self._head(h, status, headers, len(data))
        if h.command != "HEAD":
            h.wfile.write(data)

    @staticmethod
    def _end(h, torn=False) -> None:
        h.close_connection = True
        with contextlib.suppress(OSError):
            if torn:
                h.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                h.connection.close()
            else:
                h.connection.shutdown(socket.SHUT_RDWR)

    def _through(self, h) -> None:
        h.close_connection = True
        here = f"{self.vault[0]}:{self.vault[1]}"
        lines = [f"GET {h.path} HTTP/1.1", f"Host: {here}"]
        for k, v in h.headers.items():
            if k.lower() == "origin":
                lines.append(f"Origin: http://{here}")
            elif k.lower() != "host":
                lines.append(f"{k}: {v}")
        with socket.create_connection(self.vault, timeout=60) as up, contextlib.suppress(OSError):
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            ends = {h.connection: up, up: h.connection}
            while not self.over.is_set():
                for one in select.select(list(ends), [], [], 1)[0]:
                    data = one.recv(65536)
                    if not data:
                        return
                    ends[one].sendall(data)
