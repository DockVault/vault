"""A real uvicorn with the vault's own settings for it, in a thread, and a client that writes and reads bytes. Holds
no tests."""
import asyncio
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
from unittest import mock

import uvicorn

import _mail_tls_server as certificates

if os.name == "nt":
    # The guard asks the system through fcntl what has come from each that waits. Windows has none, and Python looks for
    # a missing module anew at every import: with a whole lane collected in 62 folders, some 2.5 ms for each of two
    # hundred, twenty times a second. Said once, it fails at once. The server runs on Linux, where it is there.
    sys.modules.setdefault("fcntl", None)

_files = None


def _certificate():
    """A certificate for this run and its key, in one file."""
    global _files
    if _files is None:
        cert, key = certificates.server_certificate(["localhost", "127.0.0.1"])
        _files = certificates.write_chain(tempfile.mkdtemp(prefix="dv-guard-"), key, cert)
    return _files


class App:
    """Answers with the path and how much body came. /slow waits for ``go`` before it answers, /unread before it reads,
    /early does not read, /refused does not either and says much at once, /large sends 25 MiB, /short 200 KiB, /blocks
    BLOCKS in pieces of 5 MiB, as a vault's files come."""

    MUCH, SHORT = 6 << 20, 200 << 10
    BLOCKS = b"".join(b"%08d" % n for n in range(15 << 17))

    def __init__(self):
        self.seen, self.at_once, self.most_at_once = [], 0, 0
        self.go = threading.Event()
        self.ended, self.sends = [], []

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            await self._socket(receive, send)
            return
        self.seen.append(scope["path"])
        self.sends.append(send)
        if scope["path"] in ("/refused", "/short"):
            status, size = (413, self.MUCH) if scope["path"] == "/refused" else (200, self.SHORT)
            await send({"type": "http.response.start", "status": status,
                        "headers": [(b"content-length", b"%d" % size)]})
            await send({"type": "http.response.body", "body": b"x" * size})
            return
        if scope["path"] == "/blocks":
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-length", b"%d" % len(self.BLOCKS))]})
            for at in range(0, len(self.BLOCKS), 5 << 20):
                await send({"type": "http.response.body", "body": self.BLOCKS[at:at + (5 << 20)],
                            "more_body": at + (5 << 20) < len(self.BLOCKS)})
            return
        if scope["path"] == "/large":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            for _ in range(400):
                await send({"type": "http.response.body", "body": b"x" * 65536, "more_body": True})
            await send({"type": "http.response.body", "body": b""})
            return
        size = 0
        while scope["path"] == "/unread" and not self.go.is_set():
            await asyncio.sleep(0.01)
        if scope["path"] != "/early":
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    self.ended.append(scope["path"])
                    return
                size += len(message["body"])
                if not message["more_body"]:
                    break
        while scope["path"] == "/slow" and not self.go.is_set():
            await asyncio.sleep(0.01)
        words = f"{scope['path']} {size}".encode()
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-length", str(len(words)).encode())]})
        await send({"type": "http.response.body", "body": words})

    async def _socket(self, receive, send):
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        while True:
            message = await receive()
            if message["type"] == "websocket.disconnect":
                self.ended.append("socket")
                return
            self.seen.append(message.get("text"))
            if message.get("text") == "bye":
                await send({"type": "websocket.close", "code": 1000})
                return
            while message.get("text") == "wait" and not self.go.is_set():
                await asyncio.sleep(0.01)
            await send({"type": "websocket.send", "text": f"{len(self.seen)}"})


class Server:
    """``with Server(options, tls=..., stock=...) as s``; ``stock``: on asyncio's own loop, as the administration's
    process; ``around``: what is put around the application."""

    def __init__(self, options, *, tls=False, stock=False, around=None):
        self.tls, self.app = tls, App()
        settings = dict(options)
        if stock:
            guarded = "http" in settings
            settings["loop"] = "app.core.request_guard:new_asyncio_loop" if guarded else "asyncio"
        if tls:
            settings["ssl_certfile"] = settings["ssl_keyfile"] = _certificate()
        self.config = uvicorn.Config(around(self.app) if around else self.app, host="127.0.0.1", port=0,
                                     lifespan="off", log_level="error", access_log=False, server_header=False,
                                     date_header=False, **settings)
        self.server = uvicorn.Server(self.config)
        self.loop = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _new_loop(self):
        """As on Linux, where the server runs: there a loop reads no more than a protocol has room for. The one Windows
        starts with reads on and hands it over in pieces, so on Windows this is the other one."""
        new = self.config.get_loop_factory()
        if os.name != "nt":
            return new()
        with mock.patch.multiple(asyncio, new_event_loop=asyncio.SelectorEventLoop,
                                 ProactorEventLoop=asyncio.SelectorEventLoop):
            return new()

    def _run(self):
        with asyncio.Runner(loop_factory=self._new_loop) as runner:
            self.loop = runner.get_loop()
            runner.run(self.server.serve())

    def __enter__(self):
        self.thread.start()
        end = time.monotonic() + 20
        while not self.server.started:
            assert self.thread.is_alive() and time.monotonic() < end, "the server did not start"
            time.sleep(0.01)
        self.port = self.server.servers[0].sockets[0].getsockname()[1]
        return self

    def __exit__(self, *_):
        self.stop()

    def stop(self):
        self.app.go.set()
        self.server.should_exit = True
        self.thread.join(20)
        assert not self.thread.is_alive(), "the server did not stop"

    @property
    def connections(self):
        return self.loop.connections

    def bare(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=10)

    def connect(self, within=10):
        """``within``: how many seconds a handshake may take, which waits for a place as everything else does."""
        raw = self.bare()
        if not self.tls:
            return raw
        raw.settimeout(within)
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        return context.wrap_socket(raw)

    def ask(self, data):
        """What the server says to ``data`` until it closes or says no more for a moment."""
        with self.connect() as c:
            c.sendall(data)
            return heard(c)


def heard(c, *, quiet=0.7, until=None):
    """What comes until the connection closes, ``until`` has come, or nothing comes for ``quiet`` seconds."""
    got = b""
    c.settimeout(max(quiet, 10 if until else 5))     # the first word may take its time on a busy computer
    while until is None or until not in got:
        try:
            more = c.recv(1 << 20)
        except (TimeoutError, OSError):
            break
        if not more:
            break
        got += more
        if not until:
            c.settimeout(quiet)
    return got


def closed(c, within):
    """Whether the server ends the connection within so many seconds."""
    c.settimeout(within)
    try:
        while True:
            if not c.recv(65536):
                return True
    except TimeoutError:
        return False
    except OSError:
        return True


def wait_for(what, within=10):
    end = time.monotonic() + within
    while time.monotonic() < end:
        if what():
            return True
        time.sleep(0.01)
    return bool(what())
