"""A browser's push service for tests: an HTTPS server on this host's loopback, and a browser's keys to read what it
is sent. Holds no tests.

The vault posts each notice to an address at a push service (app/core/web_push.py). Here that address is at
``push.test``, a name the test adds to the allow-list (``web_push.extra_hosts``, which holds nothing in a
deployment), looked up to this server's loopback address and port by a stand-in for the resolver, and the vault's
connection trusts this server's own authority. The vault may reach the loopback only where the test allows it; in a
deployment it never may.

Each request is recorded: its path, headers and body. What the server answers depends on the path's first part:
``ok`` 201, ``gone`` 410, ``nf`` 404, ``limit`` 429 asking for a wait of 120 seconds, ``busy`` 429 with no wait,
``fail`` 500, ``redirect`` 302 to ``/ok/after``, ``big`` 200
with a large body (``written``: how much of it went before the vault closed the connection), ``slow`` an answer
after ``slow_seconds``.
"""
import contextlib
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.asymmetric import ec

from _mail_tls_server import authority, certificate_pem, server_certificate, write_chain

HOST = "push.test"


class Browser:
    """One browser's subscription: its P-256 key pair and auth secret, as PushManager.subscribe makes them."""

    def __init__(self, path="ok/one"):
        from app.core import web_push
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.auth_secret = os.urandom(16)
        self.endpoint = f"https://{HOST}/{path}"
        self.p256dh = web_push.b64url(web_push.public_key_bytes(self.private))
        self.auth = web_push.b64url(self.auth_secret)

    def subscription(self):
        from app.core import web_push
        return web_push.Subscription(self.endpoint, self.p256dh, self.auth)

    def read(self, body):
        """The notice a request carried, decrypted as the browser does, and parsed."""
        from app.core import web_push
        return json.loads(web_push.decrypt(body, self.private, self.auth_secret).decode("utf-8"))


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):          # quiet
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        service = self.server.service
        service.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                 "body": body})
        kind = self.path.strip("/").split("/")[0]
        if kind == "slow":
            time.sleep(service.slow_seconds)
        status = {"ok": 201, "gone": 410, "nf": 404, "limit": 429, "busy": 429, "fail": 500, "redirect": 302,
                  "big": 200, "slow": 201}.get(kind, 400)
        self.send_response(status)
        if kind == "limit":
            self.send_header("Retry-After", "120")
        if kind == "redirect":
            self.send_header("Location", f"https://{HOST}/ok/after")
        size = service.big_bytes if kind == "big" else 0
        self.send_header("Content-Length", str(size))
        self.end_headers()
        chunk = b"x" * 65536
        try:
            while service.written < size:
                part = chunk[:size - service.written]
                self.wfile.write(part)
                service.written += len(part)
        except OSError:
            pass


class PushService:
    """The server, and what it was sent (``requests``)."""

    def __init__(self, tmp_path):
        ca = authority("Test Push Authority")
        cert, key = server_certificate([HOST], issuer=ca)
        folder = tempfile.mkdtemp(dir=str(tmp_path))
        chain = write_chain(folder, key, cert)
        self.ca_pem = certificate_pem(ca[0])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.httpd.service = self
        self.port = self.httpd.server_address[1]
        self.requests = []
        self.slow_seconds = 3
        self.big_bytes = 2 * 1024 * 1024
        self.written = 0                 # how much of a large answer the vault took before it stopped reading
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def client_context(self):
        context = ssl.create_default_context(cadata=self.ca_pem.decode("ascii"))
        return context

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@contextlib.contextmanager
def push_service(tmp_path, monkeypatch, *, loopback_allowed=True, lookup="127.0.0.1"):
    """The service running, the vault's sends pointed at it. ``lookup``: the address the name ``push.test`` answers
    (the service listens on the loopback, so another address reaches nothing). ``loopback_allowed`` False: the vault
    refuses private addresses, as in a deployment."""
    from app.core import web_push
    service = PushService(tmp_path)
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *a, **k):
        if host == HOST:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (lookup, service.port))]
        return real(host, port, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(web_push, "extra_hosts", lambda: (HOST,))
    monkeypatch.setattr(web_push, "_private_addresses_refused", lambda: not loopback_allowed)
    # The vault's own opener, made again with the service's certificate authority as the one trusted.
    monkeypatch.setattr(web_push, "_tls_context", service.client_context)
    monkeypatch.setattr(web_push, "_opener", None)
    try:
        yield service
    finally:
        service.close()
