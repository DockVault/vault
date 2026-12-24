"""A sign-out takes this vault's own cookie out of the browser and no other vault's, and a refusal takes none.

A real browser, and two stand-ins for two vaults that answer with the vault's own code: the sign-in's answer
(session_cookie.session_answer), the admission of a request (SessionBearer), the refusal of a session that has
ended (get_current_user's, with the headers the vault sends) and the sign-out's removal (clear_session_cookie).

- Two vaults on two ports of localhost, over plain HTTP: a browser sends a host's cookies to every port of it.
- Two vaults on sibling host names, over HTTPS: a browser applies Clear-Site-Data's "cookies" to the whole
  registrable domain, both names.

In each, the first vault refuses its session as ended, and its page signs out. The browser then holds no cookie of the
first vault, still holds the second vault's, and the second vault still answers its session.
"""
import datetime
import json
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core.security import create_access_token, verify_access_token  # noqa: E402

pytestmark = pytest.mark.ui

PAGE = b"<!doctype html><title>a vault</title><p>a vault</p>"

# What the page's own requests send (static/js/app.js: authHeaders).
CALL = """async ([path, method, sid]) => {
    const headers = { 'X-DV-Client': 'page' };
    if (sid) headers['X-DV-Session'] = sid;
    const answer = await fetch(path, { method, headers });
    let body = null;
    try { body = await answer.json(); } catch (_) { body = null; }
    return [answer.status, body];
}"""


class _Vault:
    """One stand-in vault: an HTTP(S) server on a port of its own that signs a page in and answers its session."""

    def __init__(self, tls=None):
        self.ended = set()
        self.held_arrived, self.let_go = threading.Event(), threading.Event()
        vault = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):       # nothing on the test's output
                pass

            def _request(self):
                raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in self.headers.items()]
                return Request({"type": "http", "method": self.command, "path": self.path,
                                "raw_path": self.path.encode(), "query_string": b"", "headers": raw,
                                "scheme": "https" if tls else "http", "server": self.server.server_address,
                                "client": self.client_address})

            def _send(self, status, headers, body):
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _answer(self, make):
                try:
                    response = make(self._request())
                except HTTPException as refused:      # as FastAPI answers one
                    body = json.dumps({"detail": refused.detail}).encode()
                    self._send(refused.status_code,
                               [("Content-Type", "application/json")] + list((refused.headers or {}).items()), body)
                    return
                self._send(response.status_code,
                           [(k.decode("latin-1"), v.decode("latin-1")) for k, v in response.raw_headers
                            if k != b"content-length"], response.body)

            def do_GET(self):
                if self.path == "/":
                    self._send(200, [("Content-Type", "text/html")], PAGE)
                    return
                if self.path == "/held":        # judged, and answered, only once the test lets it go
                    vault.held_arrived.set()
                    vault.let_go.wait(20)
                self._answer(vault.me)

            def do_POST(self):
                self._answer({"/renew": vault.renew, "/sign-out": vault.sign_out}.get(self.path, vault.sign_in))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def sign_in(self, request, cookie=None):
        token = create_access_token({"sub": "u-1", "username": "ann", "session_token": uuid.uuid4().hex,
                                     "is_temporary": False, "auth_time": 1700000000, "sign_in_id": "si-1",
                                     "amr": ["pwd"]})
        return sc.session_answer(request, {"user": {"id": "u-1"}}, token, cookie=cookie)

    def renew(self, request):
        """A renewal: the session the cookie holds is over, and the answer sets the next one's cookie."""
        self.ended.add(verify_access_token(sc.cookie_token(request))["session_token"])
        return self.sign_in(request, cookie=True)

    def sign_out(self, request):
        """The admission and the removal POST /auth/sign-out makes: a session that has ended may sign out too."""
        from starlette.responses import JSONResponse
        run_coroutine(sc.SessionBearer()(request))
        response = JSONResponse({"signed_out": True})
        sc.clear_session_cookie(response, request)
        return response

    def me(self, request):
        """The vault's own admission and refusal: SessionBearer, then get_current_user, whose look at the session
        is stood in for (it is over when the test ended it)."""
        credentials = run_coroutine(sc.SessionBearer()(request))
        return run_coroutine(self._current_user(credentials))

    async def _current_user(self, credentials: HTTPAuthorizationCredentials):
        from starlette.responses import JSONResponse
        await api_server.get_current_user(credentials=credentials, db=None)
        return JSONResponse({"signed_in": True})

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def session_check(monkeypatch):
    """get_current_user's look at the session: over (the vault's refusal of a token it no longer takes) for a
    session a test ended, a person otherwise. One look for every stand-in: a session's token is its own."""
    ended = set()

    def look(token, db):
        claims = verify_access_token(token) or {}
        if claims.get("session_token") in ended:
            raise api_server._not_signed_in(token)
        return object()

    monkeypatch.setattr(api_server, "_user_for_token", look)
    return ended


def _certificate(tmp_path, names):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_file), str(key_file))
    return context


def _sign_in(page, origin):
    page.goto(origin + "/")
    status, body = page.evaluate(CALL, ["/sign-in", "POST", None])
    assert status == 200 and "access_token" not in body
    marker = body["session"]
    assert marker.startswith("session.")
    assert page.evaluate(CALL, ["/me", "GET", marker.rsplit(".", 1)[1]]) == [200, {"signed_in": True}]
    return marker.rsplit(".", 1)[1]


def _session_of(context, origin, name):
    held = [c for c in context.cookies(origin) if c["name"] == name]
    return held[0]["value"] if held else None


def _one_vault_refuses_and_the_other_stays(context, first, second, ended, names):
    page_a, page_b = context.new_page(), context.new_page()
    sid_a = _sign_in(page_a, first)
    sid_b = _sign_in(page_b, second)
    name_a, name_b = names
    token_a, token_b = _session_of(context, first, name_a), _session_of(context, second, name_b)
    assert token_a and token_b and token_a != token_b
    assert sc.is_cookie_token(token_a) and sc.is_cookie_token(token_b)

    # The first vault's session ends on its server (an administrator ended it, a temporary credential ran through its
    # time): its next request is refused, with the headers the vault sends.
    ended.add(verify_access_token(token_a)["session_token"])
    status, body = page_a.evaluate(CALL, ["/me", "GET", sid_a])
    assert status == 401 and body == {"detail": "Invalid authentication credentials"}

    # The refusal left both cookies. The page signs out: the first vault's cookie is gone from the browser; the second
    # vault's is where it was, and still opens it.
    assert _session_of(context, first, name_a) == token_a
    assert page_a.evaluate(CALL, ["/sign-out", "POST", sid_a]) == [200, {"signed_out": True}]
    assert _session_of(context, first, name_a) is None
    assert _session_of(context, second, name_b) == token_b
    assert page_b.evaluate(CALL, ["/me", "GET", sid_b]) == [200, {"signed_in": True}]
    # The first vault's page now has nothing to send: not signed in, rather than a second refusal of a dead session.
    status, body = page_a.evaluate(CALL, ["/me", "GET", sid_a])
    assert status in (401, 403) and body != {"signed_in": True}


def test_a_refusal_on_one_port_of_localhost_leaves_the_vault_on_the_other_port_signed_in(browser, session_check):
    a, b = _Vault(), _Vault()
    context = browser.new_context()
    try:
        _one_vault_refuses_and_the_other_stays(
            context, f"http://localhost:{a.port}", f"http://localhost:{b.port}", session_check,
            (f"dv_session_{a.port}", f"dv_session_{b.port}"))
    finally:
        context.close()
        a.close()
        b.close()


def test_a_refusal_on_one_host_name_leaves_the_vault_on_a_sibling_name_signed_in(playwright, tmp_path, session_check):
    names = ("vault-a.vaults.test", "vault-b.vaults.test")
    tls = _certificate(tmp_path, names)
    a, b = _Vault(tls), _Vault(tls)
    # Both names are this computer in this browser only; the certificate is the test's own.
    chromium = playwright.chromium.launch(args=["--host-resolver-rules=MAP *.vaults.test 127.0.0.1"])
    context = chromium.new_context(ignore_https_errors=True)
    try:
        _one_vault_refuses_and_the_other_stays(
            context, f"https://{names[0]}:{a.port}", f"https://{names[1]}:{b.port}", session_check,
            (f"__Host-dv_session_{a.port}", f"__Host-dv_session_{b.port}"))
    finally:
        context.close()
        chromium.close()
        a.close()
        b.close()


def test_a_late_refusal_of_a_renewed_session_leaves_the_new_sessions_cookie(browser, session_check):
    """A request leaves with the session's cookie, and is judged only after the page has renewed the session and the
    browser holds the next one's cookie. Its refusal arrives last. A browser removes a cookie by its name, whatever
    it holds: a refusal that removed it would take the renewed session out of the browser and sign the person out."""
    vault = _Vault()
    vault.ended = session_check
    context = browser.new_context()
    try:
        page, origin, name = context.new_page(), f"http://localhost:{vault.port}", f"dv_session_{vault.port}"
        old_sid = _sign_in(page, origin)
        old = _session_of(context, origin, name)
        page.evaluate(f"([sid]) => {{ window.late = ({CALL})(['/held', 'GET', sid]); }}", [old_sid])
        assert vault.held_arrived.wait(10)
        status, body = page.evaluate(CALL, ["/renew", "POST", old_sid])
        assert status == 200
        new_sid, new = body["session"].rsplit(".", 1)[1], _session_of(context, origin, name)
        assert new and new != old and new_sid != old_sid

        vault.let_go.set()
        status, _body = page.evaluate("() => window.late")
        assert status == 401
        assert _session_of(context, origin, name) == new
        assert page.evaluate(CALL, ["/me", "GET", new_sid]) == [200, {"signed_in": True}]
    finally:
        vault.let_go.set()
        context.close()
        vault.close()
