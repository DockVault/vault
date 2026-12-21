"""Guards of the cookie session that had no test of their own: each is broken by one small change, and each change
now fails a test here. Offline.

- The socket refuses a cookie's token sent in its first message: only the browser's cookie may carry it.
- Signing out removes the cookie, under both of its names.
- The rate limiter counts a cookie session by its account, as it counts a script's token.
- A sign-in from the page leaves the token out of the answer's body.
- A download over SFTP asks again whether its session stands after 15 seconds, by the clock and not by the constant.
- Behind a proxy that TRUSTED_PROXIES names, the cookie is Secure and carries the __Host- prefix.

(The body limit reading the session cookie is held by tests/test_session_cookie.py, through the limit itself.)
"""
import json
import os
from types import SimpleNamespace

import pytest
from fastapi import Response
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core.rate_limiter import RateLimitMiddleware  # noqa: E402
from app.core.security import create_access_token  # noqa: E402

pytestmark = pytest.mark.unit


def _claims(session_token="st-1"):
    return {"sub": "u-1", "username": "ann", "session_token": session_token, "is_temporary": False,
            "auth_time": 1700000000, "sign_in_id": "si-1", "amr": ["pwd"]}


def _token(session_token="st-1"):
    """A session's token as a script holds it (the body's form)."""
    return create_access_token(_claims(session_token))


def _cookie_token(session_token="st-1"):
    """The same session's token as the cookie carries it."""
    import jwt
    return sc.for_the_cookie(jwt.decode(_token(session_token), options={"verify_signature": False}))


def _request(method="POST", headers=None, cookies=None, scheme="https"):
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        raw.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode("latin-1")))
    return Request({"type": "http", "method": method, "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": scheme, "server": ("vault.example", 443),
                    "client": ("203.0.113.5", 50000)})


def _page(session_token="st-1", **more):
    return {"X-DV-Client": "page", "X-DV-Session": sc.session_id(session_token), **more}


# --------------------------------------------------------------------------- the socket

class _Socket:
    """A socket that sends one first message and records what the endpoint answers and how it closes."""

    def __init__(self, first, cookies=None):
        self.first, self.sent, self.closed = first, [], []
        self.cookies = cookies or {}
        self.headers = {}
        self.client = SimpleNamespace(host="203.0.113.5", port=50000)
        self.url = SimpleNamespace(scheme="wss", hostname="vault.example", port=None)

    async def accept(self):
        return None

    async def receive_json(self):
        return self.first

    async def send_json(self, message):
        self.sent.append(message)

    async def close(self, code=1000):
        self.closed.append(code)


@pytest.fixture
def verified(monkeypatch):
    """Every token the socket endpoint goes on to verify; verifying stops the endpoint there."""
    seen = []

    def verify(token):
        seen.append(token)
        raise ValueError("stopped at the verification")

    monkeypatch.setattr(api, "verify_access_token", verify)
    return seen


def test_the_socket_refuses_a_cookies_token_sent_in_its_first_message(verified):
    socket = _Socket({"type": "auth", "token": _cookie_token()})
    run_coroutine(api.websocket_monitor_endpoint(socket))
    assert verified == [], "a cookie's token sent by a script was taken as far as its verification"
    assert socket.sent[0] == {"type": "error", "message": "Authentication required - missing token in auth message"}
    assert socket.closed[0] == 1008


def test_the_socket_takes_a_scripts_token_from_the_message_and_the_pages_from_its_cookie(verified):
    script = _token()
    run_coroutine(api.websocket_monitor_endpoint(_Socket({"type": "auth", "token": script})))
    assert verified == [script]
    held = _cookie_token()
    page = _Socket({"type": "auth", "session": sc.session_id("st-1")}, cookies={"__Host-dv_session": held})
    run_coroutine(api.websocket_monitor_endpoint(page))
    assert verified == [script, held]
    # The cookie alone, with no session named or another's, opens nothing.
    for first in ({"type": "auth"}, {"type": "auth", "session": sc.session_id("st-2")}):
        other = _Socket(first, cookies={"__Host-dv_session": held})
        run_coroutine(api.websocket_monitor_endpoint(other))
        assert other.closed[0] == 1008 and "Authentication required" in other.sent[0]["message"]
    assert verified == [script, held]


# --------------------------------------------------------------------------- sign-out

def _sign_out(monkeypatch, request, token):
    monkeypatch.setattr(api, "_sign_out_session", lambda db, request, payload, keep_notices=False: (None, False))
    response = Response()
    answer = api.sign_out(request=request, response=response,
                          credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=token),
                          db=None, keep_notices=False)
    return answer, [v.decode("latin-1") for k, v in response.raw_headers if k == b"set-cookie"]


def test_signing_out_of_the_cookies_session_removes_the_cookie_under_both_names(monkeypatch):
    held = _cookie_token()
    answer, lines = _sign_out(monkeypatch, _request("POST", _page(), cookies={"__Host-dv_session": held}), held)
    assert answer == {"signed_out": True, "session_ended": False}
    assert [line.split("=")[0] for line in lines] == ["__Host-dv_session", "dv_session"]
    for line in lines:
        assert "Max-Age=0" in line and "Path=/" in line and "HttpOnly" in line and "SameSite=strict" in line
    assert "; Secure" in lines[0]


def test_a_scripts_sign_out_touches_no_cookie(monkeypatch):
    token = _token()
    answer, lines = _sign_out(monkeypatch, _request("POST", {"Authorization": f"Bearer {token}"}), token)
    assert answer == {"signed_out": True, "session_ended": False} and lines == []


# --------------------------------------------------------------------------- the rate limiter

def test_the_rate_limiter_counts_a_cookie_session_by_its_account(monkeypatch):
    monkeypatch.setattr("app.core.net_utils.client_ip", lambda _request: "198.51.100.9")
    limiter = object.__new__(RateLimitMiddleware)
    held = _cookie_token()
    by_cookie = _request("GET", _page(), cookies={"__Host-dv_session": held})
    assert limiter._get_client_identifier(by_cookie) == "user:u-1"
    by_header = _request("GET", {"Authorization": f"Bearer {_token()}"})
    assert limiter._get_client_identifier(by_header) == "user:u-1"
    assert limiter._get_client_identifier(_request("GET")) == "ip:198.51.100.9"
    # The page's sign-out is counted by the session its cookie names, as a script's is by its token's.
    assert limiter._get_client_identifier(by_cookie, sign_out=True) \
        == limiter._get_client_identifier(by_header, sign_out=True) != "ip:198.51.100.9"


# --------------------------------------------------------------------------- the sign-in's answer

def test_a_sign_in_from_the_page_leaves_the_token_out_of_a_body_that_held_it():
    token = _token()
    body = {"access_token": token, "token_type": "bearer", "user": {"id": "u-1"}}
    answer = sc.session_answer(_request("POST", {"X-DV-Client": "page"}), dict(body), token)
    sent = json.loads(answer.body)
    assert set(sent) == {"user", "session"} and token not in answer.body.decode()
    assert sent["session"].startswith(sc.MARKER_PREFIX)
    # A script gets the token in the body: the route's own answer, which sets no cookie.
    assert sc.session_answer(_request("POST"), {"user": {"id": "u-1"}}, token) == body


# --------------------------------------------------------------------------- behind a trusted proxy

@pytest.fixture
def trusted(monkeypatch):
    """Name the proxies the vault trusts, as TRUSTED_PROXIES does."""
    from app.core import net_utils

    def name(proxies):
        monkeypatch.setattr(net_utils.settings, "trusted_proxies", proxies)
        net_utils._trusted_networks.cache_clear()
    yield name
    monkeypatch.undo()
    net_utils._trusted_networks.cache_clear()


def _through(proxy, forwarded="https", host="vault.example:8443"):
    raw = [(b"host", host.encode()), (b"x-dv-client", b"page"), (b"x-forwarded-proto", forwarded.encode())]
    return Request({"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": "http", "server": ("10.0.0.5", 8000), "client": (proxy, 50000)})


def test_behind_a_proxy_trusted_proxies_names_the_cookie_is_secure_and_host_only(trusted):
    """The usual HTTPS deployment: TLS ends at a proxy the vault trusts, which says the browser used HTTPS."""
    trusted("10.0.0.2, 10.9.0.0/24")
    for proxy in ("10.0.0.2", "10.9.0.77"):
        request = _through(proxy)
        assert sc.is_https(request) is True
        answer = sc.session_answer(request, {}, _token())
        (line,) = [v.decode("latin-1") for k, v in answer.raw_headers if k == b"set-cookie"]
        assert line.startswith("__Host-dv_session_8443=")
        attributes = {part.strip().split("=")[0].lower() for part in line.split(";")[1:]}
        assert attributes == {"httponly", "max-age", "path", "samesite", "secure"}
        assert "Path=/" in line and "SameSite=strict" in line
        # Read back under that name alone.
        held = line.split(";")[0].split("=", 1)[1]
        again = Request({**request.scope, "headers": request.scope["headers"] + [
            (b"cookie", f"__Host-dv_session_8443={held}; dv_session_8443=planted".encode())]})
        assert sc.cookie_token(again) == held


def test_a_trusted_proxy_that_says_http_and_a_proxy_nobody_named_get_a_plain_cookie(trusted):
    trusted("10.0.0.2")
    sc._unsecured_warned.set()                               # what the log says is another test's
    try:
        for request in (_through("10.0.0.2", forwarded="http"), _through("10.0.0.3")):
            assert sc.is_https(request) is False
            (line,) = [v.decode("latin-1") for k, v in sc.session_answer(request, {}, _token()).raw_headers
                       if k == b"set-cookie"]
            assert line.startswith("dv_session_8443=") and "secure" not in line.lower()
    finally:
        sc._unsecured_warned.clear()


# --------------------------------------------------------------------------- the download over SFTP

class _Session:
    def __init__(self):
        self.valid, self.asked = True, 0

    def _check_session_valid(self):
        self.asked += 1
        return self.valid

    def _load_principal(self, db):
        return object()


def test_a_download_asks_again_after_fifteen_seconds_by_the_clock(monkeypatch):
    import contextlib
    from app.sftp import sftp_server as S
    monkeypatch.setattr(S, "get_db_context", lambda: contextlib.nullcontext(object()))
    handle = S.VaultSFTPHandle(flags=os.O_RDONLY)
    handle._interface = session = _Session()
    opened = handle._session_checked_at
    assert handle._session_stands(now=opened + 14) is True and session.asked == 0
    assert handle._session_stands(now=opened + 16) is True and session.asked == 1
    # From that check on, the same wait; and an ended session stops the download at the next check.
    assert handle._session_stands(now=opened + 16 + 14) is True and session.asked == 1
    session.valid = False
    assert handle._session_stands(now=opened + 16 + 16) is False and session.asked == 2
