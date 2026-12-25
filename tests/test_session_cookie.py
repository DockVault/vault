"""The web app's session in an httpOnly cookie (app/core/session_cookie.py), without a running vault.

- A sign-in from the page (X-DV-Client: page) answers with the session's marker in the body and the token in a cookie:
  httpOnly, SameSite=Strict, Path=/ and no Domain; over HTTPS Secure and named __Host-dv_session. Any other client
  gets the token in the body, as before, and no cookie.
- The marker carries what the page reads of its session and an id for it, never the session token.
- The cookie authenticates a request only for the session the request names (X-DV-Session; 401 for none, and for
  another, as an ended session, without Clear-Site-Data), and one that changes something only with
  the page's header, X-DV-Client: page (403 without it).
- A browser sends a host's cookies to every port of it: the cookie's name carries the port, and its token (marked
  as a cookie's) is refused in an Authorization header, so another vault on the same host can use nothing it reads.
- An Authorization header is read alone; a device's secret, a pre-authentication token and a password-stage token
  are read from the header only, never from the cookie.
- A WebSocket takes the cookie only for the session its first message names.
- The page sends the marker's id and X-DV-Client, and a Bearer header only for a real (pre-authentication) token.
"""
import base64
import inspect
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPBearer
from starlette.requests import HTTPConnection, Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import session_cookie as sc  # noqa: E402
from app.core.security import create_access_token  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP_JS = ROOT / "static" / "js" / "app.js"


def _token(session_token="st-1", **extra):
    """A session token as the server mints it for a sign-in (the body's form)."""
    claims = {"sub": "u-1", "username": "ann", "session_token": session_token, "is_temporary": False,
              "auth_time": 1700000000, "sign_in_id": "si-1", "stay_until": 1700086400, "amr": ["pwd"]}
    claims.update(extra)
    return create_access_token(claims)


def _request(method="GET", headers=None, cookies=None, scheme="http", client="203.0.113.5"):
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        raw.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode("latin-1")))
    return Request({"type": "http", "method": method, "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": scheme, "server": ("vault.example", 443 if scheme == "https" else 80),
                    "client": (client, 50000)})


def _cookie_token(session_token="st-1"):
    """The same session's token as the cookie carries it."""
    from app.core.security import verify_access_token
    return sc.for_the_cookie(verify_access_token(_token(session_token)))


def _claims_of_marker(marker):
    assert marker.startswith("session.")
    _, body, sid = marker.split(".")
    shown = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return shown, sid


def _set_cookies(response):
    return [v.decode("latin-1") for k, v in response.raw_headers if k == b"set-cookie"]


# --- the marker --------------------------------------------------------------------------------------------------

def test_the_marker_names_the_session_without_its_token():
    token = _token("st-secret")
    from app.core.security import verify_access_token
    marker = sc.marker_for(verify_access_token(token))
    shown, sid = _claims_of_marker(marker)
    assert "st-secret" not in marker and "session_token" not in shown and "amr" not in shown
    # "idp" is in a session that came through an identity provider: the page keeps a note for its next sign-in then.
    assert set(shown) | {"idp"} == set(sc.MARKER_CLAIMS) | {"sid"} and "idp" not in shown
    came = _claims_of_marker(sc.marker_for({**verify_access_token(token), "idp": "p-1"}))[0]
    assert set(came) == set(sc.MARKER_CLAIMS) | {"sid"} and came["idp"] == "p-1"
    assert shown["sub"] == "u-1" and shown["username"] == "ann" and shown["sign_in_id"] == "si-1"
    assert isinstance(shown["exp"], int) and isinstance(shown["iat"], int)
    assert sid == shown["sid"] == sc.session_id("st-secret")
    assert re.fullmatch(r"[0-9a-f]{32}", sid)


def test_two_sessions_have_two_ids(monkeypatch):
    first = sc.session_id("st-1")
    assert first != sc.session_id("st-2")
    monkeypatch.setattr(sc, "_settings", lambda: SimpleNamespace(jwt_secret_key="another vault's"))
    assert sc.session_id("st-1") != first          # made with the vault's own key
    assert sc.session_id(None) is None and sc.session_id("") is None


# --- the answer of a sign-in -------------------------------------------------------------------------------------

def test_a_script_gets_the_token_in_the_body_and_no_cookie():
    token = _token()
    # The route's own answer, as before the cookie: a body (the route's status and response model apply to it), so
    # nothing sets a cookie.
    body = sc.session_answer(_request("POST"), {"user": {"id": "u-1"}}, token)
    assert body == {"user": {"id": "u-1"}, "access_token": token, "token_type": "bearer"}


def test_the_page_gets_the_marker_and_a_strict_host_only_cookie_over_https():
    import jwt
    token = _token()
    response = sc.session_answer(_request("POST", {"X-DV-Client": "page"}, scheme="https"),
                                 {"user": {"id": "u-1"}}, token, status_code=201)
    body = json.loads(response.body)
    assert response.status_code == 201
    assert "access_token" not in body and "token_type" not in body and token not in response.body.decode()
    assert body["user"] == {"id": "u-1"} and body["session"].startswith("session.")
    (cookie,) = _set_cookies(response)
    assert cookie.startswith("__Host-dv_session=")
    held = cookie.split(";")[0].split("=", 1)[1]
    assert held != token   # the token made for a body is never sent: the cookie's is marked as a cookie's
    mine, minted = (jwt.decode(x, options={"verify_signature": False}) for x in (held, token))
    assert mine.pop("cookie") is True and mine == minted
    assert sc.is_cookie_token(held) and not sc.is_cookie_token(token)
    parts = {p.strip().split("=")[0].lower() for p in cookie.split(";")[1:]}
    assert {"httponly", "secure", "path", "max-age", "samesite"} <= parts and "domain" not in parts
    assert "Path=/;" in cookie + ";" and "SameSite=strict" in cookie
    max_age = int(re.search(r"Max-Age=(\d+)", cookie).group(1))
    assert max_age > sc.SIGN_OUT_GRACE_SECONDS >= 3600     # it outlives the token, so that a late sign-out names it


def test_over_plain_http_the_cookie_is_not_secure_and_has_no_host_prefix():
    response = sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {}, _token())
    (cookie,) = _set_cookies(response)
    assert cookie.startswith("dv_session=") and "Secure" not in cookie and "HttpOnly" in cookie


def test_the_cookie_is_named_for_the_port_the_vault_was_reached_on():
    page = {"X-DV-Client": "page", "Host": "worker.example:8443"}
    (cookie,) = _set_cookies(sc.session_answer(_request("POST", page, scheme="https"), {}, _token()))
    assert cookie.startswith("__Host-dv_session_8443=")
    held = cookie.split(";")[0].split("=", 1)[1]
    sid = {"X-DV-Session": sc.session_id("st-1"), "Host": "worker.example:8443"}
    assert _read(_request("GET", sid, cookies={"__Host-dv_session_8443": held})).credentials == held
    # Another vault on the same host, on another port, has a cookie of another name: this vault does not read it.
    other = {"X-DV-Session": sc.session_id("st-1"), "Host": "worker.example:9443"}
    with pytest.raises(HTTPException) as refused:
        _read(_request("GET", other, cookies={"__Host-dv_session_8443": held}))
    assert refused.value.status_code == 401


def test_a_forwarded_https_counts_only_from_a_trusted_proxy():
    request = _request("POST", {"X-DV-Client": "page", "X-Forwarded-Proto": "https"})
    assert sc.is_https(request) is False   # TRUSTED_PROXIES is empty: anyone could send that header


@pytest.mark.parametrize("said, https", [("https", True), ("https, http", True), ("http, https", False),
                                         ("http", False)])
def test_of_several_proxies_the_first_says_what_the_browser_used(monkeypatch, said, https):
    from app.core import net_utils
    monkeypatch.setattr(net_utils, "_is_trusted_peer", lambda peer: True)
    assert sc.is_https(_request("GET", {"X-Forwarded-Proto": said})) is https


@pytest.mark.parametrize("scheme, https", [("https", True), ("wss", True), ("http", False), ("ws", False)])
def test_a_socket_over_tls_is_https_too(scheme, https):
    conn = HTTPConnection({"type": "websocket", "path": "/ws", "query_string": b"", "headers": [], "scheme": scheme,
                           "server": ("vault.example", 443), "client": ("203.0.113.5", 50000)})
    assert sc.is_https(conn) is https


@pytest.mark.parametrize("host, own", [("localhost", True), ("vault.localhost", True), ("127.0.0.1", True),
                                       ("[::1]", True), ("::1", True), ("192.0.2.7", False),
                                       ("localhost.example", False)])
def test_which_addresses_are_this_computer(host, own):
    assert sc.is_this_computer(host) is own


def test_a_renewal_goes_where_the_session_was():
    token = _token()
    bearer = sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {"expires_at": "z"}, token, cookie=False)
    assert bearer == {"expires_at": "z", "access_token": token, "token_type": "bearer"}
    page = sc.session_answer(_request("POST"), {"expires_at": "z"}, token, cookie=True)
    assert "access_token" not in json.loads(page.body)
    assert "session" in json.loads(page.body)
    (cookie,) = _set_cookies(page)
    # Marked as a cookie's, as a sign-in's is: a header does not take it, and the next sign-in ends its session.
    held = cookie.split(";")[0].split("=", 1)[1]
    assert sc.is_cookie_token(held) and held != token


_NAME = sc.cookie_name(_request("POST"))      # this vault's cookie, as _request reaches it


@pytest.fixture
def replaced(monkeypatch):
    """What session_answer asks to end, recorded instead of ended: (the cookie's earlier token, the new session)."""
    calls = []
    monkeypatch.setattr(sc, "_end_replaced_session", lambda request, previous, new: calls.append((previous, new)))
    return calls


def test_a_sign_in_from_the_page_ends_the_session_its_cookie_replaces(replaced):
    earlier = _cookie_token("st-earlier")
    answer = sc.session_answer(_request("POST", {"X-DV-Client": "page"}, cookies={_NAME: earlier}),
                               {}, _token("st-new"))
    assert _named_and_removed(answer) == ([_NAME + "_b"], ["__Host-dv_session", "dv_session"])
    assert replaced == [(earlier, "st-new")]


def _named_and_removed(answer):
    """The names of the cookies an answer sets, and of those it removes."""
    lines = _set_cookies(answer)
    return ([line.split("=")[0] for line in lines if "Max-Age=0" not in line],
            [line.split("=")[0] for line in lines if "Max-Age=0" in line])


def test_a_late_sign_out_removes_only_the_cookie_of_the_session_it_ended(replaced):
    """A browser removes a cookie by its name, and a sign-out's answer may arrive after another tab's sign-in: that
    sign-in's cookie is under the other name, each time, so the late answer takes away nothing but its own."""
    from starlette.responses import Response
    page, name = {"X-DV-Client": "page"}, _NAME
    for turn, other in enumerate((_NAME + "_b", _NAME, _NAME + "_b")):
        held = _cookie_token(f"st-{turn}")
        sign_out = Response()
        sc.clear_session_cookie(sign_out, _request("POST", _named(f"st-{turn}"), cookies={name: held}))
        signed_in = sc.session_answer(_request("POST", page, cookies={name: held}), {}, _token(f"st-{turn + 1}"))
        set_, removed = _named_and_removed(signed_in)
        assert set_ == [other] and name in removed and other not in removed
        assert name in _named_and_removed(sign_out)[1] and other not in _named_and_removed(sign_out)[1]
        name = other


def test_a_browser_without_a_cookie_gets_the_first_name_and_a_renewal_keeps_its_own(replaced):
    page = {"X-DV-Client": "page"}
    assert _named_and_removed(sc.session_answer(_request("POST", page), {}, _token("st-new"))) == ([_NAME], [])
    for name in (_NAME, _NAME + "_b"):
        renewal = _request("POST", {**page, **_named("st-1")}, cookies={name: _cookie_token("st-1")})
        assert _named_and_removed(sc.session_answer(renewal, {}, _token("st-2"), cookie=True)) == ([name], [])


def test_of_two_cookies_the_request_s_own_is_read(replaced):
    """A renewal's answer that arrived after another tab's sign-in leaves the browser with two."""
    both = {_NAME: _cookie_token("st-old"), _NAME + "_b": _cookie_token("st-new")}
    for session in ("st-old", "st-new"):
        request = _request("GET", _named(session), cookies=both)
        assert sc._sid_of_token(_read(request).credentials) == sc.session_id(session)
        assert sc._sid_of_token(sc.socket_token(_request("GET", cookies=both), sc.session_id(session))) \
            == sc.session_id(session)
    with pytest.raises(HTTPException) as refused:
        _read(_request("GET", _named("st-other"), cookies=both))
    assert refused.value.status_code == 401
    answer = sc.session_answer(_request("POST", {"X-DV-Client": "page"}, cookies=both), {}, _token("st-newer"))
    assert len(_named_and_removed(answer)[0]) == 1
    assert {sc._sid_of_token(held) for held, _new in replaced} == {sc.session_id("st-old"), sc.session_id("st-new")}


def test_nothing_is_ended_without_a_cookie_of_this_vaults_session_or_for_a_renewal_or_a_script(replaced):
    page = {"X-DV-Client": "page"}
    sc.session_answer(_request("POST", page), {}, _token("st-new"))                           # no cookie
    sc.session_answer(_request("POST", page, cookies={_NAME: _token("st-earlier")}),  # not a cookie's
                      {}, _token("st-new"))
    sc.session_answer(_request("POST", page, cookies={_NAME: "not-a-token"}), {}, _token("st-new"))
    sc.session_answer(_request("POST", page, cookies={"dv_session_8443": _cookie_token("st-earlier")}),
                      {}, _token("st-new"))                                                    # another port's
    held = {_NAME: _cookie_token("st-earlier")}
    sc.session_answer(_request("POST", page, cookies=held), {}, _token("st-new"), cookie=True)  # a renewal
    sc.session_answer(_request("POST", cookies=held), {}, _token("st-new"))                     # a script
    assert replaced == []


def test_a_failure_to_end_the_replaced_session_does_not_refuse_the_sign_in(monkeypatch):
    def fails(request, previous, new):
        raise RuntimeError("the database is away")
    monkeypatch.setattr(sc, "_end_replaced_session", fails)
    answer = sc.session_answer(_request("POST", {"X-DV-Client": "page"},
                                        cookies={_NAME: _cookie_token("st-earlier")}), {}, _token("st-new"))
    assert answer.status_code == 200 and _named_and_removed(answer)[0] == [_NAME + "_b"]


def test_clearing_removes_the_cookie_with_the_prefix_and_without_it():
    from starlette.responses import Response
    response = Response()
    sc.clear_session_cookie(response, _request("POST"))
    cleared = _set_cookies(response)
    assert any(c.startswith('__Host-dv_session=""') and "Secure" in c for c in cleared)
    assert any(c.startswith('dv_session=""') for c in cleared)
    assert all("Max-Age=0" in c for c in cleared)


# --- reading a request's session ---------------------------------------------------------------------------------

BEARER = sc.SessionBearer()


def _read(request, scheme=BEARER):
    return run_coroutine(scheme(request))


def _named(session_token="st-1", **more):
    return {"X-DV-Session": sc.session_id(session_token), **more}


def test_the_cookie_lets_a_read_in_for_the_session_the_request_names():
    token = _cookie_token()
    creds = _read(_request("GET", _named(), cookies={"dv_session": token}))
    assert creds.scheme == "Bearer" and creds.credentials == token


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_a_request_that_changes_nothing_needs_no_page_header(method):
    token = _cookie_token()
    named = {"X-DV-Session": sc.session_id("st-1")}
    assert _read(_request(method, named, cookies={"dv_session": token})).credentials == token


def test_a_route_that_needs_no_sign_in_goes_on_without_a_cookie():
    named = _request("GET", {"X-DV-Session": sc.session_id("st-1")})
    assert run_coroutine(sc.SessionBearer(auto_error=False)(named)) is None


def test_the_cookie_alone_lets_nothing_in():
    with pytest.raises(HTTPException) as refused:
        _read(_request("GET", cookies={"dv_session": _cookie_token()}))
    assert refused.value.status_code == 401 and refused.value.detail == sc.NOT_SIGNED_IN
    assert not (refused.value.headers or {}).get("Clear-Site-Data")


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_a_change_by_the_cookie_needs_the_pages_header(method):
    token = _cookie_token()
    with pytest.raises(HTTPException) as refused:
        _read(_request(method, _named(), cookies={"__Host-dv_session": token}))
    assert refused.value.status_code == 403 and refused.value.detail == sc.PAGE_ONLY
    creds = _read(_request(method, _named(**{"X-DV-Client": "page"}),
                           cookies={"__Host-dv_session": token}))
    assert creds.credentials == token


@pytest.mark.parametrize("headers", [
    {"X-Requested-With": "XMLHttpRequest"},      # what many HTTP libraries add by themselves
    {"X-DV-Client": "script"},
    {"X-DV-Client": ""},
    {"X-DV-Client": "pages"},
])
def test_only_the_vaults_own_header_names_the_page(headers):
    # A sign-in: a client that only says X-Requested-With (or another value in the vault's header) is not the page,
    # so it keeps getting its token in the body and no cookie.
    token = _token()
    assert not sc.wants_cookie(_request("POST", headers))
    body = sc.session_answer(_request("POST", headers), {"user": {"id": "u-1"}}, token)
    assert body == {"user": {"id": "u-1"}, "access_token": token, "token_type": "bearer"}
    # A change the cookie authenticates: the same headers are not the page's, so it is refused.
    with pytest.raises(HTTPException) as refused:
        _read(_request("POST", _named(**headers), cookies={"__Host-dv_session": _cookie_token()}))
    assert refused.value.status_code == 403 and refused.value.detail == sc.PAGE_ONLY


def test_the_pages_header_is_read_whatever_its_case():
    assert sc.wants_cookie(_request("POST", {"x-dv-client": " Page "}))
    assert sc.PAGE_HEADER == "x-dv-client" and sc.PAGE_VALUE == "page"


def test_a_request_for_another_session_than_the_cookie_holds_is_refused_as_ended():
    held = _cookie_token("st-now")
    with pytest.raises(HTTPException) as refused:
        _read(_request("GET", _named("st-before"), cookies={"dv_session": held}))
    assert refused.value.status_code == 401 and refused.value.detail == sc.ENDED
    assert not (refused.value.headers or {}).get("Clear-Site-Data")
    assert _read(_request("GET", _named("st-now"), cookies={"dv_session": held})).credentials == held


def test_a_request_for_a_session_with_no_cookie_left_is_refused_as_ended():
    with pytest.raises(HTTPException) as refused:
        _read(_request("GET", _named()))
    assert refused.value.status_code == 401 and refused.value.detail == sc.ENDED


def test_no_cookie_and_no_header_is_refused_as_plain_http_bearer_refuses_it():
    with pytest.raises(HTTPException) as ours:
        _read(_request("GET"))
    with pytest.raises(HTTPException) as theirs:
        run_coroutine(HTTPBearer()(_request("GET")))
    assert ours.value.status_code == theirs.value.status_code
    assert run_coroutine(sc.SessionBearer(auto_error=False)(_request("GET"))) is None


def test_an_authorization_header_is_read_alone_and_needs_no_page_header():
    header_token = _token("st-h")
    creds = _read(_request("POST", {"Authorization": f"Bearer {header_token}"},
                           cookies={"dv_session": _cookie_token("st-c")}))
    assert creds.credentials == header_token


def test_a_cookies_token_is_refused_in_an_authorization_header():
    taken = _cookie_token()
    for scheme in (BEARER, sc.SessionBearer(auto_error=False)):
        with pytest.raises(HTTPException) as refused:
            _read(_request("GET", {"Authorization": f"Bearer {taken}"}), scheme)
        assert refused.value.status_code == 401


def test_token_of_reads_without_checks():
    token = _cookie_token()
    assert sc.token_of(_request("POST", cookies={"dv_session": token})) == (token, True)
    assert sc.token_of(_request("POST", {"Authorization": f"Bearer {token}"})) == (token, False)
    assert sc.token_of(_request("POST")) == (None, False)


# --- a refusal, and what the limits read ----------------------------------------------------------------------------

def test_a_refusal_removes_no_cookie(monkeypatch):
    """A browser removes a cookie by its name, whatever it holds. A refusal of the earlier session that arrives after
    a renewal's answer would take the new session out of the browser, so no refusal removes one, whatever the session
    was refused for; the page's sign-out does (tests/test_ui_session_cookie_other_vaults.py walks it in a browser)."""
    from app.api import api_server
    from app.core.site_data import CLEAR_SITE_DATA
    from fastapi.security import HTTPAuthorizationCredentials

    def refuse(refusal):
        monkeypatch.setattr(api_server, "_user_for_token", lambda token, db: (_ for _ in ()).throw(refusal))
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=_cookie_token())
        with pytest.raises(HTTPException) as caught:
            run_coroutine(api_server.get_current_user(credentials=credentials, db=None))
        return caught.value

    for refusal in (api_server._not_signed_in("x.y.z"), HTTPException(status_code=401, detail="over"),
                    HTTPException(status_code=403, detail="locked")):
        told = refuse(refusal)
        assert told is refusal and "set-cookie" not in {k.lower() for k in (told.headers or {})}
    # Nor by Clear-Site-Data: a browser applies "cookies" there to every site of the registrable domain.
    assert "cookies" not in CLEAR_SITE_DATA


def _through_the_body_limit(headers, state):
    """A 512 KiB JSON body announced to a signed-in route, through the body limit itself: (status, the answer's
    headers as sent, what the limit asked about the caller)."""
    from app.core import body_limit as bl, live_session
    asked, sent = [], []

    async def caller(authorization):
        asked.append(authorization)
        return state if authorization else live_session.NO_CREDENTIAL

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    body = [{"type": "http.request", "body": b"x" * (512 * 1024), "more_body": False}]

    async def receive():
        return body.pop(0) if body else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    raw.append((b"content-length", str(512 * 1024).encode()))
    scope = {"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"", "headers": raw,
             "scheme": "http", "server": ("vault.example", 80), "client": ("203.0.113.5", 50000)}
    limit = bl.BodyLimitMiddleware(app, classify=lambda method, path: bl.JSON, caller=caller)
    run_coroutine(limit(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], start["headers"], asked


def test_through_the_body_limit_an_ended_cookie_session_is_refused_and_keeps_its_cookie():
    from app.core import live_session
    token = _cookie_token()
    cookie = {"Cookie": f"theme=dark; dv_session={token}", **_named()}
    # The limit asks about the session the cookie carries (the page sends no Authorization header).
    status, headers, asked = _through_the_body_limit(cookie, live_session.ENDED)
    assert status == 401 and asked == [b"Bearer " + token.encode()]
    assert b"set-cookie" not in dict(headers) and dict(headers)[b"clear-site-data"] == b'"cache", "storage"'
    # A script's ended token: refused the same.
    status, headers, asked = _through_the_body_limit({"Authorization": "Bearer aaa.bbb.ccc"}, live_session.ENDED)
    assert status == 401 and asked == [b"Bearer aaa.bbb.ccc"] and b"set-cookie" not in dict(headers)
    # A live session by the cookie is let through.
    status, headers, asked = _through_the_body_limit(cookie, live_session.LIVE)
    assert status == 200 and asked == [b"Bearer " + token.encode()]


@pytest.mark.parametrize("named", [{}, _named("st-other")], ids=["names none", "names another"])
def test_the_cookie_alone_is_given_no_signed_in_callers_limits(named):
    """The browser also sends the cookie with a request from another port of the host, or from a page on a
    neighbouring name. Naming no session, or another one, it is counted by address, for an ordinary request and for a
    sign-out, and its body is held to what anyone may send."""
    from app.core import live_session
    from app.core.rate_limiter import RateLimitMiddleware
    identify = RateLimitMiddleware._get_client_identifier
    limits = RateLimitMiddleware.__new__(RateLimitMiddleware)
    token = _cookie_token()
    alone = _request("GET", named, cookies={"dv_session": token})
    right = _request("GET", _named(), cookies={"dv_session": token})
    script = _request("GET", {"Authorization": f"Bearer {_token()}"})
    for sign_out in (False, True):
        assert identify(limits, alone, sign_out).startswith("ip:")
        assert identify(limits, right, sign_out) == identify(limits, script, sign_out)
        assert not identify(limits, right, sign_out).startswith("ip:")
    status, _headers, asked = _through_the_body_limit({"Cookie": f"dv_session={token}", **named}, live_session.LIVE)
    assert status == 413 and asked in ([], [None])


def test_the_named_cookie_is_this_vaults_and_read_from_the_scope():
    token = _cookie_token()
    cookies = {"theme": "dark", "dv_session_8443": token, "dv_session_9443": "other"}
    request = _request("POST", {"Host": "worker.example:8443", **_named()}, cookies=cookies)
    assert sc.named_cookie_token_of_scope(request.scope) == sc.named_cookie_token(request) == token
    assert sc.named_cookie_token(_request("POST", {"Host": "worker.example:8443"}, cookies=cookies)) is None
    assert sc.named_cookie_token_of_scope(_request("POST", _named(), cookies={"theme": "dark"}).scope) is None


def test_a_socket_takes_the_cookie_only_for_the_session_its_message_names():
    token = _cookie_token("st-1")
    conn = _request("GET", cookies={"__Host-dv_session": token})
    assert sc.socket_token(conn, sc.session_id("st-1")) == token
    assert sc.socket_token(conn, None) is None
    assert sc.socket_token(conn, sc.session_id("st-2")) is None
    assert sc.socket_token(_request("GET"), sc.session_id("st-1")) is None


# --- what a request cannot do with a malformed or planted value ---------------------------------------------------

def test_over_https_only_the_host_prefixed_cookie_is_read():
    token = _cookie_token()
    # A cookie of the plain name can be set for this host from outside it (a neighbouring name, plain HTTP): over
    # HTTPS it is not this vault's cookie.
    planted = _request("GET", _named(), cookies={"dv_session": token}, scheme="https")
    assert sc.cookie_token(planted) is None and sc.token_of(planted) == (None, False)
    with pytest.raises(HTTPException) as refused:
        _read(planted)
    assert refused.value.status_code == 401
    own = _request("GET", _named(), cookies={"__Host-dv_session": token, "dv_session": "planted"}, scheme="https")
    assert _read(own).credentials == token
    # Over plain HTTP a browser keeps no __Host- cookie, and the plain name is the vault's own.
    assert sc.cookie_token(_request("GET", cookies={"dv_session": token})) == token


@pytest.mark.parametrize("named", ["\u00e9" * 8, "\u00ff", "x" * 5000, " ", "\ud800"])
def test_a_session_id_that_is_not_one_is_refused_and_never_an_error(named):
    token = _cookie_token()
    assert sc.names_this_session(named, token) is False
    if named.strip() and all(ord(c) < 256 for c in named):
        with pytest.raises(HTTPException) as refused:
            _read(_request("GET", {"X-DV-Session": named}, cookies={"dv_session": token}))
        assert refused.value.status_code == 401 and refused.value.detail == sc.ENDED


@pytest.mark.parametrize("named", [123, 1.5, True, ["a"], {"a": 1}, b"abc"])
def test_a_socket_message_that_names_no_text_names_no_session(named):
    conn = _request("GET", cookies={"dv_session": _cookie_token()})
    assert sc.socket_token(conn, named) is None


def test_no_cookie_token_is_signed_for_claims_that_are_not_a_sessions():
    import time
    whole = {"sub": "u-1", "session_token": "st-1", "exp": int(time.time()) + 60}
    assert sc.is_cookie_token(sc.for_the_cookie(whole))
    for missing in ("sub", "session_token", "exp"):
        with pytest.raises(ValueError):
            sc.for_the_cookie({k: v for k, v in whole.items() if k != missing})
    with pytest.raises(ValueError):
        sc.for_the_cookie({})


def test_a_token_that_ran_out_as_it_was_made_opens_no_session_for_the_page():
    from datetime import timedelta
    spent = create_access_token({"sub": "u-1", "username": "ann", "session_token": "st-1"},
                                expires_delta=timedelta(seconds=-5))
    with pytest.raises(HTTPException) as refused:
        sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {}, spent)
    assert refused.value.status_code == 401 and refused.value.detail == sc.NOT_OPENED
    # A second-factor pending token names no session: it is never put into the cookie either.
    pending = create_access_token({"sub": "u-1", "stage": "second_factor", "pre_auth": "p-1"})
    with pytest.raises(HTTPException):
        sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {}, pending)


def test_a_token_with_no_end_is_no_token():
    import jwt
    from app.core.config import settings
    from app.core.security import verify_access_token, verify_access_token_for_sign_out
    endless = jwt.encode({"sub": "u-1", "session_token": "st-1"}, settings.jwt_secret_key,
                         algorithm=settings.jwt_algorithm)
    assert verify_access_token(endless) is None
    assert verify_access_token_for_sign_out(endless) is None
    assert sc.is_cookie_token(jwt.encode({"cookie": True}, settings.jwt_secret_key,
                                         algorithm=settings.jwt_algorithm)) is False
    assert verify_access_token(_token())["sub"] == "u-1"


def test_an_untrusted_proxys_https_is_said_once_and_the_cookie_is_not_secure(capsys):
    sc._unsecured_warned.clear()
    try:
        page = {"X-DV-Client": "page", "X-Forwarded-Proto": "https"}
        for _ in range(2):
            (cookie,) = _set_cookies(sc.session_answer(_request("POST", page), {}, _token()))
            assert cookie.startswith("dv_session=") and "Secure" not in cookie
        said = capsys.readouterr().err
        assert said.count("WARNING") == 1 and "TRUSTED_PROXIES" in said and "203.0.113.5" in said
        assert "X-Forwarded-Proto says https" in said and "https:// in ALLOWED_HOSTS" in said
        # Plain HTTP with no proxy's word, off this computer: said once too, with the same three ways out.
        sc._unsecured_warned.clear()
        for _ in range(2):
            sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {}, _token())
        said = capsys.readouterr().err
        assert said.count("WARNING") == 1 and "shows no sign of HTTPS" in said and "'vault.example'" in said
        assert all(way in said for way in ("https:// in ALLOWED_HOSTS", "TRUSTED_PROXIES", "X-Forwarded-Proto: https"))
        # On this computer a browser treats plain HTTP as secure, and nothing is said.
        for host in ("localhost:8200", "vault.localhost", "127.0.0.1:8200", "[::1]:8200"):
            sc._unsecured_warned.clear()
            (cookie,) = _set_cookies(sc.session_answer(_request("POST", {"X-DV-Client": "page", "Host": host}), {},
                                                       _token()))
            assert "Secure" not in cookie and capsys.readouterr().err == "", host
    finally:
        sc._unsecured_warned.clear()


# --- the routes' schemes -----------------------------------------------------------------------------------------

def test_the_session_dependencies_read_the_cookie_and_the_others_only_the_header():
    import app.api.api_server as S

    def scheme_of(fn, param="credentials"):
        return inspect.signature(fn).parameters[param].default.dependency

    assert isinstance(scheme_of(S.get_current_user), sc.SessionBearer)
    assert isinstance(scheme_of(S.get_enrolling_principal), sc.SessionBearer)
    assert isinstance(scheme_of(S.sign_out), sc.SessionBearer)
    # A device's secret, a second-factor pending token and a password-stage token never come from the cookie: the
    # browser's session must not be read as one of them.
    for fn in (S.get_current_device_principal, S.get_pre_auth_principal, S._login_stage_token):
        scheme = scheme_of(fn)
        assert isinstance(scheme, HTTPBearer) and not isinstance(scheme, sc.SessionBearer), fn.__name__
    # A script's sign-in answer is what it was: the token, its type and the account, nothing more.
    assert set(S.LoginResponse.model_fields) == {"access_token", "token_type", "user", "is_temporary",
                                                 "is_scoped_temp"}


# --- the page ----------------------------------------------------------------------------------------------------

def _function(js, name):
    found = re.search(rf"\nfunction {re.escape(name)}\(", js)
    assert found, name
    depth, i = 0, js.index("{", found.end())
    for j in range(i, len(js)):
        depth += {"{": 1, "}": -1}.get(js[j], 0)
        if depth == 0:
            return js[found.start():j + 1] + "\n"
    raise AssertionError(name)


def test_the_page_names_its_session_and_sends_a_bearer_header_only_for_a_real_token():
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node is required: the page's own code must not be skipped")
        pytest.skip("Node is not installed")
    js = APP_JS.read_text(encoding="utf-8")
    script = "".join(_function(js, n) for n in ("isSessionMarker", "sessionIdOf", "authHeaders")) + """
const marker = 'session.eyJzdWIiOiJ1In0.0123456789abcdef0123456789abcdef';
console.log(JSON.stringify({
    marker: authHeaders(marker), token: authHeaders('aaa.bbb.ccc'), none: authHeaders(null),
    isMarker: [isSessionMarker(marker), isSessionMarker('aaa.bbb.ccc')], sid: sessionIdOf(marker),
}));
"""
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout)
    assert out["marker"] == {"X-DV-Client": "page", "X-DV-Session": "0123456789abcdef0123456789abcdef"}
    assert out["token"] == {"X-DV-Client": "page", "Authorization": "Bearer aaa.bbb.ccc"}
    assert out["none"] == {"X-DV-Client": "page"}
    assert out["isMarker"] == [True, False] and out["sid"] == "0123456789abcdef0123456789abcdef"


def test_the_page_never_puts_its_session_in_a_bearer_header_or_the_socket():
    js = APP_JS.read_text(encoding="utf-8")
    assert "Bearer ${authToken}" not in js
    assert "type: 'auth', token:" not in js and "type: 'auth', session: sessionIdOf(authToken)" in js
    assert "data.access_token" not in js and "authToken = data.session" in js
    watch = (ROOT / "static" / "js" / "session-watch.js").read_text(encoding="utf-8")
    assert "authToken = body.session" in watch
    # SessionWatch sends its requests with a copy of the page's authHeaders (it needs nothing of app.js): the same
    # code, and the only place it builds an Authorization header.
    def body_of(code, head):
        start = code.index(head)
        end = code.index("\n}\n" if head.startswith("function") else "\n    }\n", start)
        return re.sub(r"\s+", " ", code[code.index("{", start):end]).strip()
    assert body_of(watch, "    function sessionHeaders(token) {") == body_of(js, "function authHeaders(token) {")
    assert watch.count("Authorization") == 1 and watch.count("headers: sessionHeaders(") == 3
    for name in ("activity.js", "compliance.js", "recording.js", "ecc_crypto.js"):
        assert "Bearer ${" not in (ROOT / "static" / "js" / name).read_text(encoding="utf-8"), name


def test_the_readme_names_what_a_proxy_must_pass_on():
    """A proxy that drops one of these signs everybody out of the web app, or leaves the cookie without Secure."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("- **Pass requests through unchanged.**")
    bullet = readme[start:readme.index("\n- **", start + 1)].lower()
    headers = [value for name, value in vars(sc).items() if name.endswith("_HEADER") and isinstance(value, str)]
    assert {sc.PAGE_HEADER, sc.SESSION_HEADER} <= set(headers)
    for header in (*headers, "cookie", "set-cookie", "x-forwarded-proto"):
        assert f"`{header}" in bullet, header
