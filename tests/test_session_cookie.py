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

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPBearer
from starlette.requests import Request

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
              "auth_time": 1700000000, "sign_in_id": "si-1", "amr": ["pwd"]}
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
    assert set(shown) == set(sc.MARKER_CLAIMS) | {"sid"}
    assert shown["sub"] == "u-1" and shown["username"] == "ann" and shown["sign_in_id"] == "si-1"
    assert isinstance(shown["exp"], int) and isinstance(shown["iat"], int)
    assert sid == shown["sid"] == sc.session_id("st-secret")
    assert re.fullmatch(r"[0-9a-f]{32}", sid)


def test_two_sessions_have_two_ids():
    assert sc.session_id("st-1") != sc.session_id("st-2")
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
    assert max_age > sc.SIGN_OUT_GRACE_SECONDS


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


def test_a_renewal_goes_where_the_session_was():
    token = _token()
    bearer = sc.session_answer(_request("POST", {"X-DV-Client": "page"}), {"expires_at": "z"}, token, cookie=False)
    assert bearer == {"expires_at": "z", "access_token": token, "token_type": "bearer"}
    page = sc.session_answer(_request("POST"), {"expires_at": "z"}, token, cookie=True)
    assert "access_token" not in json.loads(page.body)
    assert "session" in json.loads(page.body) and len(_set_cookies(page)) == 1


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
    assert len(_set_cookies(answer)) == 1
    assert replaced == [(earlier, "st-new")]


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
    assert answer.status_code == 200 and len(_set_cookies(answer)) == 1


def test_clearing_removes_the_cookie_under_both_names():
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


# --- a refused session's cookie -----------------------------------------------------------------------------------

def _ran_out_cookie_token(session_token="st-1"):
    from datetime import timedelta
    from app.core.security import verify_access_token_for_sign_out
    old = create_access_token({"sub": "u-1", "username": "ann", "session_token": session_token,
                               "is_temporary": False}, expires_delta=timedelta(seconds=-30))
    return sc.for_the_cookie(verify_access_token_for_sign_out(old))


def _attributes(set_cookie):
    name_value, *rest = [part.strip() for part in set_cookie.split(";")]
    return name_value, {part.split("=")[0].lower(): part.partition("=")[2] for part in rest}


def test_a_refused_session_has_this_vaults_cookie_removed_by_its_name():
    token = _cookie_token()
    # Over HTTPS: the cookie of the __Host- name, with the attributes a browser needs to take the removal.
    removal = sc.cookie_removal(_request("GET", _named(), cookies={"__Host-dv_session": token}, scheme="https"), token)
    name_value, attributes = _attributes(removal)
    assert name_value in ('__Host-dv_session=""', "__Host-dv_session=")
    assert attributes["max-age"] == "0" and attributes["path"] == "/" and "domain" not in attributes
    assert {"secure", "httponly"} <= set(attributes) and attributes["samesite"] == "strict"
    # Over plain HTTP: the plain name, and not Secure (a browser would refuse the removal otherwise).
    name_value, attributes = _attributes(sc.cookie_removal(_request("GET", _named(), cookies={"dv_session": token}),
                                                           token))
    assert name_value in ('dv_session=""', "dv_session=") and "secure" not in attributes
    assert attributes["max-age"] == "0" and attributes["path"] == "/" and "domain" not in attributes


def test_the_removal_names_the_cookie_of_this_vaults_port_and_no_other():
    token = _cookie_token()
    request = _request("GET", {"Host": "worker.example:8443", **_named()},
                       cookies={"dv_session_8443": token, "dv_session_9443": "another-vaults", "theme": "dark"})
    removal = sc.cookie_removal(request, token)
    assert removal.startswith(("dv_session_8443=;", 'dv_session_8443="";')) and "9443" not in removal


@pytest.mark.parametrize("case", ["a script's header", "another session in the cookie", "ran out", "no cookie",
                                  "no request", "no token"])
def test_the_cookie_stays_when_the_refusal_is_not_of_the_session_it_holds(case):
    token = _cookie_token()
    if case == "a script's header":
        # The header is read alone: the cookie beside it was not what the request was refused for.
        request = _request("GET", {"Authorization": f"Bearer {_token('st-h')}"}, cookies={"dv_session": token})
    elif case == "another session in the cookie":
        # A sign-in in another tab since: the cookie holds that session now, and a late refusal of the old one
        # must not sign the new one out.
        request = _request("GET", _named(), cookies={"dv_session": _cookie_token("st-new")})
    elif case == "ran out":
        # The page answers this refusal with a sign-out, which needs the cookie to name the session it ends.
        token = _ran_out_cookie_token()
        assert not verify_token_now(token)
        request = _request("GET", _named(), cookies={"dv_session": token})
    elif case == "no cookie":
        request = _request("GET", _named())
    elif case == "no request":
        request = None
    else:
        request, token = _request("GET", _named(), cookies={"dv_session": token}), None
    assert sc.cookie_removal(request, token) is None
    refusal = HTTPException(status_code=401, detail="x", headers={"Clear-Site-Data": '"cache", "storage"'})
    assert sc.without_its_cookie(request, token, refusal) is refusal


def verify_token_now(token):
    from app.core.security import verify_access_token
    return verify_access_token(token)


def test_a_401_carries_the_removal_beside_its_own_headers_and_any_other_refusal_none():
    from app.core.site_data import CLEAR_SITE_DATA
    token = _cookie_token()
    request = _request("GET", _named(), cookies={"dv_session": token})
    refusal = HTTPException(status_code=401, detail="Session has been terminated. Please login again.",
                            headers={"WWW-Authenticate": "Bearer", "Clear-Site-Data": CLEAR_SITE_DATA})
    told = sc.without_its_cookie(request, token, refusal)
    assert told.status_code == 401 and told.detail == refusal.detail
    assert told.headers["WWW-Authenticate"] == "Bearer" and told.headers["Clear-Site-Data"] == CLEAR_SITE_DATA
    assert told.headers["Set-Cookie"] == sc.cookie_removal(request, token)
    # The cookie is removed by its name. Clear-Site-Data never says "cookies": a browser applies that to every
    # site of the registrable domain and every port of the host, the vault beside this one among them.
    assert "cookies" not in CLEAR_SITE_DATA and "cookies" not in told.headers["Clear-Site-Data"]
    for status_code in (403, 423, 503):
        other = HTTPException(status_code=status_code, detail="x")
        assert sc.without_its_cookie(request, token, other) is other


def test_get_current_user_removes_the_cookie_of_a_session_it_refuses_as_over(monkeypatch):
    from app.api import api_server
    from fastapi.security import HTTPAuthorizationCredentials

    def over(token, db):
        raise api_server._not_signed_in()

    monkeypatch.setattr(api_server, "_user_for_token", over)

    def refused(request, token):
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
        with pytest.raises(HTTPException) as caught:
            run_coroutine(api_server.get_current_user(credentials=credentials, db=None, request=request))
        return caught.value

    token = _cookie_token()
    told = refused(_request("GET", _named(), cookies={"dv_session": token}), token)
    assert told.status_code == 401 and told.headers["Set-Cookie"].startswith("dv_session=")
    assert "Max-Age=0" in told.headers["Set-Cookie"] and told.headers["WWW-Authenticate"] == "Bearer"
    # A script's token, and a session that only ran out: refused as before, and no cookie is touched.
    script = _token("st-script")
    assert "Set-Cookie" not in refused(_request("GET", {"Authorization": f"Bearer {script}"}), script).headers
    ran_out = _ran_out_cookie_token()
    assert "Set-Cookie" not in refused(_request("GET", _named(), cookies={"dv_session": ran_out}), ran_out).headers
    # A caller with no request at hand (a test, a call from other code) is refused as before.
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    with pytest.raises(HTTPException) as caught:
        run_coroutine(api_server.get_current_user(credentials=credentials, db=None))
    assert "Set-Cookie" not in caught.value.headers


def test_the_body_limit_removes_the_cookie_of_an_ended_session_and_keeps_one_that_ran_out():
    from app.core import body_limit as bl
    token = _cookie_token()
    request = _request("POST", {"Host": "worker.example:8443", **_named()}, cookies={"dv_session_8443": token})
    headers = bl._session_ended_headers(request.scope, token)
    assert headers[:len(bl.SESSION_ENDED_HEADERS)] == bl.SESSION_ENDED_HEADERS
    (removal,) = [v.decode("latin-1") for k, v in headers if k == b"set-cookie"]
    assert removal == sc.cookie_removal(request, token) and removal.startswith("dv_session_8443=")
    assert b"cookies" not in dict(headers)[b"clear-site-data"]
    ran_out = _ran_out_cookie_token()
    request = _request("POST", _named(), cookies={"dv_session": ran_out})
    assert bl._session_ended_headers(request.scope, ran_out) == bl.SESSION_ENDED_HEADERS
    # A script's token (no cookie carried it): the answer as it was.
    assert bl._session_ended_headers(_request("POST").scope, None) == bl.SESSION_ENDED_HEADERS


def _through_the_body_limit(headers, state):
    """A 512 KiB JSON body announced to a signed-in route, through the body limit itself: (status, the answer's
    headers as sent, what the limit asked about the caller)."""
    from app.core import body_limit as bl
    asked, sent = [], []

    async def caller(authorization):
        asked.append(authorization)
        return state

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


def test_through_the_body_limit_an_ended_cookie_session_is_asked_about_and_loses_its_cookie():
    from app.core import live_session
    token = _cookie_token()
    cookie = {"Cookie": f"theme=dark; dv_session={token}", **_named()}
    # The limit asks about the session the cookie carries (the page sends no Authorization header)...
    status, headers, asked = _through_the_body_limit(cookie, live_session.ENDED)
    assert status == 401 and asked == [b"Bearer " + token.encode()]
    # ...and its refusal removes that cookie, by name, beside the headers every such refusal has.
    removals = [v.decode("latin-1") for k, v in headers if k == b"set-cookie"]
    assert removals == [sc.cookie_removal(_request("POST", _named(), cookies={"dv_session": token}), token)]
    assert removals[0].startswith("dv_session=") and "Max-Age=0" in removals[0]
    assert dict(headers)[b"clear-site-data"] == b'"cache", "storage"'
    # A script's ended token: refused the same, and no cookie is named.
    status, headers, asked = _through_the_body_limit({"Authorization": "Bearer aaa.bbb.ccc"}, live_session.ENDED)
    assert status == 401 and asked == [b"Bearer aaa.bbb.ccc"] and b"set-cookie" not in dict(headers)
    # A live session by the cookie is let through.
    status, headers, asked = _through_the_body_limit(cookie, live_session.LIVE)
    assert status == 200 and asked == [b"Bearer " + token.encode()]


def test_the_body_limit_reads_this_vaults_cookie_from_the_scope():
    token = _cookie_token()
    request = _request("POST", {"Host": "worker.example:8443"},
                       cookies={"theme": "dark", "dv_session_8443": token, "dv_session_9443": "other"})
    assert sc.cookie_token_of_scope(request.scope) == token
    assert sc.cookie_token_of_scope(_request("POST", cookies={"theme": "dark"}).scope) is None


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
