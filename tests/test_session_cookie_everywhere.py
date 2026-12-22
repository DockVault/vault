"""Every part of the web app works on the session cookie, not only the parts that were there when the cookie came.

- No route a signed-in page calls reads its session from the Authorization header alone: a route whose dependencies
  hold a header-only bearer scheme is one of the few that are meant for a token (a device's secret, the token of an
  unfinished sign-in, the password stage of a sign-in, the token that reads the logs).
- The dependency that refuses a foreign token before a turn for a password hash admits the cookie.
- Web push reads the session's end from the token the request was admitted with, the cookie's too.
- No script of the page sends its session as a Bearer token, says X-Requested-With, or keeps anything but the marker.
- No browser test stores or sends a session as the web app did before the cookie: such a test sees the sign-in screen,
  or a refusal that would come whatever the page does.
"""
import re
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute
from fastapi.security import HTTPBearer
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core.security import create_access_token, verify_access_token  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "static" / "js"

# The routes that take a token in the Authorization header and nothing else, each for a reason: none of them is
# called by a signed-in page with its session.
HEADER_ONLY = {
    # A desktop device's own secret.
    "POST /device/sync-credential", "GET /device/sync-preflight", "GET /device/grants", "POST /device/refresh",
    # The token of a sign-in that waits for its second factor (the page holds it for those minutes only).
    "POST /auth/second-factor/verify", "POST /auth/second-factor/cancel",
    "POST /auth/second-factor/passkey/options", "POST /auth/second-factor/passkey/verify",
    # The password stage of a sign-in, and the token an administrator makes to read the logs with.
    "POST /auth/login", "GET /logs",
}


def _token(session_token="st-1"):
    return create_access_token({"sub": "u-1", "username": "ann", "session_token": session_token,
                                "is_temporary": False, "auth_time": 1700000000, "sign_in_id": "si-1", "amr": ["pwd"]})


def _cookie_token(session_token="st-1"):
    return sc.for_the_cookie(verify_access_token(_token(session_token)))


def _request(method="GET", headers=None, cookies=None):
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        raw.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode("latin-1")))
    return Request({"type": "http", "method": method, "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": "http", "server": ("vault.example", 80),
                    "client": ("203.0.113.5", 50000)})


def _page(session_token="st-1"):
    return {"X-DV-Client": "page", "X-DV-Session": sc.session_id(session_token)}


def _bearer_schemes(dependant):
    found = []
    for dependency in dependant.dependencies:
        if isinstance(dependency.call, HTTPBearer):
            found.append(dependency.call)
        found.extend(_bearer_schemes(dependency))
    return found


def _header_only_routes():
    routes = set()
    for route in api_server.app.routes:
        if not isinstance(route, APIRoute):
            continue
        if any(not isinstance(scheme, sc.SessionBearer) for scheme in _bearer_schemes(route.dependant)):
            routes.update(f"{method} {route.path}" for method in route.methods)
    return routes


def test_no_route_of_a_signed_in_page_reads_its_session_from_the_header_alone():
    walked = [r for r in api_server.app.routes if isinstance(r, APIRoute)]
    assert len(walked) > 200                                   # the walk saw the application, not an empty one
    with_a_session = [r for r in walked if any(isinstance(s, sc.SessionBearer) for s in _bearer_schemes(r.dependant))]
    assert len(with_a_session) > 150
    assert _header_only_routes() == HEADER_ONLY


@pytest.mark.parametrize("route", [
    "PATCH /users/me", "POST /users/me/request-email-change", "POST /users/me/second-factor/totp/enroll",
    "POST /users/me/second-factor/totp/confirm", "POST /users/me/second-factor/recovery/regenerate",
    "POST /users/me/passkeys/register/options", "PUT /vaults/{vault_id}/password", "POST /auth/temp-credentials",
    "POST /auth/second-factor/step-up", "POST /devices/{device_id}/grants",
])
def test_a_route_that_waits_for_a_password_turn_takes_the_cookie(route):
    # Each of these asks first whether the token is one of this vault's (before it waits for a turn): that question
    # is asked of the cookie's token as well as of a header's.
    method, path = route.split(" ")
    (found,) = [r for r in api_server.app.routes if isinstance(r, APIRoute) and r.path == path and method in r.methods]
    schemes = _bearer_schemes(found.dependant)
    assert schemes and all(isinstance(s, sc.SessionBearer) for s in schemes)


def test_the_question_before_a_password_turn_admits_the_cookie_and_refuses_a_foreign_token():
    token = _cookie_token()
    creds = run_coroutine(api_server.session_security(_request("POST", _page(), cookies={"dv_session": token})))
    assert creds.credentials == token
    assert run_coroutine(api_server.a_token_of_this_vault(creds)) is None
    creds.credentials = "aaa.bbb.ccc"
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api_server.a_token_of_this_vault(creds))
    assert refused.value.status_code == 401
    # Without the page's header a change by the cookie is refused before anything else is asked.
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api_server.session_security(
            _request("POST", {"X-DV-Session": sc.session_id("st-1")}, cookies={"dv_session": token})))
    assert refused.value.status_code == 403 and refused.value.detail == sc.PAGE_ONLY


def test_web_push_reads_the_end_of_the_session_from_the_cookie():
    from app.api import push_router
    token = _cookie_token("st-push")
    by_cookie = push_router._token_payload(_request("POST", _page("st-push"), cookies={"dv_session": token}))
    assert by_cookie["session_token"] == "st-push" and isinstance(by_cookie["exp"], int)
    assert by_cookie["auth_time"] == 1700000000
    by_header = push_router._token_payload(_request("POST", {"Authorization": f"Bearer {_token('st-script')}"}))
    assert by_header["session_token"] == "st-script" and isinstance(by_header["exp"], int)
    assert push_router._token_payload(_request("POST")) == {}


# --- the page's scripts -------------------------------------------------------------------------------------------

def _scripts():
    found = sorted(JS.glob("*.js"))
    assert len(found) > 40
    return {path.name: path.read_text(encoding="utf-8") for path in found}


def test_no_script_of_the_page_sends_its_session_as_a_bearer_token():
    scripts = _scripts()
    for name, text in scripts.items():
        assert "Bearer ${authToken}" not in text, name
        assert "X-Requested-With" not in text, name
        assert "access_token" not in text, name               # a page sign-in's answer carries none
    # An Authorization header is built in three places only: the page's and SessionWatch's one function (for a token
    # that is not a session's marker: an unfinished sign-in's), the client tasks' requester (the same rule), and the
    # sign-out of a token an older page left in storage. The fourth mention is the command an administrator copies
    # to read the logs with a token made for that. An upload's request that is
    # sent again takes the header out first, before the page's headers are put in.
    taken_out = "Authorization: _too, ...headers }"
    assert scripts["app.js"].count(taken_out) == 1
    scripts["app.js"] = scripts["app.js"].replace(taken_out, "")
    mentions = {name: len(re.findall(r"Authorization['\"]?\]?\s*[:=]", text)) for name, text in scripts.items()}
    assert {name: n for name, n in mentions.items() if n} == {"app.js": 3, "client_tasks.js": 1, "session-watch.js": 1}
    assert "curl -H \"Authorization: Bearer ${res.token}\"" in scripts["app.js"]


def test_every_script_that_names_the_session_uses_the_pages_headers():
    scripts = _scripts()
    # Requests made outside apiRequest: each takes its headers from authHeaders (app.js), which names the session by
    # its marker's id and says the request is the page's.
    assert "headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) }," in scripts["calls.js"]
    assert "headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) }," in scripts["group_calls.js"]
    assert scripts["chat.js"].count("authHeaders(authToken)") == 3
    assert "authToken ? authHeaders(authToken) : {};" in scripts["client_task_admin.js"]
    assert "headers: sessionHeaders(current), credentials: 'same-origin' };" in scripts["client_tasks.js"]
    assert "if (session) Object.assign(headers, authHeaders(session));" in scripts["rooms.js"]
    assert "credentials: session ? 'same-origin' : 'omit' });" in scripts["rooms.js"]


def test_what_the_page_keeps_in_storage_is_the_marker_never_a_token():
    scripts = _scripts()
    writers = {name: re.findall(r"setItem\('authToken',\s*([^)]+)\)", text) for name, text in scripts.items()}
    assert {name: found for name, found in writers.items() if found} == {
        "app.js": ["marker"], "session-tabs.js": ["marker"], "session-watch.js": ["authToken"]}
    assert re.findall(r"_keepSignIn\((\w+)\)", scripts["app.js"]) == ["authToken", "accessToken", "marker"]
    app = scripts["app.js"]
    # What app.js holds as authToken after a sign-in is the answer's marker; a token in the answer is never read.
    assert "authToken = data.session || null;" in app and "authToken = body.session" in scripts["session-watch.js"]
    # No script puts the session, or its marker, in an address.
    for name, text in scripts.items():
        assert not re.search(r"[?&](token|access_token|session)=\$\{(authToken|token)\}", text), name


# --- the browser tests --------------------------------------------------------------------------------------------

STORES_A_SESSION = re.compile(r"""setItem\(\s*\\?['"]authToken\\?['"]\s*,\s*\\?['"]([^'"\\]*)""")
BEARER_IN_A_PAGE = re.compile(r"""Bearer \\?['"]\s*\+|Bearer \$\{""")


def _outdated(text):
    """What a browser test does with the page's session as before the cookie: a stored value that is not a marker
    (tests/_page_session.py has one), and an Authorization header built from the page's session by a script in it."""
    stored = [value for value in STORES_A_SESSION.findall(text)
              if not value.startswith((sc.MARKER_PREFIX, "{STAND_IN_MARKER}"))]
    return stored + BEARER_IN_A_PAGE.findall(text)


def test_no_browser_test_stores_or_sends_the_session_as_before_the_cookie():
    found = {path.name: path.read_text(encoding="utf-8")
             for pattern in ("test_ui_*.py", "_*.py") for path in sorted((ROOT / "tests").glob(pattern))}
    assert len(found) > 100
    outdated = {name: _outdated(text) for name, text in found.items() if _outdated(text)}
    assert outdated == {}, "store the marker of tests/_page_session.py, and send it with the page's authHeaders()"
    # The search sees each way such a test was written.
    for text, seen in (("localStorage.setItem('authToken', 'a.b.c');", 1), ("setItem('authToken','x.y.z')", 1),
                       ("{ Authorization: 'Bearer ' + t }", 1), ("`Bearer ${authToken}`", 1),
                       ("localStorage.setItem('authToken', 'session.e30.s');", 0),
                       ("(m) => localStorage.setItem('authToken', m)", 0), ("headers: authHeaders(t)", 0)):
        assert len(_outdated(text)) == seen, text


def test_the_stand_in_session_is_one_the_page_keeps():
    from _page_session import STAND_IN_MARKER
    assert STAND_IN_MARKER.startswith(sc.MARKER_PREFIX) and STAND_IN_MARKER.count(".") == 2
