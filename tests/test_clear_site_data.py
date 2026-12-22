"""Every Clear-Site-Data value the server sends clears this origin's cache and storage, and never cookies.

A browser applies "cookies" to the whole registrable domain, so a vault at vault.example.com answering an expired or
malformed token with it signed the person out of every other site under example.com; the vault removes its own cookie
by its name, at a sign-out. "storage" stays: the web app's sign-out on these refusals relies on the browser emptying
this origin's storage. Held from the shared value, by a scan of the source for any other value, and by driving each
refusal that sends the header (get_current_user's, POST /api/logout and the request-body limit's).
"""
import re
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import Response

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import body_limit as bl  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.core.site_data import CLEAR_SITE_DATA  # noqa: E402
from test_live_session import CASES, _account, _naive, _now, _regular, _temporary, db  # noqa: E402,F401

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parents[1] / "app"


def _directives(value):
    if isinstance(value, bytes):
        value = value.decode()
    return [part.strip() for part in value.split(",")]


def _holds(value):
    """The rule for one header value: quoted directives, no cookies, storage kept."""
    directives = _directives(value)
    assert '"cookies"' not in directives and "cookies" not in str(value), value
    assert '"storage"' in directives, value
    assert all(re.fullmatch(r'"[a-z]+"', d) for d in directives), value


def test_the_shared_value_clears_cache_and_storage_and_no_cookies():
    _holds(CLEAR_SITE_DATA)
    assert _directives(CLEAR_SITE_DATA) == ['"cache"', '"storage"']


def test_no_place_in_the_server_sends_a_value_of_its_own():
    """Each place that sets the header takes its value from the shared one, and no source names "cookies"."""
    sets = re.compile(r"""["']clear-site-data["']\s*[:,\]]""", re.IGNORECASE)
    named = 0
    for path in APP.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert '"cookies"' not in text, path.relative_to(APP)
        for number, line in enumerate(text.splitlines(), 1):
            if sets.search(line.split("#", 1)[0]):
                named += 1
                assert "CLEAR_SITE_DATA" in line, f"{path.relative_to(APP)}:{number}: {line.strip()}"
    assert named >= 13, named   # get_current_user's refusals, POST /api/logout and the body limit


def _refusal(db, token):
    with pytest.raises(HTTPException) as refused:
        S._user_for_token(token, db)
    return refused.value


# The refusals of get_current_user that end the browser's copy of the session, and how each is reached.
def _malformed(db):
    return "not-a-token"


def _no_account(db):
    return create_access_token({"session_token": "abc", "is_temporary": False})


def _no_session(db):
    return create_access_token({"sub": str(_account(db).id), "is_temporary": False})


def _case(name):
    def build(db):
        claims, admitted = CASES[name](db)
        assert admitted is False, name
        return create_access_token(claims)
    return build


SENDS_THE_HEADER = {
    "a malformed token": _malformed,
    "a token naming no account": _no_account,
    "a token naming no session": _no_session,
    **{name: _case(name) for name in (
        "temporary credential, idle past the grace",
        "temporary credential, row gone",
        "temporary credential, switched off",
        "temporary credential, finished (its connection closed)",
        "temporary credential, past deactivate_at",
        "temporary credential, past expires_at",
        "account deleted",
        "account deactivated",
        "account locked by an administrator",
    )},
}


@pytest.mark.parametrize("name", sorted(SENDS_THE_HEADER))
def test_each_refusal_of_a_session_that_sends_the_header_sends_the_shared_value(db, name):
    refused = _refusal(db, SENDS_THE_HEADER[name](db))
    assert refused.status_code in (401, 403), refused.status_code
    sent = (refused.headers or {}).get("Clear-Site-Data")
    assert sent is not None, f"{name}: the refusal no longer sends the header"
    assert sent == CLEAR_SITE_DATA, (name, sent)
    _holds(sent)


@pytest.mark.parametrize("name", sorted(n for n in CASES if not n.endswith("on a deployment now personal")))
def test_no_refusal_of_get_current_user_sends_another_value(db, name):
    claims, admitted = CASES[name](db)
    if admitted:
        return
    sent = (_refusal(db, create_access_token(claims)).headers or {}).get("Clear-Site-Data")
    if sent is not None:
        assert sent == CLEAR_SITE_DATA, (name, sent)


def test_the_body_limits_refusal_of_an_ended_session_sends_the_shared_value():
    sent = dict(bl.SESSION_ENDED_HEADERS)[b"clear-site-data"]
    assert sent == CLEAR_SITE_DATA.encode()
    _holds(sent)


def test_api_logout_sends_the_shared_value(db, monkeypatch):
    user = _account(db)
    claims = _regular(db, user)
    token = create_access_token(claims)
    monkeypatch.setattr(S, "_end_web_session", lambda db_, session_token: (None, False))
    monkeypatch.setattr("app.services.auth_service.denylist_token", lambda *a, **k: None)
    monkeypatch.setattr(S, "AuditLogger", lambda db_: type("A", (), {"log_logout": lambda *a, **k: None})())
    monkeypatch.setattr(S, "broadcast_event", lambda *a, **k: None)
    request = Request({"type": "http", "method": "POST", "path": "/api/logout", "query_string": b"",
                       "headers": [(b"authorization", f"Bearer {token}".encode())],
                       "client": ("198.51.100.7", 40000), "server": ("vault.example.com", 443),
                       "scheme": "https"})
    response = Response()
    answer = run_coroutine(S.logout(request, response, user, db))
    assert answer["message"] == "Logged out successfully"
    sent = response.headers["clear-site-data"]
    assert sent == CLEAR_SITE_DATA
    _holds(sent)


def test_a_temporary_session_idle_past_its_grace_is_still_told_to_clear_storage(db):
    """The sign-out on these answers depends on "storage": the browser empties this origin's saved session."""
    claims, _ = _temporary(db, _account(db), session={"last_activity": _naive(_now() - timedelta(minutes=90))})
    refused = _refusal(db, create_access_token(claims))
    assert refused.status_code == 401
    assert '"storage"' in _directives(refused.headers["Clear-Site-Data"])
