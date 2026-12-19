"""A group call's word that a tab is there, answered, leaves no request line in any log of the vault, offline.

Every tab in a group call sends POST /chat/group-calls/{call_id}/alive every 10 to 15 s, and a press of Share rides
in it. With a line for each word, the line's time would let whoever reads the log (docker logs, or the log-access copy
a web log-pull token reads) tell a press from the words around it: who began showing a screen, in which call, when
and for how long. So no answered word is written, by any writer of a request line: uvicorn's access line (its filter)
and the in-app line of the log-access copy (the middleware), both through app/core/log_redaction.py
unlogged_request, the one place the route is named. A word refused (4xx, 5xx) is written as any request is, and so is
every other request; the route's limits still apply (the rate limiter runs before the route, the middleware only
writes the line after it). tests/test_api_group_calls.py holds the same on a running stack, in each log.
"""
import logging

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core.log_redaction import AccessLogRedactFilter, unlogged_request  # noqa: E402
from app.services import log_sink  # noqa: E402

pytestmark = pytest.mark.unit

CALL = "3f2b6a1c-8d4e-4f5a-9b6c-7d8e9f0a1b2c"
ALIVE = f"/chat/group-calls/{CALL}/alive"


@pytest.mark.parametrize("method, target, status, unlogged", [
    ("POST", ALIVE, 200, True),
    ("POST", ALIVE, 204, True),
    ("POST", ALIVE + "?x=1", 200, True),                     # the query is not looked at: the same route
    ("POST", ALIVE.replace("-", "%2D"), 200, True),           # as sent, percent-encoded: the same route
    ("POST", ALIVE, 404, False),                              # refused: written, as any refusal
    ("POST", ALIVE, 403, False),
    ("POST", ALIVE, 429, False),
    ("POST", ALIVE, 503, False),
    ("POST", ALIVE, 500, False),
    ("POST", ALIVE, 307, False),
    ("GET", ALIVE, 200, False),
    ("OPTIONS", ALIVE, 200, False),
    ("POST", ALIVE + "/", 200, False),
    ("POST", "/x" + ALIVE, 200, False),
    ("POST", f"/chat/group-calls/{CALL}/leave", 200, False),
    ("POST", f"/chat/group-calls/{CALL}/join", 200, False),
    ("POST", f"/chat/group-calls/{CALL}/signal", 200, False),
    ("POST", f"/chat/calls/{CALL}/alive", 200, False),        # a call between two: no screen rides in its word
    ("POST", f"/chat/group-calls/{CALL}/x/alive", 200, False),
    ("POST", None, 200, False),
    ("POST", ALIVE, "not a status", False),
])
def test_only_an_answered_word_that_a_group_call_tab_is_there_goes_unlogged(method, target, status, unlogged):
    assert unlogged_request(method, target, status) is unlogged


def _uvicorn_record(method, target, status):
    return logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                             ("198.51.100.20:5123", method, target, "1.1", status), None)


def test_the_access_line_of_an_answered_word_is_not_written_and_every_other_one_is():
    keep = AccessLogRedactFilter()
    assert keep.filter(_uvicorn_record("POST", ALIVE, 200)) is False
    for method, target, status in (("POST", ALIVE, 404), ("POST", ALIVE, 503), ("GET", ALIVE, 200),
                                   ("POST", f"/chat/group-calls/{CALL}/leave", 200), ("GET", "/health", 200)):
        rec = _uvicorn_record(method, target, status)
        assert keep.filter(rec) is True, (method, target, status)
        assert target.partition("?")[0] in rec.getMessage()


def test_the_access_log_writes_no_line_for_an_answered_word(caplog):
    """Through the logger itself, as uvicorn writes it: the line of a refused word is written, an answered one's not."""
    lg = logging.getLogger("uvicorn.access")
    added = AccessLogRedactFilter()
    lg.addFilter(added)
    try:
        with caplog.at_level(logging.INFO, logger="uvicorn.access"):
            for status in (200, 404):
                lg.info('%s - "%s %s HTTP/%s" %d', "198.51.100.20:5123", "POST", ALIVE, "1.1", status)
    finally:
        lg.removeFilter(added)
    lines = [r.getMessage() for r in caplog.records if r.name == "uvicorn.access"]
    assert len(lines) == 1 and lines[0].endswith(" 404"), lines


def _through_the_middleware(monkeypatch, method, path, status):
    """The in-app line the log-access copy gets for one request answered ``status``: the middleware's own code, with
    the copy on and its writer recorded."""
    written = []
    monkeypatch.setattr(log_sink, "is_active", lambda: True)
    monkeypatch.setattr(log_sink, "emit", lambda label, line: written.append((label, line)))
    scope = {"type": "http", "method": method, "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [], "client": ("198.51.100.20", 5123), "server": ("vault.example.com", 443),
             "scheme": "https", "root_path": "", "http_version": "1.1"}

    async def call_next(_request):
        return JSONResponse({"ok": True}, status_code=status)

    middleware = api.SecurityHeadersMiddleware(app=None)
    run_coroutine(middleware.dispatch(Request(scope), call_next))
    return written


def test_the_log_access_copy_gets_no_line_for_an_answered_word(monkeypatch):
    assert _through_the_middleware(monkeypatch, "POST", ALIVE, 200) == []
    for method, path, status in (("POST", ALIVE, 404), ("POST", ALIVE, 429), ("GET", ALIVE, 200),
                                 ("POST", f"/chat/group-calls/{CALL}/leave", 200)):
        written = _through_the_middleware(monkeypatch, method, path, status)
        assert len(written) == 1 and written[0][0] == "web", (method, path, status, written)
        assert f"{method} {path} -> {status} " in written[0][1]
