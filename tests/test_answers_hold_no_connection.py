"""An answer goes out without a connection of the database (app/core/request_end.py, give_back), at the app's edge: when
the first byte of an answer is handed to the server, the request has none of the pool's connections. Every route is
asked over ASGI, middleware and all, on a real database: as an administrator, for something that is there where nothing
has to be named and for something that is not where it has, and without an account."""
import ast
import asyncio
import collections
import re
import types
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, world  # noqa: E402,F401
from test_link_attempts import redis  # noqa: E402,F401

from fastapi import Depends, FastAPI, HTTPException  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api.route import api_router  # noqa: E402
from app.core import database, rate_limiter, session_cookie  # noqa: E402
from app.core.models import RoleEnum, User  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.services import log_sink  # noqa: E402

pytestmark = pytest.mark.unit


def _ask(app, engine, method, path, body=b"", headers=(), sent=None):
    """(the status, the connections of the pool that were taken as each message of the answer was handed over)."""
    took, status = [], []

    async def go():
        whole = [{"type": "http.request", "body": body, "more_body": False}]

        async def receive():
            if whole:
                return whole.pop()
            await asyncio.sleep(3600)

        async def send(message):
            for _ in range(50):             # a task that the route has started may use one of its own for a moment
                if not engine.pool.checkedout():
                    break
                await asyncio.sleep(0.02)
            took.append(engine.pool.checkedout())
            if sent is not None:
                sent.append(message)
            if message["type"] == "http.response.start":
                status.append(message["status"])
        path_, _, query = path.partition("?")
        await asyncio.wait_for(app({
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
            "path": path_, "raw_path": path_.encode(), "query_string": query.encode(), "root_path": "",
            "headers": [(b"host", b"localhost"), (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()), *headers],
            "client": ("192.0.2.9", 5000), "server": ("localhost", 8000), "state": {}}, receive, send), 30)
    run_coroutine(go())
    return status[0], took


@pytest.fixture
def served(world, redis, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    admin = _insert(world, "users", username="ada", email="ada@example.com", role=RoleEnum.ADMIN, is_active=True,
                    password_hash="x")

    monkeypatch.setattr(api, "_user_for_token",
                        lambda token, db, **kw: db.query(User).filter(User.id == admin).one())
    return world


def _routes():
    from test_request_end import _routes as all_of
    return [(method, r.path) for r in all_of(api.app) for method in sorted(r.methods - {"HEAD", "OPTIONS"})]


# The routes whose answer is made while it is sent. They see to their connection themselves: a new one is put here once
# that is so.
MADE_WHILE_SENT = {
    "api_server._serve_file",
    "api_server._serve_public_link_download",
    "api_server.activity_export",
    "compliance_router.case_file_content",
    "compliance_router.shown",                  # within case_file_content
    "compliance_router.fetch_case_export",
    "key_loss_routes.own_kept_rows",
}


def _makers_of_streams():
    """The functions of the app that make an answer that is made while it is sent."""
    found = set()
    for path in sorted((Path(api.__file__).parent).glob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                    isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")).endswith(
                        "StreamingResponse") for n in ast.walk(fn)):
                found.add(f"{path.stem}.{fn.name}")
    return found


def test_every_answer_that_is_made_while_it_is_sent_is_known():
    assert _makers_of_streams() == MADE_WHILE_SENT


@pytest.mark.parametrize("signed_in", (True, False))
def test_no_answer_waits_for_its_reader_with_a_connection_of_the_database(served, signed_in):
    routes, held, said = _routes(), [], collections.Counter()
    for method, path in routes:
        real = re.sub(r"\{[^}]+\}", lambda _: str(uuid.uuid4()), path)
        status, took = _ask(api.app, served.engine, method, real, b"" if method in ("GET", "DELETE") else b"{}",
                            [(b"authorization", b"Bearer t")] if signed_in else [])
        said[status] += 1
        if any(took):
            held.append((method, path, status))
    assert held == []
    # Answers and refusals of all kinds were among them: nothing was turned away at the door alone.
    assert sum(said.values()) == len(routes) > 550
    if signed_in:
        assert said[200] > 120 and said[404] > 200 and said[403] > 10 and said[422] > 80, said
    else:
        assert said[401] > 300 and said[200] > 10, said


def test_a_route_that_commits_last_is_answered_whole(served, monkeypatch):
    """Nothing between the route's end and the first byte asks a row again, which is no longer the session's then:
    "Stay signed in", with the page's cookie renewed, the request log on and all that stands around the route."""
    lines = []

    def renew(db, user, payload, client_ip=None):
        user.full_name = "Ada"
        db.commit()                 # the account's row is expired from here on
        return types.SimpleNamespace(expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
                                     access_token=create_access_token({"sub": "ada", "session_token": "s"}))
    monkeypatch.setattr(api.sign_in, "renew", renew)
    monkeypatch.setattr(session_cookie, "check_cookie_request", lambda request, token: None)
    monkeypatch.setattr(log_sink, "is_active", lambda: True)
    monkeypatch.setattr(log_sink, "emit", lambda label, line: lines.append(line))
    sent = []
    status, took = _ask(api.app, served.engine, "POST", "/auth/session/extend", b"",
                        [(b"cookie", session_cookie.COOKIE_BASE.encode() + b"=t")], sent)
    assert (status, any(took)) == (200, False), sent
    assert lines[0].startswith("POST /auth/session/extend -> 200 192.0.2.9 ")
    headers = sent[0]["headers"]
    assert [v for k, v in headers if k == b"set-cookie" and v.startswith(session_cookie.COOKIE_BASE.encode())]
    assert dict(headers)[b"x-content-type-options"] == b"nosniff" and b"2030-01-01" in sent[1]["body"]


def test_a_refusal_after_something_was_read_holds_none(served):
    """Raised by the route, raised by what stands before it, and returned by it."""
    router = api_router()

    def reads_and_refuses(db=Depends(database.get_db)):
        db.query(User).first()
        raise HTTPException(status_code=403, detail="no")

    @router.get("/before")
    async def before(_=Depends(reads_and_refuses)):
        return {}

    @router.get("/{how}")
    async def route(how: str, db=Depends(database.get_db)):
        db.query(User).first()
        took.append(served.engine.pool.checkedout())
        if how == "raised":
            raise HTTPException(status_code=404, detail="no")
        return JSONResponse({"detail": "no"}, status_code=429)
    app, took = FastAPI(), []
    app.include_router(router)
    assert {how: _ask(app, served.engine, "GET", f"/{how}") for how in ("before", "raised", "returned")} == {
        "before": (403, [0, 0]), "raised": (404, [0, 0]), "returned": (429, [0, 0])}
    assert took == [1, 1]
