"""A database checkout asked on the event loop never waits for a connection (app/core/database.py,
LoopSafeQueuePool); one asked in a thread waits as before.

A connection is given back when the request holding it ends, on the event loop. A checkout that waited on the loop
waited for what only the loop could bring: with every connection held, the loop stopped for the pool's 30 s at each
such checkout, the holders could not end, and the next checkout stopped it again (30 people signing in at once and
loading their pages kept the vault from answering for ten minutes). tests/test_pool_never_waits_on_the_loop_pg.py
shows that on PostgreSQL; this file pins the pool offline, on SQLite, and the answer: 503 with Retry-After, in the
sign-in's words on a sign-in, never a 500.
"""
import threading
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import TimeoutError as PoolTimeout

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.core import database, hash_slots  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _a_server_of_its_own(monkeypatch):
    """Each test's event loop says it serves (hash_slots.serving) where it is to be the server's; the next test starts
    with none."""
    monkeypatch.setattr(hash_slots, "_server_loop", None)


@pytest.fixture
def engine(tmp_path):
    made = create_engine(f"sqlite:///{tmp_path / 'pool.sqlite'}", poolclass=database.LoopSafeQueuePool,
                         pool_size=1, max_overflow=0, pool_timeout=20, connect_args={"check_same_thread": False})
    yield made
    made.dispose()


def test_on_the_loop_a_checkout_with_no_connection_free_fails_at_once(engine):
    held = engine.connect()
    held.execute(text("select 1"))

    async def on_the_loop():
        hash_slots.serving()
        started = time.monotonic()
        with pytest.raises(PoolTimeout):
            engine.connect()
        return time.monotonic() - started

    try:
        assert run_coroutine(on_the_loop()) < 2, "the checkout waited on the event loop"
    finally:
        held.close()


def test_on_the_loop_a_free_connection_is_given(engine):
    async def on_the_loop():
        with engine.connect() as connection:
            return connection.execute(text("select 7")).scalar()

    assert run_coroutine(on_the_loop()) == 7


def test_in_a_thread_a_checkout_waits_for_a_connection_given_back(engine):
    held = engine.connect()
    threading.Timer(0.3, held.close).start()
    started = time.monotonic()
    with engine.connect() as connection:
        connection.execute(text("select 1"))
    assert 0.2 <= time.monotonic() - started < 15


def test_in_a_thread_the_wait_is_the_pools_timeout(tmp_path):
    made = create_engine(f"sqlite:///{tmp_path / 'short.sqlite'}", poolclass=database.LoopSafeQueuePool,
                         pool_size=1, max_overflow=0, pool_timeout=0.3, connect_args={"check_same_thread": False})
    held = made.connect()
    try:
        started = time.monotonic()
        with pytest.raises(PoolTimeout):
            made.connect()
        assert 0.25 <= time.monotonic() - started < 10
    finally:
        held.close()
        made.dispose()


def test_a_connection_that_carried_a_long_value_is_closed_when_it_is_given_back(engine):
    """And whoever waits for one gets a new one at once. Mutations: kept; every one closed; nobody woken: caught."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    opened, got = [], []
    event.listen(engine, "connect", lambda *_: opened.append(1))

    def one(value):
        with Session(engine) as session:
            database.carries(session, value)
            waiting = threading.Thread(target=lambda: got.append(engine.connect().close() or time.monotonic()))
            waiting.start()
            time.sleep(0.1)
        given_back = time.monotonic()
        waiting.join(15)
        return got.pop() - given_back < 5
    assert one("x" * database.LONG_VALUE) and len(opened) == 1
    assert one("x" * (database.LONG_VALUE + 1)) and len(opened) == 2
    assert one("x") and len(opened) == 2, "the new one is kept"


def test_a_pool_made_again_keeps_the_threads_wait(engine):
    async def on_the_loop():
        return engine.pool.recreate()

    again = run_coroutine(on_the_loop())
    assert again._thread_timeout == 20
    assert again._timeout == 20                       # read here, in a thread with no event loop
    assert isinstance(again, database.LoopSafeQueuePool)


def test_the_vaults_engines_use_it(monkeypatch):
    seen = {}

    def fake_create_engine(url, **kwargs):
        seen.update(kwargs)
        raise RuntimeError("stop here")

    monkeypatch.setattr(database, "create_engine", fake_create_engine)
    monkeypatch.setattr(database, "_engine", None)
    monkeypatch.setattr(database.settings, "database_url", "postgresql://u:p@db:5432/x")
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    with pytest.raises(Exception):
        database.initialize_consumers(carries_transfers=True)
    assert seen["poolclass"] is database.LoopSafeQueuePool


# ---- the answer -----------------------------------------------------------------------------------------------------

def _server():
    import app.api.api_server as server
    return server


@pytest.fixture
def busy_lines_afresh():
    server = _server()
    server._busy_logged.clear()
    yield
    server._busy_logged.clear()


def _answer(handler, path, exc):
    import json
    from types import SimpleNamespace
    request = SimpleNamespace(method="GET", url=SimpleNamespace(path=path), scope={"route": SimpleNamespace(path=path)})
    response = run_coroutine(handler(request, exc))
    return response.status_code, json.loads(response.body), response.headers.get("retry-after")


@pytest.mark.parametrize("path,words", [("/auth/login", "sign-in"), ("/users/me/preferences", "vault")])
def test_no_free_connection_is_busy_not_a_500(path, words, busy_lines_afresh):
    server = _server()
    from app.services import sign_in
    status, body, retry = _answer(server._no_connection_handler, path, PoolTimeout("no connection"))
    assert status == 503 and retry == "5"
    assert body["detail"] == (sign_in.BUSY if words == "sign-in" else server.BUSY_TRY_AGAIN)


def test_the_handler_is_the_apps():
    server = _server()
    assert server.app.exception_handlers[PoolTimeout] is server._no_connection_handler


def test_no_free_connection_has_its_own_line_in_the_log(busy_lines_afresh, capsys):
    server = _server()
    from app.core import hash_slots
    _answer(server._no_turn_handler, "/auth/login", hash_slots.Busy())
    _answer(server._no_connection_handler, "/auth/login", PoolTimeout("no connection"))
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "busy:" in ln]
    assert len(lines) == 2 and "no database connection was free (GET /auth/login)" in lines[1], lines


def test_on_a_loop_that_is_not_the_servers_a_checkout_waits_as_a_thread_does(engine):
    """Only the web server's own event loop, recorded as it begins to serve, never waits: a loop a thread runs for
    itself (asyncio.run) is not the one every request needs, and waits for a connection as a thread does."""
    held = engine.connect()
    held.execute(text("select 1"))

    async def the_servers():
        hash_slots.serving()

    async def another():
        started = time.monotonic()
        with engine.connect() as connection:
            connection.execute(text("select 1"))
        return time.monotonic() - started

    run_coroutine(the_servers())
    threading.Timer(0.3, held.close).start()
    assert 0.2 <= run_coroutine(another()) < 15


def _made_into_a_500(error):
    from fastapi import HTTPException
    try:
        try:
            raise error
        except Exception as caught:                        # a route's own catch-all, as many routes have
            raise HTTPException(status_code=500, detail=f"Failed: {caught}")
    except HTTPException as made:
        return made


@pytest.mark.parametrize("error,said", [
    (PoolTimeout("no connection"), "no database connection was free"),
    (hash_slots.Busy(), "no turn for a password hash came within the wait"),
])
def test_a_500_a_route_made_of_a_wait_that_ran_out_is_the_busy_answer(error, said, busy_lines_afresh, capsys):
    server = _server()
    status, body, retry = _answer(server._http_exception_handler, "/vaults/{vault_id}", _made_into_a_500(error))
    assert status == 503 and retry == "5" and body["detail"] == server.BUSY_TRY_AGAIN
    assert said in capsys.readouterr().out


def test_a_500_of_another_error_stays_a_500(busy_lines_afresh):
    server = _server()
    status, body, _ = _answer(server._http_exception_handler, "/vaults/{vault_id}", _made_into_a_500(ValueError("x")))
    assert status == 500 and "error_id" in body
