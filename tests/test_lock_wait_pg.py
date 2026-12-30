"""Waiting for a lock alone (app/core/lock_wait.py) on a real PostgreSQL in a throwaway container (docker): what only
the database itself can show. A refused statement is ended there and its connection goes on; a wait ends with the
database's own error, when its time runs out and when the connection is lost; a cancelled request leaves neither a
transaction nor a connection behind; and two requests take their turns in the order they asked."""
import asyncio
import secrets
import shutil
import socket
import subprocess
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import lock_wait  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-lockalone-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
ROW = text("SELECT n FROM things WHERE id = 1 FOR UPDATE")
ADD = text("UPDATE things SET n = n + 1 WHERE id = 1")


@pytest.fixture(scope="module")
def pg_url():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=lockalone", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/lockalone"
    try:
        engine = create_engine(url)
        for _ in range(60):
            try:
                with engine.begin() as on:
                    on.execute(text("CREATE TABLE things (id int PRIMARY KEY, n int)"))
                    on.execute(text("INSERT INTO things VALUES (1, 0)"))
                break
            except OperationalError:
                time.sleep(1)
        else:
            pytest.fail("postgres never came up")
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True)


def _connections(pg_url, lock_timeout):
    made = create_engine(pg_url, connect_args={"options": f"-c lock_timeout={lock_timeout}"})
    yield made
    assert made.pool.checkedout() == 0, "a connection was not given back"
    made.dispose()


@pytest.fixture
def engine(pg_url):
    """A wait is over when the row is let go, however slow the machine, or when it is ended."""
    yield from _connections(pg_url, "30s")


@pytest.fixture
def impatient(pg_url):
    yield from _connections(pg_url, "1500ms")


@pytest.fixture
def held(pg_url):
    """Another database session holds the row, until the test calls what this gives."""
    other = create_engine(pg_url)
    on = other.connect()
    on.execute(ROW)
    yield on.rollback
    on.close()
    other.dispose()


async def _until_waiting(engine, many):
    """``many`` sessions wait for a lock. Asked in a worker thread: the loop must be free for it."""
    def waiting():
        with engine.connect() as on:
            return on.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")).scalar()
    for _ in range(200):
        if await asyncio.to_thread(waiting) == many:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"never {many} waiting")


async def _route(engine, order=None, name=None):
    with Session(engine) as db:
        db.execute(ROW)
        if order is not None:
            order.append(name)
        await asyncio.sleep(0)
        db.execute(ADD)
        db.commit()
        return "done"


def _now(engine):
    with engine.connect() as on:
        return on.execute(text("SELECT n FROM things")).scalar()


def test_waiting_requests_go_through_in_turn_while_the_loop_answers(engine, held):
    before, order, ticks = _now(engine), [], []

    async def go():
        asked = []
        for name in "abc":
            asked.append(asyncio.ensure_future(lock_wait.alone(_route(engine, order, name))))
            await _until_waiting(engine, len(asked))
        for _ in range(20):
            began = time.monotonic()
            await asyncio.sleep(0.01)
            ticks.append(time.monotonic() - began)
        held()
        return await asyncio.gather(*asked)
    assert run_coroutine(go()) == ["done"] * 3 and order == ["a", "b", "c"]
    assert _now(engine) == before + 3 and max(ticks) < 5 and lock_wait._paused == 0


def test_a_wait_that_runs_out_ends_with_the_databases_own_error(impatient, held):
    with pytest.raises(OperationalError, match="lock timeout"):
        run_coroutine(lock_wait.alone(_route(impatient)))
    assert lock_wait._paused == 0


def test_the_statement_of_a_refused_request_is_ended_and_its_connection_goes_on(engine, held, monkeypatch):
    """Mutation: the statement not ended: the refusal takes as long as the lock's timeout, holding the loop."""
    monkeypatch.setattr(lock_wait, "paused_at_most", lambda: 0)
    kept = []

    async def route():
        with Session(engine) as db:
            began = time.monotonic()
            with pytest.raises(OperationalError) as refused:
                db.execute(ROW)
            assert refused.value.orig.pgcode == "55P03", "as a wait that ran out, for whoever asks why it failed"
            kept.append(time.monotonic() - began)
            db.rollback()
            return db.execute(text("SELECT 1")).scalar()
    assert run_coroutine(lock_wait.alone(route())) == 1 and kept[0] < 10


def test_a_cancelled_request_leaves_nothing_behind(engine, held):
    before = _now(engine)

    async def go():
        asked = asyncio.ensure_future(lock_wait.alone(_route(engine)))
        await _until_waiting(engine, 1)
        asked.cancel()
        held()
        with pytest.raises(asyncio.CancelledError):
            await asked
        await _until_waiting(engine, 0)
    run_coroutine(go())
    assert _now(engine) == before and engine.pool.checkedout() == 0 and lock_wait._paused == 0


def test_a_connection_lost_during_the_wait_ends_the_wait(engine, held):
    ended = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"

    def end_it():
        with engine.connect() as on:
            return on.execute(text(ended)).scalar()

    async def go():
        asked = asyncio.ensure_future(lock_wait.alone(_route(engine)))
        await _until_waiting(engine, 1)
        assert await asyncio.to_thread(end_it) == 1
        with pytest.raises(OperationalError):
            await asked
    run_coroutine(go())
    held()
    assert run_coroutine(lock_wait.alone(_route(engine))) == "done" and lock_wait._paused == 0


def test_a_route_that_nobody_drives_any_more_ends_its_statement_first(engine, held):
    """The server stops while a request waits: its wait is ended at once, not at the lock timeout, and only then is
    its connection closed. Mutation: the route ended with the statement still running."""
    async def go():
        asked = lock_wait.alone(_route(engine))
        asked.send(None)
        await _until_waiting(engine, 1)
        began = time.monotonic()
        asked.close()
        await _until_waiting(engine, 0)
        return time.monotonic() - began
    assert run_coroutine(go()) < 10 and lock_wait._paused == 0
