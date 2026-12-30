"""The vault's own database engine, on a real PostgreSQL in a throwaway container (docker): a request that finds every
connection held does not stop the event loop (app/core/database.py, LoopSafeQueuePool).

What stalled a vault for ten minutes, reproduced on its own: requests each hold a connection in an open transaction
and need the event loop to end (their pages were still loading); one more request asks for a connection on the loop.
That checkout waited for one, up to the pool's 30 s, holding the loop, so none of the holders could end and give
theirs back: PostgreSQL saw every connection "idle in transaction", and the next request on the loop did the same
again. Now it is refused at once (answered busy), the holders end, and their connections come back.

The test runs the vault's engine as the web server makes it (initialize_consumers, the pool sized from the transfer
ceiling) and gives the whole burst less than the 30 s for which a loop that waits for a connection is held.
"""
import asyncio
import secrets
import shutil
import socket
import subprocess
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import TimeoutError as PoolTimeout

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import database, hash_slots  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture(autouse=True)
def _a_server_of_its_own(monkeypatch):
    """The burst's event loop says it serves (hash_slots.serving), as the web server's does; the next test starts
    with none."""
    monkeypatch.setattr(hash_slots, "_server_loop", None)

_PG_NAME = "dvhx-pg-loopwait-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
BUDGET_SECONDS = 25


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
                         "-e", "POSTGRES_DB=loopwait", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/loopwait"
    try:
        last = None
        for _ in range(45):
            probe = create_engine(url)
            try:
                with probe.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as error:  # noqa: BLE001
                last = error
                time.sleep(1)
            finally:
                probe.dispose()
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def vault_engine(pg_url, monkeypatch):
    """The engine the web server makes, pointed at the throwaway database."""
    monkeypatch.setattr(database, "_engine", None)
    monkeypatch.setattr(database, "_session_factory", None)
    monkeypatch.setattr(database, "_redis_client", None)
    monkeypatch.setattr(database.settings, "database_url", pg_url)
    monkeypatch.setattr(database.settings, "max_concurrent_transfers", 16)
    monkeypatch.setattr(database, "runtime_is_initialized", lambda: True)
    database.initialize_consumers(carries_transfers=True)
    engine = database._engine
    try:
        yield engine
    finally:
        engine.dispose()


def _idle_in_transaction(pg_url):
    probe = create_engine(pg_url)
    try:
        with probe.connect() as c:
            return c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = 'loopwait' "
                                  "AND state = 'idle in transaction'")).scalar()
    finally:
        probe.dispose()


def test_a_request_that_finds_every_connection_held_does_not_stop_the_loop(vault_engine, pg_url):
    capacity = vault_engine.pool.size() + vault_engine.pool._max_overflow
    assert capacity == database.pool_capacity(16) == 38
    factory = database._require_session_factory()
    seen = {}

    async def burst():
        hash_slots.serving()
        all_held = asyncio.Event()
        held = []

        async def holder():
            db = factory()
            db.execute(text("SELECT 1"))          # its connection, in a transaction, checked out on the loop
            held.append(db)
            if len(held) == capacity:
                all_held.set()
            await all_held.wait()
            await asyncio.sleep(0.5)               # the rest of its request, which needs the loop
            db.close()

        holders = [asyncio.create_task(holder()) for _ in range(capacity)]
        await all_held.wait()
        seen["idle_in_transaction"] = await asyncio.to_thread(_idle_in_transaction, pg_url)
        started = time.monotonic()
        late = factory()
        try:
            late.execute(text("SELECT 1"))
            seen["late"] = "served"
        except PoolTimeout:
            seen["late"] = "busy"
        finally:
            late.close()
        seen["late_waited"] = time.monotonic() - started
        await asyncio.gather(*holders)
        # The holders ended and gave their connections back: the next request on the loop is served.
        again = factory()
        try:
            seen["after"] = again.execute(text("SELECT 2")).scalar()
        finally:
            again.close()

    started = time.monotonic()
    try:
        run_coroutine(burst(), timeout=BUDGET_SECONDS)
    except TimeoutError:
        pytest.fail(f"the burst did not end within {BUDGET_SECONDS} s: the event loop waited for a connection that "
                    f"only the loop could give back (every connection was held idle in a transaction)")
    assert seen["idle_in_transaction"] >= capacity
    assert seen["late"] == "busy" and seen["late_waited"] < 10
    assert seen["after"] == 2
    assert time.monotonic() - started < BUDGET_SECONDS
    assert vault_engine.pool.checkedout() == 0


def test_in_a_thread_a_request_still_waits_for_a_connection_given_back(vault_engine):
    """Off the loop nothing changed: a thread waits (up to the pool's timeout) and gets the connection the loop's
    request gives back."""
    factory = database._require_session_factory()

    async def scene():
        capacity = vault_engine.pool.size() + vault_engine.pool._max_overflow
        held = [factory() for _ in range(capacity)]
        for db in held:
            db.execute(text("SELECT 1"))

        def in_a_thread():
            db = factory()
            try:
                return db.execute(text("SELECT 3")).scalar()
            finally:
                db.close()

        waiting = asyncio.create_task(asyncio.to_thread(in_a_thread))
        await asyncio.sleep(0.5)
        assert not waiting.done()
        held[0].close()
        value = await waiting
        for db in held[1:]:
            db.close()
        return value

    assert run_coroutine(scene(), timeout=BUDGET_SECONDS) == 3
