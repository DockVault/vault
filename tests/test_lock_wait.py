"""A route that waits for a database lock on the event loop waits alone (app/core/lock_wait.py)."""
import ast
import asyncio
import contextvars
import functools
import gc
import pathlib
import re
import threading
import time

import greenlet
import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.exc import OperationalError

from _async_run import run_coroutine
from app.core import lock_wait

pytestmark = pytest.mark.unit

SLOW = "UPDATE things SET name = slow(name)"        # stands in for a statement that waits for a lock


class Lock:
    """What SLOW waits for: ``asked`` is set once it waits, and it goes on when ``free`` is set, or gives up."""
    def __init__(self):
        self.asked, self.free, self.wait = threading.Event(), threading.Event(), 10
        self.ended = self.waited = False

    def slow(self, name):
        self.asked.set()
        came = self.free.wait(self.wait)
        if self.ended:
            time.sleep(0.3)         # the database takes a moment to end it
        self.waited = True
        if name == "broken" or self.ended:
            raise ValueError("no")
        return "freed" if came else "nobody came"

    def end(self, cursor):
        """The database is told to end the statement."""
        self.ended = True
        self.free.set()

    async def freed_by_the_loop(self):
        while not self.asked.is_set():
            await asyncio.sleep(0.005)
        await asyncio.sleep(3 * lock_wait.PATIENCE_SECONDS)
        self.free.set()


@pytest.fixture
def lock():
    return Lock()


@pytest.fixture
def engine(tmp_path, lock):
    made = create_engine(f"sqlite:///{tmp_path}/vault.db", connect_args={"check_same_thread": False})
    event.listen(made, "connect", lambda on, _: on.create_function("slow", 1, lock.slow))
    with made.begin() as on:
        on.execute(text("CREATE TABLE things (name TEXT)"))
        on.execute(text("INSERT INTO things VALUES ('one')"))
    return made


def test_only_the_route_that_waits_is_paused(engine, lock):
    """The lock is let go by another task of the loop, which can only run while the route waits alone.
    Mutation: the statement run on the loop as before: nobody comes."""
    said = contextvars.ContextVar("said")

    async def route():
        said.set("mine")
        with engine.begin() as on:
            changed = on.execute(text(SLOW)).rowcount
            assert said.get() == "mine"
            await asyncio.sleep(0)
            return changed, on.execute(text("SELECT name FROM things")).scalar()

    async def both(asked):
        return (await asyncio.gather(asked, lock.freed_by_the_loop()))[0]
    assert run_coroutine(both(lock_wait.alone(route()))) == (1, "freed")
    lock.asked.clear(), lock.free.clear()
    lock.wait = 0.3
    assert run_coroutine(both(route())) == (1, "nobody came"), "outside a route it holds the loop: the measure can tell"


def test_an_error_arrives_where_the_statement_stands(engine, lock):
    lock.wait = 0.1
    with engine.begin() as on:
        on.execute(text("UPDATE things SET name = 'broken'"))

    async def route():
        with engine.connect() as on:
            try:
                on.execute(text(SLOW))
            except OperationalError as failed:
                return type(failed.orig).__name__
    assert run_coroutine(lock_wait.alone(route())) == "OperationalError"


def test_what_a_route_raises_and_returns_passes_through():
    async def raises():
        await asyncio.sleep(0)
        raise KeyError("mine")

    async def catches():
        try:
            async with asyncio.timeout(0.01):
                await asyncio.sleep(5)
        except TimeoutError:
            return "caught"
    with pytest.raises(KeyError, match="mine"):
        run_coroutine(lock_wait.alone(raises()))
    assert run_coroutine(lock_wait.alone(catches())) == "caught"


def test_a_cancelled_route_waits_for_its_statement_to_end(engine, lock):
    """The connection is in use in the worker thread until then: nothing may end the transaction beside it."""
    ended = []

    async def route():
        with engine.connect() as on:
            on.execute(text(SLOW))
            ended.append(lock.free.is_set())
            await asyncio.sleep(0)
            ended.append("went on")

    async def go():
        asked = asyncio.create_task(lock_wait.alone(route()))
        while not lock.asked.is_set():
            await asyncio.sleep(0.005)
        await asyncio.sleep(3 * lock_wait.PATIENCE_SECONDS)
        asked.cancel()
        await asyncio.sleep(0.05)
        assert not asked.done() and ended == [], "it goes on while its statement still runs"
        lock.free.set()
        with pytest.raises(asyncio.CancelledError):
            await asked
        assert ended == [True], "the statement ended, and the route heard of it at its next await"
    run_coroutine(go())
    assert lock_wait._paused == 0


@pytest.mark.parametrize("waits_for", ["nothing", "a turn of the loop", "a future", "another task"])
def test_a_route_hears_that_it_is_cancelled_at_its_next_await(engine, lock, waits_for):
    """Not at the statement, where SQLAlchemy would throw the connection away and what a ``finally`` writes would fail.
    What the route waits for then is cancelled with it, and a route that awaits nothing more ends cancelled.
    Mutations: the cancellation raised at the statement; forgotten; what is waited for not cancelled."""
    seen = []

    async def other():
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            seen.append("the other too")
            raise

    async def route():
        task = asyncio.ensure_future(other() if waits_for == "another task" else asyncio.sleep(0))
        with engine.connect() as on:
            try:
                with on.begin():
                    on.execute(text(SLOW))
                    seen.append("statement")
                    if waits_for == "a turn of the loop":
                        await asyncio.sleep(0)
                    elif waits_for == "a future":
                        await asyncio.get_running_loop().create_future()
                    elif waits_for == "another task":
                        await task
                    seen.append("end")
            finally:
                on.execute(text("INSERT INTO things VALUES ('kept')"))
                on.commit()
                assert not on.invalidated

    async def go():
        asked = asyncio.create_task(lock_wait.alone(route()))
        while not lock.asked.is_set():
            await asyncio.sleep(0.005)
        await asyncio.sleep(3 * lock_wait.PATIENCE_SECONDS)
        asked.cancel("mine")
        lock.free.set()
        with pytest.raises(asyncio.CancelledError, match="mine"):
            await asyncio.wait_for(asked, 5)
    run_coroutine(go())
    assert seen == ["statement"] + {"nothing": ["end"], "another task": ["the other too"]}.get(waits_for, [])
    with engine.connect() as on:
        names = on.execute(text("SELECT name FROM things")).scalars().all()
    assert names == ["freed" if waits_for == "nothing" else "one", "kept"] and lock_wait._paused == 0


def test_a_plain_read_and_a_statement_outside_a_route_stay_where_they_were(engine, monkeypatch):
    sent = []
    threads = lock_wait._threads()
    submit = threads.submit
    monkeypatch.setattr(threads, "submit", lambda *a: (sent.append(a[1]), submit(*a))[1])

    async def reads():
        with engine.connect() as on:
            on.execute(select(1))

    async def writes():
        with engine.begin() as on:
            on.execute(text("INSERT INTO things VALUES ('two')"))
            on.execute(text("INSERT INTO things VALUES (:n)"), [{"n": "three"}, {"n": "four"}])
    run_coroutine(lock_wait.alone(reads()))
    run_coroutine(writes())
    assert sent == []
    run_coroutine(lock_wait.alone(writes()))
    assert [s.split()[0] for s in sent] == ["INSERT", "INSERT"], "one statement, and one with many rows"
    with engine.connect() as on:
        assert on.execute(text("SELECT count(*) FROM things")).scalar() == 7


@pytest.fixture
def one_too_many(monkeypatch, lock):
    """No request may wait for a lock any more, and the database ends a statement when it is told to."""
    monkeypatch.setattr(lock_wait, "paused_at_most", lambda: 0)
    monkeypatch.setattr(lock_wait, "_was_ended", lambda error: error is not None)
    monkeypatch.setattr(lock_wait, "_cancel", lock.end)


async def _slow(engine):
    with engine.begin() as on:
        return on.execute(text(SLOW)).rowcount


@pytest.mark.parametrize("at_once, stands_still", [(8, False), (0, True)])
def test_one_route_too_many_is_given_up_and_the_loop_goes_on(engine, lock, one_too_many, monkeypatch, at_once,
                                                             stands_still):
    """Its statement has ended by then: nothing may use the connection beside it. Where too many are given up at once
    the loop waits for it, a moment. Mutations: the limit not asked; the end of the statement waited for on the loop,
    or not at all."""
    monkeypatch.setattr(lock_wait, "GIVEN_UP_AT_ONCE", at_once)
    # Threads of this test's own: made with this limit and kept, the pool would be one short for the tests after it.
    threads = functools.cache(lock_wait._threads.__wrapped__)
    monkeypatch.setattr(lock_wait, "_threads", threads)
    ticks = []

    async def tick():
        while True:
            ticks.append(time.monotonic())
            await asyncio.sleep(0.01)

    async def go():
        other = asyncio.create_task(tick())
        await asyncio.sleep(0.05)
        with pytest.raises(lock_wait.LockWaitGivenUp):
            await lock_wait.alone(_slow(engine))
        assert lock.waited
        await asyncio.sleep(0.05)
        other.cancel()
    run_coroutine(go())
    longest = max(b - a for a, b in zip(ticks, ticks[1:]))
    threads().shutdown()
    assert (longest > 0.3) == stands_still and lock_wait._paused == lock_wait._given_up == 0


def test_a_request_that_has_kept_something_is_never_given_up(engine, lock, one_too_many):
    """It would end half done. Mutations: given up as any other; what it only read, or took back, taken for something
    kept."""
    from sqlalchemy.orm import Session
    from app.core import request_end

    async def route(first):
        with Session(engine) as db:
            request_end.begin()
            request_end.of_the_request(db)
            first(db)
            lock.free.clear()
            threading.Timer(5 * lock_wait.LAST_PATIENCE_SECONDS, lock.free.set).start()
            return db.execute(text(SLOW)).rowcount

    def add(db):
        db.execute(text("INSERT INTO things VALUES ('two')"))
    assert run_coroutine(lock_wait.alone(route(lambda db: (add(db), db.commit())))) == 2
    for nothing_kept in (lambda db: (add(db), db.rollback()), lambda db: (db.execute(select(1)), db.commit())):
        lock.ended = False
        with pytest.raises(lock_wait.LockWaitGivenUp):
            run_coroutine(lock_wait.alone(route(nothing_kept)))


def test_a_statement_that_got_its_lock_as_it_was_given_up_counts(engine, lock, one_too_many, monkeypatch):
    """It did what it says: told "try again", the request would do it twice. Mutation: refused whatever became of
    it."""
    monkeypatch.setattr(lock_wait, "_cancel", lambda cursor: lock.free.set())
    assert run_coroutine(lock_wait.alone(_slow(engine))) == 1


def test_a_given_up_wait_is_a_lock_wait_that_ran_out():
    """So a route that has done something already gives it back, or says that it is done in part, as it does for the
    database's own refusal (tests/test_busy_or_done_in_part.py), and none says "try again" for it. Mutation: an answer
    of its own (an HTTPException), which passes every one of those places."""
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    import app.api.api_server as api
    given_up = lock_wait.LockWaitGivenUp("too many")
    assert isinstance(given_up, create_engine("postgresql+psycopg2://x").dialect.loaded_dbapi.OperationalError)
    assert api._is_lock_wait_ran_out(OperationalError("UPDATE", {}, given_up))


@pytest.mark.parametrize("given_up", [False, True])
def test_a_route_that_nobody_drives_any_more_ends(engine, lock, monkeypatch, caplog, given_up):
    """The server stopped while the statement waited. Its connection is closed next, so the statement has ended by
    then: closed under it, the whole process went down. Mutations: the end passed over (the route went on); the
    statement not waited for; not told to end; its error left for asyncio to log."""
    from sqlalchemy.pool import Pool
    went_on, ended, still_used = [], [], []
    monkeypatch.setattr(lock_wait, "_cancel", lock.end)
    if given_up:
        monkeypatch.setattr(lock_wait, "paused_at_most", lambda: 0)
        monkeypatch.setattr(lock_wait, "LAST_PATIENCE_SECONDS", 1)

    async def route():
        try:
            await _slow(engine)
            went_on.append(True)
        finally:
            ended.append(True)

    def closed(*_):
        still_used.append(not lock.waited)

    async def go():
        asked = lock_wait.alone(route())
        asked.send(None)
        event.listen(Pool, "close", closed)
        try:
            asked.close()
        finally:
            event.remove(Pool, "close", closed)
        await asyncio.sleep(0.05)       # the statement's error arrives, and nobody asks for it
    began = time.monotonic()
    run_coroutine(go())
    took = time.monotonic() - began     # without the collection, whose time is not the route's
    gc.collect()
    assert "never retrieved" not in caplog.text, "the database's own words would stand in the log"
    assert ended == [True] and went_on == [] and (lock_wait._paused, lock_wait._given_up) == (0, 0)
    assert still_used == [False]
    assert took < lock.wait - 1, "it was told to end: one that is not lasts the whole wait"


def test_a_statement_that_is_only_slow_is_not_refused(engine, lock, one_too_many, monkeypatch):
    """Mutation: refused after PATIENCE_SECONDS."""
    monkeypatch.setattr(lock_wait, "LAST_PATIENCE_SECONDS", 5)
    lock.wait = 3 * lock_wait.PATIENCE_SECONDS

    async def route():
        with engine.begin() as on:
            return on.execute(text(SLOW)).rowcount
    assert run_coroutine(lock_wait.alone(route())) == 1


@pytest.mark.parametrize("taken, waits", [(1, True), (2, False)])
def test_requests_that_wait_leave_the_last_connections_to_the_others(tmp_path, lock, monkeypatch, taken, waits):
    """The pool has KEPT_FREE + 2 connections, and the route's is one of them. Mutation: only their number counted."""
    from app.core.database import LoopSafeQueuePool
    made = create_engine(f"sqlite:///{tmp_path}/vault.db", poolclass=LoopSafeQueuePool, pool_size=2,
                         max_overflow=lock_wait.KEPT_FREE, connect_args={"check_same_thread": False})
    event.listen(made, "connect", lambda on, _: on.create_function("slow", 1, lock.slow))
    with made.begin() as on:
        on.execute(text("CREATE TABLE things (name TEXT)"))
        on.execute(text("INSERT INTO things VALUES ('one')"))
    monkeypatch.setattr(lock_wait, "_was_ended", lambda error: error is not None)
    monkeypatch.setattr(lock_wait, "_cancel", lock.end)

    async def both():
        return (await asyncio.gather(lock_wait.alone(_slow(made)), lock.freed_by_the_loop()))[0]
    others = [made.connect() for _ in range(taken)]
    try:
        if waits:
            assert run_coroutine(both()) == 1
        else:
            with pytest.raises(lock_wait.LockWaitGivenUp):
                run_coroutine(lock_wait.alone(_slow(made)))
    finally:
        for on in others:
            on.close()


def test_there_is_a_thread_for_every_statement_that_may_wait():
    """One too few, and a statement given up is never begun: the loop then waits until another ends. Mutation: as many
    threads as may wait."""
    assert lock_wait._threads()._max_workers == (
        lock_wait.pool_capacity(lock_wait.settings.max_concurrent_transfers) + lock_wait.GIVEN_UP_AT_ONCE)


def test_the_switch_turns_the_pause_off(engine, lock, monkeypatch):
    """PAUSE_ON_LOCK_WAIT=false is what a vault did before: the statement runs on the loop. Mutation: the setting not
    asked."""
    monkeypatch.setattr(lock_wait.settings, "pause_on_lock_wait", False)
    lock.wait, kinds = 0.3, []

    async def route():
        kinds.append(type(greenlet.getcurrent()))
        with engine.begin() as on:
            on.execute(text(SLOW))
            return on.execute(text("SELECT name FROM things")).scalar()

    async def both():
        return (await asyncio.gather(lock_wait.alone(route()), lock.freed_by_the_loop()))[0]
    assert run_coroutine(both()) == "nobody came" and kinds == [greenlet.greenlet]


def test_the_switch_is_on_kept_by_setup_and_written_up(monkeypatch):
    from app.core.config import Settings
    root = pathlib.Path(__file__).resolve().parents[1]
    assert Settings.model_fields["pause_on_lock_wait"].default is True
    assert "\n# PAUSE_ON_LOCK_WAIT=true\n" in (root / ".env.example").read_text(encoding="utf-8")
    assert "`PAUSE_ON_LOCK_WAIT=false`" in (root / "docs/resource-budgets.md").read_text(encoding="utf-8")
    import dockvault as dv
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)

    def written(old):
        lines = dv.build_env_lines({**dv.new_set_config(old, "prefix-1", "dep-1"), "server_name": "localhost"})
        return dv.parse_env("\n".join(lines)).get("PAUSE_ON_LOCK_WAIT")
    assert written({"PAUSE_ON_LOCK_WAIT": "false"}) == "false" and written({}) is None


@pytest.mark.parametrize("transfers, at_most", [(4, 10), (16, 12), (40, 22)])
def test_how_many_may_wait_follows_the_pool(monkeypatch, transfers, at_most):
    monkeypatch.setattr(lock_wait.settings, "max_concurrent_transfers", transfers)
    assert lock_wait.paused_at_most.__wrapped__() == at_most


def test_the_mode_in_which_every_lock_pauses_lets_the_others_go_first(engine, lock, monkeypatch):
    """tests/_every_lock_pauses.py, which the live suite is run in: a statement that waits for nothing pauses too."""
    import _every_lock_pauses
    _every_lock_pauses.turn_on(monkeypatch.setattr, longest=0)
    order = []

    async def route():
        with engine.begin() as on:
            order.append("before")
            on.execute(text("INSERT INTO things VALUES ('two')"))
            order.append("after")

    async def other():
        order.append("other")

    async def both():
        await asyncio.gather(lock_wait.alone(route()), other())
    run_coroutine(both())
    assert order == ["before", "other", "after"]


# Locks of the process held around database work. A route paused at a statement that may lock would keep such a lock,
# and the next route on the loop that wanted it would hold the loop for good. These two only read inside.
ONLY_READ_INSIDE = {("audit_privacy.py", "self._lock"), ("settings_registry.py", "self._lock")}


def test_no_lock_of_the_process_is_held_around_a_statement_that_may_lock():
    made = re.compile(r"^\s*((?:self\.)?\w+)\s*=\s*threading\.(?:R?Lock|Condition)\(", re.M)
    database = re.compile(r"\b(?:db|session|conn|connection)\.(?:query|execute|commit|flush|get|scalars?)\(")
    found = set()
    for path in (pathlib.Path(__file__).resolve().parents[1] / "app").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        locks = set(made.findall(source))
        for node in ast.walk(ast.parse(source)) if locks else ():
            if isinstance(node, ast.With) and any(ast.unparse(i.context_expr) in locks for i in node.items):
                if database.search("\n".join(map(ast.unparse, node.body))):
                    found.add((path.name, ast.unparse(node.items[0].context_expr)))
    assert found == ONLY_READ_INSIDE


def test_what_holds_a_lock_of_the_process_by_a_call_runs_in_no_route_of_the_loop():
    """The audit chain's writers hold a lock of the process from their start to their end, with statements in between
    (app/core/audit_integrity.py, ChainWriter): what uses them runs in a worker thread, where nothing is paused. And no
    code on the loop waits for a lock of a thread."""
    chain = re.compile(r"\b(?:ChainWriter|chain_lock|change_transaction|current_view)\(")
    waits = re.compile(r"(?<!await )(?<!wait_for\()\b[\w.]*(?:lock|mutex|turn|places|threads)\.acquire\("
                       r"(?!blocking=False)")
    found = []
    for path in (pathlib.Path(__file__).resolve().parents[1] / "app").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)) if chain.search(source) or waits.search(source) else ():
            if isinstance(node, ast.AsyncFunctionDef):
                text_of = ast.get_source_segment(source, node)
                found += [f"{path.name} {node.name} {what.group(0)}" for what in
                          [*chain.finditer(text_of), *waits.finditer(text_of)]]
    assert found == []


def test_the_clean_up_of_the_sessions_waits_alone():
    """It writes on the loop, and lives as long as the server. Mutation: started as it was."""
    source = (pathlib.Path(__file__).resolve().parents[1] / "app/api/api_server.py").read_text(encoding="utf-8")
    assert "asyncio.create_task(lock_wait.alone(cleanup_expired_sessions()))" in source
