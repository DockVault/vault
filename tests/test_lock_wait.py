"""A route that waits for a database lock on the event loop waits alone (app/core/lock_wait.py)."""
import ast
import asyncio
import contextvars
import pathlib
import re
import threading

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

    def slow(self, name):
        self.asked.set()
        came = self.free.wait(self.wait)
        if name == "broken":
            raise ValueError("no")
        return "freed" if came else "nobody came"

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


def test_one_route_too_many_is_refused_and_not_left_to_hold_the_loop(engine, lock, monkeypatch):
    """Mutation: the limit not asked: the second waits too."""
    from app.core.hash_slots import Busy
    monkeypatch.setattr(lock_wait, "paused_at_most", lambda: 0)
    given_up = []
    monkeypatch.setattr(lock_wait, "_give_up", lambda cursor: (given_up.append(cursor), lock.free.set()))

    async def route():
        with engine.connect() as on:
            on.execute(text(SLOW))
    with pytest.raises(Busy):
        run_coroutine(lock_wait.alone(route()))
    assert len(given_up) == 1 and lock_wait._paused == 0


def test_a_statement_that_is_only_slow_is_not_refused(engine, lock, monkeypatch):
    """Mutation: refused after PATIENCE_SECONDS."""
    monkeypatch.setattr(lock_wait, "paused_at_most", lambda: 0)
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
    from app.core.hash_slots import Busy
    made = create_engine(f"sqlite:///{tmp_path}/vault.db", poolclass=LoopSafeQueuePool, pool_size=2,
                         max_overflow=lock_wait.KEPT_FREE, connect_args={"check_same_thread": False})
    event.listen(made, "connect", lambda on, _: on.create_function("slow", 1, lock.slow))
    with made.begin() as on:
        on.execute(text("CREATE TABLE things (name TEXT)"))
        on.execute(text("INSERT INTO things VALUES ('one')"))
    monkeypatch.setattr(lock_wait, "_give_up", lambda cursor: lock.free.set())

    async def route():
        with made.begin() as on:
            return on.execute(text(SLOW)).rowcount

    async def both():
        return (await asyncio.gather(lock_wait.alone(route()), lock.freed_by_the_loop()))[0]
    others = [made.connect() for _ in range(taken)]
    try:
        if waits:
            assert run_coroutine(both()) == 1
        else:
            with pytest.raises(Busy):
                run_coroutine(lock_wait.alone(route()))
    finally:
        for on in others:
            on.close()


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
