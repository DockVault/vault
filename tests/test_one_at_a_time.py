"""The start's database work and the background loops run in one process of a deployment at a time.

Without PostgreSQL: the lock, the schema-ready mark, which of the start's steps the lock spares a process that waited,
that each loop takes its turn, and the list of the app's advisory lock classes. With a throwaway PostgreSQL (docker):
two real processes started together do the start's work once, the second waiting its turn for longer than an app
connection's lock_timeout, a later start does it again, and a second process skips a loop's pass while the first runs
it.
"""
import ast
import asyncio
import inspect
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import one_at_a_time  # noqa: E402
from app.core.database import _CONNECT_OPTIONS, _LOCK_TIMEOUT_MS  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def sqlite(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'one.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE system_settings (key VARCHAR(100) PRIMARY KEY, value JSON NOT NULL, "
                          "updated_at TIMESTAMP, version BIGINT)"))
    yield engine
    engine.dispose()


def test_one_turn_at_a_time_and_a_waiter_gets_the_next(sqlite):
    held, released, order = threading.Event(), threading.Event(), []

    def holder():
        with one_at_a_time.turn(one_at_a_time.BOOT, engine=sqlite, wait=True) as mine:
            order.append(("holder", mine))
            held.set()
            released.wait(5)

    t = threading.Thread(target=holder)
    t.start()
    assert held.wait(5)
    with one_at_a_time.turn(one_at_a_time.BOOT, engine=sqlite) as mine:
        assert mine is False, "another holds it: not this one's turn"
    assert one_at_a_time.run_alone(one_at_a_time.BOOT, lambda: "ran", engine=sqlite) is None
    released.set()
    t.join(5)
    assert one_at_a_time.run_alone(one_at_a_time.BOOT, lambda: "ran", engine=sqlite) == "ran"
    assert order == [("holder", True)]


def test_the_mark_says_when_another_process_did_the_work_since(sqlite):
    assert one_at_a_time.current_mark(engine=sqlite) is None
    before = one_at_a_time.current_mark(engine=sqlite)
    assert not one_at_a_time.done_since(before, "0.37.0", engine=sqlite)
    assert one_at_a_time.mark_ready("0.37.0", engine=sqlite) == {"version": "0.37.0", "seq": 1}
    assert one_at_a_time.done_since(before, "0.37.0", engine=sqlite), "done while this one waited"
    assert not one_at_a_time.done_since(before, "0.37.1", engine=sqlite), "done for another version"
    later = one_at_a_time.current_mark(engine=sqlite)
    assert not one_at_a_time.done_since(later, "0.37.0", engine=sqlite), "a later start does the work again"
    assert one_at_a_time.mark_ready("0.37.0", engine=sqlite)["seq"] == 2


def test_a_process_that_does_not_do_the_work_waits_for_its_versions_mark(sqlite):
    assert one_at_a_time.wait_until_ready("0.37.0", timeout=0.2, poll=0.05, engine=sqlite) is False
    one_at_a_time.mark_ready("0.36.1", engine=sqlite)
    assert one_at_a_time.wait_until_ready("0.37.0", timeout=0.2, poll=0.05, engine=sqlite) is False
    one_at_a_time.mark_ready("0.37.0", engine=sqlite)
    assert one_at_a_time.wait_until_ready("0.37.0", timeout=0.2, poll=0.05, engine=sqlite) is True


def test_a_database_without_the_table_has_no_mark(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    assert one_at_a_time.current_mark(engine=engine) is None
    engine.dispose()


def test_a_mark_that_could_not_be_read_before_the_wait_never_spares_the_work(sqlite, tmp_path):
    """A start of this version did the work earlier (its mark is there). A process starting again read nothing before
    it waited (the database did not answer): it cannot tell whether another did the work while it waited, so it does
    the work in its turn. "No mark yet" is another answer, and still spares the work another did meanwhile."""
    one_at_a_time.mark_ready("0.37.0", engine=sqlite)
    unreachable = create_engine(f"sqlite:///{tmp_path / 'no-such-directory' / 'one.db'}")
    try:
        before = one_at_a_time.read_mark(engine=unreachable)
    finally:
        unreachable.dispose()
    assert before is one_at_a_time.UNKNOWN
    assert not one_at_a_time.done_since(before, "0.37.0", engine=sqlite), "the work is done, never skipped"
    # A mark that is no mark could not be read either; a database's own "none yet" is None.
    with sqlite.begin() as c:
        c.execute(text("UPDATE system_settings SET value = '[1]' WHERE key = :k"), {"k": one_at_a_time.MARK_KEY})
    assert one_at_a_time.read_mark(engine=sqlite) is one_at_a_time.UNKNOWN
    assert one_at_a_time.current_mark(engine=sqlite) is None
    with sqlite.begin() as c:
        c.execute(text("DELETE FROM system_settings"))
    before = one_at_a_time.read_mark(engine=sqlite)
    assert before is None
    one_at_a_time.mark_ready("0.37.0", engine=sqlite)
    assert one_at_a_time.done_since(before, "0.37.0", engine=sqlite), "done by another while this one waited"


def test_the_start_reads_the_mark_before_its_wait_so_that_an_unreadable_one_is_told_apart():
    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server.lifespan)))
    reads = [ast.unparse(n.value) for n in ast.walk(tree) if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == "_mark_before" for t in n.targets)]
    assert reads == ["one_at_a_time.read_mark()"]


# ---- the start: what a process that waited skips, and what every process does -----------------------------------

ONCE = {"init_db", "_run_lightweight_migrations", "_rehash_plaintext_session_tokens", "_backfill_note_content",
        "_set_encrypted_notes_right",
        "_backfill_encrypted_names", "_backfill_file_checksums", "_purge_audit_log_names", "_backfill_notelink_tokens",
        "_relabel_name_index_keys", "_release_finished_cred_slots", "_clear_kept_dates_under_standing_holds",
        "_confirm_invited_addresses",
        "_settle_privileged_provider_only_accounts", "_settle_what_an_earlier_release_left", "_add_name_uniqueness",
        "_seed_admin_user",
        "_seed_default_settings", "_seed_default_share_tags", "_seed_default_note_link_tags",
        "_seed_default_receiver_tags", "_seed_second_factor_actions", "_backfill_default_permissions",
        "_seal_stored_mail_passwords", "_seed_default_email_profile", "report_server_named", "_end_sessions_on_a_new_surface_mode",
        "_record_the_deployment_profile", "_close_an_administration_left_open", "mark_ready",
        "plant_at_start"}
EVERY = {"report_connection_room", "refresh_schema_state", "start", "ensure_host_key", "_verify_encryption_key_canary",
         "scrub_bootstrap_password_source", "_assert_step_up_boot_contract", "_assert_client_task_boot_contract"}


def _name(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _spared(node, parents) -> bool:
    """Whether ``node`` runs only when the work was not done by another process."""
    child = node
    for parent in parents:
        if isinstance(parent, (ast.If, ast.IfExp)) and isinstance(parent.test, (ast.Name, ast.UnaryOp)):
            test = parent.test
            negated = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
            name = test.operand if negated else test
            if isinstance(name, ast.Name) and name.id == "_boot_done":
                body = parent.body if isinstance(parent, ast.If) else [parent.body]
                in_body = any(child is b or child in ast.walk(b) for b in body)
                return in_body if negated else not in_body
        child = parent
    return False


def test_under_the_start_lock_a_process_that_waited_skips_the_work_and_still_makes_its_own_checks():
    from app.api import api_server
    tree = ast.parse(textwrap.dedent(inspect.getsource(api_server.lifespan)))
    (locked,) = [w for w in ast.walk(tree) if isinstance(w, ast.With)
                 and "one_at_a_time.BOOT" in ast.unparse(w.items[0].context_expr)]
    parents = {}
    for parent in ast.walk(locked):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    seen = {}
    for call in (n for n in ast.walk(locked) if isinstance(n, ast.Call)):
        chain, node = [], call
        while node in parents:
            node = parents[node]
            chain.append(node)
        seen.setdefault(_name(call), set()).add(_spared(call, chain))
    assert ONCE <= set(seen), sorted(ONCE - set(seen))
    assert EVERY <= set(seen), sorted(EVERY - set(seen))
    assert {n for n in ONCE if seen[n] != {True}} == set(), "work a process that waited would do again"
    assert {n for n in EVERY if seen[n] != {False}} == set(), "checks a process that waited would skip"


# ---- the loops ----------------------------------------------------------------------------------------------------

def test_the_session_cleanup_skips_its_pass_while_another_process_runs_one(monkeypatch):
    """A pass of the session cleanup whose turn another process holds does nothing: no account is unlocked and no
    session past its time is ended. A pass that gets the turn does both."""
    from datetime import datetime, timedelta
    from _kept_db import kept_database
    from app.api import api_server
    from app.core import database
    from app.core.models import ActiveSession, RoleEnum, User
    from app.services import auth_service

    real_sleep, real_release = asyncio.sleep, auth_service.release_expired_locks
    passes, unlocks = [], []

    async def one_pass_then_stop(seconds, *args, **kwargs):
        if seconds != 300:                  # the loop's own wait; any other sleep is left alone
            return await real_sleep(seconds, *args, **kwargs)
        passes.append(1)
        if len(passes) % 2 == 0:
            raise asyncio.CancelledError()  # the second wait: one pass has run

    def release(db):
        unlocks.append(1)
        return real_release(db)

    def run_one_pass():
        try:
            run_coroutine(api_server.cleanup_expired_sessions())
        except asyncio.CancelledError:
            pass

    with kept_database() as (factory, engine):
        old = datetime.utcnow() - timedelta(days=2)
        with factory() as s:
            user = User(username="ada", password_hash="x", role=RoleEnum.USER, is_active=True, is_locked=False)
            s.add(user)
            s.flush()
            s.add(ActiveSession(session_token="h-" + secrets.token_hex(8), user_id=user.id, ip_address="192.0.2.7",
                                is_active=True, revoked=False, last_activity=old))
            s.commit()

        def still_active():
            with factory() as s:
                return [row.is_active for row in s.query(ActiveSession).all()]

        monkeypatch.setattr(asyncio, "sleep", one_pass_then_stop)
        monkeypatch.setattr(auth_service, "release_expired_locks", release)
        monkeypatch.setattr(database, "SessionLocal", factory)

        async def swept(db):
            return {"rows_pruned": 0, "dirs_removed": 0, "bytes_reclaimed": 0}
        monkeypatch.setattr(api_server, "_sweep_orphaned_upload_chunks", swept)
        monkeypatch.setattr(one_at_a_time, "_engine", lambda given: engine)
        other = one_at_a_time._local(one_at_a_time.SESSION_CLEANUP)
        other.acquire()                # another runner holds the turn
        try:
            run_one_pass()
        finally:
            other.release()
        assert len(passes) == 2, "one pass ran"
        assert (unlocks, still_active()) == ([], [True]), "a pass without the turn does nothing"
        run_one_pass()
        assert (unlocks, still_active()) == ([1], [False]), "with the turn, the pass does its work"


@pytest.mark.parametrize("module,lock,call", [
    ("file_expiry", "FILE_EXPIRY", lambda m: m.run_forever(0.01, cleared=True)),
    ("expiry_reminders", "EXPIRY_REMINDERS", lambda m: m.run_forever(lambda notice: True, 0.01)),
])
def test_a_loop_skips_its_pass_while_another_process_runs_one(sqlite, monkeypatch, module, lock, call):
    import importlib
    m = importlib.import_module(f"app.core.{module}")
    passes = []
    monkeypatch.setattr(m, "sweep_once", lambda *a, **k: passes.append(1) or 0)
    monkeypatch.setattr(one_at_a_time, "_engine", lambda engine: sqlite)

    async def run_for(seconds):
        task = asyncio.ensure_future(call(m))
        await asyncio.sleep(seconds)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    other = one_at_a_time._local(getattr(one_at_a_time, lock))
    other.acquire()                # another runner holds the turn
    try:
        run_coroutine(run_for(0.3))
    finally:
        other.release()
    assert passes == []
    run_coroutine(run_for(0.3))
    assert passes, "with the turn free, the loop sweeps"


# ---- the app's advisory lock classes -------------------------------------------------------------------------------

_LISTED = re.compile(r"^#\s+0x([0-9a-f]{4})\s+(app/\S+\.py)\s", re.M)


def _hex_four(node, source) -> bool:
    return (isinstance(node, ast.Constant) and type(node.value) is int
            and re.fullmatch(r"0x[0-9a-fA-F]{4}", ast.get_source_segment(source, node) or "") is not None)


def _classes_in_app():
    """Every advisory lock class app/ names: a name bound to a number written as four hex digits, alone or first in a
    (class, key) pair. [(the class, the module's path, the name)]"""
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                continue
            value = node.value.elts[0] if isinstance(node.value, ast.Tuple) and node.value.elts else node.value
            if not _hex_four(value, source):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            found.append((value.value, path.relative_to(ROOT).as_posix(), ",".join(names)))
    return found


def test_every_advisory_lock_class_in_the_app_is_listed_once_and_none_is_used_twice():
    listed = [(int(c, 16), module) for c, module in _LISTED.findall(inspect.getsource(one_at_a_time))]
    assert len(listed) >= 14, "the list in app/core/one_at_a_time.py was not found"
    assert len({c for c, _m in listed}) == len(listed), "a class listed twice"
    found = _classes_in_app()
    by_class = {}
    for cls, module, name in found:
        by_class.setdefault(cls, []).append(f"{module}:{name}")
    assert {hex(c): where for c, where in by_class.items() if len(where) > 1} == {}, "two locks of one class"
    in_app = sorted((cls, module) for cls, module, _name in found)
    assert in_app == sorted(listed), "in the app, not listed: %s; listed, not in the app: %s" % (
        [(hex(c), m) for c, m in in_app if (c, m) not in listed], [(hex(c), m) for c, m in listed if (c, m) not in in_app])
    # No class hides in a statement's text: every advisory lock call takes its class as a bound parameter, or, in a
    # trigger's body, which takes no parameters, from a class constant of its own module, listed above: {NAME[0]}.
    constants = {(module, name) for _cls, module, names in found for name in names.split(",")}
    calls = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        for args in re.findall(r"pg_(?:try_)?advisory\w*\(([^)]*)\)", path.read_text(encoding="utf-8")):
            calls.append((path.relative_to(ROOT).as_posix(), args.split(",")[0].strip()))

    def bound(module, first):
        constant = re.fullmatch(r"\{(\w+)\[0\]\}", first)
        return first.startswith(":") or (constant is not None and (module, constant.group(1)) in constants)

    assert calls and [c for c in calls if not bound(*c)] == []


# ---- on PostgreSQL, two real processes -----------------------------------------------------------------------------

from _throwaway_pg import reclaim_stale  # noqa: E402

_PG_NAME = "dvhx-pg-oneatatime-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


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
                         "-e", "POSTGRES_DB=onedb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/onedb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        with engine.begin() as c:
            c.execute(text("CREATE TABLE system_settings (key VARCHAR(100) PRIMARY KEY, value JSON NOT NULL, "
                           "updated_at TIMESTAMP, version BIGINT)"))
            c.execute(text("CREATE TABLE work_log (who TEXT, what TEXT, at TIMESTAMP DEFAULT clock_timestamp())"))
            c.execute(text("CREATE TABLE released (at TIMESTAMP DEFAULT clock_timestamp())"))
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


# Each process connects as the app does: every connection carries the app's lock_timeout (app/core/database.py).
_START = textwrap.dedent('''
    import sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine, text
    from app.core import one_at_a_time
    engine = create_engine({url!r}, connect_args={{"options": {options!r}}})
    who = sys.argv[1]
    def log(what):
        with engine.begin() as c:
            c.execute(text("INSERT INTO work_log (who, what) VALUES (:w, :x)"), {{"w": who, "x": what}})
    def hold(how):
        if how != "until-released":
            time.sleep(float(how))
            return
        while True:
            with engine.begin() as c:
                if c.execute(text("SELECT 1 FROM released")).first():
                    return
            time.sleep(0.1)
    before = one_at_a_time.read_mark(engine=engine)
    log("waiting")
    with one_at_a_time.turn(one_at_a_time.BOOT, engine=engine, wait=True):
        if one_at_a_time.done_since(before, "9.9.9", engine=engine):
            log("skipped")
        else:
            log("work")
            hold(sys.argv[2])
            one_at_a_time.mark_ready("9.9.9", engine=engine)
''')

_LOOP = textwrap.dedent('''
    import sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine, text
    from app.core import one_at_a_time
    engine = create_engine({url!r}, connect_args={{"options": {options!r}}})
    def sweep():
        with engine.begin() as c:
            c.execute(text("INSERT INTO work_log (who, what) VALUES (:w, 'pass')"), {{"w": sys.argv[1]}})
        time.sleep(float(sys.argv[2]))
        return "swept"
    print(one_at_a_time.run_alone(one_at_a_time.FILE_EXPIRY, sweep, engine=engine))
''')


def _spawn(script, url, *args):
    code = script.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, options=_CONNECT_OPTIONS)
    return subprocess.Popen([sys.executable, "-c", code, *args], cwd=str(ROOT), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONUTF8": "1"})


def _log(url):
    engine = create_engine(url)
    with engine.begin() as c:
        rows = [tuple(r) for r in c.execute(text("SELECT who, what FROM work_log ORDER BY at"))]
        c.execute(text("DELETE FROM work_log"))
    engine.dispose()
    return rows


def _until(url, row, timeout=60):
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT 1 FROM work_log WHERE who = :w AND what = :x"),
                             {"w": row[0], "x": row[1]}).first():
                    return
            time.sleep(0.1)
        raise AssertionError(f"never saw {row}")
    finally:
        engine.dispose()


def _until_waiting_for_the_turn(url, timeout=60):
    """Until a connection waits for a lock of the start's class (PostgreSQL's view of the locks)."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with engine.begin() as c:
                if c.execute(text("SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                                  "AND classid = CAST(:c AS oid)"), {"c": one_at_a_time.LOCK_CLASS}).first():
                    return
            time.sleep(0.1)
        raise AssertionError("no process waited for the turn")
    finally:
        engine.dispose()


def _release(url):
    engine = create_engine(url)
    with engine.begin() as c:
        c.execute(text("INSERT INTO released DEFAULT VALUES"))
    engine.dispose()


@pytest.mark.docker
def test_two_processes_started_together_do_the_starts_work_once_and_a_later_start_does_it_again(pg_url):
    first = _spawn(_START, pg_url, "a", "until-released")
    second = None
    try:
        _until(pg_url, ("a", "work"))                 # the first holds the lock, at its work
        second = _spawn(_START, pg_url, "b", "0")
        _until(pg_url, ("b", "waiting"))              # the second started while the first worked, and waits
        _until_waiting_for_the_turn(pg_url)
        # Longer than the lock_timeout each of its connections carries: the second still waits its turn.
        time.sleep(_LOCK_TIMEOUT_MS / 1000 + 2)
        if second.poll() is not None:
            raise AssertionError("the second gave up its turn: " + second.communicate(timeout=60)[1][-2000:])
        _release(pg_url)
        for p in (first, second):
            out, err = p.communicate(timeout=60)
            assert p.returncode == 0, err
    finally:
        for p in (first, second):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=60)
    assert _log(pg_url) == [("a", "waiting"), ("a", "work"), ("b", "waiting"), ("b", "skipped")]
    later = _spawn(_START, pg_url, "c", "0")
    out, err = later.communicate(timeout=60)
    assert later.returncode == 0, err
    assert _log(pg_url) == [("c", "waiting"), ("c", "work")], "a start after the others does the work again"


@pytest.mark.docker
def test_a_second_process_skips_a_loops_pass_while_the_first_runs_one(pg_url):
    first = _spawn(_LOOP, pg_url, "a", "3")
    _until(pg_url, ("a", "pass"))
    second = _spawn(_LOOP, pg_url, "b", "0")
    out_b, err_b = second.communicate(timeout=60)
    out_a, err_a = first.communicate(timeout=60)
    assert (first.returncode, second.returncode) == (0, 0), (err_a, err_b)
    assert (out_a.strip(), out_b.strip()) == ("swept", "None")
    assert _log(pg_url) == [("a", "pass")]
