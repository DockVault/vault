"""The start's database work and the background loops run in one process of a deployment at a time.

Without PostgreSQL: the lock, the schema-ready mark, which of the start's steps the lock spares a process that waited,
and that each loop takes its turn. With a throwaway PostgreSQL (docker): two real processes started together do the
start's work once, a later start does it again, and a second process skips a loop's pass while the first runs it.
"""
import ast
import asyncio
import inspect
import os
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

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def sqlite(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'one.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE system_settings (key VARCHAR(100) PRIMARY KEY, value JSON NOT NULL, "
                          "updated_at TIMESTAMP)"))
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


# ---- the start: what a process that waited skips, and what every process does -----------------------------------

ONCE = {"init_db", "_run_lightweight_migrations", "_rehash_plaintext_session_tokens", "_backfill_note_content",
        "_backfill_encrypted_names", "_backfill_file_checksums", "_purge_audit_log_names", "_backfill_notelink_tokens",
        "_relabel_name_index_keys", "_release_finished_cred_slots", "_confirm_invited_addresses",
        "_settle_privileged_provider_only_accounts", "_add_name_uniqueness", "_seed_admin_user",
        "_seed_default_settings", "_seed_default_share_tags", "_seed_default_note_link_tags",
        "_seed_default_receiver_tags", "_seed_second_factor_actions", "_backfill_default_permissions",
        "_seed_default_email_profile", "report_server_named", "_end_sessions_on_a_new_surface_mode",
        "_close_an_administration_left_open", "mark_ready"}
EVERY = {"report_connection_room", "refresh_schema_state", "start", "ensure_host_key", "_verify_encryption_key_canary",
         "scrub_bootstrap_password_source", "_assert_step_up_boot_contract"}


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

def test_the_session_cleanup_takes_its_turn():
    from app.api import api_server
    assert "one_at_a_time.turn(one_at_a_time.SESSION_CLEANUP)" in inspect.getsource(api_server.cleanup_expired_sessions)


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
                           "updated_at TIMESTAMP)"))
            c.execute(text("CREATE TABLE work_log (who TEXT, what TEXT, at TIMESTAMP DEFAULT clock_timestamp())"))
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", _PG_NAME], capture_output=True, text=True)


_START = textwrap.dedent('''
    import sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine, text
    from app.core import one_at_a_time
    engine = create_engine({url!r})
    who = sys.argv[1]
    def log(what):
        with engine.begin() as c:
            c.execute(text("INSERT INTO work_log (who, what) VALUES (:w, :x)"), {{"w": who, "x": what}})
    before = one_at_a_time.current_mark(engine=engine)
    log("waiting")
    with one_at_a_time.turn(one_at_a_time.BOOT, engine=engine, wait=True):
        if one_at_a_time.done_since(before, "9.9.9", engine=engine):
            log("skipped")
        else:
            log("work")
            time.sleep(float(sys.argv[2]))
            one_at_a_time.mark_ready("9.9.9", engine=engine)
''')

_LOOP = textwrap.dedent('''
    import sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine, text
    from app.core import one_at_a_time
    engine = create_engine({url!r})
    def sweep():
        with engine.begin() as c:
            c.execute(text("INSERT INTO work_log (who, what) VALUES (:w, 'pass')"), {{"w": sys.argv[1]}})
        time.sleep(float(sys.argv[2]))
        return "swept"
    print(one_at_a_time.run_alone(one_at_a_time.FILE_EXPIRY, sweep, engine=engine))
''')


def _spawn(script, url, *args):
    code = script.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url)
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


@pytest.mark.docker
def test_two_processes_started_together_do_the_starts_work_once_and_a_later_start_does_it_again(pg_url):
    first = _spawn(_START, pg_url, "a", "3")
    _until(pg_url, ("a", "work"))                 # the first holds the lock, at its work
    second = _spawn(_START, pg_url, "b", "0")
    _until(pg_url, ("b", "waiting"))              # the second started while the first worked, and waits
    for p in (first, second):
        out, err = p.communicate(timeout=60)
        assert p.returncode == 0, err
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
