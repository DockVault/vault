"""Live: the temporary administrators of the administration on demand (app/core/run_admins.py, app/core/admin_run.py)
on a real PostgreSQL.

On a PostgreSQL in a throwaway container (docker), each path runs in a process of its own, as a web worker, the
administration's own process or the host command runs it, with the lock-order recorder (tests/_lock_order_recorder.py)
listening. A path is held at a point of its own until a file exists, and the other path is seen waiting for the lock
the first holds, in the database (pg_locks and pg_stat_activity: each process names its connections), before the
first is let go. No sleep decides the order.

  * the sweeper never takes an account of the open run: the host's making of an account, held under the run's record
    with the account written, while the sweeper starts; and the sweeper, held between its switch-offs and its
    deletions, while a run opens and the host makes an account for it. The sweeper waits for the record, and leaves
    the account of the open run as it was made, its link unused; the account an earlier run left is switched off and
    deleted;
  * a sign-in of an account of the open run, held in the account's turn at its sessions, while the sweeper runs: the
    sweeper never waits for that turn, and switches off and deletes only what an earlier run left;
  * a sign-in of an account of a run whose process stopped beating, held in the account's turn at its sessions,
    while the session cleanup closes the record and sweeps: the sign-in commits, and the switch-off then ends its
    session before the account is deleted. And the other way round: the switch-off holds the turn, and the sign-in
    waits, then finds the account's sessions ended since it read the account and is refused, with nothing written.
    No deadlock, and no switch-off that fell back to the least it does. While the cleanup waits at the account's
    turn, or holds it, it holds no run's record: the record is free, and a making of an account asked meanwhile
    answers at once;
  * the close of a run with two accounts: a sign-in of the first held in its turn, the close's switch-off of the first
    waiting for it, and a standing administrator's deactivation of the second (which takes its turn and then every
    administrator's row) held in that turn while the close goes on to the second. The close holds no run's record
    while it waits at either turn. No lock out of the order, no lock wait that ran out, both accounts switched off
    at the end;
  * a run left open on a database of 0.38.2 (its tables, and its record written by 0.38.2's own code, with a session
    of the administration): the first start of this release adds the column that marks a temporary administrator,
    closes the record with its row, ends the session, and serves: a run opens again and an account is made for it;
  * an account a compliance case keeps from its deletion: the sweeper's fallback takes the account's turn, then its
    row, and takes no provider's row.

Each path's lock waits run out after a minute, not after the app's few seconds, so a slow machine fails no order
here; a making of an account asked while another path waits keeps the app's own wait.

tests/test_run_admins.py, tests/test_run_admin_close.py and tests/test_run_admin_doors.py cover the rest offline;
tests/test_admin_on_demand_docker.py makes accounts in a running stack, and measures the host's making of one on a
small server's limits.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import case_numbers  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import run_admins  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-runadmins-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
SESSIONS_CLASS = 0x5354          # an account's turn at its sessions (app/core/sign_in_lockout.py)
RUN_KEY = "admin_surface_run"    # the run's record (app/core/admin_run.py)
OPERATOR = "operator@host"       # the server's operator, as the records name it (app/core/credential_changes.py)
REFUSED = "Invalid username or password"
EXPIRED = "This login attempt has expired; start again."
EARLIER_RELEASE = "0.38.2"       # the release whose database the first start of this one meets
HOLD_SECONDS = 120               # the longest a held path waits for its file before it goes on by itself
LOCK_WAIT = "60s"                # how long a path's lock wait lasts before it runs out (the app's own: 5 s)
LOCK_NOT_AVAILABLE = "55P03"     # what PostgreSQL answers a lock asked for with NOWAIT that another holds


# --------------------------------------------------------------------------- the throwaway PostgreSQL

@pytest.fixture(scope="module")
def pg():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    reclaim_stale(_PG_NAME)
    try:
        # A port the host will not let docker publish (on Windows, one in a range the system keeps) leaves the
        # container made and not started: removed, and another port tried.
        for _ in range(3):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                                 "-e", "POSTGRES_DB=runadminsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                                capture_output=True, text=True)
            if up.returncode == 0:
                break
            subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)
        else:
            pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
        base = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
        last = None
        for _ in range(45):
            try:
                engine = create_engine(base + "runadminsdb")
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                engine.dispose()
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        yield base
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _empty_database(base) -> str:
    name = "t_" + secrets.token_hex(6)
    admin = create_engine(base + "runadminsdb", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    return base + name


@pytest.fixture
def url(pg):
    """A database of its own, with this release's tables."""
    made = _empty_database(pg)
    engine = create_engine(made)
    m.Base.metadata.create_all(engine)
    m.KeptBase.metadata.create_all(engine)
    engine.dispose()
    return made


def _read(url, sql, **params) -> list:
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return [dict(r._mapping) for r in c.execute(text(sql), params)]
    finally:
        engine.dispose()


def _write(url, sql, **params) -> None:
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            c.execute(text(sql), params)
    finally:
        engine.dispose()


def _iso(when) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(url, *, run=None, closed=False) -> str:
    """The run's record as the administration's process writes it: open (or ``closed``), ending in 30 minutes, its
    last heartbeat 5 seconds ago. Returns the run's id."""
    run = run or uuid.uuid4().hex
    now = datetime.now(timezone.utc).replace(microsecond=0)
    beat = _iso(now - timedelta(seconds=5))
    value = {"run": run, "until": _iso(now + timedelta(minutes=30)), "port": 8081, "by": OPERATOR, "boot": "b" * 32,
             "opened_at": beat, "beat": beat, "closed_at": _iso(now) if closed else None,
             "reason": "stopped" if closed else None}
    _write(url, "DELETE FROM system_settings WHERE key = :k", k=RUN_KEY)
    _write(url, "INSERT INTO system_settings (key, value, updated_at, version) VALUES (:k, CAST(:v AS json), "
                "now() AT TIME ZONE 'utc', 1)", k=RUN_KEY, v=json.dumps(value))
    return run


def _stale(url) -> None:
    """The run's heartbeat put ten minutes back, as a process that stopped beating leaves it."""
    (row,) = _read(url, "SELECT value FROM system_settings WHERE key = :k", k=RUN_KEY)
    value = row["value"]
    when = _iso(datetime.now(timezone.utc) - timedelta(minutes=10))
    value.update(beat=when, opened_at=when)
    _write(url, "UPDATE system_settings SET value = CAST(:v AS json) WHERE key = :k", k=RUN_KEY, v=json.dumps(value))


def _person(url, name, *, role="USER", run=None):
    """An active account written by hand (``run``: a temporary administrator of that run, as the column marks one)."""
    uid = uuid.uuid4()
    _write(url, "INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                "sftp_enabled, sftp_password_auth, zero_knowledge_entitled, admin_run_id, created_at, updated_at) "
                "VALUES (:id, :name, 'x', :role, true, false, 0, true, true, false, :run, now() AT TIME ZONE 'utc', "
                "now() AT TIME ZONE 'utc')", id=uid, name=name, role=role, run=run)
    return uid


def _account(url, name):
    rows = _read(url, "SELECT id, role, is_active, is_locked, locked_until, admin_run_id FROM users "
                      "WHERE username = :n", n=name)
    return rows[0] if rows else None


def _gone(url, user_id) -> bool:
    return not _read(url, "SELECT id FROM users WHERE id = :u", u=user_id)


def _links_unused(url, user_id) -> int:
    return _read(url, "SELECT count(*) AS n FROM password_reset_tokens WHERE user_id = :u AND consumed_at IS NULL",
                 u=user_id)[0]["n"]


def _sessions(url, user_id) -> list:
    """Whether each session of the account is ended (revoked)."""
    return [r["revoked"] for r in _read(url, "SELECT revoked FROM active_sessions WHERE user_id = :u", u=user_id)]


def _failed_rows(url) -> list:
    return _read(url, "SELECT details FROM audit_logs WHERE action = 'run_administrator_switch_off_failed'")


def _switched(**counts) -> dict:
    """What switch_off_left answers."""
    return {"switched_off": 0, "switched_off_unsettled": 0, "still_active": 0, **counts}


def _swept(**counts) -> dict:
    """What sweep answers."""
    return {**_switched(), "deleted": 0, "disabled": 0, "kept": 0, "not_removed": 0, **counts}


# --------------------------------------------------------------------------- one path, in a process of its own

# One path, through the real code, as the process that runs it would. ``kind``:
#   make     the host's admin-account make (the administration's surface, as the host command declares it);
#   open     the administration's own process opening ``run`` (admin_run.open_run);
#   sweep    the sweeper, as a web process runs it (run_admins.sweep);
#   cleanup  the session cleanup: close_if_stale, then the sweeper in a session of its own;
#   close    the administration's own process at its stop: its record closed (close_now), then switch_off_left in a
#            session of its own;
#   sign_in  a sign-in of ``name`` completed at the administration (sign_in.complete_sign_in);
#   off      the standing administrator ``by``'s PATCH /users/{id} of ``name`` with is_active false, at the
#            administration.
# ``lock_wait``: how long each lock wait of the path lasts before it runs out (LOCK_WAIT unless given; null: the app's
# own, which it sets on every connection it opens). ``serve``: the run this process serves, as the administration's
# own process is handed it. ``start``: a file; the process imports the app, writes the file named with ".ready" added,
# and waits for it before it begins. ``holds``: each {"at": "<module>.<name>", "n": N, "before": bool, "go": file}: at
# the N-th call of that function (before it, or once it returned), the path writes the file named with ".held" added
# and waits for the file. ``keep``: the lines the recorder wrote while the sweeper's fallback (run_admins._keep) ran
# are answered.
_PATH = textwrap.dedent('''
    import asyncio, json, os, sys, time
    from datetime import datetime, timezone
    sys.path[:0] = [@ROOT@, @TESTS@]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = @URL@
    os.environ["FILE_STORAGE_PATH"] = @STORAGE@
    os.environ["ADMIN_SURFACE"] = "on_demand"
    set_bare_api_env()
    ask = json.loads(sys.argv[1])
    kind = ask["kind"]
    if ask.get("lock_wait"):
        from sqlalchemy import event
        from sqlalchemy.engine import Engine

        @event.listens_for(Engine, "connect")
        def waits_longer(connection, _record):
            # After the app's own setting, for the whole session: set, then committed, so no rollback undoes it.
            cursor = connection.cursor()
            cursor.execute("SELECT set_config('lock_timeout', %s, false)", (ask["lock_wait"],))
            cursor.close()
            connection.commit()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from app.core import surfaces
    surfaces.serve_as(surfaces.USER if kind in ("sweep", "cleanup") else surfaces.ADMIN)
    from types import SimpleNamespace
    from app.api import api_server as api
    from app.core import admin_run, host_accounts, run_admins
    from app.core.database import SessionLocal
    from app.core.models import User
    from app.services import sign_in
    recorder = None
    if os.environ.get("LOCK_ORDER_OUT"):
        import _lock_order_recorder as recorder  # noqa: F401 -- listens to every engine of this process
    sign_in.WRITE_WAIT_MS = 60000
    api._notify_users = lambda *a, **k: []
    for quiet in ("_fire_action_email", "_fire_action_email_bulk", "_notify_account_change",
                  "_notify_account_status_changes", "_force_close_after_commit", "_fire_offloop"):
        setattr(api, quiet, lambda *a, **k: None)
    api._guarded_publish_force = lambda *a, **k: True

    def wait_for(path):
        deadline = time.monotonic() + @HOLD@
        while not os.path.exists(path) and time.monotonic() < deadline:
            time.sleep(0.02)

    def held(go):
        open(go + ".held", "w").close()
        wait_for(go)
    modules = {"api": api, "admin_run": admin_run, "run_admins": run_admins, "host_accounts": host_accounts,
               "sign_in": sign_in}

    def holding(real, hold):
        calls = []

        def wrapped(*a, **k):
            calls.append(1)
            if hold.get("before") and len(calls) == hold["n"]:
                held(hold["go"])
            answer = real(*a, **k)
            if not hold.get("before") and len(calls) == hold["n"]:
                held(hold["go"])
            return answer
        return wrapped
    for hold in ask.get("holds", []):
        owner, name = hold["at"].split(".", 1)
        setattr(modules[owner], name, holding(getattr(modules[owner], name), hold))
    kept_lines = []
    if ask.get("keep"):
        real_keep = run_admins._keep

        def lines():
            path = recorder._out_file()
            if not path or not os.path.exists(path):
                return 0
            with open(path, encoding="utf-8") as f:
                return len(f.read().splitlines())

        def keep(*a, **k):
            first = lines()
            try:
                return real_keep(*a, **k)
            finally:
                kept_lines.append([first, lines()])
        run_admins._keep = keep

    def a_run(run):
        return admin_run.Run(id=run["id"], until=datetime.fromtimestamp(run["until"], tz=timezone.utc),
                             boot=run.get("boot", "c" * 32), run_dir="nowhere")
    if ask.get("serve"):
        admin_run.serve(a_run(ask["serve"]))
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), url=SimpleNamespace(path="/"),
                              method="PATCH", state=SimpleNamespace())
    if ask.get("start"):
        open(ask["start"] + ".ready", "w").close()
        wait_for(ask["start"])

    def say(answer):
        if ask.get("keep"):
            answer = {**answer, "kept_lines": kept_lines, "recorded": recorder._out_file()}
        print(json.dumps(answer, default=str))
    db = SessionLocal()
    try:
        if kind == "make":
            made = run_admins.make(db, api)
            answer = {"username": made["username"], "run_id": made["run_id"]}
        elif kind == "open":
            admin_run.open_run(db, a_run(ask["run"]), port=8081)
            answer = {}
        elif kind == "sweep":
            answer = {"done": run_admins.sweep(db, api)}
        elif kind == "cleanup":
            reason = admin_run.close_if_stale(db)
            other = SessionLocal()
            try:
                done = run_admins.sweep(other, api)
            finally:
                other.close()
            answer = {"reason": reason, "done": done}
        elif kind == "close":
            closed = admin_run.close_now(admin_run.current())
            other = SessionLocal()
            try:
                done = run_admins.switch_off_left(other, api)
            finally:
                other.close()
            answer = {"closed": closed, "done": done}
        elif kind == "sign_in":
            user = db.query(User).filter(User.username == ask["name"]).one()
            sign_in.complete_sign_in(db, sign_in.SignInResult(user, [sign_in.PASSWORD, sign_in.TOTP], "192.0.2.9"))
            answer = {}
        elif kind == "off":
            update = api.update_user
            while hasattr(update, "__wrapped__"):
                update = update.__wrapped__
            target = db.query(User).filter(User.username == ask["name"]).one()
            by = db.query(User).filter(User.username == ask["by"]).one()
            asyncio.run(update(user_id=target.id, user_update=api.UserUpdate(is_active=False), current_user=by,
                               db=db, request=request))
            answer = {}
        else:
            raise SystemExit("no such path: " + kind)
        say({"ok": True, **answer})
    except api.HTTPException as refused:
        say({"ok": False, "status": refused.status_code, "detail": refused.detail})
    except run_admins.Refused as refused:
        say({"ok": False, "refused": refused.message})
    except Exception as failed:  # noqa: BLE001 -- the answer says what failed (a deadlock, a lock wait, say)
        say({"ok": False, "failed": type(failed).__name__, "text": str(failed)[:600]})
    finally:
        db.close()
''')


# Whether the process named :who waits for the account's turn at its sessions (an advisory lock not granted to it).
_WAITS_FOR_THE_TURN = ("SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid "
                       "WHERE a.application_name = :who AND l.locktype = 'advisory' AND NOT l.granted "
                       "AND l.classid = :cls AND l.objid::bigint = (hashtext(:account)::bigint & 4294967295)")


class _Paths:
    """The paths of one test, each in a process of its own that names its connections for the database
    (application_name), with the recorder writing under ``tmp``/lock-order. At the end every file a path may wait for
    is written and every process has ended, whatever happened."""

    def __init__(self, url, tmp):
        self.url, self.tmp, self.procs, self.files, self.n, self.said = url, tmp, [], [], 0, {}
        (tmp / "lock-order").mkdir(exist_ok=True)
        (tmp / "storage").mkdir(exist_ok=True)

    def file(self, label) -> str:
        self.n += 1
        path = str(self.tmp / f"{label}-{self.n}")
        self.files.append(path)
        return path

    def spawn(self, who, *, gated=True, **ask):
        if gated:
            ask["start"] = self.file(who + "-start")
        ask.setdefault("lock_wait", LOCK_WAIT)
        code = (_PATH.replace("@ROOT@", repr(str(ROOT))).replace("@TESTS@", repr(str(ROOT / "tests")))
                .replace("@URL@", repr(self.url)).replace("@STORAGE@", repr(str(self.tmp / "storage")))
                .replace("@HOLD@", str(HOLD_SECONDS)))
        proc = subprocess.Popen([sys.executable, "-c", code, json.dumps(ask)], cwd=str(ROOT), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                                env={**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1",
                                     "LOCK_ORDER_OUT": str(self.tmp / "lock-order"), "PGAPPNAME": who})
        proc.who, proc.start = who, ask.get("start")
        self.procs.append(proc)
        return proc

    def run(self, who, **ask) -> dict:
        """One path from its start to its end, nothing held."""
        return self.answer(self.spawn(who, gated=False, **ask))

    def _ended(self, proc, what):
        out, err = proc.communicate()
        pytest.fail(f"{proc.who} ended {what}:\n{out[-2000:]}\n{err[-3000:]}")

    def ready(self, *procs, timeout=240):
        """Until each process has loaded the app and waits at its start."""
        deadline = time.monotonic() + timeout
        for proc in procs:
            while not os.path.exists(proc.start + ".ready"):
                if proc.poll() is not None:
                    self._ended(proc, "before it was ready")
                assert time.monotonic() < deadline, f"{proc.who} never got ready"
                time.sleep(0.05)

    def go(self, path) -> None:
        open(path, "w").close()

    def begin(self, proc) -> None:
        self.go(proc.start)

    def held(self, go, proc, timeout=60):
        """Until ``proc`` is held at the hold whose file is ``go``."""
        deadline = time.monotonic() + timeout
        while not os.path.exists(go + ".held"):
            if proc.poll() is not None:
                self._ended(proc, "before its hold")
            assert time.monotonic() < deadline, f"{proc.who} never reached its hold"
            time.sleep(0.02)

    def _waits(self, proc, sql, params, what, timeout=60):
        engine = create_engine(self.url)
        try:
            deadline = time.monotonic() + timeout
            while True:
                with engine.begin() as c:
                    if c.execute(text(sql), {"who": proc.who, **params}).scalar():
                        return
                if proc.poll() is not None:
                    self._ended(proc, "before it waited for " + what)
                assert time.monotonic() < deadline, f"{proc.who} never waited for {what}"
                time.sleep(0.02)
        finally:
            engine.dispose()

    def waits_for_the_turn(self, proc, account) -> None:
        """Until ``proc`` waits for ``account``'s turn at its sessions (an advisory lock not granted to it)."""
        self._waits(proc, _WAITS_FOR_THE_TURN, {"cls": SESSIONS_CLASS, "account": str(account)}, "the account's turn")

    def never_waits_for_the_turn(self, proc, account, timeout=120) -> None:
        """Until ``proc`` has ended, looked at all the while: it never waits for ``account``'s turn at its sessions."""
        engine = create_engine(self.url)
        try:
            deadline = time.monotonic() + timeout
            while proc.poll() is None:
                with engine.begin() as c:
                    waiting = c.execute(text(_WAITS_FOR_THE_TURN), {"who": proc.who, "cls": SESSIONS_CLASS,
                                                                    "account": str(account)}).scalar()
                if waiting:
                    pytest.fail(f"{proc.who} waited for the turn of an account it must leave alone")
                assert time.monotonic() < deadline, f"{proc.who} never ended"
                time.sleep(0.02)
        finally:
            engine.dispose()

    def waits_for_a_row(self, proc) -> None:
        """Until ``proc`` waits for a row another transaction holds."""
        self._waits(proc, "SELECT count(*) FROM pg_stat_activity WHERE application_name = :who "
                          "AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple')", {}, "a row")

    def answer(self, proc) -> dict:
        """The path's answer (its last line); what it printed before it is kept in ``said``, by the path's name."""
        out, err = proc.communicate(timeout=300)
        assert proc.returncode == 0, err[-3000:]
        lines = [ln for ln in out.splitlines() if ln.strip()]
        assert lines, err[-3000:]
        self.said[proc.who] = "\n".join(lines[:-1])[-2000:]
        return json.loads(lines[-1])

    def end(self) -> None:
        for path in self.files:
            if not os.path.exists(path):
                self.go(path)
        for proc in self.procs:
            if proc.poll() is None:
                try:
                    proc.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()

    def order(self) -> list:
        """The shape of every transaction the recorder wrote; fails on any lock taken out of the order
        (app/services/sign_in.py, the order of the locks)."""
        shapes, wrong = [], []
        for path in sorted((self.tmp / "lock-order").glob("*.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                record = json.loads(line)
                (shapes if record["t"] == "transaction" else wrong).append(record)
        assert not wrong, wrong
        return [" > ".join(r["kinds"]) for r in shapes]


@pytest.fixture
def paths(url, tmp_path):
    made = _Paths(url, tmp_path)
    try:
        yield made
    finally:
        made.end()


def _made(paths) -> str:
    """A temporary administrator made by the host for the open run: its name."""
    made = paths.run("maker", kind="make")
    assert made["ok"] is True, made
    return made["username"]


def _record_free(url) -> bool:
    """Whether the run's record is free: locked at once from a connection of the test's own (FOR UPDATE NOWAIT), then
    let go."""
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            try:
                c.execute(text("SELECT 1 FROM system_settings WHERE key = :k FOR UPDATE NOWAIT"), {"k": RUN_KEY})
                return True
            except OperationalError as busy:
                if getattr(busy.orig, "pgcode", None) == LOCK_NOT_AVAILABLE:
                    return False
                raise
            finally:
                c.rollback()
    finally:
        engine.dispose()


def _record_let_go(url, paths, maker=None) -> None:
    """The run's record is free while a path works on an account (it waits at the account's turn, or holds it): no
    path holds it into an account's turn or row. ``maker``, a making of an account with the app's own lock wait, ready
    at its start, is begun then and answers at once: the run is closed by then, so it is refused as not running,
    never left to run out its wait on the record."""
    assert _record_free(url), "a path holds the run's record while it works on an account"
    if maker is not None:
        paths.begin(maker)
        made = paths.answer(maker)
        assert made == {"ok": False, "refused": run_admins.NOT_RUNNING}, (made, paths.said)


def _serving(url) -> dict:
    """The open run, as the administration's process serving it is handed it."""
    (row,) = _read(url, "SELECT value FROM system_settings WHERE key = :k", k=RUN_KEY)
    value = row["value"]
    until = datetime.strptime(value["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return {"id": value["run"], "until": int(until.timestamp()), "boot": value["boot"]}


# --------------------------------------------------------------------------- the sweeper and the open run

@pytest.mark.unit
@pytest.mark.docker
@pytest.mark.parametrize("meanwhile", ["making", "opening"])
def test_the_sweeper_never_takes_an_account_of_the_open_run(url, paths, meanwhile):
    """An account an earlier run left, still active, and an account made for the open run:

      * making: the run is open, and the host's making of an account holds the run's record, the account written,
        when the sweeper starts. The sweeper waits for the record, then lists only the accounts of the run that is
        not open;
      * opening: no run is open when the sweeper switches off what is left; it is held before it lists what it
        deletes, while a run opens and the host makes an account for it. Its deletions read the open run again.

    The account of the open run stays as it was made, an active administrator of its run with its link unused; the
    earlier run's is switched off and deleted."""
    _person(url, "root", role="ADMIN")
    earlier = _record(url, closed=True)
    left = _person(url, "run-admin-" + secrets.token_hex(10), role="ADMIN", run=earlier)
    if meanwhile == "making":
        run = _record(url)
        making = paths.file("making")
        maker = paths.spawn("maker", kind="make", holds=[{"at": "api._add_reset_token", "n": 1, "go": making}])
        sweeper = paths.spawn("sweeper", kind="sweep")
        paths.ready(maker, sweeper)
        paths.begin(maker)
        paths.held(making, maker)
        paths.begin(sweeper)
        paths.waits_for_a_row(sweeper)
        paths.go(making)
        made = paths.answer(maker)
        assert made["ok"] is True and made["run_id"] == run, made
        name = made["username"]
    else:
        listing = paths.file("listing")
        sweeper = paths.spawn("sweeper", kind="sweep", holds=[{"at": "run_admins._listed", "n": 2, "before": True,
                                                                "go": listing}])
        paths.ready(sweeper)
        paths.begin(sweeper)
        paths.held(listing, sweeper)
        assert _read(url, "SELECT is_active FROM users WHERE id = :u", u=left) == [{"is_active": False}], \
            "switched off before the deletions are listed"
        run = uuid.uuid4().hex
        until = int((datetime.now(timezone.utc) + timedelta(minutes=30)).timestamp())
        opened = paths.run("admin", kind="open", run={"id": run, "until": until})
        assert opened == {"ok": True}, opened
        name = _made(paths)
        paths.go(listing)
    swept = paths.answer(sweeper)
    assert swept == {"ok": True, "done": _swept(switched_off=1, deleted=1)}, (swept, paths.said)
    assert _gone(url, left)
    account = _account(url, name)
    assert account is not None, name
    assert (account["role"], account["is_active"], account["is_locked"], account["admin_run_id"]) == (
        "ADMIN", True, False, run), account
    assert _links_unused(url, account["id"]) == 1
    assert _failed_rows(url) == []
    paths.order()


@pytest.mark.unit
@pytest.mark.docker
def test_the_sweeper_never_waits_at_the_turn_of_an_account_of_the_open_run(url, paths):
    """A sign-in of an account of the open run is held in the account's turn at its sessions while the sweeper runs,
    with an account an earlier run left. The sweeper lists only the accounts of runs that are not open, so it never
    waits for that turn: it switches the earlier run's account off and deletes it while the sign-in is still held.
    The sign-in then commits, and the account of the open run stays an active administrator of its run, signed in."""
    _person(url, "root", role="ADMIN")
    earlier = _record(url, closed=True)
    left = _person(url, "run-admin-" + secrets.token_hex(10), role="ADMIN", run=earlier)
    run = _record(url)
    name = _made(paths)
    account = _account(url, name)
    turn = paths.file("turn")
    signer = paths.spawn("signer", kind="sign_in", name=name, serve=_serving(url),
                         holds=[{"at": "api._sessions_turn", "n": 1, "go": turn}])
    sweeper = paths.spawn("sweeper", kind="sweep")
    paths.ready(signer, sweeper)
    paths.begin(signer)
    paths.held(turn, signer)
    paths.begin(sweeper)
    paths.never_waits_for_the_turn(sweeper, account["id"])
    swept = paths.answer(sweeper)
    assert swept == {"ok": True, "done": _swept(switched_off=1, deleted=1)}, (swept, paths.said)
    assert _gone(url, left)
    paths.go(turn)
    signed = paths.answer(signer)
    assert signed == {"ok": True}, (signed, paths.said)
    kept = _account(url, name)
    assert (kept["role"], kept["is_active"], kept["is_locked"], kept["admin_run_id"]) == ("ADMIN", True, False, run), \
        kept
    assert _sessions(url, account["id"]) == [False]
    assert _failed_rows(url) == []
    paths.order()


# --------------------------------------------------------------------------- a sign-in and the close

@pytest.mark.unit
@pytest.mark.docker
@pytest.mark.parametrize("first", ["sign_in", "switch_off"])
def test_a_sign_in_and_a_stale_close_keep_the_lock_order(url, paths, first):
    """The run's process stopped beating; the session cleanup closes its record (close_if_stale) and sweeps, while a
    sign-in of one of its accounts completes at a process that still serves the run. Each takes the account's turn at
    its sessions before its row, so neither waits for the other in a ring:

      * the sign-in first, held in the turn: the switch-off waits for it; the sign-in commits its session, and the
        switch-off then ends it, before the sweeper deletes the account;
      * the switch-off first, held in the turn: the sign-in waits for it, then finds the account's sessions ended
        since it read the account, and is refused as a sign-in from before a change, with nothing written.

    While the switch-off waits at the turn, or holds it, the run's record is free, and a making of an account asked
    then answers at once (refused: the run is closed). No deadlock, no switch-off that fell back to the least it does,
    and no lock out of the order."""
    _person(url, "root", role="ADMIN")
    _record(url)
    name = _made(paths)
    account = _account(url, name)
    serving = _serving(url)
    _stale(url)
    if first == "sign_in":
        turn, deleting = paths.file("turn"), paths.file("deleting")
        signer = paths.spawn("signer", kind="sign_in", name=name, serve=serving,
                             holds=[{"at": "api._sessions_turn", "n": 1, "go": turn}])
        closer = paths.spawn("closer", kind="cleanup", holds=[{"at": "host_accounts.delete_person", "n": 1,
                                                                "before": True, "go": deleting}])
        maker = paths.spawn("late-maker", kind="make", lock_wait=None)
        paths.ready(signer, closer, maker)
        paths.begin(signer)
        paths.held(turn, signer)
        paths.begin(closer)
        paths.waits_for_the_turn(closer, account["id"])
        _record_let_go(url, paths, maker)
        paths.go(turn)
        signed = paths.answer(signer)
        assert signed == {"ok": True}, (signed, paths.said)
        paths.held(deleting, closer)
        # Switched off, and the session it signed in with ended, before the deletion.
        assert _account(url, name)["is_active"] is False
        assert _sessions(url, account["id"]) == [True]
        paths.go(deleting)
    else:
        turn = paths.file("turn")
        closer = paths.spawn("closer", kind="cleanup", holds=[{"at": "api._sessions_turn", "n": 1, "go": turn}])
        signer = paths.spawn("signer", kind="sign_in", name=name, serve=serving)
        maker = paths.spawn("late-maker", kind="make", lock_wait=None)
        paths.ready(signer, closer, maker)
        paths.begin(closer)
        paths.held(turn, closer)
        _record_let_go(url, paths, maker)
        paths.begin(signer)
        paths.waits_for_the_turn(signer, account["id"])
        paths.go(turn)
        signed = paths.answer(signer)
        assert signed == {"ok": False, "status": 401, "detail": EXPIRED}, (signed, paths.said)
    closed = paths.answer(closer)
    assert closed == {"ok": True, "reason": "exited", "done": _swept(switched_off=1, deleted=1)}, (closed, paths.said)
    assert _gone(url, account["id"])
    assert _read(url, "SELECT count(*) AS n FROM active_sessions WHERE NOT revoked")[0]["n"] == 0
    assert _failed_rows(url) == []
    paths.order()


@pytest.mark.unit
@pytest.mark.docker
def test_make_close_and_sign_in_keep_the_lock_order(url, paths):
    """A run with two accounts the host made. A sign-in of the first is held in its turn at its sessions; the run's
    process closes its record and switches its accounts off, each in a transaction of its own, and waits for the
    first's turn; a standing administrator deactivates the second, which takes its turn and then every
    administrator's row, and is held in that turn. The sign-in commits; the close switches the first off and commits
    before it asks for the second's turn, so it holds no row the deactivation waits for. The deactivation commits;
    the close finds the second switched off already. While the close waits at either turn the run's record is free,
    and a making of an account asked at the first answers at once (refused: the run is closed). No lock out of the
    order, no lock wait that ran out, both accounts switched off at the end, the first's session ended."""
    _person(url, "root", role="ADMIN")
    _record(url)
    names = [_made(paths), _made(paths)]
    (first_id, first), (second_id, second) = sorted((_account(url, n)["id"], n) for n in names)
    serving = _serving(url)
    signing, deactivating = paths.file("signing"), paths.file("deactivating")
    signer = paths.spawn("signer", kind="sign_in", name=first, serve=serving,
                         holds=[{"at": "api._sessions_turn", "n": 1, "go": signing}])
    closer = paths.spawn("closer", kind="close", serve=serving)
    root = paths.spawn("root", kind="off", name=second, by="root", serve=serving,
                       holds=[{"at": "api._sessions_turn", "n": 1, "go": deactivating}])
    maker = paths.spawn("late-maker", kind="make", lock_wait=None)
    paths.ready(signer, closer, root, maker)
    paths.begin(signer)
    paths.held(signing, signer)
    paths.begin(closer)
    paths.waits_for_the_turn(closer, first_id)
    _record_let_go(url, paths, maker)
    paths.begin(root)
    paths.held(deactivating, root)
    paths.go(signing)
    signed = paths.answer(signer)
    assert signed == {"ok": True}, (signed, paths.said)
    paths.waits_for_the_turn(closer, second_id)
    _record_let_go(url, paths)
    assert _account(url, first)["is_active"] is False, "the first switched off and committed before the second's turn"
    paths.go(deactivating)
    off = paths.answer(root)
    assert off == {"ok": True}, (off, paths.said)
    closed = paths.answer(closer)
    assert closed == {"ok": True, "closed": True, "done": _switched(switched_off=1)}, (closed, paths.said)
    assert [_account(url, n)["is_active"] for n in (first, second)] == [False, False]
    assert _sessions(url, first_id) == [True]
    assert _failed_rows(url) == []
    paths.order()


# --------------------------------------------------------------------------- the first start of this release

# Run in the earlier release's own tree, with its code and its tables: every table, a standing administrator, the
# way the administration is served (on demand), a run opened by that release's administration with its record, and a
# session signed in at the administration since.
_EARLIER = textwrap.dedent('''
    import json, os, secrets, sys, uuid
    from datetime import datetime, timedelta, timezone
    sys.path.insert(0, os.getcwd())
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import admin_run, settings_store
    from app.core import models as m
    from app.core.surface_mode import MODE_KEY
    seed = json.loads(sys.argv[1])
    engine = create_engine(os.environ["DATABASE_URL"])
    m.Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    root = m.User(id=uuid.uuid4(), username="root", password_hash="x", role=m.RoleEnum.ADMIN, is_active=True)
    db.add(root)
    settings_store.write(db, MODE_KEY, {"mode": "on_demand"})
    db.commit()
    until = datetime.now(timezone.utc) + timedelta(minutes=30)
    admin_run.open_run(db, admin_run.Run(id=seed["run"], until=until, boot=seed["boot"], run_dir="nowhere"), port=8081)
    db.add(m.ActiveSession(session_token=secrets.token_hex(32), user_id=root.id, ip_address="192.0.2.9",
                           surface="admin", expires_at=datetime.utcnow() + timedelta(hours=1)))
    db.commit()
    print(json.dumps({"root": str(root.id)}))
''')

# This release's start, as the web process runs it (app/api/api_server.py lifespan): through to the point where it
# serves, then its end.
_START = textwrap.dedent('''
    import asyncio, sys
    sys.path[:0] = [@ROOT@, @TESTS@]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from app.api import api_server as api

    async def main():
        async with api.lifespan(api.app):
            print("serving", flush=True)
    asyncio.run(main())
''')


def _earlier_tree(where: Path) -> Path:
    """app/ as the earlier release's tag holds it, unpacked under ``where``."""
    archive = subprocess.run(["git", "archive", f"v{EARLIER_RELEASE}", "app"], cwd=ROOT, capture_output=True)
    if archive.returncode != 0:
        pytest.fail(f"cannot read v{EARLIER_RELEASE}: this test needs the release tags (a clone with its tags)")
    tree = where / f"v{EARLIER_RELEASE}"
    tree.mkdir()
    with tempfile.TemporaryFile() as raw:
        raw.write(archive.stdout)
        raw.seek(0)
        with tarfile.open(fileobj=raw) as tar:
            tar.extractall(tree, filter="data")
    return tree


def _users_columns(url) -> set:
    return {r["column_name"] for r in _read(url, "SELECT column_name FROM information_schema.columns "
                                                 "WHERE table_name = 'users'")}


@pytest.mark.unit
@pytest.mark.docker
def test_a_run_left_open_by_the_earlier_release_is_closed_at_the_first_start(pg, tmp_path):
    """A database of the earlier release, with a run of its administration on demand left open (its process never
    closed it: the container was replaced by this release's) and a session signed in there. This release's first
    start adds the column that marks a temporary administrator and closes the record, as the system's, ends the
    session and writes the ended row; and it serves: a run opens again and the host makes an account for it."""
    url = _empty_database(pg)
    tree = _earlier_tree(tmp_path)
    run = uuid.uuid4().hex
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    env.update(DATABASE_URL=url, ADMIN_SURFACE="on_demand", PYTHONDONTWRITEBYTECODE="1")
    built = subprocess.run([sys.executable, "-I", "-X", "utf8", "-c", _EARLIER,
                            json.dumps({"run": run, "boot": "b" * 32})], cwd=tree, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=300, env=env)
    assert built.returncode == 0, built.stderr[-3000:]
    root = json.loads(built.stdout.strip().splitlines()[-1])["root"]
    assert "username" in _users_columns(url) and "admin_run_id" not in _users_columns(url)
    (before,) = _read(url, "SELECT value FROM system_settings WHERE key = :k", k=RUN_KEY)
    assert before["value"]["run"] == run and before["value"]["closed_at"] is None, before
    assert _sessions(url, root) == [False]
    # This release's start, under a start of the launcher's other than the one that ran the run.
    work = tmp_path / "work"
    work.mkdir()
    started = subprocess.run(
        [sys.executable, "-c", _START.replace("@ROOT@", repr(str(ROOT))).replace("@TESTS@", repr(str(ROOT / "tests")))],
        cwd=str(work), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
        env={**env, "PYTHONUTF8": "1", "VAULT_SUPERVISOR_BOOT": "c" * 32, "FILE_STORAGE_PATH": str(work / "storage"),
             "SFTP_HOST_KEY_PATH": str(work / "keys" / "ssh_host_rsa_key"),
             "AUDIT_CHAIN_HEAD_FILE": str(work / "keys" / "audit-chain-head.json"), "VAULT_LOG_SINK_OWNER": "test"})
    assert started.returncode == 0 and "serving" in started.stdout.splitlines(), (started.stdout[-3000:],
                                                                                   started.stderr[-3000:])
    assert "admin_run_id" in _users_columns(url)
    (after,) = _read(url, "SELECT value FROM system_settings WHERE key = :k", k=RUN_KEY)
    record = after["value"]
    assert (record.get("run"), record.get("reason"), bool(record.get("closed_at")), record.get("opening_accounts")) == (
        run, "exited", True, 0), record
    ended = _read(url, "SELECT username, details FROM audit_logs WHERE action = 'admin_surface_ended'")
    assert len(ended) == 1 and ended[0]["username"] is None, ended
    assert {key: ended[0]["details"].get(key) for key in ("run_id", "reason", "terminated_count",
                                                          "opening_accounts")} == {
        "run_id": run, "reason": "exited", "terminated_count": 1, "opening_accounts": 0}, ended
    assert _sessions(url, root) == [True]
    # It serves: a run opens again, and the host makes an account for it.
    paths = _Paths(url, tmp_path)
    try:
        again = uuid.uuid4().hex
        until = int((datetime.now(timezone.utc) + timedelta(minutes=30)).timestamp())
        opened = paths.run("admin", kind="open", run={"id": again, "until": until})
        assert opened == {"ok": True}, opened
        name = _made(paths)
    finally:
        paths.end()
    assert _account(url, name)["admin_run_id"] == again


# --------------------------------------------------------------------------- the fallback

def _a_case_naming(url, person, auditor) -> None:
    """An open compliance case that names ``person`` (its auditor ``auditor``): it keeps the account from its
    deletion."""
    engine = create_engine(url)
    db = sessionmaker(bind=engine)()
    try:
        now = datetime.utcnow()
        case = m.ComplianceCase(id=uuid.uuid4(), number=case_numbers.format_number(now.year, 9001), status="active",
                                purpose="litigation_hold", legal_basis="legal_obligation", justification_enc="sealed",
                                owner_note_enc="sealed", auditor_id=auditor, auditor_username="root",
                                requested_at=now, created_at=now, updated_at=now)
        db.add(case)
        db.flush()
        db.add(m.ComplianceCasePerson(case_id=case.id, user_id=person, why="named"))
        db.commit()
    finally:
        db.close()
        engine.dispose()


@pytest.mark.unit
@pytest.mark.docker
def test_the_fallback_keeps_the_lock_order(url, paths):
    """An account of a closed run that an open compliance case names: the sweeper switches it off, its deletion is
    refused, and the fallback keeps it instead, in a transaction of its own: the account's turn at its sessions, then
    its row. No provider's row is taken, and nothing is out of the order. Kept: a user, switched off, locked with no
    end, still of its run, so the next pass tries its deletion again."""
    root = _person(url, "root", role="ADMIN")
    run = _record(url)
    name = _made(paths)
    account = _account(url, name)
    _record(url, run=run, closed=True)
    _a_case_naming(url, account["id"], root)
    swept = paths.run("sweeper", kind="sweep", keep=True)
    kept_lines, recorded = swept.pop("kept_lines"), swept.pop("recorded")
    assert swept == {"ok": True, "done": _swept(switched_off=1, disabled=1)}, (swept, paths.said)
    kept = _account(url, name)
    assert (kept["role"], kept["is_active"], kept["is_locked"], kept["locked_until"], kept["admin_run_id"]) == (
        "USER", False, True, None, run), kept
    assert _failed_rows(url) == []
    paths.order()
    # What the fallback's transactions took, in order, from the lines the recorder wrote while it ran.
    ((first, last),) = kept_lines
    records = [json.loads(line) for line in Path(recorded).read_text(encoding="utf-8").splitlines()[first:last]]
    assert records and all(r["t"] == "transaction" for r in records), records
    shapes = [r["kinds"] for r in records]
    assert shapes[0][:2] == ["sessions turn", "account row"], shapes
    assert not any("provider row" in kinds for kinds in shapes), shapes
