"""The settings store (app/core/settings_store.py) on a real PostgreSQL, in a throwaway container.

  * two processes share one database: process B reads the general settings, process A saves them through the store's
    writer and commits, and B's next transaction sees the save (in the transaction that read before the save, B keeps
    what it read);
  * a read under a turn sees the row as it is after the turn's lock: a save committed while the reader waited for
    the turn is what it reads, for the owner's turn at their vaults, the zero-knowledge turn, the stored bytes' turn,
    the places' turn and an account's turn at its sessions, and for the recheck of an extra (fresh read);
  * the column ``version`` is added on an existing database by the start's migrations.

tests/test_settings_store.py covers the rest offline.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import account_limits, audit_privacy, compliance_marker, contacts, host_accounts  # noqa: E402
from app.core import legal_holds, settings_store as store, sign_in_lockout  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-settings-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


@pytest.fixture(scope="module")
def pg():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=settingsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    base = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(base + "settingsdb")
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


@pytest.fixture
def url(pg):
    """A database of its own on the throwaway server, with the vault's tables."""
    name = "t_" + secrets.token_hex(6)
    admin = create_engine(pg + "settingsdb", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    engine = create_engine(pg + name)
    m.Base.metadata.create_all(engine)
    engine.dispose()
    return pg + name


def _save(url, value):
    """A save in a transaction of its own, through the store's writer."""
    engine = create_engine(url)
    try:
        with sessionmaker(bind=engine)() as db:
            store.write(db, store.GLOBAL, value)
            db.commit()
    finally:
        engine.dispose()


# --------------------------------------------------------------------------- two processes

_READER = textwrap.dedent('''
    import json, sys
    sys.path[:0] = [@ROOT@, @TESTS@]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import settings_store
    engine = create_engine(@URL@)
    db = sessionmaker(bind=engine)()
    for line in sys.stdin:
        ask = line.strip()
        if ask == "read":
            print(json.dumps(settings_store.global_settings(db)), flush=True)
        elif ask == "commit":
            db.commit()
            print("{}", flush=True)
        else:
            break
    db.close()
    engine.dispose()
''')

_WRITER = textwrap.dedent('''
    import json, sys
    sys.path[:0] = [@ROOT@, @TESTS@]
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import settings_store
    engine = create_engine(@URL@)
    with sessionmaker(bind=engine)() as db:
        settings_store.write(db, settings_store.GLOBAL, json.loads(sys.argv[1]))
        db.commit()
    engine.dispose()
    print("saved", flush=True)
''')


def _code(template, url):
    return (template.replace("@ROOT@", repr(str(ROOT))).replace("@TESTS@", repr(str(ROOT / "tests")))
            .replace("@URL@", repr(url)))


def _env():
    return {**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}


def _ask(p, line):
    p.stdin.write(line + "\n")
    p.stdin.flush()
    out = p.stdout.readline()
    assert out, p.stderr.read()[-3000:]
    return json.loads(out)


def test_a_save_in_one_process_is_seen_by_the_next_transaction_of_another(url):
    _save(url, {"sharing_enabled": True})
    reader = subprocess.Popen([sys.executable, "-c", _code(_READER, url)], cwd=str(ROOT), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                              env=_env())
    try:
        assert _ask(reader, "read") == {"sharing_enabled": True}
        _ask(reader, "commit")
        assert _ask(reader, "read") == {"sharing_enabled": True}     # its copy, by the stamp: same row
        saved = subprocess.run([sys.executable, "-c", _code(_WRITER, url), json.dumps({"sharing_enabled": False})],
                               cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", env=_env(),
                               timeout=120)
        assert saved.returncode == 0 and "saved" in saved.stdout, saved.stderr[-3000:]
        assert _ask(reader, "read") == {"sharing_enabled": True}, "within the transaction that read, what it read"
        _ask(reader, "commit")
        assert _ask(reader, "read") == {"sharing_enabled": False}, "the next transaction sees the save"
        reader.stdin.write("quit\n")
        reader.stdin.flush()
        reader.wait(timeout=60)
    finally:
        if reader.poll() is None:
            reader.kill()
            reader.wait(timeout=30)


# --------------------------------------------------------------------------- a read under a turn

def _statements(engine):
    seen = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _many):
        seen.append(" ".join(statement.split()))
    return seen


def _person(url):
    uid = uuid.uuid4()
    engine = create_engine(url)
    with engine.begin() as c:
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth, created_at, updated_at) VALUES (:id, :n, 'x', 'USER', "
                       "true, false, 0, true, true, now(), now())"), {"id": uid, "n": "p" + uid.hex[:8]})
    engine.dispose()
    return uid


TURNS = {
    "the owner's turn at their vaults": lambda db, uid: account_limits.take_vault_turn(db, uid),
    "the zero-knowledge turn": lambda db, uid: account_limits.take_zero_knowledge_turn(db),
    "the stored bytes' turn": lambda db, uid: account_limits.take_stored_turn(db, uid),
    "the places' turn": lambda db, uid: host_accounts.take_the_places_turn(db),
    "an account's turn at its sessions": lambda db, uid: sign_in_lockout.take_sessions_turn(db, uid),
    "an account's turn at signing in": lambda db, uid: sign_in_lockout.take_turn(db, uid),
    "the deployment's storage turn": lambda db, uid: vs.VaultService(db, PermissionService(db)).take_storage_turn(),
    "a pair's turn at their contact": lambda db, uid: contacts.take_pair_turn(db, uid, uuid.uuid4()),
    "the holds' turn, shared": lambda db, uid: legal_holds.take_turn(db, shared=True),
    "the holds' turn, alone": lambda db, uid: legal_holds.take_turn(db, shared=False),
    "the recording levels' lock": lambda db, uid: audit_privacy.lock_policies(db),
    "the compliance marker's lock, alone": lambda db, uid: compliance_marker._take_alone(db),
}


@pytest.mark.parametrize("turn", sorted(TURNS))
def test_a_read_under_a_turn_sees_a_save_committed_while_it_waited(url, turn):
    """The transaction read the settings before it asked for the turn; a save commits meanwhile; under the turn it
    reads the save, and the statement that read it came after the lock."""
    uid = _person(url)
    _save(url, {"default_vaults_per_person": 3, "deployment_storage_limit_gb": 5})
    engine = create_engine(url)
    seen = _statements(engine)
    try:
        with sessionmaker(bind=engine)() as db:
            assert account_limits.stored_settings(db)["default_vaults_per_person"] == 3
            _save(url, {"default_vaults_per_person": 7, "deployment_storage_limit_gb": 5})
            assert account_limits.stored_settings(db)["default_vaults_per_person"] == 3, "the transaction's read"
            del seen[:]
            TURNS[turn](db, uid)
            assert account_limits.stored_settings(db)["default_vaults_per_person"] == 7
            locks = [i for i, s in enumerate(seen) if "advisory_xact_lock" in s]
            reads = [i for i, s in enumerate(seen) if "FROM system_settings" in s]
            assert locks and reads and min(reads) > max(locks), seen
            db.rollback()
    finally:
        engine.dispose()


def test_the_recheck_of_an_extra_reads_the_default_as_it_is_now(url):
    uid = _person(url)
    _save(url, {"default_zero_knowledge_entitled": True})
    engine = create_engine(url)
    try:
        with sessionmaker(bind=engine)() as db:
            owner = db.get(m.User, uid)
            assert account_limits.stored_settings(db)["default_zero_knowledge_entitled"] is True
            _save(url, {"default_zero_knowledge_entitled": False})
            assert account_limits.recheck_entitled(db, owner, "zero_knowledge_entitled") is False
            db.rollback()
    finally:
        engine.dispose()


def test_the_put_settings_read_takes_the_rows_lock(url):
    _save(url, {"a": 1})
    engine = create_engine(url)
    seen = _statements(engine)
    try:
        with sessionmaker(bind=engine)() as db:
            assert store.fresh_global_settings(db, lock=True) == {"a": 1}
            assert any("FROM system_settings" in s and "FOR UPDATE" in s for s in seen), seen
            store.write(db, store.GLOBAL, {"a": 2})
            db.commit()
    finally:
        engine.dispose()
    engine = create_engine(url)
    with engine.connect() as c:
        assert c.execute(text("SELECT version FROM system_settings WHERE key = 'global'")).scalar() == 2
    engine.dispose()


def test_a_write_from_a_row_loaded_before_another_save_still_moves_the_version_on(url):
    """Session A holds the row as it loaded it (version 1); another save commits (version 2); A's write counts on
    from the database's version, not from the one it loaded: 3."""
    _save(url, {"n": 0})
    engine = create_engine(url)
    try:
        with sessionmaker(bind=engine)() as a:
            row = a.get(m.SystemSetting, store.GLOBAL)          # held, so the session keeps it as it loaded it
            assert row.version == 1
            _save(url, {"n": 1})
            store.write(a, store.GLOBAL, {"n": 2})
            a.commit()
        with engine.connect() as c:
            row = c.execute(text("SELECT value, version FROM system_settings WHERE key = 'global'")).one()
        assert (row[0], row[1]) == ({"n": 2}, 3)
    finally:
        engine.dispose()


# --------------------------------------------------------------------------- what a check under a turn uses

def _hold(url, statement, params):
    """Another transaction holding a turn: (engine, connection, transaction)."""
    engine = create_engine(url)
    conn = engine.connect()
    tx = conn.begin()
    conn.execute(text(statement), params)
    return engine, conn, tx


def _let_go(held):
    engine, conn, tx = held
    tx.rollback()
    conn.close()
    engine.dispose()


def _waiting(url) -> int:
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")).scalar()
    finally:
        engine.dispose()


def _until(done, what, timeout=60):
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "waited too long for " + what
        time.sleep(0.05)


def _while_waiting(url, held, work, then):
    """Run ``work`` in a thread of its own; once it waits for the turn ``held`` holds, run ``then``, let the turn go
    and return what ``work`` returned."""
    out = {}

    def run():
        try:
            out["answer"] = work()
        except Exception as exc:  # noqa: BLE001 -- the answer is what it raised
            out["answer"] = exc
    thread = threading.Thread(target=run)
    thread.start()
    try:
        _until(lambda: _waiting(url) >= 1, "the turn's wait")
        then()
    finally:
        _let_go(held)
        thread.join(60)
    assert not thread.is_alive()
    return out["answer"]


def test_a_vault_count_saved_while_the_create_waits_for_the_owners_turn_is_the_one_that_holds(url):
    from app.api import api_server as api
    uid = _person(url)
    engine = create_engine(url)
    with sessionmaker(bind=engine)() as db:
        db.add(m.Vault(id=uuid.uuid4(), owner_id=uid, name="First", type="standard", is_active=True,
                       size_limit=10 ** 6, total_size_bytes=0, file_count=0, team_key_version=1, dek_version=1))
        db.commit()
    _save(url, {"max_vaults_per_user": 5})
    held = _hold(url, "SELECT pg_advisory_xact_lock(:c, hashtext(:k))",
                 {"c": account_limits.VAULTS_LOCK, "k": str(uid)})

    def create():
        with sessionmaker(bind=engine)() as db:
            owner = db.get(m.User, uid)
            assert account_limits.stored_settings(db)["max_vaults_per_user"] == 5      # read before the wait
            try:
                api._create_in_turn(db, owner, 1024)["recheck"]()
                return 200
            except api.HTTPException as exc:
                return exc.status_code
            finally:
                db.rollback()
    try:
        answer = _while_waiting(url, held, create, lambda: _save(url, {"max_vaults_per_user": 1}))
        assert answer == 409, answer
    finally:
        engine.dispose()


def test_a_storage_limit_saved_while_a_finish_waits_for_the_storage_turn_is_the_one_used(url, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "max_storage_gb", 0)
    _save(url, {"deployment_storage_limit_gb": 5})
    held = _hold(url, "SELECT pg_advisory_xact_lock(:c, :k)", {"c": vs.STORAGE_TURN[0], "k": vs.STORAGE_TURN[1]})
    engine = create_engine(url)

    def finish():
        with sessionmaker(bind=engine)() as db:
            assert vs.deployment_storage_limit_bytes(db) == 5 * 1024 ** 3        # read before the wait
            try:
                return vs.VaultService(db, PermissionService(db)).take_storage_turn()
            finally:
                db.rollback()
    try:
        cap = _while_waiting(url, held, finish, lambda: _save(url, {"deployment_storage_limit_gb": 2}))
        assert cap == 2 * 1024 ** 3, cap
    finally:
        engine.dispose()


def test_the_start_adds_the_version_column_to_an_existing_table(pg):
    name = "t_" + secrets.token_hex(6)
    admin = create_engine(pg + "settingsdb", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    engine = create_engine(pg + name)
    try:
        with engine.begin() as c:     # the table as an earlier release made it
            c.execute(text("CREATE TABLE system_settings (key VARCHAR(100) PRIMARY KEY, value JSON NOT NULL, "
                           "updated_at TIMESTAMP)"))
            c.execute(text("INSERT INTO system_settings (key, value, updated_at) VALUES ('global', '{\"a\": 1}', "
                           "now())"))
        from app.api import api_server as api
        statement = next(s for s in api._run_lightweight_migrations.__code__.co_consts
                         if isinstance(s, str) and "system_settings ADD COLUMN IF NOT EXISTS version" in s)
        with engine.begin() as c:
            c.execute(text(statement))
            c.execute(text(statement))      # again: idempotent
        with sessionmaker(bind=engine)() as db:
            assert store.global_settings(db) == {"a": 1}
            store.write(db, store.GLOBAL, {"a": 2})
            db.commit()
        with engine.connect() as c:
            assert c.execute(text("SELECT version FROM system_settings")).scalar() == 1
    finally:
        engine.dispose()
