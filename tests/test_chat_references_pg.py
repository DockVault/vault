"""The start's statements for references to files in chats, on a real PostgreSQL in a throwaway container (docker):
an install made before them widens its attachments' states, adds the column and its indexes, and the kept tables'
check still passes; running them again changes nothing; a fresh database has all of it from the model.

tests/test_chat_references.py holds the rest offline. Run: `pytest tests/test_chat_references_pg.py`.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_host_accounts import PEPPER  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import kept_chats as kc  # noqa: E402
from app.core import kept_tables as kt  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


_PG_NAME = "dvhx-pg-chatrefs-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "refs_template"


@pytest.fixture(scope="module")
def server():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=refs", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("refs"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001 -- not up yet
                last = exc
                if admin is not None:
                    admin.dispose()
                admin = None
                time.sleep(1)
        if admin is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        # Every model table, the kept tables and their triggers, made once; each test's database is a copy.
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
            with made.begin() as c:
                kt.install(c)
                kc.install(c)
            one_at_a_time.mark_ready(data_requirements.running_version(), engine=made)
        finally:
            made.dispose()
        yield SimpleNamespace(admin=admin, url=url)
    finally:
        if admin is not None:
            admin.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def world(server, tmp_path, monkeypatch):
    """tests/test_host_accounts.py's world, on a database of its own copied from the template."""
    name = "refs_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=5, max_overflow=5)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    @contextlib.contextmanager
    def context():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_required", audit_privacy._required)
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)
    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setattr(settings, "file_storage_path", str(storage))
    monkeypatch.setattr(settings, "plan_max_users", -1)
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    told, closed = [], []
    monkeypatch.setattr(api, "_notify_account_change", lambda db, user, **kw: told.append(user.username))
    monkeypatch.setattr(api, "_guarded_publish_force", lambda name, message: closed.append(message) or True)
    w = SimpleNamespace(engine=engine, factory=factory, md=m.Base.metadata, storage=storage, told=told, closed=closed)
    try:
        yield w
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


def _one(w, sql, **params):
    with w.engine.connect() as c:
        return c.execute(text(sql), params).scalar()


def _state_check(w):
    return _one(w, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'")


def _columns(w, table):
    with w.engine.connect() as c:
        return {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = :t"), {"t": table})}


def _indexes(w):
    with w.engine.connect() as c:
        return {r[0] for r in c.execute(text("SELECT indexname FROM pg_indexes WHERE tablename IN "
                                             "('chat_attachments', 'held_chat_attachments')"))}


# --------------------------------------------------------------------------- the start
def test_the_start_widens_an_older_installs_attachments_once_and_the_kept_tables_still_check(world):
    w = world
    ours = {"idx_chat_attachment_sent_file", "idx_held_chat_attachments_sent_file_id"}
    # A fresh database: what the model makes, with the kept tables' install.
    assert "'ref'" in _state_check(w) and ours <= _indexes(w)
    assert "sent_file_id" in _columns(w, "chat_attachments") & _columns(w, "held_chat_attachments")
    # An install made before references: four states, no column, no index.
    with w.engine.begin() as c:
        for statement in (
                "ALTER TABLE chat_attachments DROP CONSTRAINT ck_chat_attachment_state",
                "ALTER TABLE chat_attachments ADD CONSTRAINT ck_chat_attachment_state "
                "CHECK (state IN ('source', 'pending', 'delivered', 'failed'))",
                "DROP INDEX idx_chat_attachment_sent_file", "DROP INDEX idx_held_chat_attachments_sent_file_id",
                "ALTER TABLE held_chat_attachments DROP COLUMN sent_file_id",
                "ALTER TABLE chat_attachments DROP COLUMN sent_file_id"):
            c.execute(text(statement))
        kt.install(c)
        kc.install(c)
    assert "'ref'" not in _state_check(w) and not ours & _indexes(w)
    with Session(bind=w.engine) as db:
        kc.verify(db)

    def start():
        with Session(bind=w.engine) as db:
            for statement in api.CHAT_ATTACHMENT_REFERENCES_DDL:
                db.execute(text(statement))
            kt.install(db)
            kc.install(db)
            db.commit()
    start()
    assert "'ref'" in _state_check(w) and ours <= _indexes(w)
    assert "sent_file_id" in _columns(w, "chat_attachments") & _columns(w, "held_chat_attachments")
    oid = _one(w, "SELECT oid FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'")
    start()                                                         # every start runs them again: nothing changes
    assert _one(w, "SELECT oid FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'") == oid
    with Session(bind=w.engine) as db:
        assert kc.problems(db) == []
        kc.verify(db)
