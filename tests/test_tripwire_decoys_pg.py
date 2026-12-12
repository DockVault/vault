"""The decoy row (app/core/tripwire_decoys.py, plant_table) on a real PostgreSQL in a throwaway container (docker), its
tables made by create_all as an install makes them.

  * the row is written by the first start and left alone by every start after it, each with an engine of its own as
    a new process has; no data requirement is recorded;
  * a table that is missing (dropped) leaves the decoy not in place without a failure, and the session usable; the
    next create_all makes the table again and the next start puts the row back;
  * the tables an earlier release makes (create_all without this table) leave the table and its row as they were.

tests/test_tripwire_decoys.py covers the rest offline.
"""
import secrets
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager

import pytest
from sqlalchemy import MetaData, create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import tripwire_decoys as D  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-decoys-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
ROW_VALUE = "51bc16ef8c5a04daa386147996a3b25b"          # the row's secret under SECRET (tests/test_tripwire_decoys.py)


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
                         "-e", "POSTGRES_DB=decoysdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/decoysdb"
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
        m.Base.metadata.create_all(engine)
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@contextmanager
def _start(url):
    """One start: a new engine and a session of its own, as a new process has. Yields (session, writes)."""
    engine = create_engine(url)
    writes = []

    def record(_conn, _cursor, statement, *_a):
        if statement.lstrip().split(None, 1)[0].upper() in ("INSERT", "UPDATE", "DELETE", "CREATE", "DROP"):
            writes.append(statement)
    event.listen(engine, "before_cursor_execute", record)
    db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        yield db, writes
    finally:
        db.close()
        engine.dispose()


@pytest.fixture
def clean(pg_url):
    engine = create_engine(pg_url)
    m.Base.metadata.create_all(engine, tables=[m.BackupCredentialDecoy.__table__])
    with engine.begin() as c:
        c.execute(text("DELETE FROM backup_credentials"))
        c.execute(text("DELETE FROM data_requirements"))
    engine.dispose()
    return pg_url


def _rows(url):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return [tuple(r) for r in c.execute(text("SELECT label, secret, key_version FROM backup_credentials"))]
    finally:
        engine.dispose()


def test_the_row_is_written_by_the_first_start_and_left_alone_by_the_next(clean):
    with _start(clean) as (db, writes):
        assert D.plant_table(db, SECRET) == D.PLANTED
    assert len(writes) == 1 and writes[0].lstrip().upper().startswith("INSERT"), writes
    for _restart in range(3):
        with _start(clean) as (db, writes):
            assert D.plant_table(db, SECRET) == D.IN_PLACE
            assert db.execute(text("SELECT 1")).scalar() == 1
        assert writes == []
    assert _rows(clean) == [(D.TABLE_LABEL, ROW_VALUE, 1)]
    with _start(clean) as (db, _writes):
        assert db.execute(text("SELECT count(*) FROM data_requirements")).scalar() == 0
        db.execute(text("UPDATE backup_credentials SET secret = 'changed', key_version = 9"))
        db.commit()
        assert D.plant_table(db, SECRET) == D.REPLACED
    assert _rows(clean) == [(D.TABLE_LABEL, ROW_VALUE, 1)]


def test_a_missing_table_is_safe_and_the_next_start_puts_it_back(clean):
    engine = create_engine(clean)
    with engine.begin() as c:
        c.execute(text("DROP TABLE backup_credentials"))
    with _start(clean) as (db, writes):
        loaded = D.load(db, storage_root="/nonexistent-folder", secret=SECRET)
        assert loaded.status["database-row"] == D.NO_TABLE and loaded.armed == D.armed()
        assert db.execute(text("SELECT count(*) FROM users")).scalar() >= 0       # the session is usable
    assert writes == []
    m.Base.metadata.create_all(engine)                    # the next start's create_all
    engine.dispose()
    with _start(clean) as (db, _writes):
        assert D.plant_table(db, SECRET) == D.PLANTED
    assert _rows(clean) == [(D.TABLE_LABEL, ROW_VALUE, 1)]


def test_an_earlier_releases_tables_leave_the_table_and_its_row_alone(clean):
    with _start(clean) as (db, _writes):
        assert D.plant_table(db, SECRET) == D.PLANTED
    older = MetaData()
    for table in m.Base.metadata.sorted_tables:
        if table.name != m.BackupCredentialDecoy.__tablename__:
            table.to_metadata(older)
    engine = create_engine(clean)
    older.create_all(engine)
    engine.dispose()
    assert _rows(clean) == [(D.TABLE_LABEL, ROW_VALUE, 1)]
