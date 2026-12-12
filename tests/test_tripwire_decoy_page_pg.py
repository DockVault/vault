"""The decoys' page and their rotation (app/core/tripwire_decoys.py) on a real PostgreSQL in a throwaway container
(docker), its tables made by create_all as an install makes them.

  * the last detection that named a decoy is found by the decoy's id in the audit row's details, as PostgreSQL reads
    the JSON column;
  * a rotation reads the epochs with their row's lock, so two rotations at once take turns and neither epoch is lost;
    two first rotations at once leave one, the other refused by the row's key;
  * a start after a rotation, with an engine of its own as a new process has, leaves the row at its epoch and writes
    nothing, and the epochs it reads are the rotation's.

tests/test_tripwire_decoy_page.py covers the rest offline.
"""
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import tripwire, tripwire_canary as C  # noqa: E402
from app.core import tripwire_decoys as D  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-decoypage-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

SECRET = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
ROW = D.DATABASE_ROW.id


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
                         "-e", "POSTGRES_DB=decoypagedb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/decoypagedb"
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


@pytest.fixture
def clean(pg_url):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        c.execute(text("DELETE FROM backup_credentials"))
        c.execute(text("DELETE FROM system_settings WHERE key = :k"), {"k": D.EPOCHS_KEY})
        c.execute(text("DELETE FROM audit_logs"))
    engine.dispose()
    D.hold({})
    yield pg_url
    D.hold({})


def _session(url, statements=None):
    engine = create_engine(url)
    if statements is not None:
        event.listen(engine, "before_cursor_execute", lambda _c, _cur, sql, *_a: statements.append(sql))
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)(), engine


def _rows(url):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return [tuple(r) for r in c.execute(text("SELECT label, secret, key_version FROM backup_credentials"))]
    finally:
        engine.dispose()


def test_the_last_detection_is_found_by_the_decoys_id_in_the_details(clean, monkeypatch):
    monkeypatch.setenv(D.ENV_NAME, "set by setup")
    db, engine = _session(clean)
    try:
        t0 = datetime(2026, 12, 1, 8, 0, 0)
        for action, decoy_id, hours in ((tripwire.RESPONSE_HIT, ROW, 0), (tripwire.DECOY_PRESENTED, ROW, 2),
                                        (tripwire.RESPONSE_HIT, "other-decoy", 5),
                                        (tripwire.EXPECTED, D.ENV_VARIABLE.id, 3)):
            db.add(m.AuditLog(id=uuid.uuid4(), action=action, status="failure", resource_type="detector",
                              resource_id="response_hit", details={"decoy_id": decoy_id},
                              timestamp=t0 + timedelta(hours=hours)))
        db.commit()
        assert D.last_hit(db, ROW) == {"at": "2026-12-01T10:00:00Z", "detector": "response_hit", "expected": False}
        assert D.last_hit(db, D.ENV_VARIABLE.id)["expected"] is True
        assert D.last_hit(db, D.STORAGE_FILE.id) is None
        page = D.listing(db, storage_root="/nonexistent-folder", secret=SECRET)
        assert [d["status"] for d in page["decoys"]] == [D.NOT_READ, D.ABSENT, D.ABSENT]
    finally:
        db.close()
        engine.dispose()


def test_two_rotations_at_once_take_turns_and_neither_epoch_is_lost(clean):
    db, engine = _session(clean)
    assert D.plant_table(db, SECRET) == D.PLANTED
    D.rotate(db, ROW, secret=SECRET, now=1000.0)                  # the row of the epochs now exists
    db.commit()
    db.close()
    engine.dispose()

    seen = []
    first, e1 = _session(clean, seen)
    second, e2 = _session(clean)
    done = {}
    try:
        D.rotate(first, ROW, secret=SECRET, now=2000.0)           # holds the lock, not committed
        assert any("FOR UPDATE" in sql and "system_settings" in sql for sql in seen)

        def other():
            done["rotated"] = D.rotate(second, ROW, secret=SECRET, now=3000.0)
            second.commit()
        waiter = threading.Thread(target=other)
        waiter.start()
        waiter.join(1.5)
        assert waiter.is_alive()                                  # waits for the first one's lock
        first.commit()
        waiter.join(10)
        assert not waiter.is_alive()
    finally:
        first.close()
        second.close()
        e1.dispose()
        e2.dispose()
    assert done["rotated"].epoch == 4 and done["rotated"].previous == 3
    assert done["rotated"].epochs[ROW] == D.Epochs(4, {1: 1000.0, 2: 2000.0, 3: 3000.0})
    assert _rows(clean) == [(D.TABLE_LABEL, C.token(ROW, 4, C.decoy_key(SECRET)), 4)]


def test_two_first_rotations_at_once_leave_one_and_refuse_the_other(clean):
    db, engine = _session(clean)
    assert D.plant_table(db, SECRET) == D.PLANTED
    db.close()
    engine.dispose()
    first, e1 = _session(clean)
    second, e2 = _session(clean)
    errors = []
    try:
        D.rotate(first, ROW, secret=SECRET, now=2000.0)

        def other():
            try:
                D.rotate(second, ROW, secret=SECRET, now=3000.0)
                second.commit()
            except IntegrityError as exc:
                errors.append(exc)
                second.rollback()
        waiter = threading.Thread(target=other)
        waiter.start()
        waiter.join(1.5)
        first.commit()
        waiter.join(10)
        assert not waiter.is_alive()
    finally:
        first.close()
        second.close()
        e1.dispose()
        e2.dispose()
    assert len(errors) == 1
    assert _rows(clean) == [(D.TABLE_LABEL, C.token(ROW, 2, C.decoy_key(SECRET)), 2)]


def test_a_start_after_a_rotation_leaves_the_row_at_its_epoch_and_writes_nothing(clean):
    db, engine = _session(clean)
    D.plant_table(db, SECRET)
    D.rotate(db, ROW, secret=SECRET)
    db.commit()
    db.close()
    engine.dispose()
    rotated = _rows(clean)
    D.hold({})

    writes = []
    db, engine = _session(clean, writes)
    try:
        loaded = D.load(db, storage_root="/nonexistent-folder", secret=SECRET)
    finally:
        db.close()
        engine.dispose()
    assert loaded.status[ROW] == D.IN_PLACE and _rows(clean) == rotated
    assert [w for w in writes if w.lstrip().split(None, 1)[0].upper() in ("INSERT", "UPDATE", "DELETE")] == []
    assert D.armed_epochs(ROW) == (2, 1)
