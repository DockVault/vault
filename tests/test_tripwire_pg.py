"""Detections marked expected and the weekly summary of the detectors on a real PostgreSQL in a throwaway container
(docker; app/core/tripwire_expected.py, app/core/tripwire_digest.py), its tables made by create_all as an install
makes them.

  * a detection that matches an entry marked expected is recorded as expected and raises no alert, with the entry's
    match read back from the database's JSON column; a detection that differs in one field still alerts;
  * an entry goes with the account of the administrator who made it: the database's own cascade;
  * the summary counts each detector's rows of the week as PostgreSQL stores them (each row's time written with its
    time zone into a column without one, the week's bounds without a time zone), and its entries in force; a second
    pass in the same week records nothing more and sends nothing.

tests/test_tripwire_expected.py and tests/test_tripwire_digest.py cover the rest offline.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import audit_signal, email_actions, retention, tripwire  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import tripwire_digest as digest  # noqa: E402
from app.core import tripwire_expected as expected  # noqa: E402
from app.services.security_monitor import SecurityMonitor  # noqa: E402

pytestmark = pytest.mark.unit

_PG_NAME = "dvhx-pg-tripwire-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

DETECTOR = tripwire.Detector("pg_test_detector", tripwire.RESPONSE_HIT, "Decoy value found in a response",
                             "something read a decoy and printed it into a response",
                             self_test={"event": "pg_test_detector_self_test"})
EVIDENCE = {"decoy_id": "env-decoy", "route": "/api/vaults/{vault_id}/files", "method": "GET", "status": 200,
            "client_ip": "203.0.113.7", "event": "response.body"}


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
                         "-e", "POSTGRES_DB=tripwiredb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/tripwiredb"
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
def pg(pg_url, monkeypatch):
    """A session factory of the throwaway database, emptied first, with one active administrator, the outputs wired
    to it, and the email and the alert's broadcast recorded where they leave the vault."""
    engine = create_engine(pg_url)
    with engine.begin() as c:
        c.execute(text("DELETE FROM tripwire_expected"))
        c.execute(text("DELETE FROM security_alerts"))
        c.execute(text("DELETE FROM audit_logs"))
        c.execute(text("DELETE FROM users"))
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    emails = []

    def accepted(db, key, *, recipient, action_context=None, **kw):
        emails.append((key, recipient["email"], action_context))
        return True
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    monkeypatch.setattr(tripwire, "_session", factory)
    monkeypatch.setattr(tripwire, "_in_background", lambda fn: fn())
    monkeypatch.setattr(tripwire, "_last_email", {})
    monkeypatch.setattr(digest, "_in_background", lambda fn: fn())
    monkeypatch.setattr(audit_signal, "enqueue", lambda row_id, category: None)
    monkeypatch.setattr(email_actions, "send_action_email", accepted)
    monkeypatch.setattr(SecurityMonitor, "_broadcast_alert", lambda self, alert: None)
    admin_id = uuid.uuid4()
    s = factory()
    s.add(m.User(id=admin_id, username="admin1", password_hash="x", role=m.RoleEnum.ADMIN, is_active=True,
                 email="admin1@example.com"))
    s.commit()
    s.close()
    yield {"factory": factory, "emails": emails, "admin_id": admin_id}
    engine.dispose()


def _rows(factory, model):
    s = factory()
    try:
        return s.query(model).all()
    finally:
        s.close()


@pytest.mark.docker
def test_an_entry_read_back_from_postgres_suppresses_only_the_detection_it_matches(pg):
    s = pg["factory"]()
    admin = s.get(m.User, pg["admin_id"])
    entry = expected.add(s, detector_id=DETECTOR.id, match={"route": EVIDENCE["route"], "status": 200,
                                                            "client_ip": EVIDENCE["client_ip"]},
                         reason="the nightly scan", actor=admin)
    s.commit()
    entry_id = str(entry.id)
    s.close()

    matched = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    other = tripwire.emit(DETECTOR.id, tripwire.WARNING, dict(EVIDENCE, status=500))

    assert matched.expected == entry_id and matched.outputs["alert"] == tripwire.SKIPPED
    assert other.expected is None and other.outputs["alert"] == tripwire.DONE
    (alert,) = _rows(pg["factory"], m.SecurityAlert)
    assert alert.details["status"] == 500
    actions = sorted(r.action for r in _rows(pg["factory"], m.AuditLog))
    assert actions == sorted([expected.ADDED, tripwire.EXPECTED, tripwire.RESPONSE_HIT])


@pytest.mark.docker
def test_an_entry_goes_with_the_account_of_the_administrator_who_made_it(pg):
    s = pg["factory"]()
    other = m.User(id=uuid.uuid4(), username="admin2", password_hash="x", role=m.RoleEnum.ADMIN, is_active=True)
    s.add(other)
    s.commit()
    for maker in (pg["admin_id"], other.id):
        s.add(m.TripwireExpected(detector=DETECTOR.id, match={"event": "x"}, reason="r", created_by=maker,
                                 expires_at=expected.utcnow() + timedelta(days=1)))
    s.commit()
    s.execute(text("DELETE FROM users WHERE id = :id"), {"id": other.id})
    s.commit()
    assert [e.created_by for e in s.query(m.TripwireExpected).all()] == [pg["admin_id"]]
    s.close()


@pytest.mark.docker
def test_the_summary_counts_the_week_as_postgres_stores_it(pg):
    factory = pg["factory"]
    tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    tripwire.emit(DETECTOR.id, tripwire.CRITICAL, EVIDENCE)
    tripwire.self_test(DETECTOR.id)
    s = factory()
    s.add(m.TripwireExpected(detector=DETECTOR.id, match={"event": "x"}, reason="r", created_by=pg["admin_id"],
                             expires_at=expected.utcnow() + timedelta(days=1)))
    s.add(m.TripwireExpected(detector=DETECTOR.id, match={"event": "y"}, reason="r", created_by=pg["admin_id"],
                             expires_at=expected.utcnow() - timedelta(days=1)))
    s.commit()
    s.close()
    pg["emails"].clear()
    now = retention.utcnow() + timedelta(minutes=1)

    done = digest.run(retention.Pass(factory, now=now, batch_rows=100))

    assert done is not None and done.emailed is True
    (row,) = [r for r in _rows(factory, m.AuditLog) if r.action == digest.DIGEST_ACTION]
    assert row.details["until"] == now.isoformat() + "Z"
    assert {kind: row.details[kind][DETECTOR.id] for kind in digest.KINDS} == {
        digest.DETECTIONS: 2, digest.EXPECTED: 0, digest.SELF_TESTS: 1, digest.ENTRIES: 1}
    assert [(key, to) for key, to, _ in pg["emails"]] == [(digest.EMAIL_ACTION, "admin1@example.com")]
    # The week ends where the pass stood: rows of a week that begins after it are not counted in it.
    s = factory()
    try:
        assert digest.count(s, now, now + timedelta(days=7))[digest.DETECTIONS][DETECTOR.id] == 0
        assert digest.due(s, now + timedelta(hours=6)) is None
    finally:
        s.close()
    assert digest.run(retention.Pass(factory, now=now + timedelta(hours=6), batch_rows=100)) is None
    assert len(pg["emails"]) == 1
