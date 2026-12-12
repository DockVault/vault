"""The weekly summary of the detectors (app/core/tripwire_digest.py), run by the pruner (app/core/retention.py).

Once a week the pruner counts, for each detector, its detections that went out as alerts, those marked expected and
its self-tests in the week, and its entries marked expected in force; it records the counts as an audit row and, when
the week had anything to tell, sends every active administrator the locked email "Weekly detection summary". The
detections run through the harness of test_tripwire.py (a file-backed SQLite database of the tables they write).
"""
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import audit_archive, audit_catalog, audit_privacy, audit_signal, email_actions  # noqa: E402
from app.core import retention, tripwire  # noqa: E402
from app.core import tripwire_digest as digest  # noqa: E402
from app.core import tripwire_expected as expected  # noqa: E402
from app.core.models import AuditLog, TripwireExpected, User  # noqa: E402
from app.services.audit_logger import AuditLogger  # noqa: E402
from test_tripwire import DETECTOR, EVIDENCE, _rows, db_factory, wired  # noqa: E402,F401

pytestmark = pytest.mark.unit

TESTED = DETECTOR._replace(self_test={"event": "test_detector_self_test"})
# A detector with a mode (tripwire.MODE_DETECTORS) whose rows a week may hold.
MODED = tripwire.Detector("response_hit", tripwire.RESPONSE_HIT, "Decoy value in a response",
                          "something read a decoy and printed it into a response")


def _now():
    """Just after the rows the test writes: emit stamps each with the time it ran."""
    return retention.utcnow() + timedelta(minutes=1)


@pytest.fixture
def summed(wired, monkeypatch):
    """The harness with the tested detectors registered, the email sent in place, and the modes read as observe."""
    monkeypatch.setitem(tripwire.DETECTORS, TESTED.id, TESTED)
    monkeypatch.setitem(tripwire.DETECTORS, MODED.id, MODED)
    monkeypatch.setattr(digest, "_in_background", lambda fn: fn())
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: tripwire.OBSERVE)
    return wired


def _row(db_factory, action, detector_id, when, resource_type="detector"):
    s = db_factory()
    try:
        s.add(AuditLogger(s).build_row(action=action, status="success", resource_type=resource_type,
                                       resource_id=detector_id, details={"detector": detector_id},
                                       timestamp=when))
        s.commit()
    finally:
        s.close()


def _entry(db_factory, detector_id, expires_at):
    s = db_factory()
    try:
        admin = s.query(User).filter(User.username == "admin1").one()
        s.add(TripwireExpected(detector=detector_id, match={"event": "nightly_scan"}, reason="the nightly scan",
                               created_by=admin.id, expires_at=expires_at))
        s.commit()
    finally:
        s.close()


def _pass(db_factory, now):
    return retention.Pass(db_factory, now=now, batch_rows=100)


def _digests(db_factory):
    return [r for r in _rows(db_factory, AuditLog) if r.action == digest.DIGEST_ACTION]


# --------------------------------------------------------------------------- what a week counts

def test_the_digest_counts_each_detector_in_its_week(summed):
    db = summed["db"]
    # The week's detections as the detectors send them: two alerts, one marked expected, one self-test.
    tripwire.emit(TESTED.id, tripwire.WARNING, EVIDENCE)
    tripwire.emit(TESTED.id, tripwire.WARNING, EVIDENCE)
    entry = _entry_marked(db, TESTED.id)
    scan = {"event": "nightly_scan", "decoy_id": "scan-decoy"}
    assert tripwire.emit(TESTED.id, tripwire.WARNING, scan).expected == entry
    tripwire.self_test(TESTED.id)
    tripwire.emit(MODED.id, tripwire.CRITICAL, {"event": "response.body"})
    now = _now()
    since = now - timedelta(days=digest.PERIOD_DAYS)
    # Rows outside the week, of another kind of resource, or of another action, count for nothing.
    _row(db, tripwire.RESPONSE_HIT, TESTED.id, since - timedelta(seconds=1))
    _row(db, tripwire.RESPONSE_HIT, TESTED.id, now)
    _row(db, tripwire.RESPONSE_HIT, TESTED.id, now - timedelta(hours=1), resource_type="setting")
    _row(db, expected.ADDED, TESTED.id, now - timedelta(hours=1))
    # One more entry in force for the other detector, and one expired.
    _entry(db, MODED.id, now + timedelta(days=3))
    _entry(db, MODED.id, now - timedelta(seconds=1))

    s = db()
    try:
        counts = digest.count(s, since, now)
    finally:
        s.close()

    ids = sorted({"decoy_presented", "heartbeat", TESTED.id, MODED.id})
    assert counts == {
        digest.DETECTIONS: dict(zip(ids, (0, 0, 1, 2))),
        digest.EXPECTED: dict(zip(ids, (0, 0, 0, 1))),
        digest.SELF_TESTS: dict(zip(ids, (0, 0, 0, 1))),
        digest.ENTRIES: dict(zip(ids, (0, 0, 1, 1))),
    }, counts
    assert ids == ["decoy_presented", "heartbeat", "response_hit", "test_detector"]


def _entry_marked(db_factory, detector_id):
    s = db_factory()
    try:
        admin = s.query(User).filter(User.username == "admin1").one()
        entry = expected.add(s, detector_id=detector_id, match={"event": "nightly_scan", "decoy_id": "scan-decoy"},
                             reason="the nightly scan", actor=admin)
        s.commit()
        return str(entry.id)
    finally:
        s.close()


def test_a_detector_this_release_does_not_have_is_counted_under_its_id(summed):
    now = _now()
    _row(summed["db"], tripwire.DECOY_PRESENTED, "retired_detector", now - timedelta(days=1))
    _row(summed["db"], tripwire.DECOY_PRESENTED, "Not An Id", now - timedelta(days=1))
    s = summed["db"]()
    try:
        counts = digest.count(s, now - timedelta(days=7), now)
    finally:
        s.close()
    assert counts[digest.DETECTIONS]["retired_detector"] == 1
    assert "Not An Id" not in counts[digest.DETECTIONS]
    assert "A detector this release does not have (retired_detector, always on): 1 alert" in (
        digest.summary_text(counts))


def test_the_week_counts_only_rows_the_audit_table_still_holds_as_rows():
    assert digest.MAX_DAYS == audit_archive.HOT_DAYS_LEAST
    assert digest.PERIOD_DAYS == 7


# --------------------------------------------------------------------------- once a week

def test_a_summary_is_due_once_a_week(db_factory):
    now = datetime(2026, 12, 9, 12, 0, 0)
    s = db_factory()
    try:
        assert digest.due(s, now) == now - timedelta(days=7)
        s.add(AuditLogger(s).build_row(action=digest.DIGEST_ACTION, status="success", resource_type="detectors",
                                       details={"since": "2026-12-02T12:00:00Z", "until": "2026-12-09T12:00:00Z"},
                                       timestamp=now))
        s.commit()
        assert digest.due(s, now) is None
        assert digest.due(s, now + timedelta(days=7) - timedelta(seconds=1)) is None
        # The next week starts where the last ended, whenever the pass that records it runs ...
        assert digest.due(s, now + timedelta(days=7)) == now
        assert digest.due(s, now + timedelta(days=9)) == now
        # ... and never counts further back than the audit table holds rows.
        assert digest.due(s, now + timedelta(days=60)) == now + timedelta(days=60 - digest.MAX_DAYS)
    finally:
        s.close()


def test_the_pruner_records_the_summary_and_emails_every_active_administrator(summed):
    db = summed["db"]
    tripwire.emit(TESTED.id, tripwire.WARNING, EVIDENCE)
    tripwire.self_test(TESTED.id)
    summed["sent"]["emails"].clear()
    now = _now()

    done = digest.run(_pass(db, now))

    assert done is not None and done.emailed is True
    (row,) = _digests(db)
    assert (str(row.id), row.status, row.resource_type, row.resource_id, row.user_id, row.ip_address) == (
        done.row_id, "success", "detectors", None, None, None)
    week = {"since": (now - timedelta(days=7)).isoformat() + "Z", "until": now.isoformat() + "Z"}
    assert row.details == {**week,
                           "detections": {"decoy_presented": 0, "heartbeat": 0, "response_hit": 0,
                                          "test_detector": 1},
                           "expected_detections": {"decoy_presented": 0, "heartbeat": 0, "response_hit": 0,
                                                   "test_detector": 0},
                           "self_tests": {"decoy_presented": 0, "heartbeat": 0, "response_hit": 0,
                                          "test_detector": 1},
                           "expected_entries": {"decoy_presented": 0, "heartbeat": 0, "response_hit": 0,
                                                "test_detector": 0}}
    # Every active administrator with an address, and nobody else.
    assert [(key, r["email"], r["username"]) for key, r, _ in summed["sent"]["emails"]] == [
        (digest.EMAIL_ACTION, "admin1@example.com", "admin1")]
    (_, _, context), = summed["sent"]["emails"]
    assert context["when"] == digest.week_text(now - timedelta(days=7), now)
    assert context["change"] == (
        "Decoy value in a request (decoy_presented, observe): 0 alerts, 0 marked expected, 0 self-tests. "
        "A server process stopped beating (heartbeat, always on): 0 alerts, 0 marked expected, 0 self-tests. "
        "Decoy value in a response (response_hit, observe): 0 alerts, 0 marked expected, 0 self-tests. "
        f"{TESTED.label} (test_detector, always on): 1 alert, 0 marked expected, 1 self-test.")

    # Recorded once for the week: the next pass finds it done.
    assert digest.run(_pass(db, now + timedelta(hours=6))) is None
    assert len(_digests(db)) == 1 and len(summed["sent"]["emails"]) == 1


def test_a_week_with_nothing_counted_is_recorded_and_not_emailed(summed):
    db = summed["db"]
    _entry(db, TESTED.id, _now() + timedelta(days=30))       # an entry in force alone is no news
    done = digest.run(_pass(db, _now()))
    assert done is not None and done.emailed is False
    (row,) = _digests(db)
    assert row.details["expected_entries"][TESTED.id] == 1
    assert summed["sent"]["emails"] == []


def test_an_email_that_fails_leaves_the_summary_recorded_and_is_noted(summed, monkeypatch):
    def down(*args, **kwargs):
        raise RuntimeError("the mail server is down")
    monkeypatch.setattr(email_actions, "send_action_email", down)
    tripwire.emit(TESTED.id, tripwire.WARNING, EVIDENCE)
    before = tripwire.FAILURES["email"]

    done = digest.run(_pass(summed["db"], _now()))

    assert done is not None and done.emailed is True
    assert len(_digests(summed["db"])) == 1
    assert tripwire.FAILURES["email"] == before + 1


def test_the_summary_text_says_what_each_detector_does_and_counts(summed, monkeypatch):
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: tripwire.OFF)
    counts = {digest.DETECTIONS: {"response_hit": 1, "test_detector": 3},
              digest.EXPECTED: {"response_hit": 2, "test_detector": 0},
              digest.SELF_TESTS: {"response_hit": 0, "test_detector": 2},
              digest.ENTRIES: {"response_hit": 1, "test_detector": 4}}
    assert digest.summary_text(counts) == (
        "Decoy value in a response (response_hit, off): 1 alert, 2 marked expected, 0 self-tests; 1 entry marked "
        f"expected in force. {TESTED.label} (test_detector, always on): 3 alerts, 0 marked expected, 2 self-tests; "
        "4 entries marked expected in force.")
    assert digest.anything(counts) is True
    assert digest.anything({digest.DETECTIONS: {"x": 0}, digest.ENTRIES: {"x": 9}}) is False


# --------------------------------------------------------------------------- catalogued, locked, classified

def test_the_summary_is_a_catalogued_row_a_locked_email_and_a_job_of_the_pruner():
    entry = audit_catalog.lookup(digest.DIGEST_ACTION)
    assert entry is not None and entry.category == "security" and entry.automatic is True
    assert audit_signal.category_of(digest.DIGEST_ACTION) == "security"
    assert email_actions.SPEC_BY_KEY[digest.EMAIL_ACTION]["category"] == email_actions.LOCKED
    body = email_actions.DEFAULT_TEMPLATES[digest.EMAIL_ACTION]["body_html"]
    assert "{{action.change}}" in body and "{{action.when}}" in body
    for key in ("since", "until"):
        assert audit_privacy.kind_of(key) == audit_privacy.IDENTIFIER, key
    for kind in digest.KINDS:
        assert audit_privacy.kind_of(kind) == audit_privacy.NESTED, kind
        assert audit_privacy.kind_of(kind + ".heartbeat") == audit_privacy.COUNT, kind
    (job,) = [j for j in retention.JOBS if j.name == "tripwire_digest"]
    assert job.run is retention.send_tripwire_digest and job.held is False
