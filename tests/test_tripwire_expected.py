"""Detections marked expected (app/core/tripwire_expected.py, app/api/tripwire_router.py).

An entry suppresses the alert and the email of a detection of its detector whose evidence holds every field of its
match, and only while it lasts; every other detection goes out as before. Adding and removing one asks the detection
step-up and writes an audit row; an administrator or a live auditor can list them; an entry goes with the account of
the administrator who made it; the pruner deletes it 30 days after it expired.

The detections run through the harness of test_tripwire.py (a file-backed SQLite database of the tables the outputs
write and read); the routes run against a SQLite copy of the tables they touch.
"""
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import activity_viewer  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.api import tripwire_router as routes  # noqa: E402
from app.core import audit_catalog, audit_privacy, audit_signal, fixed_step_up, otp_service  # noqa: E402
from app.core import retention, surfaces, tripwire  # noqa: E402
from app.core import second_factor as sf  # noqa: E402
from app.core import tripwire_expected as expected  # noqa: E402
from app.core.models import (AuditLog, ChatGroupCall, ChatGroupCallParticipant, ChatGroupInvite,  # noqa: E402
                             ContactRequest, OtpCode, RoleEnum,
                             SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode, SecurityAlert,
                             TemporaryCredential, TripwireExpected, User)
from test_tripwire import ADDRESS, DETECTOR, EVIDENCE, USER_ID, _rows, db_factory, wired  # noqa: E402,F401
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

DETECTION = "admin.detection.write"
OTHER = tripwire.Detector("other_detector", tripwire.DECOY_PRESENTED, "Decoy value sent in a request",
                          "someone sent a decoy's value back")
NOW = datetime(2026, 12, 9, 12, 0, 0)


def _entry(db_factory, match, *, detector=DETECTOR.id, expires_at=None, created_by=None):
    s = db_factory()
    try:
        admin = s.query(User).filter(User.username == "admin1").one()
        entry = TripwireExpected(id=uuid.uuid4(), detector=detector, match=expected.normalize_match(match),
                                 reason="the nightly scan", created_by=created_by or admin.id,
                                 created_at=datetime.utcnow(),
                                 expires_at=expires_at or datetime.utcnow() + timedelta(days=90))
        s.add(entry)
        s.commit()
        return str(entry.id)
    finally:
        s.close()


# --------------------------------------------------------------------------- what an entry suppresses

def test_a_matching_detection_is_recorded_as_expected_and_raises_no_alert_and_no_email(wired):
    entry = _entry(wired["db"], {"decoy_id": "env-decoy", "route": EVIDENCE["route"], "client_ip": ADDRESS})

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.expected == entry and out.alert_id is None
    assert out.outputs == {"stderr": tripwire.DONE, "audit_row": tripwire.DONE, "alert": tripwire.SKIPPED,
                           "signal": tripwire.DONE, "email": tripwire.SKIPPED}
    assert wired["calls"] == ["stderr", "audit_row", "signal"]
    (row,) = _rows(wired["db"], AuditLog)
    kept = {k: v for k, v in EVIDENCE.items() if k != "client_ip"}
    assert (str(row.id), row.action, row.status, row.resource_type, row.resource_id, row.ip_address) == (
        out.row_id, tripwire.EXPECTED, "success", "detector", DETECTOR.id, ADDRESS)
    assert row.details == {"detector": DETECTOR.id, "severity": "warning", **kept, "expected_entry": entry}
    assert _rows(wired["db"], SecurityAlert) == []
    assert wired["sent"]["emails"] == [] and wired["sent"]["broadcasts"] == []
    assert wired["sent"]["signals"] == [(out.row_id, "security")]


def test_an_expired_entry_no_longer_suppresses(wired):
    _entry(wired["db"], {"decoy_id": "env-decoy"}, expires_at=datetime.utcnow() - timedelta(seconds=1))

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.expected is None and out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert [row.action for row in _rows(wired["db"], AuditLog)] == [tripwire.RESPONSE_HIT]
    assert len(_rows(wired["db"], SecurityAlert)) == 1 and len(wired["sent"]["emails"]) == 1


@pytest.mark.parametrize("match", [
    {"decoy_id": "another-decoy"},                                   # one field differs
    {"decoy_id": "env-decoy", "status": 404},                        # one of two differs
    {"decoy_id": "env-decoy", "vault_id": USER_ID},                  # the detection has no such field
    {"client_ip": "198.51.100.1"},                                   # another address
    {"decoy_id": "env-decoy", "process_args": ["/bin/sh"]},          # a field the detection does not hold
])
def test_a_detection_that_differs_in_any_field_still_alerts(wired, match):
    _entry(wired["db"], match)

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.expected is None and out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert len(_rows(wired["db"], SecurityAlert)) == 1 and len(wired["sent"]["emails"]) == 1


def test_an_entry_of_another_detector_suppresses_nothing_here(wired, monkeypatch):
    monkeypatch.setitem(tripwire.DETECTORS, OTHER.id, OTHER)
    _entry(wired["db"], {"decoy_id": "env-decoy"}, detector=OTHER.id)

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.expected is None and out.outputs["alert"] == tripwire.DONE
    assert len(_rows(wired["db"], SecurityAlert)) == 1


def test_a_lookup_that_fails_lets_the_detection_go_out(wired, monkeypatch):
    _entry(wired["db"], {"decoy_id": "env-decoy"})

    def broken(*args, **kwargs):
        raise RuntimeError("the table is gone")
    monkeypatch.setattr(expected, "find", broken)

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.expected is None and out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert {"detector": DETECTOR.id, "output": "expected", "failed": "RuntimeError"} in wired["stderr"].records()


def test_the_matching_itself():
    kept = {"decoy_id": "d", "route": "/r", "status": 200, "process_args": ["/bin/sh", "-c"]}
    assert expected.matches({"decoy_id": "d"}, kept, None)
    assert expected.matches({"decoy_id": "d", "status": 200, "process_args": ["/bin/sh", "-c"]}, kept, None)
    assert expected.matches({"client_ip": "10.0.0.1"}, kept, "10.0.0.1")
    assert not expected.matches({"client_ip": "10.0.0.1"}, kept, None)
    assert not expected.matches({"decoy_id": "e"}, kept, None)
    assert not expected.matches({"status": 404}, kept, None)
    assert not expected.matches({}, kept, None)
    assert not expected.matches(None, kept, None)
    assert not expected.matches({"request_id": "x"}, {"request_id": "x"}, None)


# --------------------------------------------------------------------------- what an entry may hold

def test_an_entry_lasts_90_days_unless_fewer_are_given():
    assert expected.DEFAULT_DAYS == 90 and expected.days_or_default(None) == 90
    assert expected.days_or_default(1) == 1 and expected.days_or_default(90) == 90
    for bad in (0, -1, 91, 365, True, "30", 1.5):
        with pytest.raises(expected.Refused):
            expected.days_or_default(bad)


@pytest.mark.parametrize("match", [
    None, {}, [("decoy_id", "d")],
    {"request_id": "3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f"},          # each detection has its own
    {"count": 1}, {"counts": {"a": 1}},
    {"body": "x"}, {"route": "/api/links/0123456789abcdef0123456789abcdef"},
    {"client_ip": "not an address"}, {"user_id": "someone"}, {"status": 99},
])
def test_a_match_holds_only_what_a_detection_keeps_in_its_form(match):
    with pytest.raises(expected.Refused):
        expected.normalize_match(match)


def test_a_match_is_stored_in_the_form_a_detection_keeps():
    assert expected.normalize_match({"user_id": USER_ID.upper(), "client_ip": " 203.0.113.7 ", "method": "GET"}) == {
        "user_id": USER_ID, "client_ip": "203.0.113.7", "method": "GET"}


# A valid value of each field a match may name.
FIELD_VALUES = {"decoy_id": "env-decoy", "user_id": USER_ID, "vault_id": "6a4f1a3c-1d2e-4c5b-9a8f-0b1c2d3e4f50",
                "client_ip": ADDRESS, "route": "/api/vaults/{vault_id}/files", "method": "GET", "status": 404,
                "ip_via": "direct", "event": "response.body", "process_args": ["/bin/sh"],
                "deny_list_path": "/etc/shadow"}
OTHER_FIELDS = tuple(f for f in expected.MATCH_FIELDS if f not in expected.IDENTIFYING_FIELDS)


def test_the_identifying_fields_are_those_that_say_who_or_what_and_every_field_has_a_value_here():
    assert expected.IDENTIFYING_FIELDS == ("decoy_id", "user_id", "vault_id", "client_ip")
    assert set(FIELD_VALUES) == set(expected.MATCH_FIELDS)
    assert set(OTHER_FIELDS) == {"route", "method", "status", "ip_via", "event", "process_args", "deny_list_path"}


@pytest.mark.parametrize("field", ["decoy_id", "user_id", "vault_id", "client_ip"])
def test_a_match_of_one_identifying_field_alone_or_beside_a_route_is_taken(field):
    assert set(expected.normalize_match({field: FIELD_VALUES[field]})) == {field}
    both = expected.normalize_match({field: FIELD_VALUES[field], "route": FIELD_VALUES["route"], "method": "GET"})
    assert set(both) == {field, "route", "method"}


@pytest.mark.parametrize("fields", [(f,) for f in sorted(set(FIELD_VALUES) - {"decoy_id", "user_id", "vault_id",
                                                                             "client_ip"})]
                         + [("route", "method"), ("route", "method", "status", "ip_via"),
                            ("route", "method", "status", "ip_via", "event", "process_args", "deny_list_path")],
                         ids=lambda fields: "+".join(fields))
def test_a_match_of_no_identifying_field_is_refused_saying_which_fields_qualify(fields):
    """A route alone, a method, a status or how an address was learned (or all of them together) would silence a
    detector for a kind of traffic: refused, naming the fields that qualify."""
    with pytest.raises(expected.Refused) as refused:
        expected.normalize_match({f: FIELD_VALUES[f] for f in fields})
    assert str(refused.value) == expected.NOT_IDENTIFYING
    assert all(f in str(refused.value) for f in expected.IDENTIFYING_FIELDS)


def test_an_entry_of_no_identifying_field_written_some_other_way_matches_nothing(wired):
    """A row that reached the table without the check (written by hand, or by an earlier build) silences nothing."""
    s = wired["db"]()
    try:
        admin = s.query(User).filter(User.username == "admin1").one()
        s.add(TripwireExpected(id=uuid.uuid4(), detector=DETECTOR.id, match={"route": EVIDENCE["route"]},
                               reason="r", created_by=admin.id, created_at=datetime.utcnow(),
                               expires_at=datetime.utcnow() + timedelta(days=1)))
        s.commit()
    finally:
        s.close()
    assert expected.matches({"route": EVIDENCE["route"]}, EVIDENCE, ADDRESS) is False
    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    assert out.expected is None and out.outputs["alert"] == tripwire.DONE


@pytest.mark.parametrize("reason", [None, "", "   ", "x" * 301, "two\nlines", 5])
def test_a_reason_is_one_line_given(reason):
    with pytest.raises(expected.Refused):
        expected.check_reason(reason)


def test_add_refuses_a_detector_that_is_not_registered_and_too_many_entries(db_factory, monkeypatch):
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    s = db_factory()
    admin = User(id=uuid.uuid4(), username="ada", password_hash="x", role=RoleEnum.ADMIN, is_active=True)
    s.add(admin)
    s.commit()
    with pytest.raises(expected.Refused):
        expected.add(s, detector_id="no_such_detector", match={"decoy_id": "d"}, reason="r", actor=admin)
    monkeypatch.setattr(expected, "MAX_LIVE_PER_DETECTOR", 2)
    for n in range(2):
        expected.add(s, detector_id=DETECTOR.id, match={"decoy_id": f"d{n}"}, reason="r", actor=admin)
    s.commit()
    with pytest.raises(expected.Refused):
        expected.add(s, detector_id=DETECTOR.id, match={"decoy_id": "d9"}, reason="r", actor=admin)
    s.close()


# --------------------------------------------------------------------------- an alert marked expected

def _alert(db_factory, event_type, details, ip=ADDRESS):
    s = db_factory()
    try:
        alert = SecurityAlert(id=uuid.uuid4(), event_type=event_type, severity="warning", message="m",
                              ip_address=ip, details=details)
        s.add(alert)
        s.commit()
        return alert.id
    finally:
        s.close()


def test_an_alert_gives_its_detector_and_the_fields_named(db_factory, monkeypatch):
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    details = {"detector": DETECTOR.id, "severity": "warning", "decoy_id": "env-decoy", "route": "/r", "status": 200}
    alert_id = _alert(db_factory, "tripwire_" + DETECTOR.id, details)
    s = db_factory()
    assert expected.match_from_alert(s, alert_id, ["decoy_id", "client_ip"]) == (
        DETECTOR.id, {"decoy_id": "env-decoy", "client_ip": ADDRESS})
    for fields in ([], None, ["count"], ["vault_id"], ["severity"]):
        with pytest.raises(expected.Refused):
            expected.match_from_alert(s, alert_id, fields)
    # A self-test's alert, an alert no detection raised, and none at all.
    for event_type in (tripwire.SELF_TEST_EVENT + DETECTOR.id, "brute_force"):
        other = _alert(db_factory, event_type, details)
        with pytest.raises(expected.Refused):
            expected.match_from_alert(s, other, ["decoy_id"])
    with pytest.raises(expected.Refused):
        expected.match_from_alert(s, uuid.uuid4(), ["decoy_id"])
    s.close()


def test_the_open_alerts_are_the_detections_not_resolved_newest_first_capped_with_the_rest_counted(
        db_factory, monkeypatch):
    """The Decoys card's list: a detection's alerts not resolved, newest first, at most the cap, and how many more; a
    resolved one, a self-test's and another kind of alert left out. Each with the fields an entry may match, the
    client address as the list shows one. Mutations: resolved alerts kept; the self-test's kept; oldest first; the
    rest not counted: each caught."""
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    s = db_factory()
    base = datetime(2026, 12, 1, 8, 0, 0)
    made = []
    try:
        for n in range(4):
            a = SecurityAlert(id=uuid.uuid4(), event_type="tripwire_" + DETECTOR.id, severity="warning", message="m",
                              ip_address=ADDRESS, timestamp=base + timedelta(minutes=n),
                              details={"detector": DETECTOR.id, "decoy_id": f"d{n}", "route": "/r", "count": 3})
            s.add(a)
            made.append(str(a.id))
        for event_type, resolved in (("tripwire_" + DETECTOR.id, True), (tripwire.SELF_TEST_EVENT + DETECTOR.id, False),
                                     ("brute_force", False)):
            s.add(SecurityAlert(id=uuid.uuid4(), event_type=event_type, severity="warning", message="m",
                                timestamp=base + timedelta(hours=1), resolved=resolved,
                                details={"detector": DETECTOR.id, "decoy_id": "other"}))
        s.commit()
        out = expected.open_alerts(s, cap=3)
        assert [a["id"] for a in out["alerts"]] == made[::-1][:3] and out["more"] == 1 and out["cap"] == 3
        first = out["alerts"][0]
        assert first["detector"] == DETECTOR.id and first["label"] == DETECTOR.label
        assert first["fields"] == expected._match_shown({"decoy_id": "d3", "route": "/r", "client_ip": ADDRESS})
        assert first["markable"] is True
        everything = expected.open_alerts(s)
        assert len(everything["alerts"]) == 4 and everything["more"] == 0 and everything["cap"] == expected.ALERTS_SHOWN
    finally:
        s.close()


def test_an_alert_no_detection_raised_offers_no_field_to_match(db_factory, monkeypatch):
    """An alert named after a detector whose details name another: nothing to mark it expected with, as
    match_from_alert refuses it."""
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    s = db_factory()
    try:
        s.add(SecurityAlert(id=uuid.uuid4(), event_type="tripwire_" + DETECTOR.id, severity="warning", message="m",
                            details={"detector": "someone_else", "decoy_id": "d"}))
        s.commit()
        (only,) = expected.open_alerts(s)["alerts"]
        assert only["fields"] == {} and only["markable"] is False
    finally:
        s.close()


def test_an_alert_that_recorded_nothing_identifying_shows_what_it_recorded_and_offers_nothing_to_mark(db_factory,
                                                                                                      monkeypatch):
    """A missing heartbeat's alert records only its event, and a match must name a decoy, an account, a vault or an
    address: nothing to mark it expected with (``markable`` false: the card shows "Nothing to match"), as
    normalize_match would refuse every match drawn from it. It still shows what it recorded, so the web server's
    missing heartbeat and the SFTP server's, two alerts, read apart. An alert that records one of them offers every
    field it recorded, to mark."""
    from app.core import tripwire_heartbeat
    beat = tripwire_heartbeat.DETECTOR
    monkeypatch.setitem(tripwire.DETECTORS, beat.id, beat)
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    s = db_factory()
    try:
        beats = [SecurityAlert(id=uuid.uuid4(), event_type="tripwire_" + beat.id, severity="warning", message="m",
                               details={"detector": beat.id, "severity": "warning",
                                        "event": f"{role}_heartbeat_missing"})
                 for role in ("web", "sftp")]
        decoy = SecurityAlert(id=uuid.uuid4(), event_type="tripwire_" + DETECTOR.id, severity="warning",
                              message="m", details={"detector": DETECTOR.id, "decoy_id": "d", "event": "e"})
        s.add_all([*beats, decoy])
        s.commit()
        shown = {a["id"]: (a["fields"], a["markable"]) for a in expected.open_alerts(s)["alerts"]}
        assert shown[str(beats[0].id)] == ({"event": "web_heartbeat_missing"}, False)
        assert shown[str(beats[1].id)] == ({"event": "sftp_heartbeat_missing"}, False)
        assert shown[str(decoy.id)] == ({"decoy_id": "d", "event": "e"}, True)
        for heartbeat in beats:
            with pytest.raises(expected.Refused):
                expected.match_from_alert(s, heartbeat.id, ["event"])
    finally:
        s.close()


def test_the_alerts_route_is_an_administrators_and_the_list_offers_the_detectors(db, monkeypatch):
    import inspect
    from app.api import tripwire_router as routes
    from app.api.user_management_api import require_interactive_admin
    from app.core.surfaces import ADMIN, ROUTES
    route = next(r for r in routes.router.routes if getattr(r, "path", "") == "/detection/alerts")
    assert route.methods == {"GET"} and ROUTES["GET /detection/alerts"] == ADMIN
    assert inspect.signature(routes.list_detection_alerts).parameters["current_user"].default.dependency is \
        require_interactive_admin
    assert routes.list_detection_alerts(current_user=None, db=db) == {"alerts": [], "more": 0,
                                                                      "cap": expected.ALERTS_SHOWN}
    listed = routes.list_expected(current_user=None, db=db)
    assert {"id": DETECTOR.id, "label": DETECTOR.label} in listed["detectors"]
    assert [d["id"] for d in listed["detectors"]] == sorted(d["id"] for d in listed["detectors"])


# --------------------------------------------------------------------------- the routes

@pytest.fixture
def db(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'expected.db'}")
        copies = sa.MetaData()
        for model in (User, AuditLog, OtpCode, SecondFactorAction, SecondFactorEnrollment, SecondFactorRecoveryCode,
                      SecurityAlert, TripwireExpected):
            table = model.__table__.to_metadata(copies)
            for column in table.columns:
                if column.server_default is not None and "now()" in str(getattr(column.server_default, "arg", "")):
                    column.server_default = sa.schema.DefaultClause(sa.text("CURRENT_TIMESTAMP"))
        copies.create_all(engine)
        # An account that loses its standing has its places in group calls read too (ended after the commit), and one
        # that is deleted what it asked of others (its notices are taken back) and its temporary credentials.
        for model in (TemporaryCredential, ChatGroupCall, ChatGroupCallParticipant, ChatGroupInvite, ContactRequest):
            model.__table__.create(engine)
        session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
        from app.core import rate_limiter
        monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
        monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
        monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
        yield session
        session.close()
        engine.dispose()


def _admin(db, name="ada", role=RoleEnum.ADMIN):
    user = User(id=uuid.uuid4(), username=name, email=f"{name}@example.com", password_hash="x", role=role,
                is_active=True, is_locked=False)
    db.add(user)
    db.commit()
    return user


def _request(receipt=None, session="session-1", method="POST"):
    headers = [(b"x-test-session", session.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))
    return Request({"type": "http", "method": method, "path": "/detection/expected", "headers": headers,
                    "client": ("192.0.2.10", 50000), "query_string": b""})


def _receipt(db, user, action=DETECTION, session="session-1"):
    return sf.issue_step_up_receipt(db, user_id=user.id, action=action, session_hash=session)


def _body(**kw):
    return routes.ExpectedIn(**{"detector": DETECTOR.id, "match": {"decoy_id": "env-decoy"}, "reason": "nightly scan",
                                **kw})


def _post(db, user, request, **kw):
    return routes.add_expected(_body(**kw), request=request, current_user=user, db=db)


def _delete(db, user, entry_id, request):
    return routes.remove_expected(entry_id, request=request, current_user=user, db=db)


def _refused(fn, *args, **kw):
    with pytest.raises(HTTPException) as refused:
        fn(*args, **kw)
    return refused.value


def _steps_up_refused(db, user, call):
    """No receipt, a receipt for another action, one from another session, and a temporary credential: each 403 for
    the detection step-up, and nothing written."""
    refused = _refused(call, _request())
    assert refused.status_code == 403
    assert (refused.detail["action"], refused.detail["reason"]) == (DETECTION, "step_up_required")
    for other in ("admin.records.write", "admin.audit_privacy.write", "admin.settings.write"):
        refused = _refused(call, _request(_receipt(db, user, other)))
        assert refused.status_code == 403 and refused.detail["action"] == DETECTION, other
    refused = _refused(call, _request(_receipt(db, user, DETECTION, "session-2")))
    assert refused.status_code == 403 and refused.detail["action"] == DETECTION
    receipt = _receipt(db, user)
    user._is_temp_session = True
    refused = _refused(call, _request(receipt))
    assert refused.status_code == 403 and "temporary credential" in refused.detail
    user._is_temp_session = False
    return receipt


def test_marking_expected_asks_the_detection_step_up_and_writes_its_audit_row(db):
    ada = _admin(db)
    receipt = _steps_up_refused(db, ada, lambda request: _post(db, ada, request))
    assert db.query(TripwireExpected).count() == 0
    assert db.query(AuditLog).filter(AuditLog.action.like("tripwire_expected%")).count() == 0

    out = _post(db, ada, _request(receipt), days=30,
                match={"decoy_id": "env-decoy", "client_ip": ADDRESS, "route": "/api/vaults/{vault_id}/files"})

    (entry,) = db.query(TripwireExpected).all()
    assert out["id"] == str(entry.id) and entry.created_by == ada.id and entry.reason == "nightly scan"
    assert timedelta(days=30) - timedelta(seconds=5) < entry.expires_at - entry.created_at <= timedelta(days=30)
    (row,) = db.query(AuditLog).filter(AuditLog.action == expected.ADDED).all()
    assert (row.user_id, row.username, row.status, row.resource_type, row.resource_id, row.ip_address) == (
        ada.id, "ada", "success", "detector", DETECTOR.id, "192.0.2.10")
    assert row.details == {"entry_id": str(entry.id), "detector": DETECTOR.id, "decoy_id": "env-decoy",
                           "client_ip": ADDRESS, "route": "/api/vaults/{vault_id}/files", "days": 30,
                           "expires_at": entry.expires_at.isoformat() + "Z"}
    assert "nightly scan" not in str(row.details)


def test_a_mark_without_days_lasts_90_and_a_bad_one_is_refused_before_the_step_up(db):
    ada = _admin(db)
    for bad in ({"days": 91}, {"reason": ""}, {"detector": "no_such_detector"}, {"match": {"count": 1}},
                {"alert_id": uuid.uuid4()}, {"match": {"route": "/api/vaults/{vault_id}/files"}},
                {"match": {"method": "GET", "status": 200, "ip_via": "direct"}}):
        refused = _refused(_post, db, ada, _request(), **bad)
        assert refused.status_code == 400, bad
    _post(db, ada, _request(_receipt(db, ada)))
    (entry,) = db.query(TripwireExpected).all()
    assert entry.expires_at - entry.created_at == timedelta(days=90)


def test_unmarking_asks_the_detection_step_up_and_writes_its_audit_row(db):
    ada = _admin(db)
    _post(db, ada, _request(_receipt(db, ada)))
    (entry,) = db.query(TripwireExpected).all()
    entry_id = entry.id

    _steps_up_refused(db, ada, lambda request: _delete(db, ada, entry_id, request))
    assert db.query(TripwireExpected).count() == 1

    assert _delete(db, ada, entry_id, _request(_receipt(db, ada), method="DELETE"))["status"] == "removed"
    assert db.query(TripwireExpected).count() == 0
    (row,) = db.query(AuditLog).filter(AuditLog.action == expected.REMOVED).all()
    assert (row.user_id, row.resource_id, row.details["entry_id"], row.details["decoy_id"],
            row.details["expired"]) == (ada.id, DETECTOR.id, str(entry_id), "env-decoy", False)
    refused = _refused(_delete, db, ada, entry_id, _request(_receipt(db, ada), method="DELETE"))
    assert refused.status_code == 404


def test_a_refusal_after_the_form_is_checked_leaves_the_second_factor_unspent(db, monkeypatch):
    """An alert that no detection raised, a detector with no room for another entry and an id that names no entry
    are refused before the second factor is asked: refused without one, and a receipt given with the refused request
    is still good for the next."""
    ada = _admin(db)
    by_alert = dict(detector=None, match=None, alert_id=uuid.uuid4(), fields=["decoy_id"])
    assert _refused(_post, db, ada, _request(), **by_alert).status_code == 400
    receipt = _receipt(db, ada)
    assert _refused(_post, db, ada, _request(receipt), **by_alert).status_code == 400
    _post(db, ada, _request(receipt))
    (entry,) = db.query(TripwireExpected).all()

    monkeypatch.setattr(expected, "MAX_LIVE_PER_DETECTOR", 1)
    assert _refused(_post, db, ada, _request()).status_code == 400
    receipt = _receipt(db, ada)
    assert _refused(_post, db, ada, _request(receipt)).status_code == 400

    unknown = uuid.uuid4()
    assert _refused(_delete, db, ada, unknown, _request(method="DELETE")).status_code == 404
    assert _refused(_delete, db, ada, unknown, _request(receipt, method="DELETE")).status_code == 404
    assert _delete(db, ada, entry.id, _request(receipt, method="DELETE"))["status"] == "removed"
    assert db.query(TripwireExpected).count() == 0


def test_an_entry_keyed_to_an_account_goes_when_the_account_is_deleted_and_stays_when_it_only_loses_standing(
        db, monkeypatch):
    """An entry whose match names an account's id is deleted with that account, by whoever deletes it, with its
    audit row: once the account is gone nothing links the id to the person, and an erase of their name comes after
    the deletion. Demoted, deactivated or locked, the account still exists, and so does the entry. An entry of
    another account, or keyed to no account, stays."""
    from app.core import auditor_rights
    ada, bob, eve = _admin(db), _admin(db, "bob", RoleEnum.USER), _admin(db, "eve", RoleEnum.USER)
    for user_id in (bob.id, eve.id):
        _post(db, ada, _request(_receipt(db, ada)), match={"user_id": str(user_id)})
    _post(db, ada, _request(_receipt(db, ada)), match={"decoy_id": "env-decoy", "client_ip": ADDRESS})
    monkeypatch.setattr(api, "_withdraw_requests_of", lambda *a, **k: [])
    monkeypatch.setattr(api, "_report_keys_added_by", lambda *a, **k: None)
    monkeypatch.setattr(auditor_rights, "after_lost_standing", lambda *a, **k: None)

    for because in ("demoted", "deactivated", "locked"):
        api._account_lost_standing(db, bob, actor=ada, because=because)
        db.commit()
        assert db.query(TripwireExpected).count() == 3, because
    api._account_lost_standing(db, bob, actor=ada, because="deleted")
    db.commit()
    left = [entry.match for entry in db.query(TripwireExpected).all()]
    assert sorted(map(str, left)) == sorted(map(str, [{"user_id": str(eve.id)},
                                                       {"decoy_id": "env-decoy", "client_ip": ADDRESS}]))
    (row,) = db.query(AuditLog).filter(AuditLog.action == expected.REMOVED).all()
    assert (row.user_id, row.username, row.details["user_id"]) == (ada.id, "ada", str(bob.id))
    # The host's operator deletes an account too: no account id of its own, its name.
    from app.core.host_accounts import HOST
    api._account_lost_standing(db, eve, actor=HOST, because="deleted")
    db.commit()
    assert [entry.match for entry in db.query(TripwireExpected).all()] == [{"decoy_id": "env-decoy",
                                                                            "client_ip": ADDRESS}]
    removed = {r.details["user_id"]: r for r in db.query(AuditLog).filter(AuditLog.action == expected.REMOVED)}
    assert set(removed) == {str(bob.id), str(eve.id)}
    assert (removed[str(eve.id)].user_id, removed[str(eve.id)].username) == (None, HOST.username)


def test_dropping_an_accounts_entries_compares_the_id_not_its_spelling(db):
    """A row written another way (by hand, or by an earlier build) may spell the id in capitals: still the account."""
    ada, bob = _admin(db), _admin(db, "bob", RoleEnum.USER)
    db.add(TripwireExpected(id=uuid.uuid4(), detector=DETECTOR.id, match={"user_id": str(bob.id).upper()},
                            reason="r", created_by=ada.id, created_at=datetime.utcnow(),
                            expires_at=datetime.utcnow() + timedelta(days=1)))
    db.commit()
    assert expected.drop_for_account(db, uuid.UUID(str(bob.id)), actor=ada) == 1
    db.commit()
    assert expected.drop_for_account(db, bob.id, actor=ada) == 0
    assert expected.drop_for_account(db, None, actor=ada) == 0


@pytest.fixture
def told(db, monkeypatch):
    """Every notice and email the administrators are sent, through the same calls a change of a detector's mode
    makes; the administrators are read from the test's database."""
    from contextlib import contextmanager

    from app.core import database
    seen = {"notices": [], "emails": []}

    @contextmanager
    def ctx():
        yield db

    monkeypatch.setattr(database, "get_db_context", ctx)
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **k: seen[
        "notices"].append((sorted(ids), ntype, title, body, target)))
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda db_, key, recipients, ctx=None: seen["emails"].append(
        (key, sorted(recipients), ctx)))
    return seen


def test_an_entry_added_is_told_to_every_administrator_as_a_change_of_a_mode_is(db, told, monkeypatch):
    """Adding an entry weakens a detector: every active administrator gets the notice and the email a change of a
    detector's mode sends, naming who added it, its fields and values (an address at the recording level for
    addresses), and when it expires; never its reason."""
    from app.core import setting_changes
    monkeypatch.setattr(audit_privacy, "for_output", lambda kind, value, cached_only=False: f"({kind} as recorded)")
    ada, bob = _admin(db), _admin(db, "bob")
    gone = _admin(db, "gone")
    gone.is_active = False
    _admin(db, "user", role=RoleEnum.USER)
    db.commit()

    _post(db, ada, _request(_receipt(db, ada)), days=30,
          match={"decoy_id": "env-decoy", "client_ip": ADDRESS, "route": "/api/vaults/{vault_id}/files"})

    (entry,) = db.query(TripwireExpected).all()
    ((ids, ntype, title, body, target),) = told["notices"]
    assert ids == sorted([str(ada.id), str(bob.id)])
    assert (ntype, target) == (setting_changes.DETECTION_NOTICE_TYPE, setting_changes.DETECTION_TARGET)
    assert title == expected.NOTICE_TITLE
    address = f"({audit_privacy.ADDRESS} as recorded)"
    assert ADDRESS not in body
    assert body == (f"ada marked detections of “{DETECTOR.label}” ({DETECTOR.id}) expected that match decoy_id "
                    f"env-decoy; client_ip {address}; route /api/vaults/{{vault_id}}/files. Until "
                    f"{setting_changes._date(entry.expires_at)}, such a detection is recorded but raises no alert "
                    "and no email.")
    assert "nightly scan" not in body
    ((key, recipients, ctx),) = told["emails"]
    assert key == setting_changes.DETECTION_EMAIL_ACTION == "detection_change"
    assert recipients == [("ada@example.com", "ada"), ("bob@example.com", "bob")]
    assert ctx["change"] == body and ctx["by"] == "ada"


def test_removing_an_entry_tells_no_one_and_is_recorded_only(db, told):
    """Removing an entry makes the detectors stronger: the audit row, and no notice or email."""
    ada = _admin(db)
    _post(db, ada, _request(_receipt(db, ada)))
    (entry,) = db.query(TripwireExpected).all()
    entry_id = entry.id
    told["notices"].clear()
    told["emails"].clear()
    _delete(db, ada, entry_id, _request(_receipt(db, ada), method="DELETE"))
    assert db.query(AuditLog).filter(AuditLog.action == expected.REMOVED).count() == 1
    assert told == {"notices": [], "emails": []}


def test_a_refused_entry_is_told_to_no_one(db, told):
    ada = _admin(db)
    refused = _refused(_post, db, ada, _request(_receipt(db, ada)), match={"route": "/api/vaults/{vault_id}/files"})
    assert refused.status_code == 400 and told == {"notices": [], "emails": []}


def test_a_notice_that_cannot_be_sent_never_undoes_the_entry(db, monkeypatch, capsys):
    ada = _admin(db)

    def down(*args, **kwargs):
        raise RuntimeError("the mail server is gone")

    from app.core import setting_changes
    monkeypatch.setattr(setting_changes, "_tell_administrators", down)
    out = _post(db, ada, _request(_receipt(db, ada)))
    assert out["status"] == "added" and db.query(TripwireExpected).count() == 1
    assert "were not told of a detection marked expected (RuntimeError)" in capsys.readouterr().out


def test_an_alert_can_be_marked_expected_by_its_fields(db):
    ada = _admin(db)
    alert = SecurityAlert(id=uuid.uuid4(), event_type="tripwire_" + DETECTOR.id, severity="warning", message="m",
                          ip_address=ADDRESS, details={"detector": DETECTOR.id, "decoy_id": "env-decoy"})
    db.add(alert)
    db.commit()
    _post(db, ada, _request(_receipt(db, ada)), detector=None, match=None, alert_id=alert.id,
          fields=["decoy_id", "client_ip"])
    (entry,) = db.query(TripwireExpected).all()
    assert (entry.detector, entry.match) == (DETECTOR.id, {"decoy_id": "env-decoy", "client_ip": ADDRESS})


def test_the_list_is_for_an_administrator_or_a_live_auditor(db, monkeypatch):
    ada = _admin(db)
    _post(db, ada, _request(_receipt(db, ada)))
    listed = routes.list_expected(current_user=ada, db=db)
    (entry,) = listed["entries"]
    assert (entry["detector"], entry["label"], entry["match"], entry["reason"], entry["created_by"],
            entry["expired"]) == (DETECTOR.id, DETECTOR.label, {"decoy_id": "env-decoy"}, "nightly scan", "ada", False)
    assert entry["created_by_id"] == str(ada.id)
    assert listed["default_days"] == 90 and listed["max_days"] == 90

    # The route's guard: an administrator; an auditor whose right is in force, whose read is recorded; nobody else.
    (dependency,) = [d.call for d in _route("GET", "/detection/expected").dependant.dependencies
                     if d.call.__name__.startswith("require")]
    assert dependency is activity_viewer.require_activity_viewer
    seen = []
    monkeypatch.setattr(activity_viewer, "reads_by_right", lambda db_, user: user.username == "aud")
    monkeypatch.setattr(activity_viewer, "note_events_viewed", lambda db_, user: seen.append(user.username))
    monkeypatch.setattr(api, "_audit_admin_denial", lambda *a, **kw: None)
    aud = _admin(db, "aud", RoleEnum.USER)
    assert activity_viewer.require_activity_viewer(current_user=aud, db=db) is aud and seen == ["aud"]
    refused = _refused(activity_viewer.require_activity_viewer, current_user=_admin(db, "pat", RoleEnum.USER), db=db)
    assert refused.status_code == 403


@pytest.mark.parametrize("level,shown", [(audit_privacy.NONE, "(not recorded)"),
                                         (audit_privacy.SHORTENED, "203.0.113.0/24"),
                                         (audit_privacy.FULL, ADDRESS)])
def test_the_list_shows_a_client_address_at_the_recording_level_and_matching_keeps_the_address(
        wired, monkeypatch, level, shown):
    # A live auditor reads the list: an address an administrator put into an entry is shown as the audit log and the
    # notice of the entry show it, while the entry still matches detections by the address itself.
    monkeypatch.setattr(audit_privacy, "current", lambda: audit_privacy.Policy(
        2, {**audit_privacy.DEFAULT_POLICY.levels, audit_privacy.IP: level}))
    monkeypatch.setattr(audit_privacy, "effective", lambda stored, settings=None: dict(stored))
    entry = _entry(wired["db"], {"decoy_id": "env-decoy", "client_ip": ADDRESS})
    s = wired["db"]()
    try:
        (listed,) = expected.listing(s)
        assert listed["match"] == {"decoy_id": "env-decoy", "client_ip": shown}
        assert s.get(TripwireExpected, uuid.UUID(entry)).match["client_ip"] == ADDRESS     # stored as it was
    finally:
        s.close()
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE).expected == entry
    other = dict(EVIDENCE, client_ip="203.0.113.8")                                 # same /24, another address
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, other).expected is None


def _route(method, path):
    (route,) = [r for p, r in served_routes(api.app.routes) if p == path and method in (getattr(r, "methods", None)
                                                                                          or ())]
    return route


def test_the_routes_are_administration_and_the_changes_are_for_an_interactive_administrator():
    from app.api.user_management_api import require_interactive_admin
    for method, path in (("GET", "/detection/expected"), ("POST", "/detection/expected"),
                         ("DELETE", "/detection/expected/{entry_id}")):
        assert surfaces.ROUTES[f"{method} {path}"] == surfaces.ADMIN
        _route(method, path)
    for method, path in (("POST", "/detection/expected"), ("DELETE", "/detection/expected/{entry_id}")):
        calls = [d.call for d in _route(method, path).dependant.dependencies]
        assert require_interactive_admin in calls
    assert DETECTION in fixed_step_up.GUARDED and routes._step_up.action == DETECTION


# --------------------------------------------------------------------------- erased with the person, pruned

def test_an_entry_goes_with_the_account_of_the_administrator_who_made_it():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'cascade.db'}")
        sa.event.listen(engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
        for model in (User, TripwireExpected):
            model.__table__.create(engine)
        s = sessionmaker(bind=engine)()
        ada, bea = (User(id=uuid.uuid4(), username=n, password_hash="x", role=RoleEnum.ADMIN, is_active=True)
                    for n in ("ada", "bea"))
        s.add_all([ada, bea])
        s.commit()
        for maker in (ada, bea):
            s.add(TripwireExpected(detector="heartbeat", match={"event": "x"}, reason="r", created_by=maker.id,
                                   expires_at=NOW))
        s.commit()
        # The database's own cascade: deleting the account's row deletes its entries (the model has no relationship
        # for the ORM to walk).
        s.execute(sa.delete(User.__table__).where(User.__table__.c.id == ada.id))
        s.commit()
        assert [e.created_by for e in s.query(TripwireExpected).all()] == [bea.id]
        s.close()
        engine.dispose()
    fk = next(iter(TripwireExpected.__table__.c.created_by.foreign_keys))
    assert (fk.column.table.name, fk.ondelete) == ("users", "CASCADE")


def test_the_pruner_deletes_an_entry_30_days_after_it_expired_and_tells_no_one(db_factory, monkeypatch):
    """An entry running out, and its deletion, make the detectors stronger: no notice and no email."""
    from app.core import setting_changes
    told = []
    monkeypatch.setattr(setting_changes, "_tell_administrators", lambda *args: told.append(args))
    s = db_factory()
    admin = User(id=uuid.uuid4(), username="ada", password_hash="x", role=RoleEnum.ADMIN, is_active=True)
    s.add(admin)
    s.commit()
    ends = {"long gone": NOW - timedelta(days=31), "just past": NOW - timedelta(days=29),
            "live": NOW + timedelta(days=1)}
    for name, end in ends.items():
        s.add(TripwireExpected(detector="heartbeat", match={"event": "x"}, reason=name, created_by=admin.id,
                               expires_at=end))
    s.commit()
    s.close()

    done = expected.prune(retention.Pass(db_factory, now=NOW, batch_rows=10))

    assert done.deleted == 1
    assert sorted(e.reason for e in _rows(db_factory, TripwireExpected)) == ["just past", "live"]
    assert [j.name for j in retention.JOBS if j.run is retention.prune_tripwire_expected] == ["tripwire_expected"]
    assert told == []


# --------------------------------------------------------------------------- catalogued and classified

def test_the_actions_are_catalogued_and_their_details_classified():
    for action, automatic in ((tripwire.EXPECTED, True), (expected.ADDED, False), (expected.REMOVED, False)):
        entry = audit_catalog.lookup(action)
        assert entry is not None and entry.category == "security" and entry.automatic is automatic, action
        assert audit_signal.category_of(action) == "security"
    for key in ("expected_entry", "entry_id", "expired", "days", "expires_at", *expected.MATCH_FIELDS):
        assert audit_privacy.kind_of(key) is not None, key
    assert audit_privacy.kind_of("client_ip") == audit_privacy.ADDRESS
