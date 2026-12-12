"""Each detector's self-test (app/core/tripwire.py, self_test) and the check that every detector has one.

A self-test sends a detector's test evidence out every way a detection goes and says what became of each output: the
line on the error output, an audit row under the self-test's action, an alert of its own, the Activity page's signal
and the administrators' email, sent at once. It runs through the harness of test_tripwire.py.
"""
import ast
from datetime import timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import email_actions, tripwire  # noqa: E402
from app.core import tripwire_expected as expected  # noqa: E402
from app.core.models import AuditLog, SecurityAlert, TripwireExpected  # noqa: E402
from test_tripwire import DETECTOR, _rows, db_factory, wired  # noqa: E402,F401

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
TESTED = DETECTOR._replace(self_test={"event": "test_detector_self_test", "decoy_id": "self-test-decoy"})


@pytest.fixture
def tested(wired, monkeypatch):
    """The test detector with a self-test, and a mail server that takes every email."""
    monkeypatch.setitem(tripwire.DETECTORS, TESTED.id, TESTED)
    emails = []

    def accepted(db, key, *, recipient, action_context=None, **kw):
        emails.append((key, recipient["email"], action_context))
        return True
    monkeypatch.setattr(email_actions, "send_action_email", accepted)
    wired["emails"] = emails
    return wired


def test_the_self_test_reports_each_output(tested):
    out = tripwire.self_test(TESTED.id)

    assert (out.detector, out.label) == (TESTED.id, TESTED.label)
    assert out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert out.alert_new is True and out.emails == 1
    (row,) = _rows(tested["db"], AuditLog)
    assert (str(row.id), row.action, row.status, row.resource_type, row.resource_id) == (
        out.row_id, tripwire.SELF_TEST, "success", "detector", TESTED.id)
    assert row.details == {"detector": TESTED.id, "severity": "info", **TESTED.self_test}
    (alert,) = _rows(tested["db"], SecurityAlert)
    assert (str(alert.id), alert.event_type, alert.severity) == (
        out.alert_id, tripwire.SELF_TEST_EVENT + TESTED.id, "info")
    assert "Self-test" in alert.message and TESTED.meaning not in alert.message
    assert tested["sent"]["signals"] == [(out.row_id, "security")]
    assert [(key, to) for key, to, _ in tested["emails"]] == [(tripwire.EMAIL_ACTION, "admin1@example.com")]
    assert "Self-test" in tested["emails"][0][2]["change"] and tested["emails"][0][2]["when"].endswith(" UTC")
    (record,) = tested["stderr"].records()
    assert (record["detector"], record["action"], record["evidence"]) == (TESTED.id, tripwire.SELF_TEST,
                                                                          TESTED.self_test)


def test_a_self_test_ignores_an_entry_marked_expected_and_the_email_cooldown(tested):
    s = tested["db"]()
    from app.core.models import User
    admin = s.query(User).filter(User.username == "admin1").one()
    s.add(TripwireExpected(detector=TESTED.id, match=dict(TESTED.self_test), reason="r", created_by=admin.id,
                           expires_at=expected.utcnow() + timedelta(days=1)))
    s.commit()
    s.close()

    first, again = tripwire.self_test(TESTED.id), tripwire.self_test(TESTED.id)

    assert first.outputs == again.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert (first.alert_new, again.alert_new) == (True, False) and first.alert_id == again.alert_id
    assert len(tested["emails"]) == 2
    assert [row.action for row in _rows(tested["db"], AuditLog)] == [tripwire.SELF_TEST, tripwire.SELF_TEST]


def test_a_self_test_never_folds_into_a_detections_alert(tested):
    detection = tripwire.emit(TESTED.id, tripwire.INFO, dict(TESTED.self_test))
    test = tripwire.self_test(TESTED.id)
    assert test.alert_new is True and test.alert_id != detection.alert_id


@pytest.mark.parametrize("output, attr", [("audit_row", "_write_audit_row"), ("alert", "_raise_alert"),
                                          ("email", "_email_now")])
def test_an_output_that_fails_is_reported_and_stops_no_other(tested, monkeypatch, output, attr):
    def broken(*args, **kwargs):
        raise RuntimeError("down")
    monkeypatch.setattr(tripwire, attr, broken)

    out = tripwire.self_test(TESTED.id)

    assert out.outputs[output] == tripwire.FAILED
    others = set(tripwire.OUTPUTS) - {output} - ({"signal"} if output == "audit_row" else set())
    assert {name for name, state in out.outputs.items() if state == tripwire.DONE} == others


def test_an_email_no_one_took_is_reported_as_not_sent(tested, monkeypatch):
    monkeypatch.setattr(email_actions, "send_action_email", lambda db, key, **kw: False)
    out = tripwire.self_test(TESTED.id)
    assert out.outputs["email"] == tripwire.SKIPPED and out.emails == 0


def test_an_unknown_detector_or_one_without_a_self_test_is_refused(tested, monkeypatch):
    with pytest.raises(tripwire.UnknownDetector):
        tripwire.self_test("no_such_detector")
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    with pytest.raises(LookupError):
        tripwire.self_test(DETECTOR.id)


def test_register_takes_only_a_self_test_the_filter_keeps_whole(monkeypatch):
    monkeypatch.setattr(tripwire, "DETECTORS", {})
    assert tripwire.register(TESTED) is TESTED
    for bad in ({}, [("event", "x")], {"body": "x"}, {"event": "two words"},
                {"route": "/api/links/0123456789abcdef0123456789abcdef"}, {"client_ip": "not an address"}):
        with pytest.raises(ValueError):
            tripwire.register(TESTED._replace(id="other", self_test=bad))
    with pytest.raises(ValueError):
        tripwire.register(TESTED._replace(id="self_test_x"))


# --------------------------------------------------------------------------- every detector has a self-test

def _detector_calls():
    """(module, has self_test=) for every Detector(...) call in the app's source."""
    found = []
    for path in sorted((ROOT / "app").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name == "Detector":
                    module = ".".join(path.relative_to(ROOT).with_suffix("").parts)
                    has = any(k.arg == "self_test" for k in node.keywords) or len(node.args) >= 6
                    found.append((module, has))
    return found


def without_a_self_test(detectors) -> list:
    """The ids of the detectors given that have no self-test, or one register would refuse."""
    return sorted(d.id for d in detectors.values()
                  if d.self_test is None or tripwire.self_test_problem(d.self_test) is not None)


def test_every_detector_has_a_self_test():
    calls = _detector_calls()
    assert ("app.core.tripwire_heartbeat", True) in calls
    assert [module for module, has in calls if not has] == [], "a detector of the app has no self-test"
    assert {module for module, _ in calls} <= set(tripwire.DETECTOR_MODULES), (
        "a module that registers a detector is not in tripwire.DETECTOR_MODULES")
    detectors = tripwire.load_detectors()
    assert "heartbeat" in detectors
    assert without_a_self_test(detectors) == []


def test_the_check_finds_a_detector_without_a_self_test():
    assert without_a_self_test({"plain": DETECTOR._replace(id="plain"), TESTED.id: TESTED}) == ["plain"]
    assert without_a_self_test({"x": TESTED._replace(id="x", self_test={"body": "x"})}) == ["x"]


def test_the_heartbeats_self_test_is_a_name_made_for_it():
    from app.core import tripwire_heartbeat as hb
    assert hb.DETECTOR.self_test == {"event": "heartbeat_self_test"}
    assert tripwire.filter_evidence(hb.DETECTOR.self_test, strict=True) == (dict(hb.DETECTOR.self_test), 0)
