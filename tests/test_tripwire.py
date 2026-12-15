"""A detection goes out every way, in order, and keeps only what its filter allows (app/core/tripwire.py).

The outputs run against a file-backed SQLite database of the tables they write (accounts, the audit log, security
alerts) and the entries marked expected they read. The Activity page's signal, the email and the alert's broadcast
are recorded where they leave the vault: audit_signal.enqueue, email_actions.send_action_email and
SecurityMonitor._broadcast_alert.
"""
import json
import tempfile
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import audit_catalog, audit_privacy, audit_signal, email_actions  # noqa: E402
from app.core import tripwire  # noqa: E402
from app.core.models import AuditLog, RoleEnum, SecurityAlert, TripwireExpected, User  # noqa: E402
from app.services.security_monitor import SecurityAlertLevel, SecurityMonitor  # noqa: E402

pytestmark = pytest.mark.unit

DETECTOR = tripwire.Detector("test_detector", tripwire.RESPONSE_HIT, "Decoy value found in a response",
                             "something read a decoy and printed it into a response")
ADDRESS = "203.0.113.7"
USER_ID = "3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f"
EVIDENCE = {"decoy_id": "env-decoy", "route": "/api/vaults/{vault_id}/files", "method": "GET", "status": 200,
            "client_ip": ADDRESS, "ip_via": "direct", "user_id": USER_ID, "count": 1, "event": "response.body"}
HEX_TOKEN = "0123456789abcdef0123456789abcdef"
ENV_SECRET = "an-environment-secret-value"


@pytest.fixture
def db_factory():
    """A file-backed database, so each output's own session sees the others' commits."""
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'tripwire.db'}")
        for model in (User, AuditLog, SecurityAlert, TripwireExpected):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


class _Stderr:
    """What the test wrote on the error output (pytest's own capture holds it)."""

    def __init__(self, capsys):
        self.capsys = capsys
        self.text = ""

    @property
    def lines(self):
        self.text += self.capsys.readouterr().err
        return [line + "\n" for line in self.text.split("\n") if line.startswith(tripwire.LINE_PREFIX)]

    def records(self):
        return [json.loads(line[len(tripwire.LINE_PREFIX):]) for line in self.lines]


@pytest.fixture
def wired(monkeypatch, db_factory, capsys):
    """emit with the test detector registered, the database above, the email's thread run in place, and each
    output recorded in ``calls`` in the order it is reached."""
    calls = []
    sent = {"signals": [], "emails": [], "broadcasts": []}
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    monkeypatch.setattr(tripwire, "_session", db_factory)
    monkeypatch.setattr(tripwire, "_in_background", lambda fn: fn())
    monkeypatch.setattr(tripwire, "_last_email", {})
    capsys.readouterr()
    stderr = _Stderr(capsys)

    def recorded(name, fn):
        def run(*args, **kwargs):
            calls.append(name)
            return fn(*args, **kwargs)
        return run

    for name, attr in (("stderr", "_write_stderr"), ("audit_row", "_write_audit_row"), ("alert", "_raise_alert"),
                       ("signal", "_signal"), ("email", "_queue_email")):
        monkeypatch.setattr(tripwire, attr, recorded(name, getattr(tripwire, attr)))
    monkeypatch.setattr(audit_signal, "enqueue", lambda row_id, category: sent["signals"].append((row_id, category)))
    monkeypatch.setattr(email_actions, "send_action_email",
                        lambda db, key, *, recipient, action_context=None, **kw: sent["emails"].append(
                            (key, recipient, action_context)))
    monkeypatch.setattr(SecurityMonitor, "_broadcast_alert", lambda self, alert: sent["broadcasts"].append(alert.id))

    s = db_factory()
    for name, role, active, email in (("admin1", RoleEnum.ADMIN, True, "admin1@example.com"),
                                      ("admin2", RoleEnum.ADMIN, True, None),
                                      ("admin3", RoleEnum.ADMIN, False, "admin3@example.com"),
                                      ("person", RoleEnum.USER, True, "person@example.com")):
        s.add(User(username=name, password_hash="x", role=role, is_active=active, email=email))
    s.commit()
    s.close()
    return {"calls": calls, "sent": sent, "stderr": stderr, "db": db_factory}


def _rows(db, model):
    s = db()
    try:
        return s.query(model).all()
    finally:
        s.close()


def test_every_output_is_reached_in_order(wired):
    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    assert out.refused == 0
    assert wired["calls"] == ["stderr", "audit_row", "alert", "signal", "email"]
    (row,) = _rows(wired["db"], AuditLog)
    assert (str(row.id), row.action, row.status, row.resource_type, row.resource_id, row.ip_address) == (
        out.row_id, tripwire.RESPONSE_HIT, "failure", "detector", DETECTOR.id, ADDRESS)
    kept = {k: v for k, v in EVIDENCE.items() if k != "client_ip"}
    assert row.details == {"detector": DETECTOR.id, "severity": "warning", **kept}
    (alert,) = _rows(wired["db"], SecurityAlert)
    assert (str(alert.id), alert.event_type, alert.severity, alert.ip_address) == (
        out.alert_id, "tripwire_test_detector", "warning", ADDRESS)
    assert alert.details == {"detector": DETECTOR.id, "severity": "warning", **kept}
    assert DETECTOR.label in alert.message and DETECTOR.meaning in alert.message
    assert ADDRESS not in alert.message and "{ip_address}" in alert.message
    assert wired["sent"]["broadcasts"] == [alert.id]
    assert wired["sent"]["signals"] == [(out.row_id, "security")]
    # Every active administrator with an address, and nobody else.
    assert [(key, r["email"], r["username"]) for key, r, _ in wired["sent"]["emails"]] == [
        ("tripwire_alert", "admin1@example.com", "admin1")]
    (_, _, context), = wired["sent"]["emails"]
    assert context["when"].endswith(" UTC") and DETECTOR.meaning in context["change"]
    (record,) = wired["stderr"].records()
    assert (record["detector"], record["severity"], record["action"], record["evidence"], record["refused"]) == (
        DETECTOR.id, "warning", tripwire.RESPONSE_HIT, kept, 0)
    assert record["address"] == audit_privacy.for_output(audit_privacy.ADDRESS, ADDRESS, cached_only=True)


def test_the_error_output_line_is_one_line_written_before_anything_else(wired):
    tripwire.emit(DETECTOR.id, tripwire.CRITICAL, {"event": "response.body", "count": 2})
    assert wired["calls"][0] == "stderr"
    (line,) = wired["stderr"].lines
    assert line.startswith(tripwire.LINE_PREFIX) and line.endswith("\n") and line.count("\n") == 1


def test_with_the_database_dead_the_error_output_line_is_still_written(wired, monkeypatch):
    # A database that cannot be opened, and a recording policy that cannot be read: the line needs neither.
    dead = sessionmaker(bind=sa.create_engine(f"sqlite:///{Path(tempfile.gettempdir()) / uuid.uuid4().hex / 'x.db'}"))
    monkeypatch.setattr(tripwire, "_session", dead)
    monkeypatch.setattr(audit_privacy._cache, "policy", None)

    def unreadable():
        raise audit_privacy.PolicyUnavailable("OperationalError")
    monkeypatch.setattr(audit_privacy, "current", unreadable)

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.outputs["stderr"] == tripwire.DONE
    assert (out.outputs["audit_row"], out.outputs["alert"], out.outputs["signal"]) == (
        tripwire.FAILED, tripwire.FAILED, tripwire.SKIPPED)
    first, *failures = wired["stderr"].records()
    assert first["detector"] == DETECTOR.id and first["address"] == "(not recorded)"
    assert {(f["output"], f["failed"]) for f in failures} >= {("audit_row", "OperationalError"),
                                                               ("alert", "OperationalError")}
    assert wired["calls"][0] == "stderr"


@pytest.mark.parametrize("output, attr", [("stderr", "_write_stderr"), ("audit_row", "_write_audit_row"),
                                          ("alert", "_raise_alert"), ("signal", "_signal"),
                                          ("email", "_queue_email")])
def test_an_output_that_fails_stops_no_other_and_never_reaches_the_caller(wired, monkeypatch, output, attr):
    def broken(*args, **kwargs):
        raise RuntimeError("a message that must not be written: " + HEX_TOKEN)
    monkeypatch.setattr(tripwire, attr, broken)
    before = tripwire.FAILURES[output]

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)

    assert out.outputs[output] == tripwire.FAILED
    expected_done = set(tripwire.OUTPUTS) - {output} - ({"signal"} if output == "audit_row" else set())
    assert {name for name, state in out.outputs.items() if state == tripwire.DONE} == expected_done
    assert tripwire.FAILURES[output] == before + 1
    written = "".join(wired["stderr"].lines)
    assert HEX_TOKEN not in written and "must not be written" not in written
    if output != "stderr":
        assert {"detector": DETECTOR.id, "output": output, "failed": "RuntimeError"} in wired["stderr"].records()
    if output != "audit_row":
        assert len(_rows(wired["db"], AuditLog)) == 1
    if output != "alert":
        assert len(_rows(wired["db"], SecurityAlert)) == 1


@pytest.mark.parametrize("evidence", [
    {"body": "<html><body>a page</body></html>"},
    {"token": "abc"},
    {"route": "/api/links/" + HEX_TOKEN},
    {"event": "response.body", "process_args": ["/bin/sh", "-c", "echo " + ENV_SECRET]},
    {"environment": {"SECRET_KEY": "x"}},
], ids=["body", "token-field", "token-value", "environment-value", "environment-field"])
def test_in_a_test_run_a_body_a_token_or_an_environment_value_is_refused_loudly(wired, monkeypatch, evidence):
    monkeypatch.setenv("TRIPWIRE_TEST_SECRET", ENV_SECRET)
    with pytest.raises(tripwire.EvidenceRefused) as refused:
        tripwire.emit(DETECTOR.id, tripwire.WARNING, evidence)
    # The field is named; its value never is.
    assert HEX_TOKEN not in str(refused.value) and ENV_SECRET not in str(refused.value)
    assert not wired["stderr"].lines and not _rows(wired["db"], AuditLog)



@pytest.mark.parametrize("arg, refused", [
    ("pin 1234567890123456", True),         # 16 digits: a hex run, though no letter mixes in and it is short
    ("id deadbeef00112233", True),          # 16 hex digits, under the 20 a word run needs
    ("n 0123456789abcdefABCDEF", True),
    ("pid 123456789012345", False),         # 15 digits
], ids=["16-digits", "16-hex", "longer-hex", "15-digits"])
def test_a_run_of_16_or_more_hex_digits_is_refused_as_a_token(arg, refused):
    if refused:
        with pytest.raises(tripwire._Refusal) as refusal:
            tripwire.FIELDS["process_args"]([arg])
        assert refusal.value.reason == "looks like a token"
    else:
        assert tripwire.FIELDS["process_args"]([arg]) == [arg]

def test_outside_a_test_run_refused_fields_are_dropped_counted_and_the_detection_still_goes_out(wired, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("TRIPWIRE_TEST_SECRET", ENV_SECRET)
    before = dict(tripwire.REFUSED)
    evidence = dict(EVIDENCE, body="<p>a response body</p>", route="/api/links/" + HEX_TOKEN,
                    process_args=["/bin/sh", "-c", "echo " + ENV_SECRET])

    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, evidence)

    assert out.refused == 3
    assert out.outputs == dict.fromkeys(tripwire.OUTPUTS, tripwire.DONE)
    for key in ("body", "route", "process_args"):
        assert tripwire.REFUSED[key] == before.get(key, 0) + 1
    (row,) = _rows(wired["db"], AuditLog)
    (alert,) = _rows(wired["db"], SecurityAlert)
    (_, _, context), = wired["sent"]["emails"]
    for details in (row.details, alert.details):
        assert details["evidence_refused"] == 3 and details["decoy_id"] == "env-decoy"
        assert not {"body", "route", "process_args"} & set(details)
    everything = json.dumps([row.details, alert.details, alert.message, context]) + "".join(wired["stderr"].lines)
    for secret in (HEX_TOKEN, ENV_SECRET, "a response body"):
        assert secret not in everything


def test_the_filter_keeps_only_its_fields_each_in_its_form():
    kept, refused = tripwire.filter_evidence({
        "user_id": uuid.UUID(USER_ID), "vault_id": USER_ID.upper(), "request_id": USER_ID, "decoy_id": "env-decoy",
        "route": "/api/vaults/{vault_id}/files", "method": "POST", "status": 403, "client_ip": " 2001:db8::1 ",
        "ip_via": "x-forwarded-for", "count": 0, "counts": {"hits": 3, "sessions": 1}, "event": "subprocess.Popen",
        "process_args": ["/usr/bin/curl", "-s", "http://203.0.113.9/x", "--fourth"],
        "deny_list_path": "/home/app/.ssh/id_ed25519",
    }, strict=False)
    assert refused == 0
    assert kept["user_id"] == kept["vault_id"] == kept["request_id"] == USER_ID
    assert kept["client_ip"] == "2001:db8::1"
    assert kept["process_args"] == ["/usr/bin/curl", "-s", "http://203.0.113.9/x"]
    assert set(kept) == set(tripwire.FIELDS)


@pytest.mark.parametrize("key, value", [
    ("user_id", USER_ID.replace("-", "")),                  # 32 hex digits: a token's shape, not an id's
    ("user_id", "not-an-id"),
    ("decoy_id", "Env Decoy"),
    ("decoy_id", HEX_TOKEN[:20]),
    ("route", "/api/vaults/" + USER_ID + "/files"),         # a path requested, not the route's template
    ("route", "api/no-slash"),
    ("route", "/" + "a" * 200),
    ("method", "get"),
    ("status", 700),
    ("status", True),
    ("client_ip", "203.0.113"),
    ("ip_via", "Direct Line"),
    ("count", -1),
    ("count", True),
    ("count", "3"),
    ("counts", {"Hits": 1}),
    ("counts", {"hits": "1"}),
    ("event", "an event\nwith a second line"),
    ("process_args", "/bin/sh -c id"),
    ("process_args", ["/bin/sh", "eyJhbGciOiJIUzI1NiJ9abc"]),
    ("deny_list_path", "/etc/passwd"),
    ("deny_list_path", "/root/../etc/passwd"),
    ("deny_list_path", "/rootkit"),
    ("password", "x"),
    ("authorization", "Bearer x"),
    (1, "x"),
])
def test_a_field_outside_the_list_or_its_form_is_refused(key, value):
    kept, refused = tripwire.filter_evidence({key: value}, strict=False)
    assert (kept, refused) == ({}, 1)
    with pytest.raises(tripwire.EvidenceRefused):
        tripwire.filter_evidence({key: value}, strict=True)


def test_evidence_that_is_not_named_fields_is_refused():
    assert tripwire.filter_evidence(["route", "/x"], strict=False) == ({}, 1)
    assert tripwire.filter_evidence(None, strict=False) == ({}, 0)


def test_the_deny_list_names_the_files_no_part_of_the_vault_opens():
    for path in ("/etc/shadow", "/proc/1/environ", "/proc/self/mem", "/var/run/docker.sock", "/run/secrets/db",
                 "/root/.bash_history", "/app/keys/audit.key", "/home/app/.ssh/authorized_keys"):
        assert tripwire.on_deny_list(path), path
    for path in ("/etc/passwd", "/proc/1/status", "/rootkit", "/app/keystore", "/app/static/app.js"):
        assert not tripwire.on_deny_list(path), path


def test_an_unknown_detector_or_severity_raises_in_a_test_run(monkeypatch):
    monkeypatch.setitem(tripwire.DETECTORS, DETECTOR.id, DETECTOR)
    with pytest.raises(tripwire.UnknownDetector):
        tripwire.emit("no_such_detector", tripwire.WARNING, {})
    with pytest.raises(ValueError):
        tripwire.emit(DETECTOR.id, "loud", {})


def test_outside_a_test_run_an_unknown_detector_reaches_the_error_output_only(wired, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    before = tripwire.UNKNOWN["no_such_detector"]
    out = tripwire.emit("no_such_detector", tripwire.WARNING, {"count": 1})
    assert out.outputs == dict(dict.fromkeys(tripwire.OUTPUTS, tripwire.SKIPPED), stderr=tripwire.DONE)
    assert tripwire.UNKNOWN["no_such_detector"] == before + 1
    assert wired["calls"] == ["stderr"] and not _rows(wired["db"], AuditLog)
    # An unknown severity is told as a warning.
    tripwire.emit(DETECTOR.id, "loud", {"count": 1})
    assert [a.severity for a in _rows(wired["db"], SecurityAlert)] == ["warning"]


def test_the_email_goes_once_for_a_detector_and_a_severity_within_the_cooldown(wired, monkeypatch):
    emails = wired["sent"]["emails"]
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE).outputs["email"] == tripwire.DONE
    # The same alert again: counted on the alert already open, and no email.
    again = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    assert again.outputs["email"] == tripwire.SKIPPED and len(emails) == 1
    (alert,) = _rows(wired["db"], SecurityAlert)
    assert alert.details["repeat_count"] == 2
    # From another process, which emailed nothing yet: the alert is still a repeat, so no email either.
    monkeypatch.setattr(tripwire, "_last_email", {})
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE).outputs["email"] == tripwire.SKIPPED
    assert len(emails) == 1 and len(_rows(wired["db"], SecurityAlert)) == 1
    # A new alert from another address, within this process's cool-down for the detector and severity: no email.
    monkeypatch.setattr(tripwire, "_last_email", {(DETECTOR.id, tripwire.WARNING): tripwire.time.monotonic()})
    other = dict(EVIDENCE, client_ip="198.51.100.4")
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, other).outputs["email"] == tripwire.SKIPPED
    assert len(_rows(wired["db"], SecurityAlert)) == 2 and len(emails) == 1
    # Another severity is its own alert and its own email.
    assert tripwire.emit(DETECTOR.id, tripwire.CRITICAL, EVIDENCE).outputs["email"] == tripwire.DONE
    assert len(emails) == 2
    # Once the cool-down has passed, a new alert is emailed again.
    monkeypatch.setattr(tripwire, "cooldown_seconds", lambda: 0)
    third = dict(EVIDENCE, client_ip="198.51.100.5")
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, third).outputs["email"] == tripwire.DONE
    assert len(emails) == 3


def test_the_email_says_nothing_personal():
    text = tripwire.email_text(DETECTOR, tripwire.WARNING, tripwire.filter_evidence(EVIDENCE, strict=True)[0])
    assert DETECTOR.label in text and DETECTOR.meaning in text and "warning" in text
    for seen in ("env-decoy", "GET", "/api/vaults/{vault_id}/files", "200", "response.body"):
        assert seen in text
    for personal in (ADDRESS, USER_ID, "direct"):
        assert personal not in text


def test_the_row_is_signalled_once_by_its_own_step_not_again_by_its_commit(wired, monkeypatch, db_factory):
    # A factory that listens for committed audit rows, as the application's does (app/core/database.py).
    assert audit_signal.install(db_factory)
    out = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    assert wired["sent"]["signals"] == [(out.row_id, "security")]


def test_the_error_output_line_never_reads_the_recording_policy(monkeypatch):
    def unreadable():
        raise AssertionError("read the recording policy")
    monkeypatch.setattr(audit_privacy, "current", unreadable)
    monkeypatch.setattr(audit_privacy._cache, "policy", None)
    assert audit_privacy.for_output(audit_privacy.ADDRESS, ADDRESS, cached_only=True) == "(not recorded)"
    monkeypatch.setattr(audit_privacy._cache, "policy", audit_privacy.DEFAULT_POLICY)
    shown = audit_privacy.for_output(audit_privacy.ADDRESS, ADDRESS, cached_only=True)
    monkeypatch.setattr(audit_privacy, "current", lambda: audit_privacy.DEFAULT_POLICY)
    assert shown == audit_privacy.for_output(audit_privacy.ADDRESS, ADDRESS)


def test_register_takes_only_a_well_formed_detector(monkeypatch):
    monkeypatch.setattr(tripwire, "DETECTORS", {})
    assert tripwire.register(DETECTOR) is DETECTOR and tripwire.DETECTORS == {DETECTOR.id: DETECTOR}
    for bad in (DETECTOR._replace(id="Bad Id"), DETECTOR._replace(action="login_failure"),
                DETECTOR._replace(label="a {placeholder}"), DETECTOR._replace(meaning=""),
                DETECTOR._replace(meaning="two\nlines"), DETECTOR._replace(status="refused")):
        with pytest.raises(ValueError):
            tripwire.register(bad)
    assert tripwire.DETECTORS == {DETECTOR.id: DETECTOR}


def test_each_action_is_catalogued_as_security_and_pinned_for_the_catalog_test():
    from test_audit_catalog import COMPUTED

    assert COMPUTED[("app/core/tripwire.py", "_write_audit_row", "_ROW_ACTION.get(kind) or detector.action")] == (
        tripwire.ACTIONS + (tripwire.EXPECTED,))
    for action in tripwire.ACTIONS + (tripwire.EXPECTED,):
        entry = audit_catalog.lookup(action)
        assert entry is not None and entry.category == "security" and entry.automatic, action
        assert audit_signal.category_of(action) == "security"


def test_the_email_is_locked_and_says_what_fired():
    spec = email_actions.SPEC_BY_KEY[tripwire.EMAIL_ACTION]
    assert spec["category"] == email_actions.LOCKED
    assert "{{action.change}}" in spec["default_body_html"] and "{{action.when}}" in spec["default_body_html"]


def test_a_different_decoy_within_the_cooldown_is_an_alert_of_its_own(wired):
    """Two decoys leaking from one address inside the cool-down are two leaks: each has an open alert, and a repeat
    of either is counted on its own alert, never on the other's."""
    first = tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE)
    second = tripwire.emit(DETECTOR.id, tripwire.WARNING, dict(EVIDENCE, decoy_id="row-decoy"))
    assert second.alert_id != first.alert_id
    again = tripwire.emit(DETECTOR.id, tripwire.WARNING, dict(EVIDENCE, decoy_id="row-decoy"))
    assert again.alert_id == second.alert_id
    # The first decoy again, though its alert is no longer the newest: still counted on its own.
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, EVIDENCE).alert_id == first.alert_id
    alerts = {a.details["decoy_id"]: a for a in _rows(wired["db"], SecurityAlert)}
    assert set(alerts) == {"env-decoy", "row-decoy"}
    assert alerts["env-decoy"].details["repeat_count"] == 2
    assert alerts["row-decoy"].details["repeat_count"] == 2
    # A detection that names no decoy folds as before: on the detector, the severity and the address.
    plain = {k: v for k, v in EVIDENCE.items() if k != "decoy_id"}
    one = tripwire.emit(DETECTOR.id, tripwire.WARNING, plain)
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, plain).alert_id == one.alert_id
    assert one.alert_id not in (first.alert_id, second.alert_id)
    # One decoy found in another place (its event) is the same leak: a repeat on its alert.
    assert tripwire.emit(DETECTOR.id, tripwire.WARNING, dict(EVIDENCE, event="request.query")).alert_id == \
        first.alert_id


def test_two_servers_missing_their_heartbeat_within_the_cooldown_are_two_alerts(wired, monkeypatch):
    """The heartbeat's detections carry no decoy and no address: only their event says which server stopped. The web
    server's and the SFTP server's found missing at one reading are two alerts, each counting its own repeats; the
    decoy detectors still fold a decoy found in another place into its alert."""
    from app.core import response_tripwire, tripwire_heartbeat
    beat = tripwire_heartbeat.DETECTOR
    assert beat.fold_on == ("event",)
    assert response_tripwire.RESPONSE_DETECTOR.fold_on == response_tripwire.PRESENTED_DETECTOR.fold_on == (
        "decoy_id",)
    monkeypatch.setitem(tripwire.DETECTORS, beat.id, beat)
    web = tripwire.emit(beat.id, tripwire.WARNING, {"event": "web_heartbeat_missing"})
    sftp = tripwire.emit(beat.id, tripwire.WARNING, {"event": "sftp_heartbeat_missing"})
    assert web.alert_id and sftp.alert_id and sftp.alert_id != web.alert_id
    assert tripwire.emit(beat.id, tripwire.WARNING, {"event": "web_heartbeat_missing"}).alert_id == web.alert_id
    alerts = {a.details["event"]: a for a in _rows(wired["db"], SecurityAlert) if a.event_type == "tripwire_heartbeat"}
    assert set(alerts) == {"web_heartbeat_missing", "sftp_heartbeat_missing"}
    assert alerts["web_heartbeat_missing"].details["repeat_count"] == 2
    assert "repeat_count" not in alerts["sftp_heartbeat_missing"].details


@pytest.mark.parametrize("fold_on", [("client_ip",), ("not_a_field",), ["decoy_id"]])
def test_a_detector_folds_repeats_only_on_fields_the_alert_keeps(fold_on, monkeypatch):
    # A copy of the list, so a registration this test lets through stays out of every other test.
    monkeypatch.setattr(tripwire, "DETECTORS", dict(tripwire.DETECTORS))
    with pytest.raises(ValueError, match="folds repeats"):
        tripwire.register(DETECTOR._replace(id="fold_test", fold_on=fold_on))
    assert "fold_test" not in tripwire.DETECTORS


def test_the_severities_and_the_cooldown_are_the_alerts():
    assert tripwire.SEVERITIES == (SecurityAlertLevel.INFO, SecurityAlertLevel.WARNING, SecurityAlertLevel.CRITICAL)
    assert tripwire.cooldown_seconds() == SecurityMonitor(None).alert_cooldown_seconds
