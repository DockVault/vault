"""The one way a detector says that something is wrong: ``emit(detector_id, severity, evidence)``.

Every detection goes out the same five ways, in this order:

1. one line on the container's error output (``[tripwire] {...}``), written before anything that needs the
   database, so it is there when the database is not (run_combined.py keeps each child's error output in the log
   that Settings, Log access serves);
2. an audit row under the detector's action (app/core/audit_catalog.py, category "security"), so it is sealed into
   the audit chain and shows on the Activity page;
3. a security alert through SecurityMonitor._raise_alert, whose cool-down folds a repeat of the same alert into the
   one already open;
4. the Activity page's live signal for that row (app/core/audit_signal.py), sent here as a step of its own once the
   row is committed;
5. the locked email "Security detection" to every active administrator, when the alert is a new one (or could not be
   written) and this process sent none for the same detector and severity within the same cool-down.

Each output runs on its own: one that fails is counted (FAILURES), noted on the error output by its name and the
error's type, and never stops the others or reaches the caller.

What a detection may keep is decided here, before any output, by a fixed list of fields (FIELDS), each with its own
check: ids, a route template, the method, the status, the client address and how it was learned, a request id,
counts, an event's name, the first three arguments of a process start, and a path from the deny list. A field not on
the list, or one whose value fails its check (too long, holding what looks like a token, or the value of an
environment variable), is dropped and counted (REFUSED), and the detection still goes out with the rest. A value
written here is read again by people who may not see the secret it guards: the log, the Activity page and the audit
export are themselves responses. In a test run (pytest sets PYTEST_CURRENT_TEST) a refused field, an unknown
detector or an unknown severity raises instead, so a test that emits a value it should not fails loudly.

A detector registers itself once with ``register(Detector(...))``: its stable id, the audit action it writes (one of
ACTIONS), a label, one line saying what an alert from it usually means, and the evidence its self-test sends: a value
made for the test, never a real one. Every detector has a self-test (a test fails for one that has none), and
``self_test(detector_id)`` sends it out every way a detection goes, as the host's ``dockvault.py tripwire test`` asks,
recorded as a test (SELF_TEST, an alert of its own, the email saying so) and reporting what became of each output.
The modules that register detectors are listed in DETECTOR_MODULES (``load_detectors``).

An administrator can mark a detection expected (app/core/tripwire_expected.py): while the entry lasts, a detection of
its detector whose evidence holds every field of the entry's match is recorded as expected (an audit row under
EXPECTED naming the entry, and its signal) after the line on the error output, and raises no alert and no email. A
lookup that fails counts for nothing: the detection goes out as an alert.

Each detector of MODE_DETECTORS has a mode, a setting of the settings registry (app/core/settings_registry.py) on
Settings, Activity and records, that ``mode(detector_id)`` reads: off (the detector does not run), observe (the
default: it records each detection and lets the request go on) or block. Block is not available in this release: the
panel refuses it, saying so, and records the attempt (MODE_REFUSED_ACTION); a .env line that sets it stops the start;
a stored value of it is never in force. A change asks for a fixed step-up of its own (MODE_STEP_UP), and
SETTINGS_LOCKED_KEYS can lock each mode at its .env value by its key, by the group MODE_GROUP, or by ``*``.
"""
from __future__ import annotations

import ipaddress
import json
import os
import posixpath
import re
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Tuple

# The audit actions a detection writes. Each is in app/core/audit_catalog.py under "security".
RESPONSE_HIT = "tripwire_response_hit"
DECOY_PRESENTED = "tripwire_decoy_presented"
SELF_TEST = "tripwire_self_test"
# A server process whose heartbeat went missing (app/core/tripwire_heartbeat.py).
HEARTBEAT_MISSING = "tripwire_heartbeat_missing"
ACTIONS = (RESPONSE_HIT, DECOY_PRESENTED, SELF_TEST, HEARTBEAT_MISSING)
# A detection that matched an entry an administrator marked expected (app/core/tripwire_expected.py): recorded, not
# alerted. No detector writes it as its own action.
EXPECTED = "tripwire_expected"

# The locked email every active administrator is sent (app/core/email_actions.py).
EMAIL_ACTION = "tripwire_alert"

# A detection's severity, as a security alert's (SecurityAlertLevel in app/services/security_monitor.py).
INFO, WARNING, CRITICAL = "info", "warning", "critical"
SEVERITIES = (INFO, WARNING, CRITICAL)

# The outputs, in the order they are written, and what became of each.
OUTPUTS = ("stderr", "audit_row", "alert", "signal", "email")
DONE, SKIPPED, FAILED = "done", "skipped", "failed"

# The prefix of each line on the error output.
LINE_PREFIX = "[tripwire] "

# The cool-down of an email, as SecurityMonitor reads its alerts' (alert_cooldown_seconds), in seconds.
DEFAULT_COOLDOWN_SECONDS = 300

_ID = re.compile(r"[a-z][a-z0-9_]{1,39}")
_LABEL_LIMIT = 120


class Detector(NamedTuple):
    id: str          # stable: settings, alerts and allowlist entries name a detector by it
    action: str      # the audit action its detections write (one of ACTIONS)
    label: str       # what fired, as an administrator reads it
    meaning: str     # one line: what an alert from it usually means
    status: str = "failure"     # the audit row's status
    # The evidence its self-test sends (self_test): fields the filter keeps whole, with values made for the test.
    self_test: Optional[Mapping[str, Any]] = None
    # The fields of the evidence (FIELDS) a repeat within the cool-down must share to be counted on an alert already
    # open: by default the decoy, so a second decoy leaking is an alert of its own while one decoy found in another
    # place (its event) is the same leak. A detector whose event names what failed sets its own.
    fold_on: Tuple[str, ...] = ("decoy_id",)


DETECTORS: Dict[str, Detector] = {}

# The modules that register detectors when they are imported (load_detectors). A test fails for a module of the app
# that registers one and is not listed here.
DETECTOR_MODULES = ("app.core.tripwire_heartbeat", "app.core.response_tripwire")


class EvidenceRefused(ValueError):
    """A field of a detection's evidence was refused, in a test run. Names the field, never its value."""


class UnknownDetector(LookupError):
    """A detection named no registered detector, in a test run."""


class Emitted(NamedTuple):
    outputs: Dict[str, str]          # output -> DONE, SKIPPED or FAILED
    refused: int = 0                 # evidence fields refused
    row_id: Optional[str] = None     # the audit row's id
    alert_id: Optional[str] = None   # the security alert's id
    expected: Optional[str] = None   # the id of the entry marked expected it matched, if it matched one


# What went wrong, for diagnosis and tests: refused evidence by field, failed outputs by output, detections that named
# no detector.
_counts_lock = threading.Lock()
REFUSED: Counter = Counter()
FAILURES: Counter = Counter()
UNKNOWN: Counter = Counter()


def counts() -> Dict[str, Dict[str, int]]:
    """A copy of this process's counts, taken under their lock: fields refused, outputs failed, unknown detectors."""
    with _counts_lock:
        return {"refused": dict(REFUSED), "failures": dict(FAILURES), "unknown": dict(UNKNOWN)}


def register(detector: Detector) -> Detector:
    """Make a detector known to emit. A detector registered again replaces the one before (a module imported
    again)."""
    if not (isinstance(detector.id, str) and _ID.fullmatch(detector.id)):
        raise ValueError("a detector's id is a lower-case name of 2 to 40 letters, digits and underscores")
    if detector.id.startswith("self_test"):
        raise ValueError("a detector's id does not start with self_test: a self-test's alert is named so")
    if detector.action not in ACTIONS:
        raise ValueError(f"detector {detector.id}: its action must be one of {ACTIONS}")
    for text in (detector.label, detector.meaning):
        if not (isinstance(text, str) and text.strip() and len(text) <= _LABEL_LIMIT) or set(text) & set("{}\r\n"):
            raise ValueError(f"detector {detector.id}: its label and meaning are one plain line each")
    if detector.status not in ("failure", "success"):
        raise ValueError(f"detector {detector.id}: its status is failure or success")
    if not (isinstance(detector.fold_on, tuple) and set(detector.fold_on) <= set(FIELDS) - {"client_ip"}):
        raise ValueError(f"detector {detector.id}: it folds repeats on fields of the evidence the alert keeps")
    if detector.self_test is not None:
        problem = self_test_problem(detector.self_test)
        if problem:
            raise ValueError(f"detector {detector.id}: {problem}")
    DETECTORS[detector.id] = detector
    return detector


def self_test_problem(evidence) -> Optional[str]:
    """Why ``evidence`` cannot be a detector's self-test, or None: it must be named fields, at least one, that the
    evidence filter keeps whole. Never raises."""
    if not isinstance(evidence, Mapping) or not evidence:
        return "its self-test is the evidence it sends, at least one field"
    try:
        kept, refused = filter_evidence(evidence, strict=True)
    except EvidenceRefused as refusal:
        return f"its self-test's evidence is refused ({refusal})"
    if refused or kept != dict(evidence):
        return "its self-test's evidence is not kept whole by the filter"
    return None


def load_detectors() -> Dict[str, Detector]:
    """Import every module of DETECTOR_MODULES, so each detector is registered; the detectors."""
    import importlib
    for name in DETECTOR_MODULES:
        importlib.import_module(name)
    return DETECTORS


def _strict() -> bool:
    """A test run: refusals raise. pytest sets PYTEST_CURRENT_TEST while it runs a test; nothing in the image does."""
    return "PYTEST_CURRENT_TEST" in os.environ


# --------------------------------------------------------------------------- the evidence filter

class _Refusal(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}")
_ROUTE = re.compile(r"/[A-Za-z0-9_{}/.:*<>\[\]-]{0,199}")
_METHOD = re.compile(r"[A-Z]{2,10}")
_IP_VIA = re.compile(r"[a-z][a-z0-9_-]{0,23}")
_EVENT = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,79}")
_COUNT_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}")
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# What a token, a key or an encoded secret looks like: a run of 16 or more hex digits; or a run of 20 or more
# characters of the base64 alphabets that mixes letters and digits, or of 40 or more whatever it mixes.
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{16,}")
_WORD_RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_MAX_TEXT = 200
_MAX_COUNT = 10 ** 12
_MAX_COUNTS = 16
_PROCESS_ARGS = 3

# An environment variable whose value is no secret and turns up in ordinary paths and names: a value holding it is
# not refused for that. Any other variable's value of 8 or more characters is.
_PLAIN_ENV = frozenset({"HOME", "PATH", "PWD", "OLDPWD", "HOSTNAME", "SHELL", "USER", "LOGNAME", "TERM", "TZ", "LANG",
                        "LANGUAGE", "TMPDIR", "TEMP", "TMP", "VIRTUAL_ENV", "PYTEST_CURRENT_TEST"})
_PLAIN_ENV_PREFIXES = ("LC_", "XDG_", "PYTHON")
_ENV_MIN_LENGTH = 8

# The files no part of the vault opens: their paths as a detection may name them. A path is on the list when it is
# one of these or under one, or matches a pattern below.
DENY_LIST = ("/etc/shadow", "/etc/gshadow", "/var/run/docker.sock", "/run/docker.sock", "/run/secrets", "/root",
             "/app/keys")
DENY_LIST_PATTERNS = (re.compile(r"/proc/[^/]+/(environ|mem)"), re.compile(r"/(?:.+/)?\.ssh/.+"))


def on_deny_list(path: str) -> bool:
    return (any(path == p or path.startswith(p + "/") for p in DENY_LIST)
            or any(rx.fullmatch(path) for rx in DENY_LIST_PATTERNS))


def _looks_like_a_token(text: str) -> bool:
    if _HEX_RUN.search(text):
        return True
    for match in _WORD_RUN.finditer(text):
        run = match.group()
        if len(run) >= 40 or (any(c.isdigit() for c in run) and any(c.isalpha() for c in run)):
            return True
    return False


def _holds_an_environment_value(text: str) -> bool:
    for name, value in list(os.environ.items()):
        if (len(value) >= _ENV_MIN_LENGTH and name.upper() not in _PLAIN_ENV
                and not name.upper().startswith(_PLAIN_ENV_PREFIXES) and value in text):
            return True
    return False


def _text(value, pattern: Optional[re.Pattern] = None, limit: int = _MAX_TEXT) -> str:
    if not isinstance(value, str):
        raise _Refusal("not text")
    if len(value) > limit:
        raise _Refusal("too long")
    if _CONTROL.search(value):
        raise _Refusal("holds a control character")
    if pattern is not None and not pattern.fullmatch(value):
        raise _Refusal("not of its form")
    if _looks_like_a_token(value):
        raise _Refusal("looks like a token")
    if _holds_an_environment_value(value):
        raise _Refusal("holds an environment value")
    return value


def _an_id(value) -> str:
    text = str(value) if isinstance(value, uuid.UUID) else value
    if not (isinstance(text, str) and _UUID.fullmatch(text)):
        raise _Refusal("not an id")
    return text.lower()


def _a_count(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= _MAX_COUNT:
        raise _Refusal("not a count")
    return value


def _counts(value) -> Dict[str, int]:
    if not isinstance(value, Mapping) or len(value) > _MAX_COUNTS:
        raise _Refusal("not counts")
    out = {}
    for name, count in value.items():
        if not (isinstance(name, str) and _COUNT_NAME.fullmatch(name)):
            raise _Refusal("a count's name is not a plain name")
        out[name] = _a_count(count)
    return out


def _status(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 100 <= value <= 599:
        raise _Refusal("not an HTTP status")
    return value


def _address(value) -> str:
    try:
        return str(ipaddress.ip_address(value.strip() if isinstance(value, str) else value))
    except (TypeError, ValueError):
        raise _Refusal("not an address") from None


def _process_args(value) -> List[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise _Refusal("not a list of arguments")
    return [_text(arg) for arg in value[:_PROCESS_ARGS]]


def _deny_list_path(value) -> str:
    path = _text(value, limit=256)
    if not path.startswith("/") or posixpath.normpath(path) != path or not on_deny_list(path):
        raise _Refusal("not a path on the deny list")
    return path


# field -> its check, which returns the value kept or raises _Refusal. Nothing else is kept.
FIELDS: Dict[str, Callable[[Any], Any]] = {
    "user_id": _an_id,
    "vault_id": _an_id,
    "request_id": _an_id,
    "decoy_id": lambda v: _text(v, _SLUG),
    "route": lambda v: _text(v, _ROUTE),
    "method": lambda v: _text(v, _METHOD),
    "status": _status,
    "client_ip": _address,
    "ip_via": lambda v: _text(v, _IP_VIA),
    "count": _a_count,
    "counts": _counts,
    "event": lambda v: _text(v, _EVENT),
    "process_args": _process_args,
    "deny_list_path": _deny_list_path,
}


def _shown_key(key) -> str:
    return key if isinstance(key, str) and _PLAIN_KEY.fullmatch(key) else "(a key that is not a plain name)"


def _refuse(key, reason: str, strict: bool) -> None:
    shown = _shown_key(key)
    with _counts_lock:
        REFUSED[shown] += 1
    if strict:
        raise EvidenceRefused(f"tripwire evidence refused: {shown}: {reason}")


def filter_evidence(evidence, *, strict: Optional[bool] = None) -> Tuple[Dict[str, Any], int]:
    """(the fields kept, how many were refused). Never raises outside a test run."""
    strict = _strict() if strict is None else strict
    if evidence is None:
        return {}, 0
    if not isinstance(evidence, Mapping):
        _refuse("(the evidence)", "not named fields", strict)
        return {}, 1
    kept: Dict[str, Any] = {}
    refused = 0
    for key, value in evidence.items():
        check = FIELDS.get(key) if isinstance(key, str) else None
        if check is None:
            _refuse(key, "not a field a detection may keep", strict)
            refused += 1
            continue
        try:
            kept[key] = check(value)
        except _Refusal as refusal:
            _refuse(key, refusal.reason, strict)
            refused += 1
    return kept, refused


# --------------------------------------------------------------------------- the outputs

def _session():
    """A session of this process's database. Raises before the process started its runtime (a detection then
    reaches the error output only)."""
    from app.core.database import started_session
    return started_session()


def _in_background(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, name="tripwire-email", daemon=True).start()


def _write_line(record: dict) -> None:
    stream = sys.stderr
    stream.write(LINE_PREFIX + json.dumps(record, sort_keys=True, ensure_ascii=True, default=str) + "\n")
    stream.flush()


def _note_failure(output: str, detector_id, exc: BaseException) -> None:
    with _counts_lock:
        FAILURES[output] += 1
    try:
        _write_line({"detector": str(detector_id)[:40], "output": output, "failed": type(exc).__name__})
    except Exception:  # noqa: BLE001 - the error output itself may be gone
        pass


def _quietly(fn: Callable[[], Any]) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001 - a rollback or a close on a database that is gone
        pass


def _guarded(output: str, detector_id, fn: Callable, *args):
    """(DONE, what fn returned), or (FAILED, None) when it raised: one output never stops another."""
    try:
        return DONE, fn(*args)
    except Exception as exc:  # noqa: BLE001
        _note_failure(output, detector_id, exc)
        return FAILED, None


def _write_stderr(detector_id, severity, action, kept, address, refused) -> None:
    record = {"detector": detector_id, "severity": severity, "action": action, "evidence": kept, "refused": refused}
    if address:
        from app.core import audit_privacy
        record["address"] = audit_privacy.for_output(audit_privacy.ADDRESS, address, cached_only=True)
    _write_line(record)


def _details(detector: Detector, severity: str, kept: dict, refused: int) -> dict:
    details = {"detector": detector.id, "severity": severity}
    details.update(kept)
    if refused:
        details["evidence_refused"] = refused
    return details


def _write_audit_row(detector: Detector, details: dict, address: Optional[str], kind: str = "") -> str:
    """The audit row, under the detector's action, or EXPECTED or SELF_TEST for a detection of that ``kind``."""
    from app.core import audit_signal
    from app.services.audit_logger import AuditLogger
    db = _session()
    try:
        row = AuditLogger(db).build_row(action=_ROW_ACTION.get(kind) or detector.action,
                                        status="success" if kind else detector.status, resource_type="detector",
                                        resource_id=detector.id, ip_address=address, details=details)
        row_id = str(row.id)
        db.add(row)
        db.flush()
        # Its signal is the fourth output, sent once the row is committed, not by the commit.
        audit_signal.take(db)
        db.commit()
        return row_id
    except BaseException:
        _quietly(db.rollback)
        raise
    finally:
        _quietly(db.close)


def _raise_alert(detector: Detector, severity: str, details: dict, address: Optional[str],
                 kind: str = "") -> Tuple[str, bool]:
    """(the alert's id, whether it is new): a repeat within the cool-down is counted on the alert already open with
    the same values of the detector's fold_on (by default the decoy), so a second decoy leaking is an alert of its
    own, never a repeat of the first. A self-test's alert has an event type of its own (SELF_TEST_EVENT and the
    detector's id), so it never folds into a detection's alert, nor one into it."""
    from app.core.security_records import ADDRESS_TOKEN
    from app.services.security_monitor import SecurityMonitor
    db = _session()
    try:
        if kind == SELF_TEST_KIND:
            event_type = SELF_TEST_EVENT + detector.id
            message = (f"Self-test of the detector {detector.id} ({detector.label}): nothing was detected. It shows "
                       "that a detection reaches the security alerts, the Activity page and the administrators' "
                       "email.")
        else:
            event_type = "tripwire_" + detector.id
            message = f"{detector.label} (detector {detector.id}). What this usually means: {detector.meaning}"
        if address:
            message += f" From {ADDRESS_TOKEN}."
        alert = SecurityMonitor(db)._raise_alert(event_type=event_type, severity=severity,
                                                 message=message, ip_address=address, details=dict(details),
                                                 fold_on=detector.fold_on)
        return str(alert.id), "repeat_count" not in dict(alert.details or {})
    except BaseException:
        _quietly(db.rollback)
        raise
    finally:
        _quietly(db.close)


def _signal(row_id: str, action: str) -> None:
    from app.core import audit_signal
    audit_signal.enqueue(row_id, audit_signal.category_of(action))


def cooldown_seconds() -> int:
    """The alerts' cool-down, as SecurityMonitor reads it."""
    from app.core.config import settings
    return int(getattr(settings, "security_alert_cooldown_seconds", DEFAULT_COOLDOWN_SECONDS))


_email_lock = threading.Lock()
_last_email: Dict[Tuple[str, str], float] = {}


def _email_due(detector_id: str, severity: str) -> bool:
    """Whether this process may email this detection now: none for the same detector and severity within the
    cool-down. Records the email when it may."""
    now = time.monotonic()
    with _email_lock:
        last = _last_email.get((detector_id, severity))
        if last is not None and now - last < cooldown_seconds():
            return False
        _last_email[(detector_id, severity)] = now
        return True


# What the email may say of the evidence: nothing personal, nothing an address names.
_EMAILED = (("decoy_id", "decoy"), ("method", "method"), ("route", "route"), ("status", "status"),
            ("event", "event"), ("count", "count"))


def email_text(detector: Detector, severity: str, kept: dict) -> str:
    seen = "; ".join(f"{word} {kept[key]}" for key, word in _EMAILED if key in kept)
    text = (f"{detector.label} (detector {detector.id}, severity {severity}). "
            f"What this usually means: {detector.meaning}")
    return text + (f" Seen: {seen}." if seen else "")


def _send_emails(detector: Detector, change: str, when: str) -> int:
    """Email every active administrator who has an address; how many emails were handed to the mail server."""
    from app.core.email_actions import send_action_email
    from app.core.models import RoleEnum, User
    db = _session()
    sent = 0
    try:
        admins = (db.query(User.email, User.username)
                  .filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all())
        for email, username in admins:
            if (email or "").strip():
                if send_action_email(db, EMAIL_ACTION, recipient={"email": email.strip(), "username": username},
                                     action_context={"change": change, "when": when}):
                    sent += 1
        return sent
    finally:
        _quietly(db.close)


def _queue_email(detector: Detector, severity: str, kept: dict) -> bool:
    """Start the email on its own thread, when it is due (_email_due); whether it was."""
    if not _email_due(detector.id, severity):
        return False
    change = email_text(detector, severity, kept)
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def run():
        try:
            _send_emails(detector, change, when)
        except Exception as exc:  # noqa: BLE001 - the email goes on its own thread; nothing waits for it
            _note_failure("email", detector.id, exc)

    _in_background(run)
    return True


# --------------------------------------------------------------------------- emit

# What a detection is, for the outputs: one a detector saw (""), one that matched an entry marked expected, or a
# detector's self-test. The audit action each but the first writes instead of the detector's own.
EXPECTED_KIND, SELF_TEST_KIND = "expected", "self_test"
_ROW_ACTION = {EXPECTED_KIND: EXPECTED, SELF_TEST_KIND: SELF_TEST}
# The event type of a self-test's alert, before the detector's id.
SELF_TEST_EVENT = "tripwire_self_test_"


def emit(detector_id: str, severity: str, evidence: Optional[Mapping[str, Any]] = None) -> Emitted:
    """Send a detection out every way (see the module's docstring). Never raises outside a test run."""
    strict = _strict()
    if strict:
        return _emit(detector_id, severity, evidence, strict)
    try:
        return _emit(detector_id, severity, evidence, strict)
    except Exception as exc:  # noqa: BLE001 - a detection never fails the code that noticed it
        _note_failure("emit", detector_id, exc)
        return Emitted({name: FAILED for name in OUTPUTS})


def _expected_entry(detector: Detector, kept: dict, address: Optional[str]) -> Optional[str]:
    """The id of an entry marked expected that this detection matches, or None (app/core/tripwire_expected.py)."""
    from app.core import tripwire_expected
    db = _session()
    try:
        return tripwire_expected.find(db, detector.id, kept, address)
    finally:
        _quietly(db.rollback)
        _quietly(db.close)


def _emit(detector_id, severity, evidence, strict: bool) -> Emitted:
    detector = DETECTORS.get(detector_id) if isinstance(detector_id, str) else None
    if detector is None and strict:
        raise UnknownDetector(f"no detector is registered as {_shown_key(detector_id)}")
    if severity not in SEVERITIES:
        if strict:
            raise ValueError(f"a detection's severity is one of {SEVERITIES}")
        severity = WARNING
    kept, refused = filter_evidence(evidence, strict=strict)
    address = kept.pop("client_ip", None)
    shown_id = detector.id if detector is not None else _shown_key(detector_id)
    outputs = dict.fromkeys(OUTPUTS, SKIPPED)

    # 1. The error output, first: it needs no database.
    outputs["stderr"], _ = _guarded("stderr", shown_id, _write_stderr, shown_id, severity,
                                    detector.action if detector is not None else None, kept, address, refused)
    if detector is None:
        with _counts_lock:
            UNKNOWN[shown_id] += 1
        return Emitted(outputs, refused)

    details = _details(detector, severity, kept, refused)
    # An entry an administrator marked expected that this detection matches: then it is recorded, not alerted. A
    # lookup that fails counts for nothing.
    _, expected = _guarded("expected", detector.id, _expected_entry, detector, kept, address)
    if expected is not None:
        details["expected_entry"] = expected
        outputs["audit_row"], row_id = _guarded("audit_row", detector.id, _write_audit_row, detector, details,
                                                address, EXPECTED_KIND)
        if row_id is not None:
            outputs["signal"], _ = _guarded("signal", detector.id, _signal, row_id, EXPECTED)
        return Emitted(outputs, refused, row_id, None, expected)

    # 2. The audit row.
    outputs["audit_row"], row_id = _guarded("audit_row", detector.id, _write_audit_row, detector, details, address)
    # 3. The security alert.
    outputs["alert"], raised = _guarded("alert", detector.id, _raise_alert, detector, severity, details, address)
    alert_id, alert_new = raised if raised is not None else (None, None)
    # 4. The Activity page's signal for the row, once it is committed.
    if row_id is not None:
        outputs["signal"], _ = _guarded("signal", detector.id, _signal, row_id, detector.action)
    # 5. The email: for a new alert (or when the alert could not be written), at most one per detector and severity
    # in the cool-down from this process.
    if alert_new is not False:
        outputs["email"], queued = _guarded("email", detector.id, _queue_email, detector, severity, kept)
        if outputs["email"] == DONE and not queued:
            outputs["email"] = SKIPPED
    return Emitted(outputs, refused, row_id, alert_id)


# --------------------------------------------------------------------------- self-test

class SelfTested(NamedTuple):
    detector: str
    label: str
    outputs: Dict[str, str]          # output -> DONE, SKIPPED or FAILED
    row_id: Optional[str] = None     # the audit row's id (SELF_TEST)
    alert_id: Optional[str] = None   # the self-test's security alert's id
    alert_new: Optional[bool] = None  # whether that alert is new, or a repeat counted on one already open
    emails: int = 0                  # how many administrators' emails were handed to the mail server


def self_test_text(detector: Detector) -> str:
    """What the self-test's email says, in place of what a detection saw."""
    return (f"Self-test of the detector {detector.id} ({detector.label}): nothing was detected. This email shows "
            "that a detection reaches the administrators' mailboxes.")


def _email_now(detector: Detector) -> int:
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return _send_emails(detector, self_test_text(detector), when)


def self_test(detector_id: str) -> SelfTested:
    """Send the detector's self-test out every way a detection goes, and say what became of each output: the line on
    the error output, an audit row under SELF_TEST, an alert of its own (info), the Activity page's signal, and the
    email to every active administrator, sent now (never left to a thread, and never held back by the cool-down or
    by an entry marked expected), so the answer says whether it went. Raises UnknownDetector for a detector that is
    not registered, and LookupError for one with no self-test."""
    detector = DETECTORS.get(detector_id) if isinstance(detector_id, str) else None
    if detector is None:
        raise UnknownDetector(f"no detector is registered as {_shown_key(detector_id)}")
    if detector.self_test is None:
        raise LookupError(f"the detector {detector.id} has no self-test")
    kept, refused = filter_evidence(detector.self_test, strict=True)
    address = kept.pop("client_ip", None)
    outputs = dict.fromkeys(OUTPUTS, SKIPPED)
    outputs["stderr"], _ = _guarded("stderr", detector.id, _write_stderr, detector.id, INFO, SELF_TEST, kept,
                                    address, refused)
    details = _details(detector, INFO, kept, refused)
    outputs["audit_row"], row_id = _guarded("audit_row", detector.id, _write_audit_row, detector, details, address,
                                            SELF_TEST_KIND)
    outputs["alert"], raised = _guarded("alert", detector.id, _raise_alert, detector, INFO, details, address,
                                        SELF_TEST_KIND)
    alert_id, alert_new = raised if raised is not None else (None, None)
    if row_id is not None:
        outputs["signal"], _ = _guarded("signal", detector.id, _signal, row_id, SELF_TEST)
    outputs["email"], sent = _guarded("email", detector.id, _email_now, detector)
    if outputs["email"] == DONE and not sent:
        outputs["email"] = SKIPPED
    return SelfTested(detector.id, detector.label, outputs, row_id, alert_id, alert_new, sent or 0)


# --------------------------------------------------------------------------- modes

# What a detector does when it fires: off, it does not run; observe, it records each detection (emit) and lets the
# request go on; block, it would stop the request too, which this release does not offer.
OFF, OBSERVE, BLOCK = "off", "observe", "block"
MODES = (OFF, OBSERVE, BLOCK)
DEFAULT_MODE = OBSERVE
# The refusal of block, in the panel (400) and at the start (a .env line that sets it).
BLOCK_REFUSED = ("block is not available in this release: a detector is off, or observes (it records each detection, "
                 "alerts the administrators and lets the request go on)")
# The modes' group on Settings, Activity and records, which SETTINGS_LOCKED_KEYS can name to lock them all; the fixed
# step-up a change of one asks for (app/core/second_factor_actions.py); the release they arrived in.
MODE_GROUP = "tripwire"
MODE_STEP_UP = "admin.detection.write"
MODE_SINCE = "0.38.1"
# The audit action a refused change of a mode to block writes (app/core/audit_catalog.py, "security").
MODE_REFUSED_ACTION = "tripwire_mode_refused"

# The detectors that have a mode, by id: (label, what it watches for, what observe lets through). Each has the setting
# mode_key(id), a field of that name in app/core/config.py, its .env line in .env.example (the name upper-cased), and
# that line kept by dockvault.py (DETECTION_ENV_KEYS).
MODE_DETECTORS: Dict[str, Tuple[str, str, str]] = {
    "response_hit": ("Decoy value in a response", "a response carries one of the decoys' values",
                     "lets the response go out"),
    "decoy_presented": ("Decoy value in a request", "a request sends one of the decoys' values",
                        "lets the request go on"),
}


def mode_key(detector_id: str) -> str:
    """The setting that holds the mode of the detector ``detector_id``, and the name of its field in
    app/core/config.py (.env spells it upper-cased)."""
    return "tripwire_mode_" + detector_id


def _no_block(value) -> Optional[str]:
    return BLOCK_REFUSED if value == BLOCK else None


def _mode_help(detector_id: str) -> str:
    _label, watches, lets = MODE_DETECTORS[detector_id]
    return (f"What the detector does when {watches}: observe (the default) records each detection, alerts the "
            f"administrators and {lets}; off stops the detector. block is not available in this release. Locked by "
            f"SETTINGS_LOCKED_KEYS (this key, {MODE_GROUP} or *) at {mode_key(detector_id).upper()} in .env.")


def mode(detector_id: str) -> str:
    """The mode in force for the detector ``detector_id``, OFF or OBSERVE, from this process's copy of the settings: an
    administrator's value unless SETTINGS_LOCKED_KEYS locks it, else the .env line, else observe. Never BLOCK in this
    release. A detector with no mode (not in MODE_DETECTORS), or a copy that cannot be read, gives observe; in a test
    run either raises instead."""
    strict = _strict()
    if not isinstance(detector_id, str) or detector_id not in MODE_DETECTORS:
        if strict:
            raise UnknownDetector(f"no detector has a mode as {_shown_key(detector_id)}")
        return DEFAULT_MODE
    try:
        from app.core import settings_registry as registry
        value = registry.resolve(mode_key(detector_id))
    except Exception:  # noqa: BLE001 - a detector never fails the code it watches
        if strict:
            raise
        return DEFAULT_MODE
    return value if value in (OFF, OBSERVE) else DEFAULT_MODE


def record_refused_mode(db, spec, value, why: str, user) -> None:
    """Record a change of a detector's mode to block that the panel refused (setting_changes.REFUSAL_RECORDERS): an
    audit row under MODE_REFUSED_ACTION, by the administrator who asked, naming the setting, the value asked for and
    the refusal. Nothing for another setting or another value."""
    if getattr(spec, "group", None) != MODE_GROUP or value != BLOCK:
        return
    from app.services.audit_logger import AuditLogger
    AuditLogger(db).log_action(action=MODE_REFUSED_ACTION, status="failure", user=user, resource_type="setting",
                               resource_id=spec.key, details={"key": spec.key, "new": value, "reason": why})


def _register_modes() -> None:
    """Each mode as a setting of the registry, and the record of a refused block. Safe to run again."""
    from app.core import setting_changes
    from app.core import settings_registry as registry
    for detector_id, (label, _watches, _lets) in MODE_DETECTORS.items():
        if not _ID.fullmatch(detector_id):
            raise ValueError(f"{detector_id!r} is not a detector's id")
        key = mode_key(detector_id)
        if key in registry._SPECS:
            continue
        registry.register(registry.SettingSpec(
            key=key, kind="enum", default=DEFAULT_MODE, env=key, choices=MODES, editable=registry.ADMIN,
            lockable=True, validate=_no_block, group=MODE_GROUP, label=label, help=_mode_help(detector_id),
            since=MODE_SINCE, level=registry.ADVANCED, page=registry.MANAGED_PAGE, step_up=MODE_STEP_UP))
    if record_refused_mode not in setting_changes.REFUSAL_RECORDERS:
        setting_changes.REFUSAL_RECORDERS.append(record_refused_mode)


_register_modes()
