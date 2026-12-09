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
ACTIONS), a label and one line saying what an alert from it usually means.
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
ACTIONS = (RESPONSE_HIT, DECOY_PRESENTED, SELF_TEST)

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


DETECTORS: Dict[str, Detector] = {}


class EvidenceRefused(ValueError):
    """A field of a detection's evidence was refused, in a test run. Names the field, never its value."""


class UnknownDetector(LookupError):
    """A detection named no registered detector, in a test run."""


class Emitted(NamedTuple):
    outputs: Dict[str, str]          # output -> DONE, SKIPPED or FAILED
    refused: int = 0                 # evidence fields refused
    row_id: Optional[str] = None     # the audit row's id
    alert_id: Optional[str] = None   # the security alert's id


# What went wrong, for diagnosis and tests: refused evidence by field, failed outputs by output, detections that named
# no detector.
_counts_lock = threading.Lock()
REFUSED: Counter = Counter()
FAILURES: Counter = Counter()
UNKNOWN: Counter = Counter()


def register(detector: Detector) -> Detector:
    """Make a detector known to emit. A detector registered again replaces the one before (a module imported
    again)."""
    if not (isinstance(detector.id, str) and _ID.fullmatch(detector.id)):
        raise ValueError("a detector's id is a lower-case name of 2 to 40 letters, digits and underscores")
    if detector.action not in ACTIONS:
        raise ValueError(f"detector {detector.id}: its action must be one of {ACTIONS}")
    for text in (detector.label, detector.meaning):
        if not (isinstance(text, str) and text.strip() and len(text) <= _LABEL_LIMIT) or set(text) & set("{}\r\n"):
            raise ValueError(f"detector {detector.id}: its label and meaning are one plain line each")
    if detector.status not in ("failure", "success"):
        raise ValueError(f"detector {detector.id}: its status is failure or success")
    DETECTORS[detector.id] = detector
    return detector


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


def _write_audit_row(detector: Detector, details: dict, address: Optional[str]) -> str:
    from app.core import audit_signal
    from app.services.audit_logger import AuditLogger
    db = _session()
    try:
        row = AuditLogger(db).build_row(action=detector.action, status=detector.status, resource_type="detector",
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


def _raise_alert(detector: Detector, severity: str, details: dict, address: Optional[str]) -> Tuple[str, bool]:
    """(the alert's id, whether it is new): a repeat within the cool-down is counted on the alert already open."""
    from app.core.security_records import ADDRESS_TOKEN
    from app.services.security_monitor import SecurityMonitor
    db = _session()
    try:
        message = f"{detector.label} (detector {detector.id}). What this usually means: {detector.meaning}"
        if address:
            message += f" From {ADDRESS_TOKEN}."
        alert = SecurityMonitor(db)._raise_alert(event_type="tripwire_" + detector.id, severity=severity,
                                                 message=message, ip_address=address, details=dict(details))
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


def _send_emails(detector: Detector, change: str, when: str) -> None:
    from app.core.email_actions import send_action_email
    from app.core.models import RoleEnum, User
    db = _session()
    try:
        admins = (db.query(User.email, User.username)
                  .filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all())
        for email, username in admins:
            if (email or "").strip():
                send_action_email(db, EMAIL_ACTION, recipient={"email": email.strip(), "username": username},
                                  action_context={"change": change, "when": when})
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
