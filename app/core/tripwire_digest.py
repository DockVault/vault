"""The weekly summary of the detectors: how often each one fired in the week, for every active administrator.

Once a week the pruner (app/core/retention.py, its job ``tripwire_digest``) counts, for each detector, what the audit
log recorded of it in the week before: its detections that went out as alerts, those that matched an entry an
administrator marked expected (app/core/tripwire_expected.py), and its self-tests; and how many entries marked
expected for it are in force. It records the summary as an audit row (DIGEST_ACTION, security, written by the server):
the week and those counts by detector, never more. When anything was counted, every active administrator with an
address is then sent the locked email "Weekly detection summary" (EMAIL_ACTION), which says the same in words: the
detectors, what each does (off or observe, for one that has a mode; a detector without one always runs) and the
counts; never an account, an address or a decoy's value. A week with nothing counted is recorded, and not emailed.

A summary is due once none was recorded in the last PERIOD_DAYS days. Its week runs from the end of the one before
(never more than MAX_DAYS back, so it only counts rows the audit table still holds as rows) to the pass's time, or
covers PERIOD_DAYS when there was none before. The row is committed before an email is sent, so a pass stopped
between the two sends nothing twice; an email that fails is not sent again. The pruner runs one pass at a time on
every host (its advisory lock), so each week is summarized once.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional

from app.core import tripwire

# The audit action of a summary (app/core/audit_catalog.py, "security").
DIGEST_ACTION = "tripwire_digest"
# The locked email every active administrator is sent (app/core/email_actions.py).
EMAIL_ACTION = "tripwire_digest"

PERIOD_DAYS = 7
# The longest week a summary counts: the shortest row window of the audit log (audit_archive.HOT_DAYS_LEAST), so the
# rows it counts are never in a compressed block.
MAX_DAYS = 31

# What a summary counts for each detector, as its details name each count.
DETECTIONS, EXPECTED, SELF_TESTS, ENTRIES = "detections", "expected_detections", "self_tests", "expected_entries"
KINDS = (DETECTIONS, EXPECTED, SELF_TESTS, ENTRIES)


class Summary(NamedTuple):
    since: datetime
    until: datetime
    counts: Dict[str, Dict[str, int]]      # kind -> detector's id -> count, every detector summarized in each kind
    row_id: Optional[str] = None           # the audit row's id
    emailed: bool = False                  # whether the email was started


def _iso(value: datetime) -> str:
    return value.isoformat() + "Z"


def _parse(value) -> Optional[datetime]:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1])
    except ValueError:
        return None
    return parsed if parsed.tzinfo is None else None


def due(db, now: datetime) -> Optional[datetime]:
    """When the week of a summary due now starts, or None when none is due: one was recorded within PERIOD_DAYS."""
    from app.core.models import AuditLog
    last = (db.query(AuditLog.timestamp, AuditLog.details)
            .filter(AuditLog.action == DIGEST_ACTION)
            .order_by(AuditLog.timestamp.desc()).first())
    if last is None:
        return now - timedelta(days=PERIOD_DAYS)
    details = last.details if isinstance(last.details, Mapping) else {}
    ended = _parse(details.get("until")) or last.timestamp
    if ended is None or now - ended < timedelta(days=PERIOD_DAYS):
        return None
    return max(ended, now - timedelta(days=MAX_DAYS))


def detector_ids(seen=()) -> List[str]:
    """The detectors a summary names: every registered one, and any other whose rows it counted, in order."""
    ids = set(tripwire.load_detectors())
    ids.update(i for i in seen if isinstance(i, str) and tripwire._ID.fullmatch(i))
    return sorted(ids)


def count(db, since: datetime, until: datetime, now: Optional[datetime] = None) -> Dict[str, Dict[str, int]]:
    """For each kind (KINDS), each detector's count: its rows in the audit log from ``since`` to ``until`` (alerts,
    those marked expected, self-tests), and its entries marked expected in force at ``now`` (``until`` by default)."""
    from sqlalchemy import func
    from app.core.models import AuditLog, TripwireExpected
    kind_of = {action: DETECTIONS for action in tripwire.ACTIONS}
    kind_of[tripwire.SELF_TEST] = SELF_TESTS
    kind_of[tripwire.EXPECTED] = EXPECTED
    found: Dict[str, Dict[str, int]] = {kind: {} for kind in KINDS}
    rows = (db.query(AuditLog.resource_id, AuditLog.action, func.count(AuditLog.id))
            .filter(AuditLog.action.in_(sorted(kind_of)), AuditLog.resource_type == "detector",
                    AuditLog.timestamp >= since, AuditLog.timestamp < until)
            .group_by(AuditLog.resource_id, AuditLog.action).all())
    for detector_id, action, n in rows:
        if isinstance(detector_id, str):
            by_detector = found[kind_of[action]]
            by_detector[detector_id] = by_detector.get(detector_id, 0) + int(n)
    entries = (db.query(TripwireExpected.detector, func.count(TripwireExpected.id))
               .filter(TripwireExpected.expires_at > (now or until))
               .group_by(TripwireExpected.detector).all())
    for detector_id, n in entries:
        found[ENTRIES][detector_id] = int(n)
    ids = detector_ids(i for by_detector in found.values() for i in by_detector)
    return {kind: {i: found[kind].get(i, 0) for i in ids} for kind in KINDS}


def anything(counts: Mapping[str, Mapping[str, int]]) -> bool:
    """Whether a week had anything to tell: a detection, one marked expected or a self-test (an entry in force alone
    is not news)."""
    return any(n for kind in (DETECTIONS, EXPECTED, SELF_TESTS) for n in counts.get(kind, {}).values())


def _day(value: datetime) -> str:
    return f"{value.day} {value:%B %Y, %H:%M} UTC"


def week_text(since: datetime, until: datetime) -> str:
    return f"{_day(since)} to {_day(until)}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _what_it_does(detector_id: str) -> str:
    if detector_id not in tripwire.MODE_DETECTORS:
        return "always on"
    try:
        return tripwire.mode(detector_id)
    except Exception:  # noqa: BLE001 - the summary says what it counted, whatever the settings say
        return "its mode not read"


def summary_text(counts: Mapping[str, Mapping[str, int]]) -> str:
    """What the email says of the week, detector by detector: labels, what each does and counts; nothing else."""
    detectors = tripwire.load_detectors()
    parts = []
    for detector_id in sorted(counts.get(DETECTIONS, {})):
        detector = detectors.get(detector_id)
        label = detector.label if detector is not None else "A detector this release does not have"
        n = {kind: counts.get(kind, {}).get(detector_id, 0) for kind in KINDS}
        line = (f"{label} ({detector_id}, {_what_it_does(detector_id)}): "
                f"{_plural(n[DETECTIONS], 'alert', 'alerts')}, {n[EXPECTED]} marked expected, "
                f"{_plural(n[SELF_TESTS], 'self-test', 'self-tests')}")
        if n[ENTRIES]:
            line += f"; {_plural(n[ENTRIES], 'entry', 'entries')} marked expected in force"
        parts.append(line + ".")
    return " ".join(parts)


def _details(since: datetime, until: datetime, counts) -> dict:
    details = {"since": _iso(since), "until": _iso(until)}
    details.update({kind: dict(counts[kind]) for kind in KINDS})
    return details


def _in_background(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, name="tripwire-digest-email", daemon=True).start()


def _send(session_factory, change: str, when: str) -> int:
    """Email every active administrator who has an address; how many emails were handed to the mail server."""
    from app.core.email_actions import send_action_email
    from app.core.models import RoleEnum, User
    db = session_factory()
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
        db.close()


def run(p) -> Optional[Summary]:
    """The pruner's job: record the summary of the week when one is due, then start its email when the week had
    anything to tell. The summary, or None when none was due."""
    from app.services.audit_logger import AuditLogger
    with p.transaction() as db:
        since = due(db, p.now)
        if since is None:
            return None
        counts = count(db, since, p.now)
        row = AuditLogger(db).build_row(action=DIGEST_ACTION, status="success", resource_type="detectors",
                                        details=_details(since, p.now, counts))
        row_id = str(row.id)
        db.add(row)
    if not anything(counts):
        return Summary(since, p.now, counts, row_id, False)
    change, when = summary_text(counts), week_text(since, p.now)

    def email():
        try:
            _send(p.session_factory, change, when)
        except Exception as exc:  # noqa: BLE001 - the email goes on its own thread; nothing waits for it
            tripwire._note_failure("email", "digest", exc)

    _in_background(email)
    return Summary(since, p.now, counts, row_id, True)
