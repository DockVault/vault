"""Detections an administrator marked expected: what a detection is matched against before it becomes an alert.

An entry names a detector and a match: one or more fields of a detection's evidence, each with the value it must
have (an account's or a vault's id, a decoy's id, a route template, a method, a status, the client's address, how
that address was learned, an event's name, a process's first arguments, a path on the deny list). At least one of
them says who or what the detection is about (IDENTIFYING_FIELDS: a decoy's id, an account's or a vault's id, the
client's address); a route, a method or a status alone would silence a detector for a kind of traffic. While the entry
lasts, a detection of that detector whose evidence holds every field of the match with the same value is recorded as
expected (app/core/tripwire.py, EXPECTED) and raises no alert and no email; a detection that differs in any field, or
comes from another detector, is not touched. An entry lasts DEFAULT_DAYS unless the administrator gives fewer days
(never more than MAX_DAYS); an expired entry matches nothing (``find`` asks the database only for entries that have
not expired), and the pruner deletes it PRUNE_AFTER_DAYS later.

Adding and removing an entry is for an interactive administrator who proves a second factor for
``admin.detection.write`` (app/api/tripwire_router.py), and each writes an audit row in the same transaction as the
change (ADDED, REMOVED). An entry added weakens the detectors, so it is told to every active administrator, in the app
and by email, exactly as a change of a detector's mode is (announce_added): who added it, its fields and values, and
when it expires. Removing one, or its expiry, makes them stronger: the audit row only. Administrators and a live
auditor can list the entries. An entry goes with the account of the administrator who made it (its row's foreign key
cascades).

The match holds only what a detection may keep: each value passes the same check as a detection's evidence
(tripwire.FIELDS), so it never holds a decoy's value, a token or a body. A request id or a count is never matched: each
detection has its own.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from app.core import addresses, tripwire

DEFAULT_DAYS = 90
MIN_DAYS, MAX_DAYS = 1, 90
# How long after it expired the pruner deletes an entry.
PRUNE_AFTER_DAYS = 30
# Entries that have not expired, per detector: each detection reads them all.
MAX_LIVE_PER_DETECTOR = 50
MAX_REASON = 300

# The evidence fields a match may name: every field a detection keeps but its request id and its counts.
MATCH_FIELDS = ("user_id", "vault_id", "decoy_id", "route", "method", "status", "client_ip", "ip_via", "event",
                "process_args", "deny_list_path")
# The fields that say who or what a detection is about. A match names at least one: the others (a route, a method, a
# status, how an address was learned...) count only beside one of these, since on their own they cover a kind of
# traffic, not a case.
IDENTIFYING_FIELDS = ("decoy_id", "user_id", "vault_id", "client_ip")
NOT_IDENTIFYING = ("a match names at least one of these fields, which say who or what the detection is about: "
                   + ", ".join(IDENTIFYING_FIELDS) + "; the other fields count only beside one of them")

ADDED = "tripwire_expected_added"
REMOVED = "tripwire_expected_removed"

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class Refused(ValueError):
    """What an administrator asked for cannot be an entry; the message says why (no value it was given)."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def days_or_default(days) -> int:
    if days is None:
        return DEFAULT_DAYS
    if not isinstance(days, int) or isinstance(days, bool) or not MIN_DAYS <= days <= MAX_DAYS:
        raise Refused(f"an entry lasts from {MIN_DAYS} to {MAX_DAYS} days")
    return days


def check_reason(reason) -> str:
    text = reason.strip() if isinstance(reason, str) else ""
    if not text:
        raise Refused("say why the detection is expected")
    if len(text) > MAX_REASON:
        raise Refused(f"the reason is at most {MAX_REASON} characters")
    if _CONTROL.search(text):
        raise Refused("the reason is one line of plain text")
    return text


def check_detector(detector_id) -> tripwire.Detector:
    detector = tripwire.load_detectors().get(detector_id) if isinstance(detector_id, str) else None
    if detector is None:
        raise Refused("no detector has that id")
    return detector


def normalize_match(match) -> Dict[str, Any]:
    """The match as stored: each field checked as a detection's evidence is, in its kept form."""
    if not isinstance(match, Mapping) or not match:
        raise Refused("a match names at least one field of a detection's evidence")
    out: Dict[str, Any] = {}
    for key, value in match.items():
        if key not in MATCH_FIELDS:
            raise Refused(f"a match names only these fields: {', '.join(MATCH_FIELDS)}")
        if key == "client_ip" and not addresses.keeps_addresses():
            raise Refused("this vault keeps no addresses, so a match cannot name one")
        try:
            out[key] = tripwire.FIELDS[key](value)
        except tripwire._Refusal as refusal:
            raise Refused(f"the field {key} is {refusal.reason}") from None
    if not identifies(out):
        raise Refused(NOT_IDENTIFYING)
    return out


def identifies(match) -> bool:
    """Whether ``match`` names at least one of IDENTIFYING_FIELDS."""
    return isinstance(match, Mapping) and any(key in match for key in IDENTIFYING_FIELDS)


def matches(match, kept: Mapping[str, Any], address: Optional[str]) -> bool:
    """Whether a detection whose kept evidence is ``kept`` (and whose client address is ``address``) holds every
    field of ``match`` with the same value. An empty or malformed match, or one that names none of
    IDENTIFYING_FIELDS (a row written some other way), matches nothing."""
    if not isinstance(match, Mapping) or not match or not identifies(match):
        return False
    for key, value in match.items():
        if key not in MATCH_FIELDS:
            return False
        seen = address if key == "client_ip" else kept.get(key)
        if seen is None or seen != value:
            return False
    return True


def find(db, detector_id: str, kept: Mapping[str, Any], address: Optional[str],
         now: Optional[datetime] = None) -> Optional[str]:
    """The id of the oldest entry that has not expired for this detector whose match the detection holds, or None."""
    from app.core.models import TripwireExpected as T
    now = now or utcnow()
    rows = (db.query(T.id, T.match)
            .filter(T.detector == detector_id, T.expires_at > now)
            .order_by(T.created_at, T.id)
            .limit(MAX_LIVE_PER_DETECTOR).all())
    for entry_id, match in rows:
        if matches(match, kept, address):
            return str(entry_id)
    return None


def match_from_alert(db, alert_id, fields) -> tuple:
    """(the detector's id, the match) for marking a detection's alert expected: the named fields, with the values the
    alert recorded. Refused for an alert no detector raised, a self-test's, or a field it did not record."""
    from app.core.models import SecurityAlert
    alert = db.get(SecurityAlert, alert_id)
    details = alert.details if alert is not None and isinstance(alert.details, Mapping) else {}
    detector_id = details.get("detector")
    if (alert is None or not isinstance(detector_id, str)
            or alert.event_type != "tripwire_" + detector_id):
        raise Refused("that alert was not raised by a detection")
    if not isinstance(fields, (list, tuple)) or not fields:
        raise Refused("name the fields of the alert to match")
    match: Dict[str, Any] = {}
    for key in fields:
        if key not in MATCH_FIELDS:
            raise Refused(f"a match names only these fields: {', '.join(MATCH_FIELDS)}")
        value = alert.ip_address if key == "client_ip" else details.get(key)
        if value is None:
            raise Refused(f"the alert recorded no {key}")
        match[key] = value
    return detector_id, normalize_match(match)


def _live_count(db, detector_id: str, now: datetime) -> int:
    from sqlalchemy import func
    from app.core.models import TripwireExpected as T
    return int(db.query(func.count(T.id)).filter(T.detector == detector_id, T.expires_at > now).scalar() or 0)


def _audit(db, action: str, user, address: Optional[str], entry, extra: Optional[dict] = None) -> None:
    """The audit row of ``entry``, by ``user``: None for the server itself (the sweeper of a closed run's
    temporary administrators deletes their accounts as no one), whose row names no one."""
    from app.services.audit_logger import AuditLogger
    details = {"entry_id": str(entry.id), "detector": entry.detector}
    details.update(entry.match if isinstance(entry.match, Mapping) else {})
    details.update(extra or {})
    db.add(AuditLogger(db).build_row(action=action, status="success",
                                     user_id=user.id if user is not None else None,
                                     username=user.username if user is not None else None,
                                     resource_type="detector", resource_id=entry.detector, ip_address=address,
                                     details=details))


def add(db, *, detector_id, match, reason, days=None, actor, address: Optional[str] = None,
        now: Optional[datetime] = None):
    """Add an entry and its audit row to ``db``'s transaction (the caller commits); the entry. A temporary
    administrator of the administration on demand may not (403, app/core/run_admins.py refuse_expected). The room is
    asked for in a turn held until the commit, so two added at once cannot together pass it."""
    from app.core import one_at_a_time, run_admins
    from app.core.models import TripwireExpected
    run_admins.refuse_expected(actor)
    detector = check_detector(detector_id)
    kept = normalize_match(match)
    why = check_reason(reason)
    lasts = days_or_default(days)
    now = now or utcnow()
    one_at_a_time.take_until_the_end(db, one_at_a_time.SHORT_LISTS)
    check_room(db, detector.id, now)
    entry = TripwireExpected(id=uuid.uuid4(), detector=detector.id, match=kept, reason=why, created_by=actor.id,
                             created_at=now, expires_at=now + timedelta(days=lasts))
    db.add(entry)
    _audit(db, ADDED, actor, address, entry, {"days": lasts, "expires_at": _iso(entry.expires_at)})
    return entry


NOTICE_TITLE = "A detection was marked expected"


def _shown(key: str, value) -> str:
    if key == "client_ip":
        from app.core import audit_privacy
        return audit_privacy.for_output(audit_privacy.ADDRESS, value)
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value)
    return str(value)


def notice_text(entry, by: Optional[str], label: Optional[str] = None) -> str:
    """What every administrator is told of an entry added: who added it, the detector, each field of its match with
    its value (a client address at the recording level for addresses), and when it expires. Never its reason."""
    from app.core.setting_changes import _date
    fields = "; ".join(f"{key} {_shown(key, value)}" for key, value in (entry.match or {}).items())
    return (f"{by or 'An administrator'} marked detections of “{label or entry.detector}” ({entry.detector}) "
            f"expected that match {fields}. Until {_date(entry.expires_at)}, such a detection is recorded but "
            "raises no alert and no email.")


def announce_added(entry, by: Optional[str]) -> None:
    """Tell every active administrator of the entry added, as a change of a detector's mode is told (the same notice
    and email). After the commit; never raises. Removing an entry, or its expiry, makes the detectors stronger: it
    is recorded in the audit log only."""
    from app.core import setting_changes
    try:
        detector = tripwire.load_detectors().get(entry.detector)
        body = notice_text(entry, by, detector.label if detector is not None else None)
    except Exception as exc:  # noqa: BLE001 - a notice never undoes the change
        from app.core import settings_registry as registry
        registry._say(f"Warning: the administrators were not told of a detection marked expected "
                      f"({type(exc).__name__})")
        return
    setting_changes.announce_detection(NOTICE_TITLE, body, by)


def check_room(db, detector_id, now: Optional[datetime] = None) -> None:
    """Refused for a detector that is not registered, or that has as many entries not yet expired as it may: asked
    before the second factor is spent on an entry, and again as the entry is added."""
    detector = check_detector(detector_id)
    if _live_count(db, detector.id, now or utcnow()) >= MAX_LIVE_PER_DETECTOR:
        raise Refused(f"a detector has at most {MAX_LIVE_PER_DETECTOR} entries that have not expired")


def exists(db, entry_id) -> bool:
    """Whether an entry has that id, expired or not: asked before the second factor is spent on removing it."""
    from app.core.models import TripwireExpected
    return db.get(TripwireExpected, entry_id) is not None


def remove(db, entry_id, *, actor, address: Optional[str] = None, now: Optional[datetime] = None) -> bool:
    """Delete an entry and add its audit row to ``db``'s transaction (the caller commits); False when there is none.
    ``actor`` None: the server itself, whose row names no one."""
    from app.core.models import TripwireExpected
    from app.core import one_at_a_time
    entry = db.get(TripwireExpected, entry_id)
    if entry is None or one_at_a_time.as_it_stands(db, entry, to_delete=True) is None:      # removed while this waited
        return False
    now = now or utcnow()
    _audit(db, REMOVED, actor, address, entry,
           {"expires_at": _iso(entry.expires_at), "expired": entry.expires_at <= now})
    db.delete(entry)
    return True


def drop_for_account(db, account_id, *, actor, address: Optional[str] = None) -> int:
    """Delete every entry whose match names the account ``account_id`` (its ``user_id``), each with its audit row in
    ``db``'s transaction (the caller commits); how many. Called as the account is deleted: once it is gone nothing
    links the id to the person, so an erase of their name, which comes after the deletion, could not find them.
    The entry's reason, in an administrator's words, may name the person too; it goes with the entry here, and an
    entry keyed to no account keeps it until the pruner deletes the entry. ``actor`` is whoever deletes the account:
    an administrator, the server's operator (host_accounts.HOST), or None for the server itself (the sweeper)."""
    from app.core.models import TripwireExpected
    try:
        wanted = uuid.UUID(str(account_id))
    except (TypeError, ValueError):
        return 0

    def names_it(match) -> bool:
        if not isinstance(match, Mapping):
            return False
        try:
            return uuid.UUID(str(match.get("user_id"))) == wanted
        except (TypeError, ValueError):
            return False
    # Compared here, not in SQL: the match is JSON, read the same way on every database. The table is small: at
    # most MAX_LIVE_PER_DETECTOR live entries a detector, and expired ones until the pruner.
    ids = [entry_id for entry_id, match in db.query(TripwireExpected.id, TripwireExpected.match).all()
           if names_it(match)]
    return sum(1 for entry_id in ids if remove(db, entry_id, actor=actor, address=address))


def _match_shown(match) -> dict:
    """An entry's match as the list shows it: a client address at the recording level for addresses, as the notice
    of the entry and the audit log show it; every other field as stored. The stored match, which detections are
    compared with, stays as it is."""
    if not isinstance(match, Mapping):
        return {}
    return {key: (_shown(key, value) if key == "client_ip" else value) for key, value in match.items()}


def listing(db, now: Optional[datetime] = None) -> List[dict]:
    """Every entry, those that have not expired first, each with who made it and why (its match as _match_shown
    gives it)."""
    from app.core.models import TripwireExpected as T, User
    now = now or utcnow()
    rows = (db.query(T, User.username).outerjoin(User, User.id == T.created_by)
            .order_by(T.expires_at.desc(), T.id).limit(1000).all())
    detectors = tripwire.load_detectors()
    out = []
    for entry, username in rows:
        detector = detectors.get(entry.detector)
        out.append({"id": str(entry.id), "detector": entry.detector,
                    "label": detector.label if detector is not None else None,
                    "match": _match_shown(entry.match),
                    "reason": entry.reason, "created_by": username,
                    "created_by_id": str(entry.created_by) if username is not None else None,
                    "created_at": _iso(entry.created_at),
                    "expires_at": _iso(entry.expires_at), "expired": entry.expires_at <= now})
    out.sort(key=lambda e: e["expired"])
    return out


# The open detections' alerts the Decoys card lists, at most, newest first.
ALERTS_SHOWN = 20


def alert_fields(alert) -> Dict[str, Any]:
    """The fields a detection's alert recorded that an entry may match (match_from_alert's values), or none for an alert
    no detection raised."""
    details = alert.details if isinstance(alert.details, Mapping) else {}
    detector_id = details.get("detector")
    if not isinstance(detector_id, str) or alert.event_type != "tripwire_" + detector_id:
        return {}
    found = {key: (alert.ip_address if key == "client_ip" else details.get(key)) for key in MATCH_FIELDS}
    return {key: value for key, value in found.items() if value is not None}


def open_alerts(db, cap: int = ALERTS_SHOWN) -> dict:
    """The detections' alerts not resolved, newest first, at most ``cap`` (a self-test's left out): each with its
    detector, the fields it recorded that an entry may match, shown as the list shows a match, and ``markable``,
    whether a match could be drawn from them: false for an alert that recorded none of IDENTIFYING_FIELDS (a missing
    heartbeat's, which names only its event, and so whose heartbeat), as normalize_match would refuse every match drawn
    from it, and for one no detection raised; the card shows its fields and offers nothing to mark. And how many more
    there are."""
    from sqlalchemy import not_
    from app.core.models import SecurityAlert as A
    query = db.query(A).filter(A.event_type.like("tripwire\\_%", escape="\\"),
                               not_(A.event_type.like(tripwire.SELF_TEST_EVENT.replace("_", "\\_") + "%",
                                                      escape="\\")),
                               A.resolved.is_(False))
    total = query.count()
    rows = query.order_by(A.timestamp.desc(), A.id).limit(cap).all()
    detectors = tripwire.load_detectors()
    out = []
    for alert in rows:
        detector_id = (alert.details or {}).get("detector") if isinstance(alert.details, Mapping) else None
        detector = detectors.get(detector_id) if isinstance(detector_id, str) else None
        fields = alert_fields(alert)
        out.append({"id": str(alert.id), "detector": detector_id if isinstance(detector_id, str) else None,
                    "label": detector.label if detector is not None else None, "severity": alert.severity,
                    "at": _iso(alert.timestamp), "fields": _match_shown(fields), "markable": identifies(fields)})
    return {"alerts": out, "more": max(total - len(out), 0), "cap": cap}


def detector_choices() -> List[dict]:
    """The detectors an entry may name, by id with their labels, for the form that adds one."""
    return [{"id": d.id, "label": d.label} for d in sorted(tripwire.load_detectors().values(), key=lambda d: d.id)]


def pruned_conditions(model, now: datetime) -> list:
    """The entries the pruner deletes: expired PRUNE_AFTER_DAYS ago."""
    return [model.expires_at < now - timedelta(days=PRUNE_AFTER_DAYS)]


def prune(p, *, model=None):
    """Delete entries that expired PRUNE_AFTER_DAYS ago, in batches. The model is a parameter so the real condition
    can run against a throwaway schema."""
    from app.core import retention
    from app.core.models import TripwireExpected
    model = model or TripwireExpected
    return p.delete_in_batches(model, retention.deletable(model, p.now, *pruned_conditions(model, p.now)),
                               model.expires_at)
