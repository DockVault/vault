"""What a vault stored of addresses before it was told to keep none (KEEP_NO_ADDRESSES, app/core/addresses.py), and
the record of the switch itself.

The record. ``record`` runs once at each start of the web process, under the start's turn: the row ``address_keeping``
of system_settings says whether the vault keeps addresses, since when, and, while it keeps none, how far what was
stored before has gone. A start that changes it writes one Activity row (``address_keeping_changed``). A vault that
never turned the switch on has no such row.

What was stored goes with the pruner's passes (app/core/retention.py, every 15 minutes as shipped), in two jobs:

- run_stored (``stored_addresses``): what is no record: the address beside a session, a sign-in under way and an
  anonymous upload; counts and locks kept under an address, in the database and in the cache; the words of a notice; a
  saved search's address; a detection marked expected by its address (the entry goes: it could match nothing again).
- run_recorded (``recorded_addresses``): the security alerts and the failed sign-ins kept in full, and the audit log.
  The hold switch stops it, and a row that a legal hold or a compliance case keeps stays as it is until it is let go.
  The audit log's addresses are taken out by a removal of recorded values (app/core/audit_value_removal.py) that this
  job asks for in the server's name: of addresses only, sealed in the audit log's chain like any other, and without
  the waiting time an administrator's has, because .env asks for it and not an account. It begins once the hour it was
  asked in is sealed, so it is done within about two hours and a half where nothing is held.

The files of the log pull are cleaned when they are opened (app/services/log_sink.py). ``status`` says how far it is,
for the Settings page and the start's lines: done, or what it waits for. What none of this reaches is in
docs/guides/hardening.md: copies of the database made before, its write-ahead log until it is written over, the output
a container kept, a proxy, the host.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import List, Optional

from app.core import addresses
from app.core.address_text import holds_address, value_without_addresses, without_addresses

RECORD_KEY = "address_keeping"
CHANGED_ACTION = "address_keeping_changed"
KEPT, NONE_KEPT = "addresses kept", "no addresses kept"
# The notices whose words named the address a sign-in came from.
NOTICE_TYPES = ("temp_login", "second_factor_recovery_used")

HELD = "the hold switch is on"
AUDIT_WAITS = "the audit log's addresses are being taken out"
STORED_WAITS = "sessions, counts and notices are being gone through"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(at: Optional[datetime]) -> Optional[str]:
    return at.isoformat(timespec="seconds") + "Z" if at else None


# --------------------------------------------------------------------------- the record of the switch

def recorded(db) -> Optional[dict]:
    """The record, or None in a vault that has none (it never kept no addresses)."""
    from app.core.models import SystemSetting
    row = db.get(SystemSetting, RECORD_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) else None


def record(db, *, new_database: bool, now: Optional[datetime] = None) -> Optional[tuple]:
    """Record whether this start's vault keeps addresses. (before, after) when the last start's did otherwise, with one
    Activity row in the same transaction; else None. In a ``new_database`` there is nothing to take out. Commits."""
    from app.core import settings_store
    before = recorded(db)
    keeps = addresses.keeps_addresses()
    if (before is None and keeps) or (before is not None and bool(before.get("keeps")) is keeps):
        return None
    now = now or _utcnow()
    value = {"keeps": keeps, "since": _iso(now)}
    if before is not None and before.get("removal"):
        value["removal"] = True                   # a removal of ours stands in the audit log's chain: for good
    if not keeps:
        value["waits"] = []
        if new_database and before is None:       # nothing was stored before: nothing to do, or to say
            value.update(stored=True, cleared_at=_iso(now), fresh=True)
    settings_store.write(db, RECORD_KEY, value)
    if before is None and new_database:
        db.commit()
        return None
    from app.services.audit_logger import AuditLogger
    words = (NONE_KEPT, KEPT) if keeps else (KEPT, NONE_KEPT)
    db.add(AuditLogger(db).build_row(action=CHANGED_ACTION, status="success", user=None, resource_type="deployment",
                                     details={"old": words[0], "new": words[1]}))
    db.commit()
    return words


def _note(db, **changes) -> None:
    """Change the record in ``db``'s transaction; only while it says that no address is kept."""
    from app.core import settings_store
    value = recorded(db)
    if value is None or value.get("keeps"):
        return
    new = {**value, **changes}
    if new != value:
        settings_store.write(db, RECORD_KEY, new)


def status(db) -> dict:
    """{"kept": bool} for the Settings page; and in a vault that keeps none: ``since``, ``fresh`` (it never kept any),
    ``cleared_at`` (None until what was stored before is gone) and ``waits`` (what it still waits for, in words)."""
    if addresses.keeps_addresses():
        return {"kept": True}
    value = recorded(db) or {}
    waits = [str(w) for w in value.get("waits") or []]
    if not value.get("cleared_at"):
        from app.core import retention
        if retention.hold_in_force():
            waits = [HELD] + [w for w in waits if w != HELD]
    return {"kept": False, "since": value.get("since"), "fresh": bool(value.get("fresh")),
            "cleared_at": value.get("cleared_at"),
            "waits": [] if value.get("cleared_at") else waits}


def start_line(state: dict) -> Optional[str]:
    """What a start says of ``status``."""
    if state.get("kept", True):
        return None
    if state.get("fresh"):
        return "KEEP_NO_ADDRESSES is on: this vault keeps no addresses."
    if state.get("cleared_at"):
        return (f"KEEP_NO_ADDRESSES is on: this vault keeps no addresses. Those it stored before are gone since "
                f"{state['cleared_at']}.")
    waits = "; ".join(state.get("waits") or [])
    return ("KEEP_NO_ADDRESSES is on: this vault keeps no addresses. Those it stored before are being taken out"
            + (f" (waiting: {waits})." if waits else ", within a day; a line here and the Settings page say when."))


# --------------------------------------------------------------------------- the pieces

def _in_batches(p, model, conditions, change) -> int:
    """``change(db, rows)`` on the rows of ``model`` meeting ``conditions``, one batch a transaction, with the pass's
    record of how many. Rows another transaction holds are left to the next pass."""
    from app.core.retention import JobResult
    key = model.__mapper__.primary_key[0]
    done = 0
    while p.time_left() and not p.held_now():
        with p.transaction() as db:
            rows = db.query(model).filter(*conditions).order_by(key).limit(p.batch_rows).with_for_update(
                skip_locked=True).all()
            change(db, rows)
            p.record(db, JobResult(cleared=len(rows)), model.__tablename__)
        done += len(rows)
        if len(rows) < p.batch_rows:
            break
    return done


def _empty(name: str, value=None):
    def change(_db, rows):
        for row in rows:
            setattr(row, name, value)
    return change


def _dropped(p, model, name: str, conditions=()) -> int:
    """Delete the rows of ``model`` whose text ``name`` holds an address: counts kept under one. The text is read here
    and not in the database, which cannot tell an address from a stand-in."""
    from app.core.retention import JobResult
    key, column = model.__mapper__.primary_key[0], getattr(model, name)
    with p.transaction() as db:
        found = [k for k, text in db.query(key, column).filter(*conditions).yield_per(1000) if holds_address(text)]
    for start in range(0, len(found), p.batch_rows):
        with p.transaction() as db:
            gone = db.query(model).filter(key.in_(found[start:start + p.batch_rows])).delete(synchronize_session=False)
            p.record(db, JobResult(deleted=gone), model.__tablename__)
    return len(found)


def _notice(row) -> None:
    said = without_addresses(row.body or "", "\0")
    row.body = said.replace(" from \0", "").replace("\0", "an address not kept")


def _notices(p) -> int:
    from app.core.models import Notification as N
    from app.core.retention import JobResult
    with p.transaction() as db:
        found = [k for k, body in db.query(N.id, N.body).filter(N.type.in_(NOTICE_TYPES), N.body.like("% from %"))
                 .yield_per(1000) if holds_address(body)]
    for start in range(0, len(found), p.batch_rows):
        with p.transaction() as db:
            rows = db.query(N).filter(N.id.in_(found[start:start + p.batch_rows])).all()
            for row in rows:
                _notice(row)
            p.record(db, JobResult(cleared=len(rows)), N.__tablename__)
    return len(found)


def _searches_and_expected(p) -> int:
    """The address in a saved search, and the entries of expected detections that name one."""
    from app.core.models import ActivitySavedSearch, TripwireExpected
    from app.core.retention import JobResult
    done = 0
    with p.transaction() as db:
        for row in db.query(ActivitySavedSearch).all():
            if isinstance(row.filters, dict) and "ip" in row.filters:
                row.filters = {k: v for k, v in row.filters.items() if k != "ip"}
                done += 1
        p.record(db, JobResult(cleared=done), ActivitySavedSearch.__tablename__)
    with p.transaction() as db:
        gone = [row for row in db.query(TripwireExpected).all()
                if isinstance(row.match, dict) and "client_ip" in row.match]
        for row in gone:
            db.delete(row)
        p.record(db, JobResult(deleted=len(gone)), TripwireExpected.__tablename__)
    return done + len(gone)


def _cache(redis) -> int:
    """Delete the cache's counts kept under an address: a key named after one, and a field of a link's wrong answers.
    What else the cache holds of an address (a sign-in under way) is gone within minutes on its own."""
    gone = 0
    for raw in redis.scan_iter(count=500):
        if holds_address(_text(raw)):
            gone += int(redis.delete(raw) or 0)
    for raw in redis.scan_iter(count=500, _type="HASH"):
        fields = [f for f in redis.hkeys(raw) if holds_address(_text(f))]
        if fields:
            gone += int(redis.hdel(raw, *fields) or 0)
    return gone


def _text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _cache_cleared() -> bool:
    from app.core import retention
    try:
        from app.core.database import redis_client
        _cache(redis_client)
        return True
    except Exception as exc:  # noqa: BLE001 -- asked again by the next pass
        retention._say(f"Warning: the cache's counts under an address could not be cleared ({type(exc).__name__}); "
                       "the next pass tries again")
        return False


# --------------------------------------------------------------------------- the two jobs

def _done(p, name: str) -> bool:
    """Whether the record says ``name`` is over; True in a vault that keeps addresses, where there is nothing to do."""
    if addresses.keeps_addresses():
        return True
    with p.transaction() as db:
        value = recorded(db)
        return value is None or bool(value.get("keeps")) or bool(value.get(name))


def run_stored(p):
    """The pruner's ``stored_addresses`` job: nothing in a vault that keeps addresses, or once it is over."""
    from app.core import models as m
    from app.core.retention import JobResult
    from app.core.sign_in_lockout import ACCOUNT_WIDE
    result = JobResult()
    if _done(p, "stored"):
        return result
    result.cleared += _in_batches(p, m.ActiveSession, [m.ActiveSession.ip_address != ""], _empty("ip_address", ""))
    result.cleared += _in_batches(p, m.ReceiverUploadSession, [m.ReceiverUploadSession.client_ip.isnot(None)],
                                  _empty("client_ip"))
    result.cleared += _in_batches(p, m.PendingLogin, [m.PendingLogin.client_ip.isnot(None)], _empty("client_ip"))
    lockouts = m.SignInLockout
    result.deleted += _dropped(p, lockouts, "source", [lockouts.source != ACCOUNT_WIDE])
    result.deleted += _dropped(p, m.SignInPhantom, "key")
    result.deleted += _dropped(p, m.RateLimitRecord, "identifier")
    result.cleared += _notices(p)
    result.cleared += _searches_and_expected(p)
    if _cache_cleared():
        with p.transaction() as db:
            if not _left(db, _STORED):
                _note(db, stored=True)
    return result


def _with_one(db, conditions=()) -> list:
    """The ids of the security alerts that hold an address: in their column, their words or their details."""
    from app.core.models import SecurityAlert as A
    return [k for k, address, message, details
            in db.query(A.id, A.ip_address, A.message, A.details).filter(*conditions).yield_per(1000)
            if address or holds_address(message) or (details and holds_address(json.dumps(details)))]


def _alerts(p) -> int:
    from app.core import retention
    from app.core.models import SecurityAlert as A
    from app.core.security_records import ADDRESS_TOKEN
    may = retention.deletable(A, p.now)
    with p.transaction() as db:
        found = _with_one(db, may)
    for start in range(0, len(found), p.batch_rows):
        if p.held_now():
            break
        with p.transaction() as db:
            rows = db.query(A).filter(A.id.in_(found[start:start + p.batch_rows]), *may).all()
            for row in rows:
                row.message = without_addresses(row.message or "", ADDRESS_TOKEN)
                row.details = value_without_addresses(row.details)
                row.ip_address = None
            p.record(db, retention.JobResult(cleared=len(rows)), A.__tablename__)
    return len(found)


def run_recorded(p):
    """The pruner's ``recorded_addresses`` job, which the hold switch stops: nothing in a vault that keeps addresses, or
    once it is over. Says when everything stored before is gone."""
    from app.core import retention
    from app.core.models import SecurityRecord
    result = retention.JobResult()
    if _done(p, "cleared_at"):
        return result
    result.cleared += _alerts(p)
    result.cleared += _in_batches(p, SecurityRecord, retention.deletable(
        SecurityRecord, p.now, SecurityRecord.address.isnot(None)), _empty("address"))
    audit = _audit_log(p)
    with p.transaction() as db:
        waits = [] if (recorded(db) or {}).get("stored") else [STORED_WAITS]
        waits += _left(db) + _alerts_left(db) + ([audit] if audit else [])
        _note(db, waits=waits, cleared_at=None if waits else _iso(p.now))
    if not waits:
        retention._say("KEEP_NO_ADDRESSES: the addresses this vault stored before are gone")
    return result


# The columns looked at again before a job says it is over: (what they are, the model, the column, its empty value).
_STORED = (("sessions", "ActiveSession", "ip_address", ""),
           ("uploads under way", "ReceiverUploadSession", "client_ip", None),
           ("sign-ins under way", "PendingLogin", "client_ip", None))
_RECORDED = (("failed sign-ins a hold keeps as they are", "SecurityRecord", "address", None),)


def _left(db, columns=_STORED + _RECORDED) -> List[str]:
    """What still holds an address among ``columns``, in words."""
    from app.core import models
    out = []
    for words, model, name, empty in columns:
        column = getattr(getattr(models, model), name)
        n = db.query(column).filter(column.isnot(None) if empty is None else column != empty).count()
        if n:
            out.append(f"{n} {words}")
    return out


def _alerts_left(db) -> List[str]:
    n = len(_with_one(db))
    return [f"{n} security alerts a hold keeps as they are"] if n else []


def _audit_log(p) -> Optional[str]:
    """Bring the removal of the audit log's addresses forward: ask for it when it was not asked for since the switch
    went on. What it waits for, in words, or None when it is complete."""
    from app.core import audit_integrity as ai
    from app.core import audit_value_removal as removal
    from app.core.models import AuditValueRemoval
    st = ai.state()
    if st.stopped is not None or not st.view_read or not st.view.position or st.view.newest_policy() is None:
        return "the audit log's chain is not being sealed"
    seq = removal.asked_for_no_addresses(st.view)
    if seq is None:
        with ai.ChainWriter(ai._engine_of(p.session_factory), st) as w:
            if removal.asked_for_no_addresses(w.st.view) is None:
                asked = removal.request_no_addresses(w)
                if asked is None:                 # the switch is not in the chain yet: the next pass's sealing does it
                    return AUDIT_WAITS
                _note(w.db, removal=True)
        return AUDIT_WAITS
    if seq in st.view.finals:
        return None
    with p.transaction() as db:
        row = db.get(AuditValueRemoval, removal.fmt.as_uuid(st.view.requests[seq].get("request")))
        why = row.waiting if row is not None else None
    if why:
        from app.core.compliance_retention import without_numbers
        return f"{AUDIT_WAITS}: {without_numbers(why)}"
    return AUDIT_WAITS
