"""The calendars a compliance case covers: whose, and what the approval writes of them.

A case asks for a person's calendar by a scope item of its own (``person_events``), never because it asks for their
vaults or their chats. The approval writes a row of ``compliance_case_events`` for each time that person was in an
event, its organiser among its people; the database keeps those rows true from then on (app/core/kept_calendar.py).
What a case reads is those rows, as long as the scope item they came through stands: a narrowing takes it away, and the
rows stay.

The record is of who was in which event, never of what it says. Somebody who left an event is recorded with the last
revision of it that stood while they were in it, so that a text written later is never shown as one they saw.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from app.core import case_cover
from app.core import case_rules as rules

logger = logging.getLogger(__name__)

COVERED = "case_events_covered"         # the audit row of a cover written after an upgrade (cover_unrecorded)
# The audit rows of a calendar read (app/core/case_calendar_access.py) and of one written into an export
# (app/core/case_export.py): whose it is, their resource, and which events, in their details (item_ids).
VIEWED, EXPORTED = "case_calendar_viewed", "case_calendar_exported"
WORD = "events"                         # how many events a step covered, in the details of its audit row

# As for the chats (app/core/case_chats.py): shorter than the database's deadlock_timeout, so that a save, an answer or
# an account's deletion that goes through the same events is never the one the database ends.
LOCK_WAIT_MS, LOCK_TRIES = 400, 20
Busy = case_cover.Busy

READS_SHOWN = 200                       # on a person's own page
NOT_KNOWN = 0                           # last_revision: they were in it, and which text stood then is not known
# The same going, told by the clock of the application and by that of the database.
SAME_MOMENT = timedelta(minutes=1)


def utcnow() -> datetime:
    return datetime.utcnow()


def items(db, case) -> list:
    """The calendar items of the case's scope (case_rules.ScopeItem), in id order."""
    return [rules.ScopeItem(rules.PERSON_EVENTS, who) for who in subjects(db, case)]


def to_pick(db, person) -> int:
    """How many events ``person`` is in: what a case could cover of their calendar, for choosing."""
    from sqlalchemy import func
    from app.core.models import CalendarPerson
    return int(db.query(func.count()).select_from(CalendarPerson).filter(CalendarPerson.user_id == person.id)
               .scalar() or 0)


def subjects(db, case) -> List[uuid.UUID]:
    """Whose calendars ``case`` covers now (or asks for, while it waits)."""
    from app.core.models import ComplianceCaseScope as S
    return [who for (who,) in db.query(S.target_id).filter(
        S.case_id == case.id, S.kind == rules.PERSON_EVENTS).order_by(S.target_id)]


def asked(db, case) -> bool:
    return bool(subjects(db, case))


def recorded(db, case) -> bool:
    """Whether ``case`` has records of what it covers: a narrowing leaves them, and while the case's hold stands or
    waits for its purge they go on holding."""
    from app.core.models import ComplianceCaseEvent as C
    return db.query(C.case_id).filter(C.case_id == case.id).first() is not None


def ever(db, case) -> List[uuid.UUID]:
    """Whose calendars ``case`` covers or did: those a narrowing left out too."""
    from app.core.models import ComplianceCaseEvent as C
    now = subjects(db, case)
    had = db.query(C.through_id).filter(C.case_id == case.id).distinct().order_by(C.through_id)
    return now + [who for (who,) in had if who not in now]


# --------------------------------------------------------------------------- who is told, and who may know whose

def with_calendars(db, case, counts: dict, *, whose: Optional[List[uuid.UUID]] = None, summary: bool = False,
                   **alone) -> dict:
    """``counts`` ({person: what their notice counts}) with ``calendar`` for each person whose calendar the case covers;
    one told of nothing else counts no vault, and the rest of their notice is ``alone``. ``summary``: with how many of
    their events were read or exported. As case_chats.with_chats."""
    whose = subjects(db, case) if whose is None else whose
    read = events_read(db, case) if summary and whose else {}
    for person in whose:
        counts.setdefault(str(person), {"vaults": 0, **alone}).update(
            calendar=True, **({"events_read": read.get(str(person), 0)} if summary else {}))
    return counts


def _reads(db, case):
    """The audit rows of what was read or exported of the calendars under ``case``, newest first."""
    from app.core.models import AuditLog
    return db.query(AuditLog).filter(AuditLog.case_id == case.id, AuditLog.action.in_((VIEWED, EXPORTED)),
                                     AuditLog.status == "success").order_by(AuditLog.timestamp.desc())


def events_read(db, case) -> Dict[str, int]:
    """{person (text): how many of their events were read or exported}, each once."""
    found: Dict[str, set] = {}
    for row in _reads(db, case):
        found.setdefault(row.resource_id, set()).update((row.details or {}).get("item_ids") or ())
    return {person: len(ids) for person, ids in found.items()}


def read_of(db, case, user_id) -> list:
    """Each time ``user_id``'s calendar was read or exported under ``case``, newest first: when, and how many events.
    ``notes``: what was written with the answers to an event was read. Under a legal hold, ``kept``: how many of the
    events were shown by a version the hold kept instead of as they are (its record names them), and ``earlier``: how
    many earlier versions of an event were read. An export writes a row for each page it reads, and is one time here,
    when it began."""
    from app.core.models import AuditLog
    out, exports = [], {}
    for row in _reads(db, case).filter(AuditLog.resource_id == str(user_id)).yield_per(READS_SHOWN):
        said = row.details or {}
        one = exports.get(said.get("export_id")) if row.action == EXPORTED else None
        if one is None:
            if len(out) == READS_SHOWN:
                break
            one = {"events": 0, "notes": bool(said.get("notes")), "exported": row.action == EXPORTED, "kept": 0,
                   "earlier": 0}
            out.append(one)
            if one["exported"]:
                exports[said.get("export_id")] = one
        one["at"] = row.timestamp.isoformat() + "Z"
        one["events"] += int(said.get("events") or 0)
        one["kept"] += len(said.get("kept_version_ids") or ())
        one["earlier"] += int(said.get("earlier") or 0)
    return out


def cases_telling(db, user_id) -> list:
    """The cases that told ``user_id`` of their calendar: one that reads it, or holds it (a hold placed on its own
    reads nothing, and keeps what is changed or deleted in it)."""
    from sqlalchemy import or_, select
    from app.core.models import ComplianceCase, ComplianceCaseEvent as C, ComplianceCaseScope as S
    return [case_id for (case_id,) in db.query(ComplianceCase.id).filter(
        ComplianceCase.notice_written_at.isnot(None),
        or_(ComplianceCase.access_days > 0, ComplianceCase.hold_requested.is_(True)), or_(
            ComplianceCase.id.in_(select(S.case_id).where(S.kind == rules.PERSON_EVENTS, S.target_id == user_id)),
            ComplianceCase.id.in_(select(C.case_id).where(C.through_id == user_id))))]


def tells(db, case, user_id) -> bool:
    """Whether ``case`` covers, or covered, the calendar of ``user_id``, who is told so (cases_telling)."""
    return ((case.access_days or 0) > 0 or bool(case.hold_requested)) and str(user_id) in {
        str(who) for who in ever(db, case)}


def whose_names(db, case, *, held: bool = False) -> list:
    """The people whose calendars ``case`` covers, for who may read whom the case is about. ``held`` adds those a
    narrowing left out, whose events the case's records go on covering under its hold, each marked
    ``no_longer_read``."""
    from app.core import chat
    read = subjects(db, case)
    whose = ever(db, case) if held else read
    names = chat._usernames(db, whose)
    return [{"user_id": str(who), "username": names.get(str(who)),
             **({"no_longer_read": who not in read} if held else {})} for who in whose]


def kept_events(db, case, *, holds=None) -> Tuple[int, int]:
    """How many events ``case`` covers have something kept under a legal hold, and about how many bytes their versions
    take, as the calendar counts an event with its people and times (calendar.space_used). With ``holds`` (the case's,
    for its auditor) only what was kept while one of them stood: what another case kept before or after is another
    investigation's."""
    from sqlalchemy import and_, false, func, or_
    from app.core.models import ComplianceCaseEvent as C, HeldCalendarEvent as K, HeldCalendarPerson as P

    def kept_of(what, kept, column):
        q = db.query(what).filter(column.in_(db.query(C.event_id).filter(C.case_id == case.id)))
        return q if holds is None else q.filter(or_(false(), *[and_(kept.kept_at >= h.placed_at, *(
            [kept.kept_at <= h.released_at] if h.released_at is not None else [])) for h in holds]))
    found = {row[0] for kept, its in ((K, K.id), (P, P.event_id)) for row in kept_of(its, kept, its).distinct()}
    return len(found), int(kept_of(func.sum(K.bytes), K, K.id).scalar() or 0)


# --------------------------------------------------------------------------- the approval

def lock(db, case, *, held: bool = True, records: bool = False) -> None:
    """Before ``case``'s cover is written (cover): take the turn of who is in which event (kept_calendar.TURN), and with
    ``held`` (a hold will stand) the rows of the events it will cover, until the transaction ends: a save, an answer or
    a deletion meanwhile waits, then finds the hold. A series comes before what stands for its times, as every write of
    the calendar holds them (app/core/calendar_gone.py). With ``records`` (an undo of a release) the events are also
    those the case recorded, which a person it follows may have left since, and the records themselves are locked too:
    they stand for an event deleted since, which has no row. Raises Busy, the transaction as it was, when they are not
    to be had. Nothing outside PostgreSQL.

    Taken BEFORE the turn of the chats (case_chats.lock): an account's deletion goes through its events first."""
    from app.core import kept_calendar
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    case_cover.under_the_turn(db, kept_calendar.TURN, lambda: _take(db, case, held=held, records=records),
                              tries=LOCK_TRIES, wait_ms=LOCK_WAIT_MS)


def _take(db, case, *, held: bool, records: bool) -> None:
    from sqlalchemy import false, or_, select
    from app.core.models import CalendarEvent, CalendarPastPerson, CalendarPerson, ComplianceCaseEvent as C
    whose = subjects(db, case)
    which = [CalendarEvent.id.in_(select(place.event_id).where(place.user_id.in_(whose)))
             for place in (CalendarPerson, CalendarPastPerson)] if held and whose else []
    if records:
        which.append(CalendarEvent.id.in_(select(C.event_id).where(C.case_id == case.id)))
    if which:
        db.query(CalendarEvent.id).filter(or_(*which)).order_by(
            CalendarEvent.series_id.isnot(None), CalendarEvent.id).with_for_update(of=CalendarEvent).all()
    # An event that is gone has no row: while the records of it are locked, whatever case they are of, the purge leaves
    # what a hold kept of it (kept_calendar.covers_in_use).
    gone = C.event_id.in_(select(_last_kept(whose).subquery().c.id)) if whose else false()
    if records or whose:
        key = (C.case_id, C.event_id, C.through_id, C.since)
        db.query(*key).filter(or_(gone, C.case_id == case.id) if records else gone).order_by(
            *key).with_for_update().all()


def cover(db, case) -> int:
    """Write what ``case`` covers of the calendars, as it is now, the turn taken (lock). Written again (a release
    undone), it adds what came since. Returns how many events."""
    from app.core.models import CalendarEvent, CalendarPastPerson, CalendarPerson, ComplianceCaseEvent as C
    whose = subjects(db, case)
    if not whose:
        return 0
    open_, ended, rows, found = set(), {}, [], set()
    stays: Dict[tuple, list] = {}
    for row in db.query(C.event_id, C.through_id, C.since, C.until).filter(C.case_id == case.id):
        stays.setdefault((row.event_id, row.through_id), []).append((row.since, row.until))
        if row.until is None:
            open_.add((row.event_id, row.through_id))
        else:
            ended.setdefault((row.event_id, row.through_id), []).append(row.until)
    for row in db.query(CalendarPerson.event_id, CalendarPerson.user_id, CalendarPerson.added_at).filter(
            CalendarPerson.user_id.in_(whose)):
        found.add(row.event_id)
        if (row.event_id, row.user_id) not in open_:
            stays.setdefault((row.event_id, row.user_id), []).append((row.added_at, None))
            rows.append(C(case_id=case.id, event_id=row.event_id, through_id=row.user_id, since=row.added_at))
    # Each time a hold kept versions with them among its people, that no record of the case covers: they had been taken
    # out, or have come in again. When it began is known then, and which versions were theirs.
    for part in _kept_parts(db, whose):
        if any(since <= part.until and (until is None or until >= part.since)
               for since, until in stays.get((part.event_id, part.user_id), ())):
            continue
        ended.setdefault((part.event_id, part.user_id), []).append(part.until)
        rows.append(C(case_id=case.id, event_id=part.event_id, through_id=part.user_id, since=part.since,
                      until=part.until, first_revision=part.first, last_revision=part.last))
    P, E = CalendarPastPerson, CalendarEvent
    for row in db.query(P.event_id, P.user_id, P.since, P.left_with, P.key_revision, E.revision, E.changed_at).join(
            E, E.id == P.event_id).filter(P.user_id.in_(whose)):
        found.add(row.event_id)
        if any(abs(until - row.since) <= SAME_MOMENT for until in ended.get((row.event_id, row.user_id), ())):
            continue
        # When they came into it is not written down anywhere: it ends where it begins.
        rows.append(C(case_id=case.id, event_id=row.event_id, through_id=row.user_id, since=row.since, until=row.since,
                      last_revision=_last_seen(row)))
    db.add_all(rows)
    db.flush()
    return len(found | _cover_gone(db, case, whose, open_ | set(ended)))


def _kept_parts(db, whose: List[uuid.UUID]) -> list:
    """Each time one of ``whose`` was in an event that is there, as the versions a legal hold kept with them among its
    people say it, while what it kept is not due for its purge: ``since`` when, the ``first`` and the ``last`` revision
    kept, and ``until`` when the last of them went."""
    from sqlalchemy import exists, func
    from app.core import kept_calendar
    from app.core.models import CalendarEvent as E, HeldCalendarPerson as KP
    return db.query(KP.event_id, KP.user_id, KP.added_at.label("since"), func.min(KP.revision).label("first"),
                    func.max(KP.revision).label("last"), func.max(KP.kept_at).label("until")).filter(
        KP.user_id.in_(whose), exists().where(E.id == KP.event_id),
        ~kept_calendar.purgeable(KP.event_id, utcnow())).group_by(KP.event_id, KP.user_id, KP.added_at).all()


def _last_kept(whose: List[uuid.UUID]):
    """Of the events that are gone, and that ``whose`` were in, the last version a legal hold kept, (id, kept_at), while
    a hold over it stands or waits for its purge: the select."""
    from sqlalchemy import exists, func, or_, select
    from app.core import kept_calendar
    from app.core.models import (CalendarEvent as E, HeldCalendarEvent as K, HeldCalendarPastPerson as KL,
                                 HeldCalendarPerson as KP)
    return select(K.id, func.max(K.kept_at).label("kept_at")).where(
        or_(*(K.id.in_(select(t.event_id).where(t.user_id.in_(whose))) for t in (KP, KL))),
        ~exists().where(E.id == K.id), ~kept_calendar.purgeable(K.id, utcnow())).group_by(K.id)


def _cover_gone(db, case, whose: List[uuid.UUID], had: set) -> set:
    """Record for ``case`` the events of ``whose`` that are gone and that a legal hold kept, another case's or its own,
    beside those it has (``had``, (event, person)); answers which it covers. A hold is placed first so that the case
    asked for after it finds what was deleted meanwhile. Each time somebody was in the event is read from the versions
    kept with them among its people: whoever was in the last one was in it to its end; whoever had left, was taken out,
    or came in again has a row for each time. Of who had left before anything was kept, only what they last saw is
    known, by the last version. Only where a version of theirs takes place within the case's dates: an event that is
    there may come to do so yet, one that is gone never does. Where it is not known which they saw, the row stays, and
    the case counts the event as it counts one that is there."""
    from sqlalchemy import and_, func
    from app.core import case_event_dates as dates
    from app.core.models import (ComplianceCaseEvent as C, HeldCalendarEvent as K, HeldCalendarPastPerson as KL,
                                 HeldCalendarPerson as KP)
    last = _last_kept(whose).subquery()
    kept = and_(K.id == last.c.id, K.kept_at == last.c.kept_at)
    # Deleted after the hold was released, it was not kept then: when, its records say, which ended with it.
    ends = dict(db.query(C.event_id, func.max(C.until)).join(last, last.c.id == C.event_id).filter(
        C.last_revision.is_(None)).group_by(C.event_id).all())
    rows: Dict[tuple, List[C]] = {}
    for p in db.query(KP.event_id, KP.user_id, KP.added_at, func.min(KP.revision).label("first"),
                      func.max(KP.revision).label("last"), func.max(KP.kept_at).label("until"),
                      last.c.kept_at.label("end"), K.kept_reason).join(last, last.c.id == KP.event_id).join(
            K, kept).filter(KP.user_id.in_(whose)).group_by(
            KP.event_id, KP.user_id, KP.added_at, last.c.kept_at, K.kept_reason):
        to_its_end = p.until == p.end
        rows.setdefault((p.event_id, p.user_id), []).append(C(
            case_id=case.id, event_id=p.event_id, through_id=p.user_id, since=p.added_at, first_revision=p.first,
            last_revision=None if to_its_end else p.last,
            until=max(p.until, ends.get(p.event_id) or p.until) if to_its_end and p.kept_reason == dates.REPLACED
            else p.until))
    for p in db.query(KL.event_id, KL.user_id, KL.since, KL.left_with, KL.key_revision, K.revision, K.changed_at).join(
            K, and_(K.id == KL.event_id, K.kept_at == KL.kept_at)).join(last, kept).filter(KL.user_id.in_(whose)):
        its = rows.setdefault((p.event_id, p.user_id), [])
        if not any(abs(row.until - p.since) <= SAME_MOMENT for row in its):
            its.append(C(case_id=case.id, event_id=p.event_id, through_id=p.user_id, since=p.since, until=p.since,
                         last_revision=_last_seen(p)))
    found = {event for event, who in rows if (event, who) in had}
    rows = {key: its for key, its in rows.items() if key not in had}
    db.add_all(row for its in rows.values() for row in its)
    db.flush()
    for person in whose:
        theirs = {event: its for (event, who), its in rows.items() if who == person}
        shown = dates.keep_times(db, case, person, theirs)
        for event, its in theirs.items():
            for row in its:
                row.times_kept_at = shown.get(event)
                if event in shown or row.last_revision == NOT_KNOWN:
                    found.add(event)
                else:
                    db.delete(row)
    db.flush()
    return found


def _last_seen(gone) -> int:
    """The last revision that stood while somebody who left before the case was in the event. Saved again since, only
    the key they left with says it (one the organiser took out leaves none). Whoever is taken out goes with a new
    revision, which is not theirs any more."""
    if gone.changed_at <= gone.since:
        return gone.revision if gone.left_with is not None else gone.revision - 1
    return gone.key_revision or NOT_KNOWN


def unrecorded(db) -> list:
    """The open cases that ask for somebody's calendar and that a release without them approved or held."""
    return case_cover.unrecorded(db, (rules.PERSON_EVENTS,), WORD, COVERED)


def cover_unrecorded(db) -> list:
    """Cover the calendars of each case a release that knew none approved or held: going back to it and returning
    leaves a case that asks for somebody's calendar with no record of an event. Run at each start and in the pruner's
    daily pass. Returns the ids of the cases covered."""
    def write(case) -> int:
        lock(db, case)
        return cover(db, case)
    return case_cover.cover_unrecorded(db, unrecorded(db), write, word=WORD, action=COVERED, what="calendars",
                                       logger=logger)
