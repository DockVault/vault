"""How a compliance case's auditor reads the calendars the case covers (app/core/case_events.py: whose).

Only the compliance routes and a case's export use this, as they use app/core/case_access.py. A read is checked and
recorded as a file's is: the case, its window and its auditor; whose calendar and which events, as the case covers them
and within its dates (by when an event takes place, never by when it was saved); the hourly limit on views; and the
record, committed before anything is opened. A month is read at a time.

**What is shown of an event** is what its person sees of it, not more: where the organiser does not show who is invited,
neither does the case, unless the calendar is the organiser's. Of an event they are in no more, the text only while it
is the one that stood when they went, and nobody else in it. An event that was changed since is counted, not shown: its
text is not one they saw. One whose people alone can open it is shown by what the vault itself knows: when it takes
place and who is in it.

**Under a legal hold** what it kept is shown by the same rules: an event deleted, or changed after its person had left
it, as the version they saw; each event's earlier versions, and the notes written over or deleted, by a request of their
own (earlier()); whose versions they are by each time the person was in it. An event counts within the case's dates by
any of those versions; where its present times are outside, the version within them is shown and of the present only
where it went (calendar_of). The keys of kept versions are the copies the hold kept (readers.open_kept_copies).

The words come from the server's copy of the key (app/core/readers.py, open_copies), which writes who asked and for
which case before it hands one out.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import calendar_settings as cs
from app.core import case_access as ca
from app.core import case_events
from app.core import case_rules as rules
from app.core import readers

VIEWED, LISTED = case_events.VIEWED, "case_calendars_listed"
PAGE, NOTES_PAGE = 50, 100
# The rows of people, times and answers that one page holds, beyond its first event: a page of long series with many
# people would else be hundreds of times that of a page of meetings.
ROWS_AT_ONCE = 5_000
NO_SUCH_CALENDAR, NO_SUCH_EVENT = "no_such_calendar", "no_such_event"
REPLACED = "replaced"                   # why a kept version went: a newer one, not a deletion
EARLIER_PAGE = 20

# Why there are no words of an event or of a note.
PEOPLE_ONLY = "people_only"             # only its people can open it: the vault has no key
CANNOT_OPEN = "cannot_open"             # the vault's copy of the key is not there, or does not open it
# Why it is not said who else is in an event.
HIDDEN, LEFT = "hidden", "left"

ca.TEXTS.setdefault(NO_SUCH_CALENDAR, "No such calendar in this case.")
ca.TEXTS.setdefault(NO_SUCH_EVENT, "No such event in this case.")
ca.STATUS.setdefault(NO_SUCH_CALENDAR, 404)
ca.STATUS.setdefault(NO_SUCH_EVENT, 404)


# --------------------------------------------------------------------------- what the case reads

class Version(NamedTuple):
    """An event as a legal hold kept it: ``revision`` as it stood until ``kept_at`` (one revision may stand there more
    than once, its state changed), ``why`` it went (``replaced``, or why it was deleted)."""
    revision: int
    kept_at: datetime
    why: Optional[str]
    months: Tuple[int, int]
    times: Tuple[tuple, ...]


class Theirs(NamedTuple):
    """An event of a covered person that the case can show. ``until``: when they went, None while they are in it (or it
    was deleted with them in it). ``version``: the kept version shown, None for the event as it is; ``earlier``: the
    versions shown beside it, the oldest first; ``removed``: (when, why) it was deleted, when unknown where the hold
    that kept the rest was released by then; ``moved``: where the
    version shown is not as it is now, because only an earlier one took place within the case's dates, (its times now,
    whether it was changed since)."""
    id: uuid.UUID
    months: Tuple[int, int]
    times: Tuple[tuple, ...]
    until: Optional[datetime]
    version: Optional[Version] = None
    earlier: Tuple[Version, ...] = ()
    removed: Optional[tuple] = None
    moved: Optional[tuple] = None


class Calendar(NamedTuple):
    events: List[Theirs]
    changed: int                        # they are in it no more, and it was changed since
    deleted: int


def _covers(part, version: Version) -> bool:
    """Whether ``version`` stood while the person of ``part`` (a row of compliance_case_events) was in the event: by
    its revision where the part knows its first and last, and by when it went where it does not. A last revision of 0 is
    not known, and covers none."""
    if part.last_revision == 0 or version.kept_at <= part.since:
        return False
    if part.first_revision is not None and version.revision < part.first_revision:
        return False
    if part.last_revision is not None:
        return version.revision <= part.last_revision
    return part.until is None or version.kept_at <= part.until


def _kept(db, ids) -> Dict[uuid.UUID, List[Version]]:
    """{event: the versions a legal hold kept of it, the first kept first}."""
    from app.core.models import HeldCalendarEvent as K, HeldCalendarTime as KT
    times: Dict[tuple, set] = {}
    for row in db.query(KT.event_id, KT.revision, KT.starts_at, KT.ends_at, KT.what).filter(KT.event_id.in_(ids)):
        times.setdefault((row.event_id, row.revision), set()).add((row.starts_at, row.ends_at, row.what))
    out: Dict[uuid.UUID, List[Version]] = {}
    for row in db.query(K.id, K.revision, K.kept_at, K.kept_reason, K.month_from, K.month_to).filter(
            K.id.in_(ids)).order_by(K.kept_at, K.revision):
        out.setdefault(row.id, []).append(Version(row.revision, row.kept_at, row.kept_reason,
                                                  (row.month_from, row.month_to),
                                                  tuple(sorted(times.get((row.id, row.revision), ())))))
    return out


def _as_theirs(id_, version, until) -> Theirs:
    return Theirs(id_, version.months, version.times, until, version=version)


def calendar_of(db, case, person: uuid.UUID, only: Optional[Iterable[uuid.UUID]] = None) -> Calendar:
    """The events the case recorded of ``person``, whose calendar it covers now (or, of those, ``only`` these).

    Of each the version shown is the latest that stood while they were in it, the event as it is where it is that.
    Under a legal hold an event deleted, or changed after they had left it, is shown as the hold kept it; without one
    it is counted. An event counts within the case's dates when any of those versions took place within them: where
    the latest did not, the latest that did is shown, and of the event as it is now only where it went and whether it
    was changed since (``moved``)."""
    from sqlalchemy import select
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEvent as C
    of = [C.case_id == case.id, C.through_id == person, *([C.event_id.in_(list(only))] if only is not None else [])]
    parts: Dict[uuid.UUID, list] = {}
    for row in db.query(C.event_id, C.since, C.until, C.first_revision, C.last_revision).filter(*of):
        parts.setdefault(row.event_id, []).append(row)
    ids = select(C.event_id).where(*of)
    times: Dict[uuid.UUID, list] = {}
    for row in db.query(T.event_id, T.starts_at, T.ends_at, T.what).filter(T.event_id.in_(ids)).order_by(T.starts_at):
        times.setdefault(row.event_id, []).append((row.starts_at, row.ends_at, row.what))
    live = {row.id: row for row in db.query(E.id, E.revision, E.month_from, E.month_to).filter(E.id.in_(ids))}
    kept = _kept(db, ids) if parts else {}
    found, changed, deleted = [], 0, 0
    for id_, its in parts.items():
        within = any(p.until is None or p.last_revision is None for p in its)
        until = None if within else max(p.until for p in its)
        versions = [v for v in kept.get(id_, ()) if any(_covers(p, v) for p in its)]
        now = live.get(id_)
        last = kept[id_][-1] if now is None and kept.get(id_) else None
        removed = None if last is None else (last.kept_at, last.why) if last.why != REPLACED else (None, None)
        if now is not None and (within or any((p.last_revision or 0) >= now.revision for p in its)):
            latest = Theirs(id_, (now.month_from, now.month_to), tuple(times.get(id_, ())), until)
        elif versions:
            latest = _as_theirs(id_, versions.pop(), until)
        else:
            changed += now is not None
            deleted += now is None
            continue
        shown, earlier = latest, versions
        if not months_of(case, latest):
            inside = [v for v in versions if months_of(case, _as_theirs(id_, v, until))]
            if inside:
                last = inside.pop()
                shown, earlier = _as_theirs(id_, last, until), inside
                was = latest.version.revision if latest.version else now.revision
                shown = shown._replace(moved=(tuple(t for t in latest.times if t[2] == cal.TAKES_PLACE)
                                              or latest.times, was != last.revision))
        found.append(shown._replace(earlier=tuple(earlier), removed=removed))
    return Calendar(found, changed, deleted)


def _start_of(month: int) -> datetime:
    return datetime(month // 100, month % 100, 1)


def _after(month: int) -> int:
    return month + 1 if month % 100 < 12 else month + 89


def months_of(case, event: Theirs) -> Dict[int, datetime]:
    """The months in which ``event`` takes place within the case's dates, each with its first moment there. A time left
    out counts only where there is no other: one that an event of its own stands for is that event's."""
    first = case.files_from or cal.EARLIEST
    last = case.files_to or datetime.max
    out: Dict[int, datetime] = {}

    def add(start: datetime, end: datetime) -> None:
        start = max(start, first)
        month = cal.month_of(start)
        while start <= min(end, last):
            out.setdefault(month, start)
            month = _after(month)
            start = _start_of(month)
    if not event.times:
        add(_start_of(event.months[0]), _start_of(_after(event.months[1])) - timedelta(seconds=1))
    for start, end, _what in [t for t in event.times if t[2] == cal.TAKES_PLACE] or event.times:
        # It is over as its end begins: one until midnight is not in the next day.
        add(start, max(start, end - timedelta(seconds=1)))
    return out


def in_order(case, calendar: Calendar) -> List[Theirs]:
    """The events of ``calendar`` that take place within the case's dates, the earliest first."""
    found = [(min(when.values()), str(event.id), event) for event in calendar.events
             for when in (months_of(case, event),) if when]
    return [event for _when, _id, event in sorted(found, key=lambda one: one[:2])]


def _person(db, case, person_id) -> uuid.UUID:
    pid = rules.as_id(person_id)
    if pid is None or pid not in case_events.subjects(db, case):
        raise ca.Refused(NO_SUCH_CALENDAR)
    return pid


def listing(db, case_id, user, *, now=None) -> dict:
    """The calendars ``case_id`` reads: whose, how many events of theirs in each month, and how many it cannot show.
    Recorded once in ten minutes, before it is answered."""
    from app.core import chat
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    whose = case_events.subjects(db, case)
    names, out = chat._usernames(db, whose), []
    for person in whose:
        its, months, count = calendar_of(db, case, person), {}, 0
        for event in its.events:
            found = months_of(case, event)
            count += bool(found)
            for month in found:
                months[month] = months.get(month, 0) + 1
        out.append({"id": str(person), "username": names.get(str(person)), "events": count,
                    "months": [[month, months[month]] for month in sorted(months)], "changed": its.changed,
                    "deleted": its.deleted})
    ca.record_once(db, case, user, LISTED, resource_type="case", resource_id=case_id, details={"calendars": len(out)},
                   now=now)
    return {"calendars": out}


# --------------------------------------------------------------------------- opening

class Sealed(NamedTuple):
    """A text beside what it is bound to: whose it is, and which event it may be of (an answer to a series that went
    along to the event of one of its times is still the series'). ``kept``: a version a legal hold kept, whose key may
    be the copy it kept."""
    kind: str
    id: uuid.UUID
    number: int
    readers: str
    text: bytes
    owner: uuid.UUID
    of: Tuple[uuid.UUID, ...]
    kept: bool = False


def opened(db, case, user, sealed: List[Sealed]) -> Dict[tuple, object]:
    """{(id, number): the words, or why there are none}. The record of whose keys were opened commits before the first
    is. A version a legal hold kept opens with the copy it kept (readers.open_kept_copies); the rest with live ones."""
    from app.core.case_context import acting_for
    items = [readers.Item(s.kind, s.id, s.number, s.text) for s in sealed if s.readers == readers.SERVER]
    try:
        with acting_for(case.id):
            if any(s.kept for s in sealed):
                keys = readers.open_kept_copies(db, items, person=user)
            else:
                live = readers.open_copies(db, items, why=readers.FOR_A_CASE, person=user)
                keys = {(item.id, item.number): live[item.id] for item in items}
    except Exception:  # noqa: BLE001 -- no key without its record
        db.rollback()
        raise ca.Refused(ca.RECORD_FAILED)
    return {(s.id, s.number): PEOPLE_ONLY if s.readers != readers.SERVER else _words(s, keys[(s.id, s.number)])
            for s in sealed}


def _words(sealed: Sealed, key):
    if isinstance(key, readers.NoKey):
        return CANNOT_OPEN
    kind, fields = (cf.EVENT, cf.EVENT_FIELDS) if sealed.kind == cs.EVENT else (cf.NOTE, cf.NOTE_FIELDS)
    for event in sealed.of:
        try:
            return cf._words(kind, cf._unseal(key, sealed.text, sealed.owner, event, sealed.number), sealed.readers,
                             fields)
        except (cf.DoesNotFit, cf.ShapeError):
            continue
    return CANNOT_OPEN


# --------------------------------------------------------------------------- a month of one calendar

def fits(db, ids: List[uuid.UUID]) -> List[uuid.UUID]:
    """As many of ``ids``, from the first, as one page holds: what a legal hold kept of them counts too."""
    from sqlalchemy import func
    from app.core.models import (CalendarAnswer, CalendarPerson, CalendarTime, HeldCalendarAnswer, HeldCalendarPerson,
                                 HeldCalendarTime)
    rows: Dict[uuid.UUID, int] = {}
    for table in (CalendarPerson, CalendarTime, CalendarAnswer, HeldCalendarPerson, HeldCalendarTime,
                  HeldCalendarAnswer):
        for event, n in db.query(table.event_id, func.count()).filter(table.event_id.in_(ids)).group_by(table.event_id):
            rows[event] = rows.get(event, 0) + n
    out, held = [], 0
    for id_ in ids:
        held += rows.get(id_, 0)
        if out and held > ROWS_AT_ONCE:
            break
        out.append(id_)
    return out


def _versions(db, events: List[Theirs]) -> Dict[tuple, object]:
    """{(event, revision, kept_at): the row a legal hold kept} of every version shown of ``events``, or beside them."""
    from sqlalchemy import and_, or_
    from app.core.models import HeldCalendarEvent as K
    wanted = {(e.id, v.revision, v.kept_at) for e in events for v in (*([e.version] if e.version else []), *e.earlier)}
    if not wanted:
        return {}
    rows = db.query(K).filter(or_(*[and_(K.id == i, K.revision == r, K.kept_at == at) for i, r, at in wanted]))
    return {(row.id, row.revision, row.kept_at): row for row in rows}


def _kept_people(db, events: List[Theirs]) -> Dict[tuple, list]:
    """{(event, revision): who was in it then, as a legal hold kept them}."""
    from app.core.models import HeldCalendarPerson as KP
    ids = [e.id for e in events if e.version or e.earlier]
    out: Dict[tuple, list] = {}
    if ids:
        for row in db.query(KP.event_id, KP.revision, KP.user_id).filter(KP.event_id.in_(ids)).order_by(
                KP.added_at, KP.user_id, KP.kept_at):
            its = out.setdefault((row.event_id, row.revision), [])
            if row.user_id not in its:
                its.append(row.user_id)
    return out


def _removal(theirs: Theirs) -> dict:
    when, why = theirs.removed or (None, None)
    return {"removed_at": ca._iso(when), "removed_why": why if theirs.removed else None}


def _moved(theirs: Theirs) -> Optional[dict]:
    if theirs.moved is None:
        return None
    times, changed = theirs.moved
    return {"times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in times], "changed": changed}


def _shown(db, person: uuid.UUID, events: List[Theirs]) -> Tuple[List[dict], List[Sealed]]:
    """``events`` as ``person`` sees them, but for the words, and the texts those are in. Of a version a legal hold
    kept, its own people and whether it showed them, its own readers; its answers where it is the one kept when the
    event was deleted (those that stood then, kept by the same statement), else none: what stood beside an earlier
    version is not known."""
    from app.core import chat
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, HeldCalendarAnswer as KA
    ids = [e.id for e in events]
    rows = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    versions, then = _versions(db, events), _kept_people(db, events)
    people: Dict[uuid.UUID, list] = {}
    for event, who in db.query(CalendarPerson.event_id, CalendarPerson.user_id).filter(
            CalendarPerson.event_id.in_(ids)).order_by(CalendarPerson.added_at, CalendarPerson.user_id):
        people.setdefault(event, []).append(who)
    said: Dict[tuple, list] = {}
    A = CalendarAnswer
    for a in db.query(A.event_id, A.user_id, A.time_at, A.answer, A.revision, A.suggestion, A.answered_at).filter(
            A.event_id.in_(ids)).order_by(A.time_at):
        said.setdefault((a.event_id, a.user_id), []).append(a)
    gone: Dict[tuple, list] = {}
    deleted = [e for e in events if e.version and e.version.why != REPLACED]
    if deleted:
        for a in db.query(KA).filter(KA.event_id.in_([e.id for e in deleted])).order_by(KA.time_at):
            gone.setdefault((a.event_id, a.user_id, a.kept_at), []).append(a)
    kept_notes = _kept_note_counts(db, person, events, rows, versions)
    names = chat._usernames(db, {p for some in (*people.values(), *then.values()) for p in some}
                            | {e.made_by for e in (*rows.values(), *versions.values()) if e.made_by})
    out, sealed = [], []
    for theirs in events:
        v = theirs.version
        event = versions[(theirs.id, v.revision, v.kept_at)] if v else rows[theirs.id]
        own = event.organiser_id == person
        all_of = theirs.until is None and (own or bool(event.people_visible))
        if v is None:
            who_in, answered = people.get(event.id, ()), (lambda who: said.get((event.id, who), ()))
        else:
            who_in = then.get((event.id, v.revision), ())
            answered = (lambda who, at=v.kept_at: gone.get((event.id, who, at), ())) if v.why != REPLACED else None

        def answers(who):
            if answered is None:
                return None
            return [{"answer": a.answer, "time": cf.seconds(a.time_at), "at": ca._iso(a.answered_at),
                     "suggests": a.suggestion is not None and (own or who == person)}
                    for a in answered(who) if own or who == person or (a.revision or 0) >= (event.open_since or 0)]
        out.append({
            "id": str(event.id), "organiser": {"id": str(event.made_by), "username": names.get(str(event.made_by))},
            "state": event.state, "cancelled_from": _at(event.cancelled_from), "all_day": bool(event.all_day),
            "vote_ends": _at(event.vote_ends), "series": str(event.series_id) if event.series_id else None,
            "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in theirs.times],
            "months": list(theirs.months), "changed_at": ca._iso(event.changed_at), "left_at": ca._iso(theirs.until),
            "people": [{"id": str(who), "username": names.get(str(who)), "answers": answers(who)}
                       for who in who_in] if all_of else None,
            "people_why": None if all_of else HIDDEN if theirs.until is None else LEFT,
            "answers": answers(person) if theirs.until is None and not all_of else None,
            **_removal(theirs), "moved": _moved(theirs), "earlier_count": len(theirs.earlier),
            "kept_notes": kept_notes.get(theirs.id, 0)})
        sealed.append(Sealed(cs.EVENT, event.id, event.revision, event.readers or readers.NOBODY, event.sealed_text,
                             event.made_by, (event.id,), kept=v is not None))
    return out, sealed


def _earlier(db, person: uuid.UUID, theirs: Theirs, versions: List[Version]) -> Tuple[List[dict], List[Sealed]]:
    """``versions`` of one event as ``person`` saw each, but for the words: its times, state, and its people where it
    showed them."""
    from app.core import chat
    if not versions:
        return [], []
    event = Theirs(theirs.id, theirs.months, theirs.times, theirs.until, earlier=tuple(versions))
    rows, then = _versions(db, [event]), _kept_people(db, [event])
    names = chat._usernames(db, {p for some in then.values() for p in some})
    out, sealed = [], []
    for v in versions:
        row = rows[(theirs.id, v.revision, v.kept_at)]
        all_of = theirs.until is None and (row.organiser_id == person or bool(row.people_visible))
        out.append({"revision": v.revision, "until": ca._iso(v.kept_at), "state": row.state,
                    "cancelled_from": _at(row.cancelled_from), "all_day": bool(row.all_day),
                    "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in v.times],
                    "people": [{"id": str(who), "username": names.get(str(who))}
                               for who in then.get((theirs.id, v.revision), ())] if all_of else None,
                    "people_why": None if all_of else HIDDEN if theirs.until is None else LEFT})
        sealed.append(Sealed(cs.EVENT, theirs.id, v.revision, row.readers or readers.NOBODY, row.sealed_text,
                             row.made_by, (theirs.id,), kept=True))
    return out, sealed


def _at(moment: Optional[datetime]) -> Optional[int]:
    return cf.seconds(moment) if moment is not None else None


def _tell(entry: dict, words) -> dict:
    """``entry`` with the words of its text, or with why there are none. The times are the text's own: the server may
    have been told only the months."""
    if isinstance(words, str):
        return {**entry, "title": None, "place": None, "text": None, "why": words}
    return {**entry, "title": words["title"], "place": words["place"], "text": words["text"], "why": None,
            "times": words["times"]}


def kept_ids(events: List[Theirs]) -> List[str]:
    """The events of ``events`` shown by a version a legal hold kept, not as they are: the record says so."""
    return [str(e.id) for e in events if e.version is not None]


def read(db, case, user, person: uuid.UUID, events: List[Theirs]) -> List[dict]:
    """``events`` whole, as ``person`` sees them. The caller has recorded the read."""
    entries, sealed = _shown(db, person, events)
    words = opened(db, case, user, sealed)
    return [_tell(entry, words[(s.id, s.number)]) for entry, s in zip(entries, sealed)]


def _record(db, case, user, person: uuid.UUID, now, **details) -> None:
    """The view of a calendar, against the hourly limit as a file opened is, committed before anything is opened."""
    ca._lock_auditor(db, user)
    if ca.views_in_last_hour(db, user, now) >= ca.view_rate(case):
        raise ca.Refused(ca.VIEW_RATE)
    ca.record(db, case, user, VIEWED, resource_type="calendar", resource_id=person,
              details={k: v for k, v in details.items() if v or k in ("events", "item_ids")})


def page(db, case_id, user, person_id, month: int, *, offset: int = 0, now=None) -> dict:
    """The events of ``person_id`` that take place in ``month`` (year times 100 plus month), the earliest first, from
    ``offset``. ``more``: where the next page begins. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person = _person(db, case, person_id)
    found = sorted(((when[month], str(event.id), event) for event in calendar_of(db, case, person).events
                    for when in (months_of(case, event),) if month in when), key=lambda one: one[:2])
    some = [event for _when, _id, event in found[offset:offset + PAGE]]
    held = set(fits(db, [event.id for event in some])) if some else set()
    some = [event for event in some if event.id in held]
    out = []
    if some:
        ids = [str(event.id) for event in some]
        _record(db, case, user, person, now, events=len(ids), item_ids=ids, kept_version_ids=kept_ids(some))
        out = read(db, case, user, person, some)
    end = offset + len(some)
    return {"month": month, "events": out, "more": end if end < len(found) else None}


# --------------------------------------------------------------------------- what was written with the answers

def sealed_notes(db, person: uuid.UUID, events: List[uuid.UUID], *, after=None,
                 limit: Optional[int] = None) -> list:
    """[(what stands beside the note, the note)] of ``events`` that ``person`` can read: to their organiser every one,
    to anybody else in them their own. Which event a note is with: the first it may be ``of``."""
    from sqlalchemy import or_
    from app.core.models import CalendarAnswer as A, CalendarEvent as E
    query = db.query(A, E.series_id).join(E, E.id == A.event_id).filter(
        A.event_id.in_(events), A.sealed_note.isnot(None), or_(E.organiser_id == person, A.user_id == person),
        *([A.id > after] if after is not None else [])).order_by(A.id)
    return [({"id": str(a.id), "person": str(a.user_id), "answer": a.answer, "time": cf.seconds(a.time_at)},
             Sealed(cs.ANSWER, a.id, a.number, a.readers or readers.NOBODY, a.sealed_note, a.user_id,
                    (a.event_id,) if series is None else (a.event_id, series)))
            for a, series in (query.limit(limit) if limit is not None else query)]


def _organisers(db, events: List[Theirs], rows=None, versions=None) -> Dict[uuid.UUID, object]:
    """{event: (its organiser, its series)} as the version shown of it has them."""
    from app.core.models import CalendarEvent
    rows = rows if rows is not None else {e.id: e for e in db.query(CalendarEvent).filter(
        CalendarEvent.id.in_([e.id for e in events if e.version is None]))}
    versions = versions if versions is not None else _versions(db, [e for e in events if e.version])
    out = {}
    for e in events:
        row = versions.get((e.id, e.version.revision, e.version.kept_at)) if e.version else rows.get(e.id)
        if row is not None:
            out[e.id] = (row.organiser_id, row.series_id)
    return out


def kept_notes(db, person: uuid.UUID, events: List[Theirs], organisers=None) -> list:
    """[(what stands beside the note, the note)] that a legal hold kept of ``events`` (written over, or deleted with an
    answer or the event), as sealed_notes gives them, the first kept first, each with when and why it went. Only of an
    event ``person`` is in, or was in when it was deleted."""
    from app.core.models import HeldCalendarAnswer as KA
    theirs = [e for e in events if e.until is None]
    if not theirs:
        return []
    organisers = organisers if organisers is not None else _organisers(db, theirs)
    out = []
    for a in db.query(KA).filter(KA.event_id.in_([e.id for e in theirs]), KA.sealed_note.isnot(None)).order_by(
            KA.kept_at, KA.id):
        organiser, series = organisers.get(a.event_id, (None, None))
        if organiser != person and a.user_id != person:
            continue
        out.append(({"id": str(a.id), "person": str(a.user_id), "answer": a.answer, "time": cf.seconds(a.time_at),
                     "removed_at": ca._iso(a.kept_at), "removed_why": a.kept_reason},
                    Sealed(cs.ANSWER, a.id, a.number, a.readers or readers.NOBODY, a.sealed_note, a.user_id,
                           (a.event_id,) if series is None else (a.event_id, series), kept=True)))
    return out


def _kept_note_counts(db, person, events: List[Theirs], rows, versions) -> Dict[uuid.UUID, int]:
    counts: Dict[uuid.UUID, int] = {}
    for beside, s in kept_notes(db, person, events, _organisers(db, events, rows, versions)):
        counts[s.of[0]] = counts.get(s.of[0], 0) + 1
    return counts


def told_notes(db, case, user, notes: list) -> List[dict]:
    """``notes`` (sealed_notes, kept_notes) with their words. One without words or a time suggested is left out:
    whoever has a key writes a note with every answer, mostly an empty one."""
    from app.core import chat
    names = chat._usernames(db, {uuid.UUID(beside["person"]) for beside, _s in notes})
    words = opened(db, case, user, [s for _beside, s in notes])
    out = []
    for beside, s in notes:
        said, name = words[(s.id, s.number)], names.get(beside["person"])
        if isinstance(said, str):
            out.append({**beside, "username": name, "text": None, "proposes": None, "why": said})
        elif said["text"] or said["proposes"] is not None:
            out.append({**beside, "username": name, "text": said["text"], "proposes": said["proposes"], "why": None})
    return out


def _theirs(db, case, person, event_id) -> Theirs:
    wanted = rules.as_id(event_id)
    found = [e for e in calendar_of(db, case, person, [wanted]).events if months_of(case, e)
             ] if wanted is not None else []
    if not found:
        raise ca.Refused(NO_SUCH_EVENT)
    return found[0]


def notes(db, case_id, user, person_id, event_id, *, after=None, now=None) -> dict:
    """What was written with the answers to one event, as ``person_id`` can read it. ``more``: what to send as
    ``after`` for the rest. Raises ca.Refused. Only of an event shown as it is: of one shown by a version a legal hold
    kept, what is written with it now is not opened (earlier() gives what the hold kept)."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person = _person(db, case, person_id)
    theirs = _theirs(db, case, person, event_id)
    if theirs.until is not None or theirs.version is not None:
        raise ca.Refused(NO_SUCH_EVENT)
    found = sealed_notes(db, person, [theirs.id], after=rules.as_id(after) if after else None, limit=NOTES_PAGE + 1)
    more = found[NOTES_PAGE - 1][0]["id"] if len(found) > NOTES_PAGE else None
    found = found[:NOTES_PAGE]
    if not found:
        return {"notes": [], "more": None}
    _record(db, case, user, person, now, events=1, notes=len(found), item_ids=[str(theirs.id)])
    return {"notes": told_notes(db, case, user, found), "more": more}


def earlier(db, case_id, user, person_id, event_id, *, offset: int = 0, now=None) -> dict:
    """What a legal hold kept of one event beside the version shown: its earlier versions, the oldest first, then the
    notes it kept, each as ``person_id`` could read it. A page of EARLIER_PAGE from ``offset``, recorded and counted as
    a month is; ``more``: where the next begins. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person = _person(db, case, person_id)
    theirs = _theirs(db, case, person, event_id)
    notes_ = kept_notes(db, person, [theirs])
    items = [*theirs.earlier, *notes_]
    some = items[offset:offset + EARLIER_PAGE]
    versions = [v for v in some if isinstance(v, Version)]
    noted = [n for n in some if not isinstance(n, Version)]
    end = offset + len(some)
    more = end if end < len(items) else None
    if not some:
        return {"earlier": [], "notes": [], "more": None}
    _record(db, case, user, person, now, events=1, earlier=len(versions), notes=len(noted),
            item_ids=[str(theirs.id)], kept_version_ids=[str(theirs.id)])
    entries, sealed = _earlier(db, person, theirs, versions)
    words = opened(db, case, user, sealed) if sealed else {}
    return {"earlier": [_named(_tell(entry, words[(s.id, s.number)]), s) for entry, s in zip(entries, sealed)],
            "notes": told_notes(db, case, user, noted) if noted else [], "more": more}


# --------------------------------------------------------------------------- for an export

def whole(db, case, user, person: uuid.UUID, events: List[Theirs]) -> List[dict]:
    """``events`` as read() gives them, each with its earlier versions (``earlier``) and what was written with its
    answers (``notes``: those of an event shown as it is, and those a legal hold kept). An event, a version or a note
    without words says which sealed text it was (_named). The caller has recorded the read."""
    entries, sealed = _shown(db, person, events)
    beside = sealed_notes(db, person, [e.id for e in events if e.until is None and e.version is None])
    beside += kept_notes(db, person, events)
    befores = [_earlier(db, person, e, list(e.earlier)) for e in events]
    events_sealed = sealed + [s for _entries, more in befores for s in more]
    words = opened(db, case, user, events_sealed)
    texts = {(b["id"], b.get("removed_at")): s for b, s in beside}
    notes: Dict[uuid.UUID, list] = {}
    for note in (told_notes(db, case, user, beside) if beside else []):
        its = texts[(note["id"], note.get("removed_at"))]
        notes.setdefault(its.of[0], []).append(_named(note, its))
    out = []
    for entry, s, (earlier_entries, earlier_sealed) in zip(entries, sealed, befores):
        out.append(_named({**_tell(entry, words[(s.id, s.number)]), "notes": notes.get(s.id, []),
                           "earlier": [_named(_tell(e, words[(t.id, t.number)]), t)
                                       for e, t in zip(earlier_entries, earlier_sealed)]}, s))
    return out


def _named(entry: dict, sealed: Sealed) -> dict:
    """``entry``, and where it has no words the digest of its sealed text, its size and its revision, never the text: a
    copy outside the vault would open for whoever has a key of its people one day, long after the event is deleted. The
    digest shows whether a text handed over later is the one that was there."""
    return entry if entry["why"] is None else {
        **entry, "text_sha384": hashlib.sha384(sealed.text).hexdigest(), "text_bytes": len(sealed.text),
        "text_revision": sealed.number}
