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

class Theirs(NamedTuple):
    """An event of a covered person that the case can show. ``until``: when they went, None while they are in it."""
    id: uuid.UUID
    months: Tuple[int, int]
    times: Tuple[tuple, ...]            # (start, end, what)
    until: Optional[datetime]


class Calendar(NamedTuple):
    events: List[Theirs]
    changed: int                        # they are in it no more, and it was changed since
    deleted: int


def calendar_of(db, case, person: uuid.UUID, only: Optional[Iterable[uuid.UUID]] = None) -> Calendar:
    """The events the case recorded of ``person``, whose calendar it covers now (or, of those, ``only`` these)."""
    from sqlalchemy import select
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEvent as C
    of = [C.case_id == case.id, C.through_id == person, *([C.event_id.in_(list(only))] if only is not None else [])]
    parts: Dict[uuid.UUID, list] = {}
    for row in db.query(C.event_id, C.until, C.last_revision).filter(*of):
        parts.setdefault(row.event_id, []).append(row)
    ids = select(C.event_id).where(*of)
    times: Dict[uuid.UUID, list] = {}
    for row in db.query(T.event_id, T.starts_at, T.ends_at, T.what).filter(T.event_id.in_(ids)).order_by(T.starts_at):
        times.setdefault(row.event_id, []).append((row.starts_at, row.ends_at, row.what))
    found, changed, there = [], 0, 0
    for row in db.query(E.id, E.revision, E.month_from, E.month_to).filter(E.id.in_(ids)):
        there += 1
        its = parts[row.id]
        until = None if any(p.until is None for p in its) else max(p.until for p in its)
        if until is not None and all(p.last_revision < row.revision for p in its):
            changed += 1
            continue
        found.append(Theirs(row.id, (row.month_from, row.month_to), tuple(times.get(row.id, ())), until))
    return Calendar(found, changed, len(parts) - there)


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
    along to the event of one of its times is still the series')."""
    kind: str
    id: uuid.UUID
    number: int
    readers: str
    text: bytes
    owner: uuid.UUID
    of: Tuple[uuid.UUID, ...]


def opened(db, case, user, sealed: List[Sealed]) -> Dict[uuid.UUID, object]:
    """{id: the words, or why there are none}. The record of whose keys were opened commits before the first is."""
    from app.core.case_context import acting_for
    items = [readers.Item(s.kind, s.id, s.number, s.text) for s in sealed if s.readers == readers.SERVER]
    try:
        with acting_for(case.id):
            keys = readers.open_copies(db, items, why=readers.FOR_A_CASE, person=user)
    except Exception:  # noqa: BLE001 -- no key without its record
        db.rollback()
        raise ca.Refused(ca.RECORD_FAILED)
    return {s.id: PEOPLE_ONLY if s.readers != readers.SERVER else _words(s, keys[s.id]) for s in sealed}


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
    """As many of ``ids``, from the first, as one page holds."""
    from sqlalchemy import func
    from app.core.models import CalendarAnswer, CalendarPerson, CalendarTime
    rows: Dict[uuid.UUID, int] = {}
    for table in (CalendarPerson, CalendarTime, CalendarAnswer):
        for event, n in db.query(table.event_id, func.count()).filter(table.event_id.in_(ids)).group_by(table.event_id):
            rows[event] = rows.get(event, 0) + n
    out, held = [], 0
    for id_ in ids:
        held += rows.get(id_, 0)
        if out and held > ROWS_AT_ONCE:
            break
        out.append(id_)
    return out


def _shown(db, person: uuid.UUID, events: List[Theirs]) -> Tuple[List[dict], List[Sealed]]:
    """``events`` as ``person`` sees them, but for the words, and the texts those are in."""
    from app.core import chat
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    ids = [e.id for e in events]
    rows = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    people: Dict[uuid.UUID, list] = {}
    for event, who in db.query(CalendarPerson.event_id, CalendarPerson.user_id).filter(
            CalendarPerson.event_id.in_(ids)).order_by(CalendarPerson.added_at, CalendarPerson.user_id):
        people.setdefault(event, []).append(who)
    said: Dict[tuple, list] = {}
    A = CalendarAnswer
    for a in db.query(A.event_id, A.user_id, A.time_at, A.answer, A.revision, A.suggestion, A.answered_at).filter(
            A.event_id.in_(ids)).order_by(A.time_at):
        said.setdefault((a.event_id, a.user_id), []).append(a)
    names = chat._usernames(db, {p for some in people.values() for p in some} | {e.made_by for e in rows.values()})
    out, sealed = [], []
    for theirs in events:
        event = rows[theirs.id]
        own = event.organiser_id == person
        all_of = theirs.until is None and (own or event.people_visible)

        def answers(who) -> list:
            return [{"answer": a.answer, "time": cf.seconds(a.time_at), "at": ca._iso(a.answered_at),
                     "suggests": a.suggestion is not None and (own or who == person)}
                    for a in said.get((event.id, who), ())
                    if own or who == person or a.revision >= event.open_since]
        out.append({
            "id": str(event.id), "organiser": {"id": str(event.made_by), "username": names.get(str(event.made_by))},
            "state": event.state, "cancelled_from": _at(event.cancelled_from), "all_day": event.all_day,
            "vote_ends": _at(event.vote_ends), "series": str(event.series_id) if event.series_id else None,
            "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in theirs.times],
            "months": list(theirs.months), "changed_at": ca._iso(event.changed_at), "left_at": ca._iso(theirs.until),
            "people": [{"id": str(who), "username": names.get(str(who)), "answers": answers(who)}
                       for who in people.get(event.id, ())] if all_of else None,
            "people_why": None if all_of else HIDDEN if theirs.until is None else LEFT,
            "answers": answers(person) if theirs.until is None and not all_of else None})
        sealed.append(Sealed(cs.EVENT, event.id, event.revision, event.readers, event.sealed_text, event.made_by,
                             (event.id,)))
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


def read(db, case, user, person: uuid.UUID, events: List[Theirs]) -> List[dict]:
    """``events`` whole, as ``person`` sees them. The caller has recorded the read."""
    entries, sealed = _shown(db, person, events)
    words = opened(db, case, user, sealed)
    return [_tell(entry, words[s.id]) for entry, s in zip(entries, sealed)]


def _record(db, case, user, person: uuid.UUID, now, **details) -> None:
    """The view of a calendar, against the hourly limit as a file opened is, committed before anything is opened."""
    ca._lock_auditor(db, user)
    if ca.views_in_last_hour(db, user, now) >= ca.view_rate(case):
        raise ca.Refused(ca.VIEW_RATE)
    ca.record(db, case, user, VIEWED, resource_type="calendar", resource_id=person, details=details)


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
        _record(db, case, user, person, now, events=len(ids), item_ids=ids)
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


def told_notes(db, case, user, notes: list) -> List[dict]:
    """``notes`` (sealed_notes) with their words. One without words or a time suggested is left out: whoever has a key
    writes a note with every answer, mostly an empty one."""
    from app.core import chat
    names = chat._usernames(db, {uuid.UUID(beside["person"]) for beside, _s in notes})
    words = opened(db, case, user, [s for _beside, s in notes])
    out = []
    for beside, s in notes:
        said, name = words[s.id], names.get(beside["person"])
        if isinstance(said, str):
            out.append({**beside, "username": name, "text": None, "proposes": None, "why": said})
        elif said["text"] or said["proposes"] is not None:
            out.append({**beside, "username": name, "text": said["text"], "proposes": said["proposes"], "why": None})
    return out


def notes(db, case_id, user, person_id, event_id, *, after=None, now=None) -> dict:
    """What was written with the answers to one event, as ``person_id`` can read it. ``more``: what to send as
    ``after`` for the rest. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person, wanted = _person(db, case, person_id), rules.as_id(event_id)
    theirs = [e for e in calendar_of(db, case, person, [wanted]).events if e.until is None and months_of(case, e)
              ] if wanted is not None else []
    if not theirs:
        raise ca.Refused(NO_SUCH_EVENT)
    found = sealed_notes(db, person, [wanted], after=rules.as_id(after) if after else None, limit=NOTES_PAGE + 1)
    more = found[NOTES_PAGE - 1][0]["id"] if len(found) > NOTES_PAGE else None
    found = found[:NOTES_PAGE]
    if not found:
        return {"notes": [], "more": None}
    _record(db, case, user, person, now, events=1, notes=len(found), item_ids=[str(wanted)])
    return {"notes": told_notes(db, case, user, found), "more": more}


# --------------------------------------------------------------------------- for an export

def whole(db, case, user, person: uuid.UUID, events: List[Theirs]) -> List[dict]:
    """``events`` as read() gives them, each with what was written with its answers (``notes``). An event or a note
    without words says which sealed text it was (_named). The caller has recorded the read."""
    entries, sealed = _shown(db, person, events)
    beside = sealed_notes(db, person, [event.id for event in events if event.until is None])
    words = opened(db, case, user, sealed)
    texts = {str(s.id): s for _beside, s in beside}
    notes: Dict[uuid.UUID, list] = {}
    for note in told_notes(db, case, user, beside):
        its = texts[note["id"]]
        notes.setdefault(its.of[0], []).append(_named(note, its))
    return [_named({**_tell(entry, words[s.id]), "notes": notes.get(s.id, [])}, s)
            for entry, s in zip(entries, sealed)]


def _named(entry: dict, sealed: Sealed) -> dict:
    """``entry``, and where it has no words the digest of its sealed text, its size and its revision, never the text: a
    copy outside the vault would open for whoever has a key of its people one day, long after the event is deleted. The
    digest shows whether a text handed over later is the one that was there."""
    return entry if entry["why"] is None else {
        **entry, "text_sha384": hashlib.sha384(sealed.text).hexdigest(), "text_bytes": len(sealed.text),
        "text_revision": sealed.number}
