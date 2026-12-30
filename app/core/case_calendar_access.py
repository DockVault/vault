"""How a compliance case's auditor reads the calendars the case covers (app/core/case_events.py: whose).

Only the compliance routes and a case's export use this, as they use app/core/case_access.py. A read is checked and
recorded as a file's is: the case, its window and its auditor; whose calendar and which events, as the case covers them
and within its dates (by when an event takes place, never by when it was saved); the hourly limit on views; and the
record, committed before anything is opened. A month is read at a time.

**The record comes first, and what is read is judged again.** An event may be changed or deleted between the two. So
after the record everything is read as of one moment: whether the case and the event stand as they did, and the text
with its key. A text is never shown on what an earlier look said of it; an event that went meanwhile is counted.

**What is shown of an event** is what its person sees of it, not more: where the organiser does not show who is invited,
neither does the case, unless the calendar is the organiser's. Of an event they are in no more, the text only while it
is the one that stood when they went, and nobody else in it. An event that was changed since is counted, not shown: its
text is not one they saw. One whose people alone can open it is shown by what the vault itself knows: when it takes
place and who is in it.

**What leaves the case's dates does not leave the case unseen.** An event that took place within them while its person
was in it, and was moved since, stays in the list as a row that says when it was, when it was moved and when it is now;
not what it says now, which is outside. One changed after the case began says when, and so does one that administrators
could open then and no longer can.

**Under a legal hold what it kept is shown by the same rules** (app/core/kept_calendar.py keeps it). An event deleted,
or changed after its person had left it, is shown as the version they saw; one moved out of the case's dates as the last
version they saw within them, whole, with where it went (``moved_since``): otherwise moving a meeting would be a way out
of a hold. Which versions are theirs: those that stood while the person was in the event. Its other versions within the
dates, and the notes written over or deleted, come by a request of their own (earlier()). Where the vault was told only
the months of an event, and its text, once open, says that it takes place outside the dates, an earlier version may lie
within them all the same: the event stays in the list then, without anything it says (_found_outside). A note written
over or deleted is told when the version it was written to is (_notes_kept_of, _judged). The keys of kept versions are
the copies the hold kept (readers.open_kept_copies), read in the same moment as the rest.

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
from app.core import calendar_read
from app.core import calendar_settings as cs
from app.core import case_access as ca
from app.core import case_events
from app.core import case_rules as rules
from app.core import readers
from app.core.case_event_dates import (A_SECOND, REPLACED, _after, _by_kept, _counts, _dates, _in, _one_of, _ranked,
                                       _seen, _start_of, _takes_place, _theirs_kept, _times_kept, _uncompiled, _untold,
                                       _within, stands_for)

VIEWED, LISTED = case_events.VIEWED, "case_calendars_listed"
PAGE, NOTES_PAGE = 50, 100
# About the most bytes of an answer: the months of a case's calendars, and a page of events or of notes.
LISTING_BYTES, PAGE_BYTES = 256 * 1024, calendar_read.READ_BYTES
# The rows of people, times and answers that one page holds, beyond its first event: a page of long series with many
# people would else be hundreds of times that of a page of meetings.
ROWS_AT_ONCE = 5_000
NO_SUCH_CALENDAR, NO_SUCH_EVENT = "no_such_calendar", "no_such_event"
DELETED = "deleted"                     # why an event is gone of which the hold, released by then, kept no last version
EARLIER_PAGE = 20

# Why there are no words of an event or of a note.
PEOPLE_ONLY = "people_only"             # only its people can open it: the vault has no key
CANNOT_OPEN = "cannot_open"             # the vault's copy of the key is not there, or does not open it
CANNOT_READ = "cannot_read"             # it opens, and what is in it is not what any page writes (_legible)
MOVED = "moved_out"                     # it takes place within the case's dates no more
OUTSIDE = "outside"                     # its text, once open, says that it takes place outside them
# Why it is not said who else is in an event.
HIDDEN, LEFT = "hidden", "left"
# What is not told of a version of an event that turned out to lie outside the dates.
_NOT_TOLD = {"organiser": None, "state": None, "cancelled_from": None, "people": None, "people_why": OUTSIDE}

ca.TEXTS.setdefault(NO_SUCH_CALENDAR, "No such calendar in this case.")
ca.TEXTS.setdefault(NO_SUCH_EVENT, "No such event in this case.")
ca.STATUS.setdefault(NO_SUCH_CALENDAR, 404)
ca.STATUS.setdefault(NO_SUCH_EVENT, 404)


# --------------------------------------------------------------------------- what the case reads

class Moved(NamedTuple):
    """When an event took place within the case's dates, though it does no more: ``times``, (start, end, whether the
    vault was told it, whole days), and since when it does not."""
    times: Tuple[tuple, ...]
    at: datetime


class Version(NamedTuple):
    """An event as a legal hold kept it: ``revision`` as it stood until ``kept_at`` (one revision may stand there more
    than once, its state changed), ``why`` it went (``replaced``, or why it was deleted)."""
    revision: int
    kept_at: datetime
    why: Optional[str]
    months: Tuple[int, int]
    times: Tuple[tuple, ...]


class Theirs(NamedTuple):
    """An event of a covered person that the case can show. ``until``: when they went, None while they are in it.
    ``changed``: when it was last changed, if that was after the case began; ``closed``: when administrators, who could
    open it as the case began, no longer could.

    Under a legal hold: ``version``, the kept version shown (None: the event as it is); ``earlier``, how many other
    versions within the dates the person saw (earlier_versions); ``removed``, (when, why) it was deleted, when unknown
    where the hold that kept the rest was released by then; ``moved_since``, where the last version they saw takes
    place, when that is outside the dates: (since when, its times, its months, whole days); ``changed_after``, that it
    was changed after they had left it: (when, if that is known,)."""
    id: uuid.UUID
    revision: int
    months: Tuple[int, int]
    times: Tuple[tuple, ...]            # (start, end, what)
    until: Optional[datetime]
    changed: Optional[datetime]
    closed: Optional[datetime]
    moved: Optional[Moved]
    version: Optional[Version] = None
    earlier: int = 0
    removed: Optional[tuple] = None
    moved_since: Optional[tuple] = None
    changed_after: Optional[tuple] = None


class NotShown(NamedTuple):
    """How many events of a person the case recorded and cannot show, of those that took place within its dates."""
    changed: int                        # they are in it no more, and it was changed since
    deleted: int
    unknown: int                        # either, and whether it took place within the dates is not known


def _kept(case, person: uuid.UUID, first: datetime, last: datetime) -> list:
    """The times kept of events moved out of the case's dates or deleted, that lay between ``first`` and ``last``."""
    from app.core.models import ComplianceCaseEventTime as K
    return [K.case_id == case.id, K.through_id == person, *_in(K, first, last)]


def _moved_out(case, person: uuid.UUID, first: datetime, last: datetime) -> list:
    """_kept, of the events that are there and take place within the case's dates no more, and that no version a legal
    hold kept stands for."""
    from sqlalchemy import exists, false, select
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
    if case.files_from is None and case.files_to is None:
        return [false()]
    dates = _dates(case)
    return [*_kept(case, person, first, last), K.event_id.in_(_seen(case, person)),
            ~exists().where(T.event_id == K.event_id, _counts(), *_in(T, *dates)),
            K.event_id.notin_(select(E.id).where(*_untold(*dates))),
            K.event_id.notin_(select(_by_kept(case, person).subquery().c.id))]


# --------------------------------------------------------------------------- what a legal hold kept
#
# Which versions, the database says (app/core/case_event_dates.py); times and texts are read of those that are shown.

class Held(NamedTuple):
    """What a legal hold kept of one event of a person, as the case shows it: ``shown``, the kept version that stands
    for the event (None: it is shown as it is, or not at all); the rest as in Theirs."""
    shown: Optional[Version]
    earlier: int
    removed: Optional[tuple]
    moved_since: Optional[tuple]
    until: Optional[datetime]
    changed_after: Optional[tuple] = None


def _standing_for(case, person: uuid.UUID):
    """_by_kept, for _one_of."""
    from sqlalchemy import select
    by = _by_kept(case, person).subquery()
    return select(by.c.id, by.c.revision, by.c.kept_at)


@_uncompiled
def held(db, case, person: uuid.UUID, ids: Iterable[uuid.UUID]) -> Dict[uuid.UUID, Held]:
    """{event: what a legal hold kept of it that the case shows} of those of ``ids`` the case recorded of ``person`` and
    of which a hold kept anything.

    The versions that are theirs stood while they were in it. An event shown as it is (they are in it, or it is as they
    left it, and it takes place within the dates) has those versions within the dates as ``earlier``. Any other,
    deleted, changed after they had left it, or moved out of the dates, is shown as the last of them that takes place
    within the dates, the rest of those before it as ``earlier``; where the last they saw is outside the dates, it says
    where (``moved_since``)."""
    from sqlalchemy import and_, func, or_, select
    from app.core.models import (CalendarEvent as E, CalendarTime as T, ComplianceCaseEvent as C,
                                 ComplianceCaseEventTime as CT)
    r = _ranked(case, person, ids)
    # Of each event at most three: the last kept of all, the last that was theirs, the last of those within the dates.
    ends: Dict[uuid.UUID, dict] = {}
    for row in db.execute(select(r).where(or_(r.c.of_all == 1, and_(r.c.theirs, r.c.of_theirs == 1),
                                              and_(r.c.inside, r.c.of_inside == 1)))):
        its = ends.setdefault(row.id, {"many": row.many})
        its.update({name: row for name, so in (("last", row.of_all == 1), ("theirs", row.theirs and row.of_theirs == 1),
                                               ("inside", row.inside and row.of_inside == 1)) if so})
    ends = {id_: its for id_, its in ends.items() if "inside" in its}
    if not ends:
        return {}
    wanted, dates, out = list(ends), _dates(case), {}
    parts: Dict[uuid.UUID, list] = {}
    for row in db.query(C.event_id, C.until, C.last_revision, C.times_kept_at).filter(
            C.case_id == case.id, C.through_id == person, C.event_id.in_(wanted)):
        parts.setdefault(row.event_id, []).append(row)
    live = {row.id: row for row in db.query(E.id, E.revision, E.month_from, E.month_to, E.all_day).filter(
        E.id.in_(wanted))}
    times: Dict[uuid.UUID, list] = {}
    for row in db.query(T.event_id, T.starts_at, T.ends_at, T.what).filter(T.event_id.in_(wanted)).order_by(
            T.starts_at):
        times.setdefault(row.event_id, []).append((row.starts_at, row.ends_at, row.what))
    seen = {id_ for id_, now in live.items() if any(
        p.until is None or (p.last_revision or 0) >= now.revision for p in parts[id_])}
    as_it_is = {id_ for id_ in seen if _takes_place(
        tuple(times.get(id_, ())), (live[id_].month_from, live[id_].month_to), *dates)}
    out = {id_: Held(None, ends[id_]["many"], None, None, None) for id_ in as_it_is}
    by_version = {id_: its for id_, its in ends.items() if id_ not in as_it_is}
    # When the last of its times within the dates went: a hold released by then kept no version of that moment.
    left_dates = dict(db.query(CT.event_id, func.max(CT.gone_at)).filter(
        CT.event_id.in_(list(by_version)), *_kept(case, person, *dates)).group_by(CT.event_id)) if by_version else {}
    kept_times = _times_kept(db, {(id_, row.revision, row.kept_at) for id_, its in by_version.items()
                                  for row in (its["inside"], its["theirs"])})

    def version(row) -> Version:
        return Version(row.revision, row.kept_at, row.kept_reason, (row.month_from, row.month_to),
                       kept_times.get((row.id, row.revision, row.kept_at), ()))
    for id_, its in by_version.items():
        shown, theirs, last, now = version(its["inside"]), its["theirs"], its["last"], live.get(id_)
        # Released before it was deleted, the hold kept nothing of that: the records of who was in it end with it.
        removed = None if now is not None else (last.kept_at, last.kept_reason) if last.kept_reason != REPLACED else (
            max((p.until for p in parts[id_] if p.until is not None and p.last_revision is None
                 and p.until > last.kept_at), default=None), DELETED)
        # Where the last version they saw takes place, outside the dates: the event as it is, or a later kept one.
        if id_ in seen:
            elsewhere = (tuple(times.get(id_, ())), (now.month_from, now.month_to), bool(now.all_day))
        elif not theirs.inside:
            v = version(theirs)
            elsewhere = (v.times, v.months, bool(theirs.all_day))
        else:
            elsewhere = None
        until, changed = None, None
        if all(p.until is not None and p.last_revision is not None for p in parts[id_]):
            part = max(parts[id_], key=lambda p: p.until)
            until = part.until
            if (now or last).revision > part.last_revision:
                # The database wrote down when the version they left went, taken out with that very save included.
                at = part.times_kept_at
                changed = (at if at is not None and at >= until - case_events.SAME_MOMENT else None,)
        out[id_] = Held(shown, its["many"] - 1, removed, elsewhere and (
            max(shown.kept_at, left_dates.get(id_, shown.kept_at)), *elsewhere), until, changed)
    return out


@_uncompiled
def earlier_versions(db, case, person: uuid.UUID, event: uuid.UUID, limit: int, *, offset: int = 0) -> List[Version]:
    """``limit`` of the versions a legal hold kept of ``event`` that ``person`` saw and that take place within the
    dates, the first kept first, from ``offset``. The last of them stands for the event where it is not shown as it is,
    and is no earlier one: Theirs says how many are."""
    from sqlalchemy import select
    from app.core.models import HeldCalendarEvent as K
    if limit <= 0:
        return []
    rows = db.execute(select(K.revision, K.kept_at, K.kept_reason, K.month_from, K.month_to).where(
        K.id == event, _theirs_kept(case, person)[1]).order_by(K.kept_at, K.revision).offset(offset).limit(limit)).all()
    times = _times_kept(db, [(event, row.revision, row.kept_at) for row in rows])
    return [Version(row.revision, row.kept_at, row.kept_reason, (row.month_from, row.month_to),
                    times.get((event, row.revision, row.kept_at), ())) for row in rows]


@_uncompiled
def in_view(db, case, person: uuid.UUID, month: Optional[int] = None, *, after: Optional[tuple] = None,
            limit: Optional[int] = None) -> List[Tuple[datetime, uuid.UUID]]:
    """[(when, id)] of the events the case shows of ``person`` (in ``month``), the earliest first: when it takes place
    within the dates, or its months begin. ``after``: one of these, those behind it. The database picks them: somebody's
    calendar may have hundreds of thousands of times. An event a legal hold shows by a kept version is in it by that
    version (held), and not as moved out."""
    from sqlalchemy import DateTime, and_, case as when_, func, literal, or_
    from app.core.models import (CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K,
                                 HeldCalendarEvent as KE, HeldCalendarTime as KT)
    first, last = _dates(case, month)
    if first > last:
        return []
    found: List[Tuple[datetime, uuid.UUID]] = []
    for table, which in ((T, [T.event_id.in_(_seen(case, person)), _counts(), *_in(T, first, last)]),
                         (K, _moved_out(case, person, first, last)),
                         (KT, [_one_of(KT, _standing_for(case, person)), _counts(KT), *_in(KT, first, last)])):
        at = func.min(when_((table.starts_at < first, literal(first, DateTime())), else_=table.starts_at))
        query = db.query(at, table.event_id).filter(*which).group_by(table.event_id).order_by(at, table.event_id)
        if after is not None:
            query = query.having(or_(at > after[0], and_(at == after[0], table.event_id > after[1])))
        found += [(when, id_) for when, id_ in (query.limit(limit) if limit is not None else query)]
    for event, which in ((E, [E.id.in_(_seen(case, person)), *_untold(first, last)]),
                         (KE, [_one_of(KE, _standing_for(case, person)), *_untold(first, last, KE, KT)])):
        untold = db.query(event.month_from, event.id).filter(*which)
        if after is not None and month is not None:         # in one month they all begin with it
            if after[0] > first:
                continue
            if after[0] == first:
                untold = untold.filter(event.id > after[1])
        untold = untold.order_by(event.month_from, event.id) if month is None else untold.order_by(event.id)
        found += [(max(_start_of(month_from), first), id_)
                  for month_from, id_ in (untold.limit(limit) if limit is not None else untold)]
    return sorted(found, key=lambda one: (one[0], str(one[1])))[:limit]


@_uncompiled
def how_many(db, case, person: uuid.UUID) -> int:
    """How many events the case shows of ``person``."""
    from sqlalchemy import distinct, func
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
    dates = _dates(case)
    return sum(int(query.scalar() or 0) for query in (
        db.query(func.count(distinct(T.event_id))).filter(T.event_id.in_(_seen(case, person)), _counts(),
                                                          *_in(T, *dates)),
        db.query(func.count(E.id)).filter(E.id.in_(_seen(case, person)), *_untold(*dates)),
        db.query(func.count(distinct(K.event_id))).filter(*_moved_out(case, person, *dates)),
        db.query(func.count()).select_from(_by_kept(case, person).subquery())))


@_uncompiled
def months_shown(db, case, person: uuid.UUID) -> Tuple[Dict[int, int], int, int]:
    """({month: how many events of ``person`` the case shows in it}, how many events, how many of them moved out of the
    dates). The rows are read as they come, never all held."""
    from sqlalchemy import Integer, and_, case as when_, cast, extract, func
    from app.core.models import (CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K,
                                 HeldCalendarEvent as KE, HeldCalendarTime as KT)
    first, last = _dates(case)
    months: Dict[int, int] = {}

    def month_of(column):
        return cast(extract("year", column) * 100 + extract("month", column), Integer)

    def count(rows) -> int:
        """``rows``: (event, its first month, its last), each event's together."""
        events, of, its = 0, None, set()
        for id_, start, end in rows:
            if id_ != of:
                events, of, its = events + 1, id_, set()
            month, end = max(start, cal.month_of(first)), min(end, cal.month_of(last))
            while month <= end:
                if month not in its:
                    its.add(month)
                    months[month] = months.get(month, 0) + 1
                month = _after(month)
        return events

    def spans(table, which):
        midnight = when_((and_(*(extract(part, table.ends_at) == n for part, n in (
            ("day", 1), ("hour", 0), ("minute", 0), ("second", 0)))), 1), else_=0)
        for id_, start, end, over in db.query(
                table.event_id, month_of(table.starts_at), month_of(table.ends_at), midnight).filter(
                *which).distinct().order_by(table.event_id).yield_per(1000):
            yield id_, start, max(start, end - (1 if end % 100 > 1 else 89)) if over else end

    def untold(event, which) -> int:
        return count(db.query(event.id, event.month_from, event.month_to).filter(*which).order_by(
            event.id).yield_per(1000))
    seen = _seen(case, person)
    moved = count(spans(K, _moved_out(case, person, first, last)))
    events = (count(spans(T, [T.event_id.in_(seen), _counts(), *_in(T, first, last)]))
              + untold(E, [E.id.in_(seen), *_untold(first, last)]) + moved
              + count(spans(KT, [_one_of(KT, _standing_for(case, person)), _counts(KT), *_in(KT, first, last)]))
              + untold(KE, [_one_of(KE, _standing_for(case, person)), *_untold(first, last, KE, KT)]))
    by_kept = _by_kept(case, person).subquery()
    return months, events, moved + int(db.query(func.count()).select_from(by_kept).filter(by_kept.c.moved).scalar())


@_uncompiled
def not_shown(db, case, person: uuid.UUID) -> NotShown:
    """The events the case recorded of ``person`` and cannot show, counted by the dates kept of them. One that a legal
    hold shows by a kept version is shown."""
    from sqlalchemy import and_, case as when_, exists, func, not_, select, true
    from app.core.models import CalendarEvent as E, ComplianceCaseEvent as C, ComplianceCaseEventTime as K
    its = db.query(C.event_id, func.max(C.times_kept_at).label("kept")).filter(
        C.case_id == case.id, C.through_id == person, C.event_id.notin_(_seen(case, person)),
        C.event_id.notin_(select(_by_kept(case, person).subquery().c.id))).group_by(C.event_id).subquery()
    inside = true() if case.files_from is None and case.files_to is None else exists().where(
        K.event_id == its.c.event_id, *_kept(case, person, *_dates(case)))
    return NotShown(*(int(n or 0) for n in db.query(*(func.sum(when_((which, 1), else_=0)) for which in (
        and_(E.id.isnot(None), inside), and_(E.id.is_(None), inside), and_(not_(inside), its.c.kept.is_(None))))
        ).select_from(its).outerjoin(E, E.id == its.c.event_id).one()))


def standing(db, case, person: uuid.UUID, ids: Iterable[uuid.UUID], month: Optional[int] = None
             ) -> Dict[uuid.UUID, Theirs]:
    """Of ``ids``, the events the case shows of ``person`` (in ``month``), as the database is now: by a version a legal
    hold kept where that is what stands for it (held)."""
    from app.core.models import (CalendarEvent as E, CalendarTime as T, ComplianceCaseEvent as C,
                                 ComplianceCaseEventTime as K)
    ids, (first, last) = list(ids), _dates(case, month)
    if first > last:
        return {}
    kept = held(db, case, person, ids)
    out = {id_: Theirs(id_, h.shown.revision, h.shown.months, h.shown.times, h.until, None, None, None,
                       version=h.shown, earlier=h.earlier, removed=h.removed, moved_since=h.moved_since,
                       changed_after=h.changed_after)
           for id_, h in kept.items()
           if h.shown is not None and _takes_place(h.shown.times, h.shown.months, first, last)}
    ids = [id_ for id_ in ids if id_ not in kept or kept[id_].shown is None]
    parts: Dict[uuid.UUID, list] = {}
    for row in db.query(C.event_id, C.until, C.first_revision, C.last_revision, C.closed_at).filter(
            C.case_id == case.id, C.through_id == person, C.event_id.in_(ids)):
        parts.setdefault(row.event_id, []).append(row)
    times: Dict[uuid.UUID, list] = {}
    for row in db.query(T.event_id, T.starts_at, T.ends_at, T.what).filter(T.event_id.in_(ids)).order_by(T.starts_at):
        times.setdefault(row.event_id, []).append((row.starts_at, row.ends_at, row.what))
    gone: Dict[uuid.UUID, list] = {}
    for row in db.query(K).filter(K.event_id.in_(ids), *_kept(case, person, *_dates(case))).order_by(K.starts_at):
        gone.setdefault(row.event_id, []).append(row)
    for row in db.query(E.id, E.revision, E.month_from, E.month_to, E.changed_at, E.readers).filter(E.id.in_(ids)):
        its = parts.get(row.id, ())
        there = any(p.until is None for p in its)
        if not there and all((p.last_revision or 0) < row.revision for p in its):
            continue
        its_times, months, moved = tuple(times.get(row.id, ())), (row.month_from, row.month_to), None
        if not _takes_place(its_times, months, *_dates(case)):
            was = gone.get(row.id, ())
            if not any(_within(k.starts_at, k.ends_at, first, last) for k in was):
                continue
            moved = Moved(tuple((k.starts_at, k.ends_at, k.told, k.all_day) for k in was), max(k.gone_at for k in was))
        elif not _takes_place(its_times, months, first, last):
            continue
        came_with = 1 if any(p.first_revision is None for p in its) else min(p.first_revision for p in its)
        closed = [p.closed_at for p in its if p.closed_at is not None] if row.readers != readers.SERVER else ()
        out[row.id] = Theirs(
            row.id, row.revision, months, its_times, None if there else max(p.until for p in its),
            row.changed_at if row.revision > came_with and case.approved_at is not None
            and row.changed_at > case.approved_at else None, max(closed, default=None), moved,
            earlier=kept[row.id].earlier if row.id in kept and moved is None else 0)
    return out


def _person(db, case, person_id) -> uuid.UUID:
    pid = rules.as_id(person_id)
    if pid is None or pid not in case_events.subjects(db, case):
        raise ca.Refused(NO_SUCH_CALENDAR)
    return pid


def listing(db, case_id, user, *, now=None) -> dict:
    """The calendars ``case_id`` reads: whose, how many events of theirs in each month (``moved``: of them, how many
    take place within the case's dates no more), and how many it cannot show. Recorded once in ten minutes, before it
    is answered."""
    from app.core import chat
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    whose = case_events.subjects(db, case)
    names, out = chat._usernames(db, whose), []
    for person in whose:
        months, count, moved = months_shown(db, case, person)
        out.append({"id": str(person), "username": names.get(str(person)), "events": count,
                    "months": [[month, months[month]] for month in sorted(months)], "moved": moved,
                    **not_shown(db, case, person)._asdict()})
    ca.record_once(db, case, user, LISTED, resource_type="case", resource_id=case_id, details={"calendars": len(out)},
                   now=now)
    return {"calendars": out}


# --------------------------------------------------------------------------- opening

class Sealed(NamedTuple):
    """A text beside what it is bound to: whose it is, and which event it may be of (an answer to a series that went
    along to the event of one of its times is still the series'). ``kept``: its key may be the copy that a legal hold
    kept: of a version it kept, or of a note that stands and whose own copy the vault gave up."""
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
    is. Where a version a legal hold kept is among them, all open with readers.open_kept_copies, which takes the copy
    the hold kept where there is no live one: one read of the copies and one record, as of the same moment."""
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
            words = cf._words(kind, cf._unseal(key, sealed.text, sealed.owner, event, sealed.number), sealed.readers,
                              fields)
        except (cf.DoesNotFit, cf.ShapeError):
            continue
        return words if _legible(kind, words) else CANNOT_READ
    return CANNOT_OPEN


# The moments a time in a text may name: those there is a date for, with a day to spare; and what such a time is.
_FIRST, _LAST = 0, cf.seconds(datetime(9999, 12, 30))
_WHAT = (cal.TAKES_PLACE, cal.LEFT_OUT, cal.ON_ITS_OWN)


def _legible(kind: str, words: dict) -> bool:
    """Whether every word a case shows of a text is of the kind a page writes. One that is not stands there by its id
    as one that could not be read, and everything else of the case comes."""
    def moments(value, count: int) -> bool:
        return (isinstance(value, list) and len(value) == count
                and all(type(one) is int and _FIRST <= one <= _LAST for one in value) and value[0] <= value[1])
    if kind == cf.NOTE:
        return isinstance(words["text"], str) and (words["proposes"] is None or moments(words["proposes"], 2))
    return (all(isinstance(words[name], str) for name in ("title", "place", "text"))
            and isinstance(words["times"], list) and bool(words["times"])
            and all(moments(time, 3) and time[2] in _WHAT for time in words["times"]))


# --------------------------------------------------------------------------- a month of one calendar

def fits(db, ids: List[uuid.UUID], by_kept: Dict[uuid.UUID, tuple]) -> List[uuid.UUID]:
    """As many of ``ids``, from the first, as one page holds. Of those in ``by_kept`` (stands_for) the version a legal
    hold kept that is shown counts, not what the hold kept beside it: no page loads that."""
    from sqlalchemy import func
    from app.core.models import (CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime, HeldCalendarEvent,
                                 HeldCalendarPerson, HeldCalendarTime)
    versions = [by_kept[id_] for id_ in ids if id_ in by_kept]
    sizes: Dict[uuid.UUID, int] = {}
    for model, which in ((CalendarEvent, CalendarEvent.id.in_([id_ for id_ in ids if id_ not in by_kept])),
                         (HeldCalendarEvent, _one_of(HeldCalendarEvent, versions))):
        for id_, size in db.query(model.id, cal.length(db, model.sealed_text)).filter(which):
            sizes[id_] = int(size or 0)
    rows: Dict[uuid.UUID, int] = {}
    for table, which in (*((t, t.event_id.in_(ids)) for t in (CalendarPerson, CalendarTime, CalendarAnswer)),
                         *((t, _one_of(t, versions)) for t in (HeldCalendarPerson, HeldCalendarTime))):
        for event, n in db.query(table.event_id, func.count()).filter(which).group_by(table.event_id):
            rows[event] = rows.get(event, 0) + n
    out, held, taken = [], 0, 0
    for id_ in ids:
        held, taken = held + rows.get(id_, 0), taken + sizes.get(id_, 0)
        if out and (held > ROWS_AT_ONCE or taken > PAGE_BYTES):
            break
        out.append(id_)
    return out


def _which(event: uuid.UUID, version: Version) -> tuple:
    return event, version.revision, version.kept_at


def _versions(db, wanted: List[tuple]) -> Dict[tuple, object]:
    """{(event, revision, kept_at): the row a legal hold kept} of the versions ``wanted``, each with its sealed text."""
    from app.core.models import HeldCalendarEvent as K
    return {(row.id, row.revision, row.kept_at): row for row in db.query(K).filter(_one_of(K, wanted))} if wanted \
        else {}


def _kept_people(db, wanted: List[tuple]) -> Dict[tuple, list]:
    """{(event, revision, kept_at): who was in it when that version went} of the versions ``wanted``, as the statement
    that kept the version kept them. Whoever had left it before then is kept too, at the moment they left."""
    from app.core.models import HeldCalendarPerson as KP
    out: Dict[tuple, list] = {}
    if wanted:
        for row in db.query(KP.event_id, KP.revision, KP.kept_at, KP.user_id).filter(_one_of(KP, wanted)).order_by(
                KP.added_at, KP.user_id):
            its = out.setdefault((row.event_id, row.revision, row.kept_at), [])
            if row.user_id not in its:
                its.append(row.user_id)
    return out


def _held_keys(theirs: Theirs, notes: int) -> dict:
    """What an entry says of what a legal hold kept of its event."""
    when, why = theirs.removed or (None, None)
    since = theirs.moved_since
    return {"removed_at": ca._iso(when), "removed_why": why if theirs.removed else None,
            "moved_since": None if since is None else {
                "at": ca._iso(since[0]), "months": list(since[2]), "all_day": since[3],
                "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in since[1]]},
            "changed_after": theirs.changed_after and {"at": ca._iso(theirs.changed_after[0])}, "had_left": None,
            "kept_version": theirs.version is not None, "earlier_count": theirs.earlier, "kept_notes": notes}


def _shown(db, case, person: uuid.UUID, events: List[Theirs]) -> Tuple[List[dict], List[Optional[Sealed]]]:
    """``events`` as ``person`` sees them, but for the words, and the texts those are in (None for one moved out). Of a
    version a legal hold kept, its own people and whether it showed them, its own readers; its answers where it is the
    one kept when the event was deleted (those that stood then, kept by the same statement), else none: what stood
    beside an earlier version is not known."""
    from sqlalchemy import tuple_
    from app.core import chat
    from app.core.models import (CalendarAnswer, CalendarEvent, CalendarPerson, HeldCalendarAnswer as KA,
                                 HeldCalendarPastPerson as KL)
    # An event shown by a kept version is read of that version alone.
    ids, by_kept = [e.id for e in events if e.version is None], [_which(e.id, e.version) for e in events if e.version]
    rows = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    versions, then = _versions(db, by_kept), _kept_people(db, by_kept)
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
    left: Dict[uuid.UUID, list] = {}
    deleted = [(e.id, e.version.kept_at) for e in events if e.version and e.version.why != REPLACED]
    if deleted:
        for a in db.query(KA.event_id, KA.user_id, KA.time_at, KA.answer, KA.revision, KA.suggestion, KA.answered_at,
                          KA.kept_at).filter(tuple_(KA.event_id, KA.kept_at).in_(deleted)).order_by(KA.time_at):
            gone.setdefault((a.event_id, a.user_id, a.kept_at), []).append(a)
    # Who had left it by the time it was deleted, kept by that statement too. An event tells it to its organiser alone.
    own_gone = [(id_, at) for id_, at in deleted if any(
        v.id == id_ and v.organiser_id == person for v in versions.values())]
    if own_gone:
        for p in db.query(KL.event_id, KL.user_id, KL.since, KL.left_with).filter(
                tuple_(KL.event_id, KL.kept_at).in_(own_gone)).order_by(KL.since, KL.user_id):
            left.setdefault(p.event_id, []).append(p)
    kept_notes = _kept_note_counts(db, case, person, events)
    names = chat._usernames(db, {p for some in (*people.values(), *then.values()) for p in some}
                            | {p.user_id for some in left.values() for p in some}
                            | {e.made_by for e in (*rows.values(), *versions.values()) if e.made_by})
    out, sealed = [], []
    for theirs in events:
        v = theirs.version
        event = versions[_which(theirs.id, v)] if v else rows[theirs.id]
        organiser = {"id": str(event.made_by), "username": names.get(str(event.made_by))}
        if theirs.moved is not None:
            out.append({**_moved(theirs, organiser, event.all_day), **_held_keys(theirs, 0)})
            sealed.append(None)
            continue
        own = event.organiser_id == person
        all_of = theirs.until is None and (own or bool(event.people_visible))
        if v is None:
            who_in, answered = people.get(event.id, ()), (lambda who: said.get((event.id, who), ()))
        else:
            who_in = then.get(_which(event.id, v), ())
            answered = (lambda who, at=v.kept_at: gone.get((event.id, who, at), ())) if v.why != REPLACED else None

        def answers(who):
            if answered is None:
                return None
            return [{"answer": a.answer, "time": cf.seconds(a.time_at), "at": ca._iso(a.answered_at),
                     "suggests": a.suggestion is not None and (own or who == person)}
                    for a in answered(who) if own or who == person or (a.revision or 0) >= (event.open_since or 0)]
        out.append({
            "id": str(event.id), "organiser": organiser,
            "state": event.state, "cancelled_from": _at(event.cancelled_from), "all_day": bool(event.all_day),
            "vote_ends": _at(event.vote_ends), "series": str(event.series_id) if event.series_id else None,
            "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in theirs.times],
            "months": list(theirs.months), "changed_at": ca._iso(event.changed_at), "left_at": ca._iso(theirs.until),
            "changed_since": ca._iso(theirs.changed), "closed_since": ca._iso(theirs.closed), "moved": None,
            "people": [{"id": str(who), "username": names.get(str(who)), "answers": answers(who)}
                       for who in who_in] if all_of else None,
            "people_why": None if all_of else HIDDEN if theirs.until is None else LEFT,
            "answers": answers(person) if theirs.until is None and not all_of else None,
            **_held_keys(theirs, kept_notes.get(theirs.id, 0)),
            "had_left": [{"id": str(p.user_id), "username": names.get(str(p.user_id)), "at": ca._iso(p.since),
                          "taken_out": p.left_with is None} for p in left.get(theirs.id, ())] or None})
        sealed.append(Sealed(cs.EVENT, event.id, event.revision, event.readers or readers.NOBODY, event.sealed_text,
                             event.made_by, (event.id,), kept=v is not None))
    return out, sealed


def _earlier(db, person: uuid.UUID, versions: List[Tuple[Theirs, Version]]) -> Tuple[List[dict], List[Sealed]]:
    """``versions``, each beside the event it is one of, as ``person`` saw it, but for the words: its times, state, who
    organised it (the event's own entry does not say it where it lies outside the dates), and its people where it showed
    them."""
    from app.core import chat
    if not versions:
        return [], []
    wanted = [_which(theirs.id, v) for theirs, v in versions]
    rows, then = _versions(db, wanted), _kept_people(db, wanted)
    names = chat._usernames(db, {p for some in then.values() for p in some} | {r.made_by for r in rows.values()})
    out, sealed = [], []
    for theirs, v in versions:
        row = rows[_which(theirs.id, v)]
        all_of = theirs.until is None and (row.organiser_id == person or bool(row.people_visible))
        out.append({"revision": v.revision, "until": ca._iso(v.kept_at), "state": row.state,
                    "organiser": {"id": str(row.made_by), "username": names.get(str(row.made_by))},
                    "cancelled_from": _at(row.cancelled_from), "all_day": bool(row.all_day),
                    "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in v.times],
                    "people": [{"id": str(who), "username": names.get(str(who))}
                               for who in then.get(_which(theirs.id, v), ())] if all_of else None,
                    "people_why": None if all_of else HIDDEN if theirs.until is None else LEFT})
        sealed.append(Sealed(cs.EVENT, theirs.id, v.revision, row.readers or readers.NOBODY, row.sealed_text,
                             row.made_by, (theirs.id,), kept=True))
    return out, sealed


def kept_ids(events: List[Theirs]) -> List[str]:
    """The events of ``events`` shown by a version a legal hold kept, not as they are: the record says so."""
    return [str(e.id) for e in events if e.version is not None]


def _moved(theirs: Theirs, organiser: dict, all_day: bool) -> dict:
    """An event that takes place within the case's dates no more: when it did, when it was moved and when it is now
    (``moved``), and nothing else of what it is now."""
    was = theirs.moved.times
    told = [(start, end) for start, end, told, _days in was if told]
    return {
        "id": str(theirs.id), "organiser": organiser, "state": None, "cancelled_from": None,
        "all_day": all(days for _start, _end, _told, days in was), "vote_ends": None, "series": None,
        "times": [[cf.seconds(start), cf.seconds(end), cal.TAKES_PLACE] for start, end in told],
        "months": [cal.month_of(min(w[0] for w in was)), cal.month_of(max(max(w[0], w[1] - A_SECOND) for w in was))],
        "changed_at": None, "left_at": ca._iso(theirs.until), "changed_since": None, "closed_since": None,
        "moved": {"at": ca._iso(theirs.moved.at), "all_day": all_day, "months": list(theirs.months),
                  "times": [[cf.seconds(start), cf.seconds(end), what] for start, end, what in theirs.times]},
        "people": None, "people_why": MOVED, "answers": None}


def _at(moment: Optional[datetime]) -> Optional[int]:
    return cf.seconds(moment) if moment is not None else None


def _tell(entry: dict, words) -> dict:
    """``entry`` with the words of its text, or with why there are none. The times are the text's own: the server may
    have been told only the months."""
    if isinstance(words, str):
        return {**entry, "title": None, "place": None, "text": None, "why": words}
    return {**entry, "title": words["title"], "place": words["place"], "text": words["text"], "why": None,
            "times": words["times"]}


def _outside(case_dates: Tuple[datetime, datetime], entry: dict) -> bool:
    """Whether an event whose text is open takes place outside the case's dates: the vault may have been told only the
    months, and the case covers part of one."""
    return bool(entry["why"] is None and entry["times"]) and not _takes_place(
        [(_moment(start), _moment(end), what) for start, end, what in entry["times"]], (0, 0), *case_dates)


def _moment(seconds: int) -> datetime:
    return cal.EPOCH + timedelta(seconds=seconds)


def _found_outside(entry: dict, notes: int) -> dict:
    """An event whose text, once open, says that it takes place outside the case's dates, while a legal hold kept
    earlier versions of it: that it is there, what became of it, how many those are and how many ``notes`` written to
    them. Nothing it says, nobody in it, and no note written to it as it is now. Its months are those of where it takes
    place now (or last did): the text that was opened may be one of before it was moved to another month. Whether an
    earlier version lies within the dates nobody knows before it is open (earlier)."""
    months = (entry["moved_since"] or entry)["months"]
    return _tell({**entry, **_NOT_TOLD, "months": months, "vote_ends": None, "series": None, "changed_at": None,
                  "changed_since": None, "closed_since": None, "answers": None, "had_left": None, "moved_since": None,
                  "kept_notes": notes}, OUTSIDE)


class Read(NamedTuple):
    """What came of reading some events: those shown, each with the text it was made from (None: moved out, no text);
    and how many, open, turned out to take place outside the case's dates and are only counted, as nothing earlier was
    kept of them (_found_outside). What is in neither went meanwhile."""
    shown: List[Tuple[dict, Optional[Sealed]]]
    outside: int


def _again(db, case_id, user, person: uuid.UUID, now) -> object:
    """The case, looked at again: from here to the end of the transaction everything is as of one moment
    (calendar_read.one_moment). Raises ca.Refused where it does not cover ``person`` any more."""
    calendar_read.one_moment(db)
    case = ca.case_for(db, case_id, user, now=now)
    _person(db, case, person)
    return case


def read(db, case_id, user, person: uuid.UUID, ids: List[uuid.UUID], *, month: Optional[int] = None, now=None) -> Read:
    """The events ``ids`` whole, as ``person`` sees them, those that the case still shows (in ``month``). The caller
    has recorded the read. Whether an event may be shown, its text and the key of it are read as of one moment, which
    the opening of the keys ends (readers.open_copies): nothing is asked of the database after it."""
    case = _again(db, case_id, user, person, now)
    there, dates = standing(db, case, person, ids, month), _dates(case)
    events = [there[id_] for id_ in ids if id_ in there]
    entries, sealed = _shown(db, case, person, events)
    # Those that may be found outside once they are open, when nothing more is asked.
    to_earlier = _kept_note_counts(db, case, person, [e for e in events if not e.times and e.earlier], within=False)
    words, shown = opened(db, case, user, [s for s in sealed if s is not None]), []
    for entry, s in zip(entries, sealed):
        told = _tell(entry, MOVED if s is None else words[(s.id, s.number)])
        if not _outside(dates, told):
            shown.append((told, s))
        elif entry["earlier_count"]:
            shown.append((_found_outside(entry, to_earlier.get(s.id, 0)), s))
    return Read(shown, len(entries) - len(shown))


def _inside(db, case_id, user, person: uuid.UUID, events: List[uuid.UUID], now) -> Dict[uuid.UUID, int]:
    """{event: the revision of the text shown of it} of those of ``events`` whose text says that they take place within
    the dates: asked where the vault was told only the months of them. The caller has recorded the read."""
    return {s.id: s.number for entry, s in read(db, case_id, user, person, events, now=now).shown
            if s is not None and entry["why"] != OUTSIDE} if events else {}


def _record(db, case, user, person: uuid.UUID, now, **details) -> None:
    """The view of a calendar, against the hourly limit as a file opened is, committed before anything is opened."""
    ca._lock_auditor(db, user)
    if ca.views_in_last_hour(db, user, now) >= ca.view_rate(case):
        raise ca.Refused(ca.VIEW_RATE)
    ca.record(db, case, user, VIEWED, resource_type="calendar", resource_id=person, details=details)


def place_of(after: Optional[str]) -> Optional[Tuple[datetime, uuid.UUID]]:
    """What ``page`` gave as ``more``, read back. Raises ValueError."""
    if not after:
        return None
    when, _, id_ = after.partition("_")
    return datetime.fromisoformat(when).replace(tzinfo=None), uuid.UUID(id_)


def page(db, case_id, user, person_id, month: int, *, after: Optional[Tuple[datetime, uuid.UUID]] = None,
         now=None) -> dict:
    """The events of ``person_id`` that take place in ``month`` (year times 100 plus month), the earliest first, or
    those behind the one ``after`` names. ``more``: what to send as ``after`` for the next page. ``gone``: how many were
    changed or deleted while this was read, and are not here; ``outside``: how many turned out to take place outside
    the case's dates, and are not here either (one that a legal hold kept earlier versions of is: _found_outside).
    Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person = _person(db, case, person_id)
    found = in_view(db, case, person, month, after=after, limit=PAGE + 1)
    ids = [id_ for _when, id_ in found[:PAGE]]
    by_kept = stands_for(db, case, person, ids)
    ids = fits(db, ids, by_kept) if ids else []
    if not ids:
        return {"month": month, "events": [], "more": None, "gone": 0, "outside": 0}
    kept = [str(id_) for id_ in ids if id_ in by_kept]
    _record(db, case, user, person, now, events=len(ids), item_ids=[str(id_) for id_ in ids],
            **({"kept_version_ids": kept} if kept else {}))
    got = read(db, case_id, user, person, ids, month=month, now=now)
    when, last = found[len(ids) - 1]
    return {"month": month, "events": [entry for entry, _sealed in got.shown],
            "more": f"{when.isoformat()}_{last}" if len(found) > len(ids) else None,
            "gone": len(ids) - len(got.shown) - got.outside, "outside": got.outside}


# --------------------------------------------------------------------------- what was written with the answers

def sealed_notes(db, person: uuid.UUID, events: List[uuid.UUID], *, after=None,
                 limit: Optional[int] = None) -> list:
    """[(what stands beside the note, the note)] of ``events`` that ``person`` can read: to their organiser every one,
    to anybody else in them their own. Which event a note is with: the first it may be ``of``. When an event that
    administrators could open becomes one for its people only, the vault gives up its copies of the keys to the notes
    written until then: one that a legal hold kept opens them, as it does once the note is gone."""
    from sqlalchemy import exists, or_
    from app.core.models import CalendarAnswer as A, CalendarEvent as E, ItemKeyCopy as C
    copy = exists().where(C.kind == cs.ANSWER, C.item_id == A.id, C.number == A.number, C.holder == readers.SERVER)
    query = db.query(A, E.series_id, copy).join(E, E.id == A.event_id).filter(
        A.event_id.in_(events), A.sealed_note.isnot(None), or_(E.organiser_id == person, A.user_id == person),
        *([A.id > after] if after is not None else [])).order_by(A.id)
    return [({"id": str(a.id), "person": str(a.user_id), "answer": a.answer, "time": cf.seconds(a.time_at)},
             Sealed(cs.ANSWER, a.id, a.number, a.readers or readers.NOBODY, a.sealed_note, a.user_id,
                    (a.event_id,) if series is None else (a.event_id, series),
                    kept=a.readers == readers.SERVER and not copied))
            for a, series, copied in (query.limit(limit) if limit is not None else query)]


def _organisers(db, events: List[Theirs]) -> Dict[uuid.UUID, tuple]:
    """{event: (its organiser, its series)} as the version shown of it has them."""
    from app.core.models import CalendarEvent as E, HeldCalendarEvent as K
    kept = [_which(e.id, e.version) for e in events if e.version]
    return {row.id: (row.organiser_id, row.series_id) for table, which in (
        (E, E.id.in_([e.id for e in events if e.version is None])), (K, _one_of(K, kept)))
        for row in db.query(table.id, table.organiser_id, table.series_id).filter(which)}


def _notes_kept_of(case, person: uuid.UUID, organisers: Dict[uuid.UUID, tuple], events: List[Theirs],
                   within: bool) -> list:
    """The notes a legal hold kept of the events of ``organisers`` (_organisers, those of ``events``) that ``person``
    can read, as sealed_notes has it: those written to a version that the case tells. That is the one shown, unless its
    text says that it takes place outside the case's dates (not ``within``), and the kept ones that were theirs and
    lie within the dates as far as the vault was told (_judged asks the text of those it was told the months of). A
    note to a version nobody kept, one of before the hold, goes with the version shown, if that is within the dates and
    not older: nothing says where that one took place. Of an event they are in no more, none that went after them."""
    from sqlalchemy import and_, func, not_, or_, select, tuple_
    from app.core.models import HeldCalendarAnswer as KA, HeldCalendarEvent as K
    # Of thousands of versions each is looked at once, not once for each of thousands of notes: PostgreSQL looks a note
    # up in a list of them where that is one side of an "or"; where it stands alone it may go through them all for each.
    its, versions = tuple_(KA.event_id, func.coalesce(KA.revision, 0)), select(K.id, K.revision).where(
        K.id.in_(list(organisers)))
    told = its.in_(versions.where(_theirs_kept(case, person)[1]))
    shown = or_(*(and_(KA.event_id == e.id, KA.revision == e.revision) for e in events if e.id in organisers))
    later = [and_(KA.event_id == e.id, KA.revision > e.revision) for e in events if e.version is not None]
    later += [and_(KA.event_id == e.id, KA.kept_at > e.until + case_events.SAME_MOMENT)
              for e in events if e.until is not None]
    organised = [id_ for id_, (organiser, _series) in organisers.items() if organiser == person]
    return [KA.sealed_note.isnot(None), KA.event_id.in_(list(organisers)),
            or_(KA.user_id == person, KA.event_id.in_(organised)), *([not_(or_(*later))] if later else []),
            or_(shown, told, its.notin_(versions)) if within else and_(not_(shown), or_(shown, told))]


def _with_notes(events: List[Theirs]) -> List[Theirs]:
    """Of ``events``, those whose kept notes the case reads: it, or a version a legal hold kept, takes place within the
    dates. Also where they are in it no more: who leaves takes their notes out of the event, not out of the case."""
    return [e for e in events if e.moved is None]


def _left_when(db, person: uuid.UUID, theirs: Theirs, organiser, writers: Iterable[uuid.UUID]
               ) -> Dict[uuid.UUID, datetime]:
    """{who: when they left the event or were taken out} of ``writers``, who wrote its notes and are, or were when it
    was deleted, in it no more. Of somebody else only its ``organiser`` is told that, and so is their calendar alone."""
    from app.core.models import CalendarPastPerson as L, HeldCalendarPastPerson as KL
    if theirs.until is not None:
        return {person: theirs.until}
    if organiser != person or theirs.removed is not None and theirs.removed[0] is None:
        return {}
    table, at = (L, []) if theirs.removed is None else (KL, [KL.kept_at == theirs.removed[0]])
    return {row.user_id: row.since for row in db.query(table.user_id, table.since).filter(
        table.event_id == theirs.id, table.user_id.in_(list(writers)), *at)}


@_uncompiled
def kept_notes(db, case, person: uuid.UUID, theirs: Theirs, limit: int, *, offset: int = 0,
               within: bool = True) -> List[Tuple[dict, Sealed, Optional[int]]]:
    """``limit`` of [(what stands beside the note, the note, the version it was written to)] that a legal hold kept of
    an event (written over, or deleted with an answer, its writer's place or the event), as sealed_notes gives them,
    each with when and why it went and when its writer left the event (_left_when), the first kept first, from
    ``offset``. ``within``: whether the version shown lies within the dates."""
    from app.core.models import HeldCalendarAnswer as KA
    organisers = _organisers(db, _with_notes([theirs]))
    if not organisers or limit <= 0:
        return []
    organiser, series = organisers[theirs.id]
    rows = db.query(KA).filter(*_notes_kept_of(case, person, organisers, [theirs], within)).order_by(
        KA.kept_at, KA.id).offset(offset).limit(limit).all()
    left = _left_when(db, person, theirs, organiser, {a.user_id for a in rows}) if rows else {}
    return [({"id": str(a.id), "person": str(a.user_id), "answer": a.answer, "time": cf.seconds(a.time_at),
              "removed_at": ca._iso(a.kept_at), "removed_why": a.kept_reason, "left_at": ca._iso(left.get(a.user_id))},
             Sealed(cs.ANSWER, a.id, a.number, a.readers or readers.NOBODY, a.sealed_note, a.user_id,
                    (a.event_id,) if series is None else (a.event_id, series), kept=True), a.revision) for a in rows]


@_uncompiled
def _kept_note_counts(db, case, person: uuid.UUID, events: List[Theirs], *, within: bool = True
                      ) -> Dict[uuid.UUID, int]:
    from sqlalchemy import func
    from app.core.models import HeldCalendarAnswer as KA
    organisers = _organisers(db, _with_notes(events))
    return {id_: int(n) for id_, n in db.query(KA.event_id, func.count()).filter(
        *_notes_kept_of(case, person, organisers, events, within)).group_by(KA.event_id)} if organisers else {}


def _placed_by_text(db, case, person: uuid.UUID, event: uuid.UUID, revisions: Iterable[int]) -> List[Sealed]:
    """Of the kept versions ``revisions`` of ``event`` that may lie within the dates, the texts of those the vault was
    told the months alone of: only the text says when such a one takes place. A revision kept more than once has one."""
    from sqlalchemy import select
    from app.core.models import HeldCalendarEvent as K
    if case.files_from is None and case.files_to is None or not revisions:
        return []
    last = {row.revision: (event, row.revision, row.kept_at) for row in db.execute(
        select(K.revision, K.kept_at).where(K.id == event, K.revision.in_(list(revisions)),
                                            _theirs_kept(case, person)[1]).order_by(K.kept_at))}
    told = _times_kept(db, last.values())
    rows = _versions(db, [which for which in last.values() if not told.get(which)])
    return [Sealed(cs.EVENT, event, row.revision, row.readers or readers.NOBODY, row.sealed_text, row.made_by, (event,),
                   kept=True) for row in rows.values()]


def _judged(db, case_id, user, person: uuid.UUID, look, now) -> Tuple[object, tuple, Dict[tuple, bool]]:
    """What ``look(case)`` finds as of one moment, ending with {event: (the version shown of it, some of its kept notes
    (kept_notes))}, and {(event, version): whether it takes place outside the case's dates} of the versions those notes
    were written to. Where the vault was told only the months of one, its text is opened first, which ends the moment:
    then it is looked again. A note whose version is not among the judged came in between, and is not told. The caller
    has recorded the read."""
    case = _again(db, case_id, user, person, now)
    found, outside, texts = look(case), {}, []
    for event, (shown, some) in found[-1].items():
        revisions = {revision for _beside, _s, revision in some}
        outside.update({(event, revision): False for revision in revisions})
        texts += _placed_by_text(db, case, person, event, revisions - {shown})
    if texts:
        dates = _dates(case)
        for which, words in opened(db, case, user, texts).items():
            outside[which] = _outside(dates, _tell({}, words))
        case = _again(db, case_id, user, person, now)
        found = look(case)
    return case, found, outside


def _told_kept(db, case, user, notes: list, outside: Dict[tuple, bool]) -> List[Tuple[Sealed, dict]]:
    """[(the sealed note, the note as it is told)] of ``notes`` (kept_notes), as told_notes has them. One written to a
    version that takes place ``outside`` the dates (_judged) stands among them without its words, who wrote it and what
    they answered, and its key is not opened: it was counted before that version was open."""
    not_told = {(beside["id"], beside["removed_at"]) for beside, s, revision in notes
                if outside.get((s.of[0], revision), True)}
    open_ = [(beside, s) for beside, s, _r in notes if (beside["id"], beside["removed_at"]) not in not_told]
    told = {(note["id"], note["removed_at"]): note for note in _said(
        db, open_, opened(db, case, user, [s for _beside, s in open_]))} if open_ else {}
    out = []
    for beside, s, _revision in notes:
        which = beside["id"], beside["removed_at"]
        note = {**beside, "person": None, "username": None, "answer": None, "time": None, "left_at": None,
                "text": None, "proposes": None, "why": OUTSIDE} if which in not_told else told.get(which)
        if note is not None:
            out.append((s, note))
    return out


def told_notes(db, case, user, notes: list) -> List[dict]:
    """``notes`` (sealed_notes) with their words. One without words or a time suggested is left out:
    whoever has a key writes a note with every answer, mostly an empty one."""
    return _said(db, notes, opened(db, case, user, [s for _beside, s in notes]))


def _said(db, notes: list, words: dict) -> List[dict]:
    """``notes`` with the ``words`` opened of them (told_notes)."""
    from app.core import chat
    names = chat._usernames(db, {uuid.UUID(beside["person"]) for beside, _s in notes})
    out = []
    for beside, s in notes:
        said, name = words[(s.id, s.number)], names.get(beside["person"])
        if isinstance(said, str):
            out.append({**beside, "username": name, "text": None, "proposes": None, "why": said})
        elif said["text"] or said["proposes"] is not None:
            out.append({**beside, "username": name, "text": said["text"], "proposes": said["proposes"], "why": None})
    return out


def _open_to_notes(db, case, person: uuid.UUID, ids: Iterable[uuid.UUID]) -> Dict[uuid.UUID, Theirs]:
    """Of ``ids``, the events whose answers the case shows with what was written: they are in it, within the dates, and
    it is shown as it is (of a version a legal hold kept, earlier() gives the notes the hold kept)."""
    return {id_: e for id_, e in standing(db, case, person, ids).items()
            if e.until is None and e.moved is None and e.version is None}


def notes(db, case_id, user, person_id, event_id, *, after=None, now=None) -> dict:
    """What was written with the answers to one event, as ``person_id`` can read it. ``more``: what to send as
    ``after`` for the rest. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person, wanted = _person(db, case, person_id), rules.as_id(event_id)
    after = rules.as_id(after) if after else None
    theirs = _open_to_notes(db, case, person, [wanted]).get(wanted) if wanted is not None else None
    if theirs is None:
        raise ca.Refused(NO_SUCH_EVENT)
    many = len(sealed_notes(db, person, [wanted], after=after, limit=NOTES_PAGE + 1))
    if not many:
        return {"notes": [], "more": None}
    _record(db, case, user, person, now, events=1, notes=min(many, NOTES_PAGE), item_ids=[str(wanted)])
    # Where the vault was told only the months, only its text says whether it is within the dates: that same text, then.
    inside = None if theirs.times else _inside(db, case_id, user, person, [wanted], now).get(wanted)
    case = _again(db, case_id, user, person, now)
    theirs = _open_to_notes(db, case, person, [wanted]).get(wanted)
    if theirs is None or not theirs.times and theirs.revision != inside:
        raise ca.Refused(NO_SUCH_EVENT)
    found = sealed_notes(db, person, [wanted], after=after, limit=NOTES_PAGE + 1)
    more = found[NOTES_PAGE - 1][0]["id"] if len(found) > NOTES_PAGE else None
    return {"notes": told_notes(db, case, user, found[:NOTES_PAGE]), "more": more}


def earlier(db, case_id, user, person_id, event_id, *, offset: int = 0, now=None) -> dict:
    """What a legal hold kept of one event beside the version shown, each as ``person_id`` could read it: its earlier
    versions, the oldest first, then the notes it kept, which begin on a page of their own: copies of one kind are
    opened at a time. A note is told with the version it was written to (_notes_kept_of). A page of EARLIER_PAGE from
    ``offset``, recorded and counted as a month is, then judged again as of one moment as a month is; ``more``: where
    the next begins. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person, wanted = _person(db, case, person_id), rules.as_id(event_id)
    # As for the notes of today: of an event the vault was told only the months of, its text says it. Until it is open
    # every note may be one of its.
    inside = None

    def page_of(case, judge: bool = True) -> tuple:
        """(the event, how many of its versions this page has, how many there are of both, its notes on this page, as
        _judged asks for them)."""
        theirs = standing(db, case, person, [wanted]).get(wanted) if wanted is not None else None
        if theirs is None or theirs.moved is not None:
            raise ca.Refused(NO_SUCH_EVENT)
        within = not judge or bool(theirs.times) or theirs.revision == inside
        versions = min(EARLIER_PAGE, max(0, theirs.earlier - offset))
        every = theirs.earlier + _kept_note_counts(db, case, person, [theirs], within=within).get(wanted, 0)
        noted = 0 if versions else min(EARLIER_PAGE, max(0, every - offset))
        return theirs, versions, every, {wanted: (theirs.revision, kept_notes(
            db, case, person, theirs, noted, offset=max(0, offset - theirs.earlier), within=within))}
    theirs, some, every, beside = page_of(case, judge=False)
    notes_ = beside[wanted][1]
    if not some + len(notes_):
        return {"earlier": [], "notes": [], "more": None}
    _record(db, case, user, person, now, events=1, earlier=some, notes=len(notes_), item_ids=[str(wanted)],
            kept_version_ids=[str(wanted)])
    if every > theirs.earlier and not theirs.times:
        inside = _inside(db, case_id, user, person, [wanted], now).get(wanted)
    case, (theirs, some, every, beside), outside = _judged(db, case_id, user, person, page_of, now)
    notes_ = beside[wanted][1]
    entries, sealed = _earlier(db, person, [(theirs, v) for v in earlier_versions(
        db, case, person, wanted, some, offset=offset)])
    end = offset + len(entries) + len(notes_)
    # A page has versions or notes, never both, and the keys of either are opened once.
    return {"earlier": _told_earlier(case, entries, sealed, opened(db, case, user, sealed)) if entries else [],
            "notes": [note for _its, note in _told_kept(db, case, user, notes_, outside)],
            "more": end if end < every else None}


# --------------------------------------------------------------------------- for an export

def whole(db, case_id, user, person: uuid.UUID, ids: List[uuid.UUID], *, now=None) -> Read:
    """The events ``ids`` as read() gives them, each with what was written with its answers (``notes``). An event or a
    note without words says which sealed text it was (_named). The caller has recorded the read. The notes are read
    first: those of an event that is gone when its own turn comes go with it. What a legal hold kept beside an event is
    counted here and read by kept_beside()."""
    case = _again(db, case_id, user, person, now)
    beside = sealed_notes(db, person, list(_open_to_notes(db, case, person, ids)))
    by_event = {}
    for its, note in _told_with(db, beside, opened(db, case, user, [s for _beside, s in beside]) if beside else {}):
        by_event.setdefault(str(its.of[0]), []).append(note)
    got = read(db, case_id, user, person, ids, now=now)
    return Read([(entry if s is None else _named(entry, s), s) for entry, s in (
        ({**entry, "notes": by_event.get(entry["id"], []) if entry["why"] not in (MOVED, OUTSIDE) else []}, s)
        for entry, s in got.shown)],
        got.outside)


def kept_beside(db, case_id, user, person: uuid.UUID, events: Dict[uuid.UUID, int], *, offset: int = 0,
                notes: bool = False, now=None) -> Dict[uuid.UUID, List[dict]]:
    """Of each of ``events`` as many as it says of what a legal hold kept of it beside the version shown, from
    ``offset``, the first kept first: its earlier versions or, with ``notes``, the notes. All of them judged as of one
    moment, as read() is, and their keys opened with one record; the caller has recorded the read. Raises ca.Refused as
    read() does."""
    out: Dict[uuid.UUID, List[dict]] = {id_: [] for id_ in events}

    def there(case) -> Dict[uuid.UUID, Theirs]:
        return {id_: theirs for id_, theirs in standing(db, case, person, list(events)).items() if theirs.moved is None}
    if notes:
        # Asked of the text only where the vault was told no time: ``inside`` is the revision that was opened then.
        untold = [id_ for id_, theirs in there(_again(db, case_id, user, person, now)).items() if not theirs.times]
        inside = _inside(db, case_id, user, person, untold, now)

        def some_of(case, theirs: Theirs) -> list:
            return kept_notes(db, case, person, theirs, events[theirs.id], offset=offset,
                              within=bool(theirs.times) or theirs.revision == inside.get(theirs.id))

        def look(case) -> tuple:
            return ({id_: (theirs.revision, some_of(case, theirs)) for id_, theirs in there(case).items()},)
        case, (found,), outside = _judged(db, case_id, user, person, look, now)
        for its, note in _told_kept(db, case, user, [one for _shown, some in found.values() for one in some], outside):
            out[its.of[0]].append(_named(note, its))
        return out
    case = _again(db, case_id, user, person, now)
    versions = [(theirs, v) for id_, theirs in there(case).items() for v in earlier_versions(
        db, case, person, id_, min(events[id_], theirs.earlier - offset), offset=offset)]
    entries, sealed = _earlier(db, person, versions)
    told = _told_earlier(case, entries, sealed, opened(db, case, user, sealed))
    for (theirs, _v), entry in zip(versions, told):
        out[theirs.id].append(entry)
    return out


def _told_earlier(case, entries: List[dict], sealed: List[Sealed], words: dict) -> List[dict]:
    """The earlier versions ``entries`` with their words. One that turns out to take place outside the case's dates, of
    which the vault was told the months alone, stands among them without, and without who was in it: it was counted
    before it was open."""
    told = [(entry, _tell(entry, words[(s.id, s.number)]), s) for entry, s in zip(entries, sealed)]
    return [_named(_tell({**entry, **_NOT_TOLD}, OUTSIDE) if _outside(_dates(case), open_) else open_, s)
            for entry, open_, s in told]


def _told_with(db, notes: list, words: dict) -> List[tuple]:
    """[(the sealed note, the note as _said tells it and _named names it)], those that are told."""
    texts = {(b["id"], b.get("removed_at")): s for b, s in notes}
    return [(its, _named(note, its)) for note, its in (
        (note, texts[(note["id"], note.get("removed_at"))]) for note in _said(db, notes, words))]


def _named(entry: dict, sealed: Sealed) -> dict:
    """``entry``, and where it has no words the digest of its sealed text, its size and its revision, never the text: a
    copy outside the vault would open for whoever has a key of its people one day, long after the event is deleted. The
    digest shows whether a text handed over later is the one that was there."""
    return entry if entry["why"] is None else {
        **entry, "text_sha384": hashlib.sha384(sealed.text).hexdigest(), "text_bytes": len(sealed.text),
        "text_revision": sealed.number}
