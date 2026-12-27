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
dates, and the notes written over or deleted, come by a request of their own (earlier()). The keys of kept versions are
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

VIEWED, LISTED = case_events.VIEWED, "case_calendars_listed"
PAGE, NOTES_PAGE = 50, 100
# About the most bytes of an answer: the months of a case's calendars, and a page of events or of notes.
LISTING_BYTES, PAGE_BYTES = 256 * 1024, calendar_read.READ_BYTES
# The rows of people, times and answers that one page holds, beyond its first event: a page of long series with many
# people would else be hundreds of times that of a page of meetings.
ROWS_AT_ONCE = 5_000
NO_SUCH_CALENDAR, NO_SUCH_EVENT = "no_such_calendar", "no_such_event"
REPLACED = "replaced"                   # why a kept version went: a newer one, not a deletion
DELETED = "deleted"                     # why an event is gone of which the hold, released by then, kept no last version
EARLIER_PAGE = 20

# Why there are no words of an event or of a note.
PEOPLE_ONLY = "people_only"             # only its people can open it: the vault has no key
CANNOT_OPEN = "cannot_open"             # the vault's copy of the key is not there, or does not open it
MOVED = "moved_out"                     # it takes place within the case's dates no more
# Why it is not said who else is in an event.
HIDDEN, LEFT = "hidden", "left"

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

    Under a legal hold: ``version``, the kept version shown (None: the event as it is); ``earlier``, its other versions
    within the dates that the person saw, the oldest first; ``removed``, (when, why) it was deleted, when unknown where
    the hold that kept the rest was released by then; ``moved_since``, where the last version they saw takes place, when
    that is outside the dates: (since when, its times, its months, whole days)."""
    id: uuid.UUID
    revision: int
    months: Tuple[int, int]
    times: Tuple[tuple, ...]            # (start, end, what)
    until: Optional[datetime]
    changed: Optional[datetime]
    closed: Optional[datetime]
    moved: Optional[Moved]
    version: Optional[Version] = None
    earlier: Tuple[Version, ...] = ()
    removed: Optional[tuple] = None
    moved_since: Optional[tuple] = None


class NotShown(NamedTuple):
    """How many events of a person the case recorded and cannot show, of those that took place within its dates."""
    changed: int                        # they are in it no more, and it was changed since
    deleted: int
    unknown: int                        # either, and whether it took place within the dates is not known


def _start_of(month: int) -> datetime:
    return datetime(month // 100, month % 100, 1)


def _after(month: int) -> int:
    return month + 1 if month % 100 < 12 else month + 89


def _end_of(month: int) -> datetime:
    return _start_of(_after(month)) - timedelta(microseconds=1)


def _dates(case, month: Optional[int] = None) -> Tuple[datetime, datetime]:
    """The first and the last moment the case covers (of ``month``)."""
    first, last = case.files_from or cal.EARLIEST, case.files_to or datetime.max
    return (first, last) if month is None else (max(first, _start_of(month)), min(last, _end_of(month)))


# An event takes place within two dates when one of its times does. One is over as its end begins: until midnight is not
# in the next day. A time left out counts only where there is no other: what an event of its own stands for is that
# event's. Where the vault was told only the months, they are the time. Said twice, for the database, which picks a few
# events out of very many, and here, where those few are looked at once more; tests/test_case_calendar_pick.py holds the
# two together.

A_SECOND = timedelta(seconds=1)


def _within(starts_at, ends_at, first: datetime, last: datetime) -> bool:
    return starts_at <= last and max(starts_at, ends_at - A_SECOND) >= first


def _counting(times: Iterable[tuple]) -> List[tuple]:
    times = list(times)
    return [t for t in times if t[2] == cal.TAKES_PLACE] or times


def _takes_place(times, months: Tuple[int, int], first: datetime, last: datetime) -> bool:
    if not times:
        return _within(_start_of(months[0]), _start_of(_after(months[1])), first, last)
    return any(_within(start, end, first, last) for start, end, _what in _counting(times))


def _in(table, first: datetime, last: datetime) -> list:
    """_within, for the rows of ``table``."""
    from sqlalchemy import or_
    return [table.starts_at <= last, or_(table.starts_at >= first, table.ends_at >= first + A_SECOND)]


def _counts():
    """_counting, for the rows of calendar_times."""
    from sqlalchemy import exists, or_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarTime as T
    other = aliased(T)
    return or_(T.what == cal.TAKES_PLACE,
               ~exists().where(other.event_id == T.event_id, other.what == cal.TAKES_PLACE))


def _untold(first: datetime, last: datetime) -> list:
    """The events whose times the vault was not told, by their months."""
    from sqlalchemy import exists
    from app.core.models import CalendarEvent as E, CalendarTime as T
    return [~exists().where(T.event_id == E.id), E.month_from <= cal.month_of(last), E.month_to >= cal.month_of(first)]


def _seen(case, person: uuid.UUID):
    """The ids of the events the case recorded of ``person`` and can show: they are in it, or it is as they left it."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarEvent as E, ComplianceCaseEvent as C
    return select(C.event_id).join(E, E.id == C.event_id).where(
        C.case_id == case.id, C.through_id == person, or_(C.until.is_(None), C.last_revision >= E.revision))


def _kept(case, person: uuid.UUID, first: datetime, last: datetime) -> list:
    """The times kept of events moved out of the case's dates or deleted, that lay between ``first`` and ``last``."""
    from app.core.models import ComplianceCaseEventTime as K
    return [K.case_id == case.id, K.through_id == person, *_in(K, first, last)]


def _moved_out(case, person: uuid.UUID, first: datetime, last: datetime) -> list:
    """_kept, of the events that are there and take place within the case's dates no more."""
    from sqlalchemy import exists, false, select
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
    if case.files_from is None and case.files_to is None:
        return [false()]
    dates = _dates(case)
    return [*_kept(case, person, first, last), K.event_id.in_(_seen(case, person)),
            ~exists().where(T.event_id == K.event_id, _counts(), *_in(T, *dates)),
            K.event_id.notin_(select(E.id).where(*_untold(*dates)))]


# --------------------------------------------------------------------------- what a legal hold kept

class Held(NamedTuple):
    """What a legal hold kept of one event of a person, as the case shows it: ``shown``, the kept version that stands
    for the event (None: it is shown as it is, or not at all); the rest as in Theirs."""
    shown: Optional[Version]
    earlier: Tuple[Version, ...]
    removed: Optional[tuple]
    moved_since: Optional[tuple]
    until: Optional[datetime]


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


def _kept_versions(db, ids) -> Dict[uuid.UUID, List[Version]]:
    """{event: the versions a legal hold kept of it, the first kept first}. ``ids``: a list or a query of them."""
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


def held(db, case, person: uuid.UUID, ids: Optional[Iterable[uuid.UUID]] = None) -> Dict[uuid.UUID, Held]:
    """{event: what a legal hold kept of it that the case shows} of the events the case recorded of ``person`` (of
    those, ``ids``) of which a hold kept anything. Bounded by what the holds kept, not by the calendar.

    The versions that are theirs stood while they were in it. An event shown as it is (they are in it, or it is as they
    left it, and it takes place within the dates) has those versions within the dates as ``earlier``. Any other,
    deleted, changed after they had left it, or moved out of the dates, is shown as the last of them that takes place
    within the dates, the rest of those before it as ``earlier``; where the last they saw is outside the dates, it says
    where (``moved_since``)."""
    from sqlalchemy import func, select
    from app.core.models import (CalendarEvent as E, CalendarTime as T, ComplianceCaseEvent as C,
                                 ComplianceCaseEventTime as CT, HeldCalendarEvent as K)
    of = [C.case_id == case.id, C.through_id == person, *([C.event_id.in_(list(ids))] if ids is not None else [])]
    kept = _kept_versions(db, select(K.id).where(K.id.in_(select(C.event_id).where(*of))).distinct())
    if not kept:
        return {}
    wanted = list(kept)
    parts: Dict[uuid.UUID, list] = {}
    for row in db.query(C.event_id, C.since, C.until, C.first_revision, C.last_revision).filter(
            *of, C.event_id.in_(wanted)):
        parts.setdefault(row.event_id, []).append(row)
    live = {row.id: row for row in db.query(E.id, E.revision, E.month_from, E.month_to, E.all_day).filter(
        E.id.in_(wanted))}
    times: Dict[uuid.UUID, list] = {}
    for row in db.query(T.event_id, T.starts_at, T.ends_at, T.what).filter(T.event_id.in_(wanted)).order_by(
            T.starts_at):
        times.setdefault(row.event_id, []).append((row.starts_at, row.ends_at, row.what))
    days = _kept_all_day(db, kept)
    dates, out = _dates(case), {}
    # When the last of its times within the dates went: a hold released by then kept no version of that moment.
    left_dates = dict(db.query(CT.event_id, func.max(CT.gone_at)).filter(
        CT.event_id.in_(wanted), *_kept(case, person, *dates)).group_by(CT.event_id))
    for id_, its in parts.items():
        versions = [v for v in kept[id_] if any(_covers(p, v) for p in its)]
        inside = [v for v in versions if _takes_place(v.times, v.months, *dates)]
        now = live.get(id_)
        seen = now is not None and any(p.until is None or (p.last_revision or 0) >= now.revision for p in its)
        last = kept[id_][-1] if now is None else None
        # Released before it was deleted, the hold kept nothing of that: the records of who was in it end with it.
        removed = None if last is None else (last.kept_at, last.why) if last.why != REPLACED else (
            max((p.until for p in its if p.until is not None and p.last_revision is None), default=None), DELETED)
        if seen and _takes_place(tuple(times.get(id_, ())), (now.month_from, now.month_to), *dates):
            if inside:
                out[id_] = Held(None, tuple(inside), None, None, None)
            continue
        if not inside:
            continue
        shown = inside[-1]
        # Where the last version they saw takes place, outside the dates: the event as it is, or a later kept one.
        if seen:
            elsewhere = (tuple(times.get(id_, ())), (now.month_from, now.month_to), bool(now.all_day))
        elif versions[-1] is not shown:
            v = versions[-1]
            elsewhere = (v.times, v.months, days.get((id_, v.revision, v.kept_at), False))
        else:
            elsewhere = None
        until = None if any(p.until is None or p.last_revision is None for p in its) else max(p.until for p in its)
        out[id_] = Held(shown, tuple(inside[:-1]), removed, elsewhere and (
            max(shown.kept_at, left_dates.get(id_, shown.kept_at)), *elsewhere), until)
    return out


def _kept_all_day(db, kept: Dict[uuid.UUID, List[Version]]) -> Dict[tuple, bool]:
    from app.core.models import HeldCalendarEvent as K
    return {(row.id, row.revision, row.kept_at): bool(row.all_day) for row in db.query(
        K.id, K.revision, K.kept_at, K.all_day).filter(K.id.in_(list(kept)))}


def _when(times, months: Tuple[int, int], first: datetime) -> datetime:
    """When an event of ``times`` begins within the dates from ``first``, as in_view orders them."""
    counted = _counting(times)
    if not counted:
        return max(_start_of(months[0]), first)
    return min(max(start, first) for start, end, _what in counted if max(start, end - A_SECOND) >= first)


def _kept_in(found: Dict[uuid.UUID, Held], first: datetime, last: datetime) -> Dict[uuid.UUID, datetime]:
    """{event: when} of the events shown by a kept version that take place between ``first`` and ``last``."""
    return {id_: _when(h.shown.times, h.shown.months, first) for id_, h in found.items()
            if h.shown is not None and _takes_place(h.shown.times, h.shown.months, first, last)}


def _not(column, ids: list) -> list:
    return [column.notin_(ids)] if ids else []


def _months_of(version: Version, first: datetime, last: datetime) -> List[Tuple[int, int]]:
    """[(first month, last month)] of each time of ``version`` that counts, as far as it lies between the dates."""
    counted = _counting(version.times)
    if not counted:
        return [(max(version.months[0], cal.month_of(first)), min(version.months[1], cal.month_of(last)))]
    return [(cal.month_of(max(start, first)), cal.month_of(min(max(start, end - A_SECOND), last)))
            for start, end, _what in counted if _within(start, end, first, last)]


def in_view(db, case, person: uuid.UUID, month: Optional[int] = None, *, after: Optional[tuple] = None,
            limit: Optional[int] = None) -> List[Tuple[datetime, uuid.UUID]]:
    """[(when, id)] of the events the case shows of ``person`` (in ``month``), the earliest first: when it takes place
    within the dates, or its months begin. ``after``: one of these, those behind it. The database picks them: somebody's
    calendar may have hundreds of thousands of times. An event a legal hold shows by a kept version is in it by that
    version (held), and not as moved out."""
    from sqlalchemy import DateTime, and_, case as when_, func, literal, or_
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
    first, last = _dates(case, month)
    if first > last:
        return []
    kept = held(db, case, person)
    by_kept = [id_ for id_, h in kept.items() if h.shown is not None]
    found: List[Tuple[datetime, uuid.UUID]] = [
        (when, id_) for id_, when in _kept_in(kept, first, last).items()
        if after is None or (when, str(id_)) > (after[0], str(after[1]))]
    for table, which in ((T, [T.event_id.in_(_seen(case, person)), _counts(), *_in(T, first, last)]),
                         (K, [*_moved_out(case, person, first, last), *_not(K.event_id, by_kept)])):
        at = func.min(when_((table.starts_at < first, literal(first, DateTime())), else_=table.starts_at))
        query = db.query(at, table.event_id).filter(*which).group_by(table.event_id).order_by(at, table.event_id)
        if after is not None:
            query = query.having(or_(at > after[0], and_(at == after[0], table.event_id > after[1])))
        found += [(when, id_) for when, id_ in (query.limit(limit) if limit is not None else query)]
    untold = db.query(E.month_from, E.id).filter(E.id.in_(_seen(case, person)), *_untold(first, last))
    if after is not None and month is not None:         # in one month they all begin with it
        if after[0] > first:
            untold = untold.filter(E.id.is_(None))
        elif after[0] == first:
            untold = untold.filter(E.id > after[1])
    untold = untold.order_by(E.month_from, E.id) if month is None else untold.order_by(E.id)
    found += [(max(_start_of(month_from), first), id_)
              for month_from, id_ in (untold.limit(limit) if limit is not None else untold)]
    return sorted(found, key=lambda one: (one[0], str(one[1])))[:limit]


def how_many(db, case, person: uuid.UUID) -> int:
    """How many events the case shows of ``person``."""
    from sqlalchemy import distinct, func
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
    dates = _dates(case)
    by_kept = [id_ for id_, h in held(db, case, person).items() if h.shown is not None]
    return len(by_kept) + sum(int(query.scalar() or 0) for query in (
        db.query(func.count(distinct(T.event_id))).filter(T.event_id.in_(_seen(case, person)), _counts(),
                                                          *_in(T, *dates)),
        db.query(func.count(E.id)).filter(E.id.in_(_seen(case, person)), *_untold(*dates)),
        db.query(func.count(distinct(K.event_id))).filter(*_moved_out(case, person, *dates),
                                                          *_not(K.event_id, by_kept))))


def months_shown(db, case, person: uuid.UUID) -> Tuple[Dict[int, int], int, int]:
    """({month: how many events of ``person`` the case shows in it}, how many events, how many of them moved out of the
    dates). The rows are read as they come, never all held."""
    from sqlalchemy import Integer, and_, case as when_, cast, extract
    from app.core.models import CalendarEvent as E, CalendarTime as T, ComplianceCaseEventTime as K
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

    told = count(spans(T, [T.event_id.in_(_seen(case, person)), _counts(), *_in(T, first, last)]))
    untold = count(db.query(E.id, E.month_from, E.month_to).filter(
        E.id.in_(_seen(case, person)), *_untold(first, last)).order_by(E.id).yield_per(1000))
    kept = {id_: h for id_, h in held(db, case, person).items() if h.shown is not None}
    moved = count(spans(K, [*_moved_out(case, person, first, last), *_not(K.event_id, list(kept))]))
    by_kept = count((id_, start, end) for id_, h in sorted(kept.items(), key=lambda one: str(one[0]))
                    for start, end in _months_of(h.shown, first, last))
    return months, told + untold + moved + by_kept, moved + sum(h.moved_since is not None for h in kept.values())


def not_shown(db, case, person: uuid.UUID) -> NotShown:
    """The events the case recorded of ``person`` and cannot show, counted by the dates kept of them. One that a legal
    hold shows by a kept version is shown."""
    from sqlalchemy import and_, case as when_, exists, func, not_, true
    from app.core.models import CalendarEvent as E, ComplianceCaseEvent as C, ComplianceCaseEventTime as K
    by_kept = [id_ for id_, h in held(db, case, person).items() if h.shown is not None]
    its = db.query(C.event_id, func.max(C.times_kept_at).label("kept")).filter(
        C.case_id == case.id, C.through_id == person, C.event_id.notin_(_seen(case, person)),
        *_not(C.event_id, by_kept)).group_by(C.event_id).subquery()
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
                       version=h.shown, earlier=h.earlier, removed=h.removed, moved_since=h.moved_since)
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
            earlier=kept[row.id].earlier if row.id in kept and moved is None else ())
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
            return cf._words(kind, cf._unseal(key, sealed.text, sealed.owner, event, sealed.number), sealed.readers,
                             fields)
        except (cf.DoesNotFit, cf.ShapeError):
            continue
    return CANNOT_OPEN


# --------------------------------------------------------------------------- a month of one calendar

def fits(db, ids: List[uuid.UUID]) -> List[uuid.UUID]:
    """As many of ``ids``, from the first, as one page holds: what a legal hold kept of them counts too."""
    from sqlalchemy import func
    from app.core.models import (CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime, HeldCalendarAnswer,
                                 HeldCalendarEvent, HeldCalendarPerson, HeldCalendarTime)
    sizes: Dict[uuid.UUID, int] = {}
    for model in (CalendarEvent, HeldCalendarEvent):
        for id_, size in db.query(model.id, func.sum(cal.length(db, model.sealed_text))).filter(
                model.id.in_(ids)).group_by(model.id):
            sizes[id_] = sizes.get(id_, 0) + int(size or 0)
    rows: Dict[uuid.UUID, int] = {}
    for table in (CalendarPerson, CalendarTime, CalendarAnswer, HeldCalendarPerson, HeldCalendarTime,
                  HeldCalendarAnswer):
        for event, n in db.query(table.event_id, func.count()).filter(table.event_id.in_(ids)).group_by(table.event_id):
            rows[event] = rows.get(event, 0) + n
    out, held, taken = [], 0, 0
    for id_ in ids:
        held, taken = held + rows.get(id_, 0), taken + sizes.get(id_, 0)
        if out and (held > ROWS_AT_ONCE or taken > PAGE_BYTES):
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
    """{(event, revision, kept_at): who was in it when that version went, as a legal hold kept them: by the statement
    that kept the version. Whoever had left it before then is kept too, at the moment they left."""
    from app.core.models import HeldCalendarPerson as KP
    ids = [e.id for e in events if e.version or e.earlier]
    out: Dict[tuple, list] = {}
    if ids:
        for row in db.query(KP.event_id, KP.revision, KP.kept_at, KP.user_id).filter(KP.event_id.in_(ids)).order_by(
                KP.added_at, KP.user_id, KP.kept_at):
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
            "kept_version": theirs.version is not None, "earlier_count": len(theirs.earlier), "kept_notes": notes}


def _shown(db, person: uuid.UUID, events: List[Theirs]) -> Tuple[List[dict], List[Optional[Sealed]]]:
    """``events`` as ``person`` sees them, but for the words, and the texts those are in (None for one moved out). Of a
    version a legal hold kept, its own people and whether it showed them, its own readers; its answers where it is the
    one kept when the event was deleted (those that stood then, kept by the same statement), else none: what stood
    beside an earlier version is not known."""
    from app.core import chat
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, HeldCalendarAnswer as KA
    ids = [e.id for e in events]
    rows = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    # The version shown alone: a hold may have kept thousands beside it, each with its sealed text (_earlier).
    versions, then = _versions(db, [e._replace(earlier=()) for e in events]), _kept_people(db, events)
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
    deleted = [e.id for e in events if e.version and e.version.why != REPLACED]
    if deleted:
        for a in db.query(KA).filter(KA.event_id.in_(deleted)).order_by(KA.time_at):
            gone.setdefault((a.event_id, a.user_id, a.kept_at), []).append(a)
    kept_notes = _kept_note_counts(db, person, events, rows, versions)
    names = chat._usernames(db, {p for some in (*people.values(), *then.values()) for p in some}
                            | {e.made_by for e in (*rows.values(), *versions.values()) if e.made_by})
    out, sealed = [], []
    for theirs in events:
        v = theirs.version
        event = versions[(theirs.id, v.revision, v.kept_at)] if v else rows[theirs.id]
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
            who_in = then.get((event.id, v.revision, v.kept_at), ())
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
            **_held_keys(theirs, kept_notes.get(theirs.id, 0))})
        sealed.append(Sealed(cs.EVENT, event.id, event.revision, event.readers or readers.NOBODY, event.sealed_text,
                             event.made_by, (event.id,), kept=v is not None))
    return out, sealed


def _earlier(db, person: uuid.UUID, theirs: Theirs, versions: List[Version]) -> Tuple[List[dict], List[Sealed]]:
    """``versions`` of one event as ``person`` saw each, but for the words: its times, state, and its people where it
    showed them."""
    from app.core import chat
    if not versions:
        return [], []
    event = theirs._replace(version=None, earlier=tuple(versions))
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
                               for who in then.get((theirs.id, v.revision, v.kept_at), ())] if all_of else None,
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


class Read(NamedTuple):
    """What came of reading some events: those shown, each with the text it was made from (None: moved out, no text);
    and how many, open, turned out to take place outside the case's dates. What is in neither went meanwhile."""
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
    return _read(db, case_id, user, person, ids, month=month, now=now)


def _read(db, case_id, user, person: uuid.UUID, ids: List[uuid.UUID], *, month: Optional[int] = None, now=None,
          earlier: bool = False) -> Read:
    """read(); with ``earlier``, each event with its earlier versions that a legal hold kept (``earlier``), opened in
    the same moment as the rest."""
    case = _again(db, case_id, user, person, now)
    there, dates = standing(db, case, person, ids, month), _dates(case)
    events = [there[id_] for id_ in ids if id_ in there]
    entries, sealed = _shown(db, person, events)
    befores = [_earlier(db, person, e, list(e.earlier)) if earlier and s is not None else ([], [])
               for e, s in zip(events, sealed)]
    words = opened(db, case, user, [s for s in sealed if s is not None] + [t for _e, more in befores for t in more])
    told = []
    for entry, s, (before, before_sealed) in zip(entries, sealed, befores):
        entry = {**entry, "title": None, "place": None, "text": None, "why": MOVED} if s is None \
            else _tell(entry, words[(s.id, s.number)])
        if earlier:
            entry["earlier"] = [_named(_tell(e, words[(t.id, t.number)]), t) for e, t in zip(before, before_sealed)]
        told.append((entry, s))
    shown = [(entry, s) for entry, s in told if s is None or not _outside(dates, entry)]
    return Read(shown, len(told) - len(shown))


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
    the case's dates. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person = _person(db, case, person_id)
    found = in_view(db, case, person, month, after=after, limit=PAGE + 1)
    ids = fits(db, [id_ for _when, id_ in found[:PAGE]]) if found else []
    if not ids:
        return {"month": month, "events": [], "more": None, "gone": 0, "outside": 0}
    by_kept = [str(id_) for id_, h in held(db, case, person, ids).items() if h.shown is not None]
    _record(db, case, user, person, now, events=len(ids), item_ids=[str(id_) for id_ in ids],
            **({"kept_version_ids": by_kept} if by_kept else {}))
    got = read(db, case_id, user, person, ids, month=month, now=now)
    when, last = found[len(ids) - 1]
    return {"month": month, "events": [entry for entry, _sealed in got.shown],
            "more": f"{when.isoformat()}_{last}" if len(found) > len(ids) else None,
            "gone": len(ids) - len(got.shown) - got.outside, "outside": got.outside}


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
    event ``person`` is in, or was in when it was deleted, within the dates."""
    from app.core.models import HeldCalendarAnswer as KA
    theirs = [e for e in events if e.until is None and e.moved is None]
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
    for _beside, s in kept_notes(db, person, events, _organisers(db, events, rows, versions)):
        counts[s.of[0]] = counts.get(s.of[0], 0) + 1
    return counts


def told_notes(db, case, user, notes: list) -> List[dict]:
    """``notes`` (sealed_notes, kept_notes) with their words. One without words or a time suggested is left out:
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
    inside = None
    if not theirs.times:
        inside = next((s.number for _entry, s in read(db, case_id, user, person, [wanted], now=now).shown if s), None)
    case = _again(db, case_id, user, person, now)
    theirs = _open_to_notes(db, case, person, [wanted]).get(wanted)
    if theirs is None or not theirs.times and theirs.revision != inside:
        raise ca.Refused(NO_SUCH_EVENT)
    found = sealed_notes(db, person, [wanted], after=after, limit=NOTES_PAGE + 1)
    more = found[NOTES_PAGE - 1][0]["id"] if len(found) > NOTES_PAGE else None
    return {"notes": told_notes(db, case, user, found[:NOTES_PAGE]), "more": more}


def _beside(db, person: uuid.UUID, theirs: Theirs) -> list:
    """What a legal hold kept of one event beside the version shown: its earlier versions, the oldest first, then the
    notes it kept."""
    return [*theirs.earlier, *kept_notes(db, person, [theirs])]


def earlier(db, case_id, user, person_id, event_id, *, offset: int = 0, now=None) -> dict:
    """What a legal hold kept of one event beside the version shown (_beside), each as ``person_id`` could read it. A
    page of EARLIER_PAGE from ``offset``, recorded and counted as a month is, then judged again as of one moment as a
    month is; ``more``: where the next begins. Raises ca.Refused."""
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    person, wanted = _person(db, case, person_id), rules.as_id(event_id)

    def page_of(case) -> tuple:
        theirs = standing(db, case, person, [wanted]).get(wanted) if wanted is not None else None
        if theirs is None or theirs.moved is not None:
            raise ca.Refused(NO_SUCH_EVENT)
        return theirs, _beside(db, person, theirs)
    theirs, items = page_of(case)
    some = items[offset:offset + EARLIER_PAGE]
    if not some:
        return {"earlier": [], "notes": [], "more": None}
    _record(db, case, user, person, now, events=1, earlier=sum(isinstance(v, Version) for v in some),
            notes=sum(not isinstance(v, Version) for v in some), item_ids=[str(wanted)], kept_version_ids=[str(wanted)])
    theirs, items = page_of(_again(db, case_id, user, person, now))
    some = items[offset:offset + EARLIER_PAGE]
    versions = [v for v in some if isinstance(v, Version)]
    noted = [n for n in some if not isinstance(n, Version)]
    entries, sealed = _earlier(db, person, theirs, versions)
    words = opened(db, case, user, sealed + [s for _beside, s in noted])
    end = offset + len(some)
    return {"earlier": [_named(_tell(entry, words[(s.id, s.number)]), s) for entry, s in zip(entries, sealed)],
            "notes": _said(db, noted, words), "more": end if end < len(items) else None}


# --------------------------------------------------------------------------- for an export

def whole(db, case_id, user, person: uuid.UUID, ids: List[uuid.UUID], *, now=None) -> Read:
    """The events ``ids`` as read() gives them, each with what was written with its answers (``notes``). An event or a
    note without words says which sealed text it was (_named). The caller has recorded the read. The notes are read
    first: those of an event that is gone when its own turn comes go with it. Under a legal hold each event also has
    its earlier versions (``earlier``), and among its notes those the hold kept, each with when and why it went."""
    case = _again(db, case_id, user, person, now)
    there = standing(db, case, person, ids)
    beside = sealed_notes(db, person, [id_ for id_, e in there.items()
                                       if e.until is None and e.moved is None and e.version is None])
    beside += kept_notes(db, person, list(there.values()))
    texts, by_event = {(b["id"], b.get("removed_at")): s for b, s in beside}, {}
    for note in (told_notes(db, case, user, beside) if beside else []):
        its = texts[(note["id"], note.get("removed_at"))]
        by_event.setdefault(str(its.of[0]), []).append(_named(note, its))
    got = _read(db, case_id, user, person, ids, now=now, earlier=True)
    return Read([(entry if s is None else _named(entry, s), s) for entry, s in (
        ({**entry, "notes": by_event.get(entry["id"], []) if s is not None else []}, s) for entry, s in got.shown)],
        got.outside)


def _named(entry: dict, sealed: Sealed) -> dict:
    """``entry``, and where it has no words the digest of its sealed text, its size and its revision, never the text: a
    copy outside the vault would open for whoever has a key of its people one day, long after the event is deleted. The
    digest shows whether a text handed over later is the one that was there."""
    return entry if entry["why"] is None else {
        **entry, "text_sha384": hashlib.sha384(sealed.text).hexdigest(), "text_bytes": len(sealed.text),
        "text_revision": sealed.number}
