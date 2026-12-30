"""When an event of a calendar takes place within a compliance case's dates, and which of the versions a legal hold kept
of it stands for it there (app/core/kept_calendar.py keeps them): the one rule, for the database, which picks a few out
of very many, and for a row that is looked at by itself.

What writes down which events a case covers asks it (app/core/case_events.py), and so does what reads them for the
case's auditor (app/core/case_calendar_access.py). Here are ids, revisions and times alone: no text is read, and no key.
"""
from __future__ import annotations

import functools
import uuid
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Tuple

from app.core import calendar as cal
from app.core import case_events

REPLACED = "replaced"                   # why a kept version went: a newer one, not a deletion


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


def _of(times, beside) -> list:
    """The rows of ``times`` (calendar_times, or what a legal hold kept of them) of the event ``beside``, a row of the
    event or another of its times: where a hold kept them, of the same kept version."""
    same = [times.event_id == (beside.event_id if hasattr(beside, "event_id") else beside.id)]
    if hasattr(times, "kept_at"):
        same += [times.revision == beside.revision, times.kept_at == beside.kept_at]
    return same


def _counts(table=None):
    """_counting, for the rows of ``table``: calendar_times, or what a legal hold kept of them."""
    from sqlalchemy import exists, or_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarTime
    table = table or CalendarTime
    other = aliased(table)
    return or_(table.what == cal.TAKES_PLACE,
               ~exists().where(*_of(other, table), other.what == cal.TAKES_PLACE))


def _untold(first: datetime, last: datetime, event=None, times=None) -> list:
    """The events whose times the vault was not told, by their months (or the kept versions of them)."""
    from sqlalchemy import exists
    from app.core.models import CalendarEvent, CalendarTime
    event, times = event or CalendarEvent, times or CalendarTime
    return [~exists().where(*_of(times, event)), event.month_from <= cal.month_of(last),
            event.month_to >= cal.month_of(first)]


def _recorded(case, person: uuid.UUID, ids: Optional[Iterable[uuid.UUID]] = None) -> list:
    """What the case recorded of ``person`` (of those events, ``ids``)."""
    from app.core.models import ComplianceCaseEvent as C
    return [C.case_id == case.id, C.through_id == person, *([C.event_id.in_(list(ids))] if ids is not None else [])]


def _seen(case, person: uuid.UUID, ids: Optional[Iterable[uuid.UUID]] = None):
    """The ids of the events the case recorded of ``person`` (of those, ``ids``) and can show: they are in it, or it is
    as they left it."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarEvent as E, ComplianceCaseEvent as C
    return select(C.event_id).join(E, E.id == C.event_id).where(
        *_recorded(case, person, ids), or_(C.until.is_(None), C.last_revision >= E.revision))


# --------------------------------------------------------------------------- what a legal hold kept
#
# A hold may have kept thousands of versions of one event, each with hundreds of times and a long text. So the database
# says which of them are the person's and lie within the dates, and gives of each event the few that decide how it is
# shown; times and texts are read of the versions that are shown, never of all.

def _uncompiled(read):
    """``read``, whose queries PostgreSQL thinks hundreds of times dearer than they are: it would compile each for a
    second (jit) that then runs for some milliseconds. Off to the end of the transaction."""
    @functools.wraps(read)
    def reads(db, *args, **kw):
        if db.get_bind().dialect.name == "postgresql":
            from sqlalchemy import text
            db.execute(text("SET LOCAL jit = off"))
        return read(db, *args, **kw)
    return reads


def _stood(part, version) -> list:
    """The versions (``version``: held_calendar_events) that stood while the person of ``part`` (compliance_case_events)
    was in the event: by its revision where the part knows its first and last, and by when it went where it does not. A
    last revision of 0 is not known, and covers none."""
    from sqlalchemy import and_, func, or_
    return [func.coalesce(part.last_revision, -1) != case_events.NOT_KNOWN, version.kept_at > part.since,
            or_(part.first_revision.is_(None), version.revision >= part.first_revision),
            or_(version.revision <= part.last_revision, and_(
                part.last_revision.is_(None), or_(part.until.is_(None), version.kept_at <= part.until)))]


def _theirs_kept(case, person: uuid.UUID) -> tuple:
    """(whether a kept version stood while ``person`` was in it, whether it also takes place within the case's dates),
    of the rows of held_calendar_events."""
    from sqlalchemy import and_, exists, or_
    from app.core.models import ComplianceCaseEvent as C, HeldCalendarEvent as K, HeldCalendarTime as KT
    stood = exists().where(C.case_id == case.id, C.through_id == person, C.event_id == K.id, *_stood(C, K))
    if case.files_from is None and case.files_to is None:
        return stood, stood
    dates, over = _dates(case), exists().where(*_of(KT, K), KT.what == cal.TAKES_PLACE)
    # As _counts says it, asked once of a version instead of once of each of its times.
    return stood, and_(stood, or_(
        exists().where(*_of(KT, K), KT.what == cal.TAKES_PLACE, *_in(KT, *dates)),
        and_(~over, exists().where(*_of(KT, K), *_in(KT, *dates))), and_(*_untold(*dates, K, KT))))


def _ranked(case, person: uuid.UUID, ids: Optional[Iterable[uuid.UUID]] = None, but: tuple = ()):
    """Every version a legal hold kept of the events the case recorded of ``person`` (of those, ``ids``; none of
    ``but``, queries of events): whether it was ``theirs``, and ``inside`` the dates; which it is from the last of its
    event, of theirs (``of_theirs``) and of those inside (``of_inside``); and how ``many`` are inside."""
    from sqlalchemy import case as when_, func, select
    from app.core.models import ComplianceCaseEvent as C, HeldCalendarEvent as K
    theirs, inside = _theirs_kept(case, person)
    # Worked out once for each version, though the ranks below ask for it more than once.
    kept = select(K.id, K.revision, K.kept_at, K.kept_reason, K.month_from, K.month_to, K.all_day,
                  theirs.label("theirs"), inside.label("inside")).where(
        K.id.in_(select(C.event_id).where(*_recorded(case, person, ids))),
        *(K.id.notin_(some) for some in but)).cte("kept").prefix_with("MATERIALIZED", dialect="postgresql")

    def rank(*beside):
        return func.row_number().over(partition_by=(kept.c.id, *beside),
                                      order_by=(kept.c.kept_at.desc(), kept.c.revision.desc()))
    return select(kept, rank().label("of_all"), rank(kept.c.theirs).label("of_theirs"),
                  rank(kept.c.inside).label("of_inside"),
                  func.sum(when_((kept.c.inside, 1), else_=0)).over(partition_by=kept.c.id).label("many")).subquery()


def _by_kept(case, person: uuid.UUID, ids: Optional[Iterable[uuid.UUID]] = None):
    """The events of ``person`` that a kept version stands for, each by that version: the last of theirs that takes
    place within the dates, where the event itself does not, is gone, or was changed after they had left it.
    ``moved``: the last they saw takes place outside the dates."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarEvent as E, CalendarTime as T
    seen, dates = _seen(case, person, ids), _dates(case)
    # Most events are shown as they are. No version of those is looked at: a hold may have kept many times more of them.
    ranked = _ranked(case, person, ids, but=(
        select(T.event_id).where(T.event_id.in_(seen), _counts(), *_in(T, *dates)),
        select(E.id).where(E.id.in_(seen), *_untold(*dates))))
    return select(ranked.c.id, ranked.c.revision, ranked.c.kept_at,
                  or_(ranked.c.id.in_(seen), ranked.c.of_theirs > 1).label("moved")).where(
        ranked.c.inside, ranked.c.of_inside == 1)


def _one_of(table, versions):
    """The rows of ``table`` (what a legal hold kept) of ``versions``: (event, revision, kept_at) of each, a list or a
    query. By those three, as the statement that kept a version kept its times and people with it."""
    from sqlalchemy import tuple_
    event = table.event_id if hasattr(table, "event_id") else table.id
    return tuple_(event, table.revision, table.kept_at).in_(versions)


@_uncompiled
def stands_for(db, case, person: uuid.UUID, ids: Iterable[uuid.UUID]) -> Dict[uuid.UUID, tuple]:
    """{event: (event, revision, kept_at)} of those of ``ids`` that the case shows by a version a legal hold kept."""
    ids = list(ids)
    return {row.id: (row.id, row.revision, row.kept_at) for row in db.execute(_by_kept(case, person, ids))} if ids \
        else {}


def keep_times(db, case, person: uuid.UUID, ids: Iterable[uuid.UUID]) -> Dict[uuid.UUID, datetime]:
    """Of ``ids``, events that are gone and that ``case`` has only now recorded of ``person``, those a version a legal
    hold kept stands for: {event: when that version went}. Its times within the case's dates are written down as the
    database writes them when a version goes (app/core/kept_calendar.py), so that the case still counts the event once
    what the hold kept is purged."""
    from app.core.models import ComplianceCaseEventTime as CT, HeldCalendarEvent as K
    which, dates = stands_for(db, case, person, ids), _dates(case)
    times = _times_kept(db, which.values())
    for row in db.query(K.id, K.revision, K.kept_at, K.month_from, K.month_to, K.all_day).filter(
            _one_of(K, list(which.values()))) if which else ():
        its = {t[:2] for t in _counting(times.get((row.id, row.revision, row.kept_at), ()))}
        for start, end in its or {(_start_of(row.month_from), _start_of(_after(row.month_to)))}:
            if _within(start, end, *dates):
                db.add(CT(case_id=case.id, through_id=person, event_id=row.id, starts_at=start, ends_at=end,
                          told=bool(its), all_day=bool(row.all_day), gone_at=row.kept_at))
    return {id_: kept_at for id_, _revision, kept_at in which.values()}


def _times_kept(db, versions: Iterable[tuple]) -> Dict[tuple, Tuple[tuple, ...]]:
    """{(event, revision, kept_at): its times} of ``versions``."""
    from app.core.models import HeldCalendarTime as KT
    versions, out = list(versions), {}
    for row in db.query(KT.event_id, KT.revision, KT.kept_at, KT.starts_at, KT.ends_at, KT.what).filter(
            _one_of(KT, versions)) if versions else ():
        out.setdefault((row.event_id, row.revision, row.kept_at), set()).add((row.starts_at, row.ends_at, row.what))
    return {which: tuple(sorted(times)) for which, times in out.items()}
