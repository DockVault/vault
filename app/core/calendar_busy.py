"""When people are busy, for somebody who looks for a time with them. When, and never what: not the event, its
organiser, or how many there are. Events that touch are one stretch of time, in steps of a quarter of an hour.

The answer for somebody the caller may not reach, for one who switched this off and for an id that is nobody's is one
and the same, so it tells nobody whether an account exists.

An event counts for a person in it unless they answered no or show it as free. It counts as "maybe" until they said yes
to the times it has now. Of a vote each proposed time is "maybe" for its organiser and for who said yes to it, and
nothing for the others.

Who asks is asked for as anybody would be, whatever power they have (calendar.in_reach): an administrator sees nobody's
days who would not let a person see them.

No question is slow because somebody filled a calendar: of the events one organiser made, at most MOST_TIMES times are
read for one person in those days, which is more than a life has. Where there are more, that person is busy throughout
if the events are their own, and else "maybe" throughout, besides what the events of others say: what somebody else put
into a calendar never makes its person busy as long as they did not say yes. Each organiser is counted alone. One
number for all of them would say how much of it the others have used, so whoever fills a calendar could count them."""
from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from app.core import calendar as cal

MOST_PEOPLE = 50
MOST_DAYS = 14
MOST_TIMES = 500                    # of one organiser, for one person, in the days asked for
STEP = 15 * 60
DAY = 24 * 3600
# What one stretch and one person take of an answer, at most.
A_STRETCH, A_PERSON = 26, 300
HABITS = ("working_days", "work_from", "work_to", "zone")


def answer_size(people: int) -> int:
    """About the most bytes an answer for ``people`` takes: every second step the beginning of another stretch."""
    return people * (A_PERSON + (MOST_DAYS + 1) * DAY // STEP * A_STRETCH)


class Without(NamedTuple):
    """What somebody moves of an event of their own, which does not stand in its own way: the event, or of a series the
    times that begin from ``first`` on and before ``until`` (seconds; None: without end)."""
    event: uuid.UUID
    first: Optional[int] = None
    until: Optional[int] = None


def read(db, user, people: Sequence[uuid.UUID], first: int, last: int, *, scope: str,
         without: Optional[Without] = None) -> List[dict]:
    """For each of ``people`` (``user`` may be one) between two moments (seconds): ``shown``, and where that is True the
    stretches ``busy`` and ``maybe``; ``busy_days`` and ``maybe_days`` for events of whole days, which are the days of
    whatever zone the person is in (midnight UTC of the first day and of the day after the last); and their working
    hours. ``without``: what ``user`` is moving."""
    from app.core.models import CalendarBook, CalendarEvent
    cal.require(user)
    people = list(dict.fromkeys(people))
    first, last = first // STEP * STEP, -(-last // STEP) * STEP
    # An hour more: the clocks may go back in those days.
    if len(people) > MOST_PEOPLE or not 0 < last - first <= MOST_DAYS * DAY + 3600:
        raise cal.CalendarError(422, f"Ask for at most {MOST_PEOPLE} people and {MOST_DAYS} days at once.", "too_long")
    # Only its organiser: to anybody else the difference would say who is in an event.
    if without is not None and not db.query(CalendarEvent.id).filter(
            CalendarEvent.id == without.event, CalendarEvent.organiser_id == user.id).first():
        raise cal.CalendarError(404, cal.NOT_FOUND)
    others = [id_ for id_ in people if id_ != user.id]
    may = cal.in_reach(db, user, others, scope, as_admin=False)
    books = {book.user_id: book for book in db.query(CalendarBook).filter(CalendarBook.user_id.in_(people))}
    shown = [id_ for id_ in people if id_ == user.id or (
        str(id_) in may and (id_ not in books or books[id_].busy_shown))]
    taken = _taken(db, shown, first, last, without)
    return [{"id": str(id_), "shown": True, **taken[id_], **_habits(books.get(id_))} if id_ in taken
            else {"id": str(id_), "shown": False} for id_ in people]


def _habits(book) -> dict:
    from app.core.models import CalendarBook
    if book is not None:
        return {name: getattr(book, name) for name in HABITS}
    default = {name: CalendarBook.__table__.c[name].default for name in HABITS}
    return {name: value.arg if value is not None else None for name, value in default.items()}


class _Steps:
    """Which steps of ``length`` seconds from ``first`` to ``last`` are taken, a bit for each."""

    def __init__(self, first: int, last: int, length: int):
        self.first, self.length, self.count, self.bits = first, length, (last - first) // length, 0

    def take(self, start: int, end: int) -> None:
        begin = max(0, (start - self.first) // self.length)
        stop = min(self.count, -((self.first - end) // self.length))
        if stop > begin:
            self.bits |= ((1 << (stop - begin)) - 1) << begin

    def stretches(self, but: int = 0) -> List[List[int]]:
        found, bits, at = [], self.bits & ~but, 0
        while bits:
            skip = (bits & -bits).bit_length() - 1
            bits >>= skip
            run = (~bits & (bits + 1)).bit_length() - 1
            bits >>= run
            found.append([self.first + (at + skip) * self.length, self.first + (at + skip + run) * self.length])
            at += skip + run
        return found


def _in_those_days(rows, begin, end, without):
    """``rows``, a query over CalendarPerson, of the times that lie between two moments of the events they are busy
    at."""
    from sqlalchemy import and_, not_
    from app.core.models import CalendarEvent, CalendarTime
    rows = _in_those_months(rows, begin, end, without).join(
        CalendarTime, CalendarTime.event_id == CalendarEvent.id).filter(*_then(begin, end))
    if without is None or without.first is None:
        return rows
    moved = [CalendarEvent.id == without.event, CalendarTime.starts_at >= cal.EPOCH + timedelta(seconds=without.first)]
    if without.until is not None:
        moved.append(CalendarTime.starts_at < cal.EPOCH + timedelta(seconds=without.until))
    return rows.filter(not_(and_(*moved)))


def _in_those_months(rows, begin, end, without):
    from app.core.models import CalendarEvent, CalendarPerson
    rows = rows.join(CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
        CalendarPerson.shows_as == "busy", CalendarEvent.state != cal.CANCELLED,
        CalendarEvent.month_from <= cal.month_of(end), CalendarEvent.month_to >= cal.month_of(begin))
    # Of a series single times: those are left out where times are looked at.
    return rows if without is None or without.first is not None else rows.filter(CalendarEvent.id != without.event)


def _then(begin, end) -> tuple:
    from app.core.models import CalendarTime
    return (cal.takes_place(), CalendarTime.starts_at < end, CalendarTime.ends_at > begin,
            CalendarTime.starts_at > begin - timedelta(days=cal.MOST_DAYS_LONG + 1))


def _too_many(db, people, begin, end, without) -> Set[Tuple[uuid.UUID, uuid.UUID]]:
    """Of whom of ``people`` somebody has more than MOST_TIMES times then: (person, whose events). An event they said no
    to as a whole is none of them. The events of all of them are read once, and the times of each event once and not
    past that number, however many of these people are in it."""
    from sqlalchemy import and_, exists, func, literal, not_, select
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    to_all, to_one = aliased(CalendarAnswer), aliased(CalendarAnswer)

    def said(one, *more):
        return exists().where(one.event_id == CalendarPerson.event_id, one.user_id == CalendarPerson.user_id,
                              one.revision >= CalendarEvent.asked_revision, *more)
    no = and_(said(to_all, to_all.time_at == cal.ALL_TIMES, to_all.answer == "no"),
              not_(said(to_one, to_one.time_at != cal.ALL_TIMES)))
    theirs = _in_those_months(db.query(CalendarPerson.user_id, CalendarEvent.made_by, CalendarEvent.id).select_from(
        CalendarPerson), begin, end, without).filter(CalendarPerson.user_id.in_(people), not_(no)).cte("theirs")
    some = select(literal(1)).where(CalendarTime.event_id == CalendarEvent.id, *_then(begin, end)).limit(
        MOST_TIMES + 1).correlate(CalendarEvent).subquery()
    counted = select(CalendarEvent.id, select(func.count()).select_from(some).scalar_subquery().label("times")).where(
        CalendarEvent.id.in_(select(theirs.c.id))).cte("counted").prefix_with(
        "MATERIALIZED", dialect="postgresql")                   # else each is counted anew for everybody in it
    return {(cal.as_id(person), cal.as_id(maker)) for person, maker in db.query(
        theirs.c.user_id, theirs.c.made_by).join(counted, counted.c.id == theirs.c.id).group_by(
        theirs.c.user_id, theirs.c.made_by).having(func.sum(counted.c.times) > MOST_TIMES)}


def _taken(db, people, first: int, last: int, without) -> Dict[uuid.UUID, dict]:
    from sqlalchemy import and_, or_, tuple_
    from app.core.models import CalendarEvent, CalendarPerson, CalendarTime
    # Whole days begin up to fourteen hours earlier, and end up to twelve later, than those of UTC.
    days = (first // DAY - 1) * DAY, -(-last // DAY) * DAY + DAY
    steps = {id_: {"busy": _Steps(first, last, STEP), "maybe": _Steps(first, last, STEP),
                   "busy_days": _Steps(*days, DAY), "maybe_days": _Steps(*days, DAY)} for id_ in people}
    begin, end = (cal.EPOCH + timedelta(seconds=moment) for moment in days)
    full = _too_many(db, people, begin, end, without)
    for id_, maker in full:
        steps[id_]["busy" if id_ == maker else "maybe"].take(first, last)
    word, with_answers = cal.answers()
    comes = or_(CalendarEvent.organiser_id == CalendarPerson.user_id, word == "yes")
    rows = with_answers(_in_those_days(db.query(
        CalendarPerson.user_id, CalendarEvent.all_day, CalendarTime.starts_at, CalendarTime.ends_at,
        and_(comes, CalendarEvent.state == cal.PLANNED)).select_from(CalendarPerson), begin, end, without)).filter(
        CalendarPerson.user_id.in_(people), or_(CalendarEvent.state == cal.PLANNED, comes), word != "no")
    if full:
        rows = rows.filter(tuple_(CalendarPerson.user_id, CalendarEvent.made_by).notin_(full))
    for user_id, all_day, starts, ends, sure in rows.yield_per(1000):
        kind = ("busy" if sure else "maybe") + ("_days" if all_day else "")
        steps[user_id][kind].take(int((starts - cal.EPOCH).total_seconds()), int((ends - cal.EPOCH).total_seconds()))
    return {id_: {"busy": of["busy"].stretches(), "maybe": of["maybe"].stretches(but=of["busy"].bits),
                  "busy_days": of["busy_days"].stretches(),
                  "maybe_days": of["maybe_days"].stretches(but=of["busy_days"].bits)} for id_, of in steps.items()}
