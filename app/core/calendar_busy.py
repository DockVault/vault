"""When people are busy, for somebody who looks for a time with them. When, and never what: not the event, its
organiser, or how many there are. Events that touch are one stretch of time, in steps of a quarter of an hour.

The answer for somebody the caller may not reach, for one who switched this off and for an id that is nobody's is one
and the same, so it tells nobody whether an account exists.

An event counts for a person in it unless they answered no or show it as free. It counts as "maybe" until they said yes
to the times it has now. Of a vote each proposed time is "maybe" for its organiser and for who said yes to it, and
nothing for the others."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence

from app.core import calendar as cal

MOST_PEOPLE = 50
MOST_DAYS = 14
STEP = 15 * 60
DAY = 24 * 3600
EPOCH = datetime(1970, 1, 1)
# What one stretch and one person take of an answer, at most.
A_STRETCH, A_PERSON = 26, 300
HABITS = ("working_days", "work_from", "work_to", "zone")


def answer_size(people: int) -> int:
    """About the most bytes an answer for ``people`` takes: every second step the beginning of another stretch."""
    return people * (A_PERSON + (MOST_DAYS + 1) * DAY // STEP * A_STRETCH)


def read(db, user, people: Sequence[uuid.UUID], first: int, last: int, *, scope: str,
         without: Optional[uuid.UUID] = None) -> List[dict]:
    """For each of ``people`` (``user`` may be one) between two moments (seconds): ``shown``, and where that is True the
    stretches ``busy`` and ``maybe``; ``busy_days`` and ``maybe_days`` for events of whole days, which are the days of
    whatever zone the person is in (midnight UTC of the first day and of the day after the last); and their working
    hours. ``without``: an event of ``user``'s own that is being moved and does not stand in its own way."""
    from app.core import contacts
    from app.core.models import CalendarBook, CalendarEvent
    cal.require(user)
    people = list(dict.fromkeys(people))
    first, last = first // STEP * STEP, -(-last // STEP) * STEP
    # An hour more: the clocks may go back in those days.
    if len(people) > MOST_PEOPLE or not 0 < last - first <= MOST_DAYS * DAY + 3600:
        raise cal.CalendarError(422, f"Ask for at most {MOST_PEOPLE} people and {MOST_DAYS} days at once.", "too_long")
    # Only its organiser: to anybody else the difference would say who is in an event.
    if without is not None and not db.query(CalendarEvent.id).filter(
            CalendarEvent.id == without, CalendarEvent.organiser_id == user.id).first():
        raise cal.CalendarError(404, cal.NOT_FOUND)
    others = [id_ for id_ in people if id_ != user.id]
    may = contacts.may_reach(db, user, others, contacts.policy(db), standing=True, scope=scope) if others else set()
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


def _taken(db, people, first: int, last: int, without) -> Dict[uuid.UUID, dict]:
    from sqlalchemy import and_, func, or_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    # Whole days begin up to fourteen hours earlier, and end up to twelve later, than those of UTC.
    days = (first // DAY - 1) * DAY, -(-last // DAY) * DAY + DAY
    steps = {id_: {"busy": _Steps(first, last, STEP), "maybe": _Steps(first, last, STEP),
                   "busy_days": _Steps(*days, DAY), "maybe_days": _Steps(*days, DAY)} for id_ in people}
    begin, end = (EPOCH + timedelta(seconds=moment) for moment in days)
    to_this, to_all = aliased(CalendarAnswer), aliased(CalendarAnswer)

    def said(one, number):
        return and_(one.event_id == CalendarPerson.event_id, one.user_id == CalendarPerson.user_id,
                    one.time_number == number, one.revision >= CalendarEvent.asked_revision)
    word = func.coalesce(to_this.answer, to_all.answer, "")
    comes = or_(CalendarEvent.organiser_id == CalendarPerson.user_id, word == "yes")
    rows = db.query(CalendarPerson.user_id, CalendarEvent.all_day, CalendarTime.starts_at, CalendarTime.ends_at,
                    and_(comes, CalendarEvent.state == cal.PLANNED)).select_from(
        CalendarPerson).join(CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).join(
        CalendarTime, CalendarTime.event_id == CalendarEvent.id).outerjoin(
        to_this, said(to_this, CalendarTime.number)).outerjoin(to_all, said(to_all, cal.ALL_TIMES)).filter(
        CalendarPerson.user_id.in_(people), CalendarPerson.shows_as == "busy",
        or_(CalendarEvent.state == cal.PLANNED, and_(CalendarEvent.state == cal.VOTE, comes)),
        CalendarTime.left_out.is_(False), word != "no",
        or_(CalendarEvent.cancelled_from.is_(None), CalendarTime.starts_at <= CalendarEvent.cancelled_from),
        CalendarTime.starts_at < end, CalendarTime.ends_at > begin,
        CalendarTime.starts_at > begin - timedelta(days=cal.MOST_DAYS_LONG + 1))
    if without is not None:
        rows = rows.filter(CalendarEvent.id != without)
    for user_id, all_day, starts, ends, sure in rows.yield_per(1000):
        kind = ("busy" if sure else "maybe") + ("_days" if all_day else "")
        steps[user_id][kind].take(int((starts - EPOCH).total_seconds()), int((ends - EPOCH).total_seconds()))
    return {id_: {"busy": of["busy"].stretches(), "maybe": of["maybe"].stretches(but=of["busy"].bits),
                  "busy_days": of["busy_days"].stretches(),
                  "maybe_days": of["maybe_days"].stretches(but=of["busy_days"].bits)} for id_, of in steps.items()}
