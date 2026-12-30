"""What becomes of the calendar's events with somebody's account (app/core/calendar.py).

What its person organised and others are in is not taken from them: what is still to come is cancelled, what has passed
stays as it was.
"""
from __future__ import annotations

from datetime import datetime

from app.core import after_commit
from app.core.calendar import CANCELLED, PLANNED, TAKES_PLACE, _off, hold_all, in_reach, month_of, nudge


def _now() -> datetime:
    return datetime.utcnow().replace(microsecond=0)


NEWS = "calendar_news"               # and what those in the events it organised are told
ITS_LIST = ("list_text", "list_sha384", "list_key", "list_key_sha384", "list_sender_key")
TOLD = "calendar_told"              # what app/core/after_commit.py calls the pages to be told once an account is gone


def _has_people(event, other_than=None):
    """A condition: somebody (but for ``other_than``) is in ``event``."""
    from sqlalchemy import exists
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarPerson
    one = aliased(CalendarPerson)
    in_it = exists().where(one.event_id == event.id)
    return in_it if other_than is None else in_it.where(one.user_id != other_than)


def _of(user_id):
    """A condition: ``user_id`` organises the event or is in it."""
    from sqlalchemy import or_, select
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarEvent, CalendarPerson
    place = aliased(CalendarPerson)
    return or_(CalendarEvent.organiser_id == user_id,
               CalendarEvent.id.in_(select(place.event_id).where(place.user_id == user_id)))


def to_come(now: datetime):
    """Two conditions on an event: something of it begins after ``now``, and something of it has begun. One that tells
    only its months has begun when its first month is over, and is to come until its last one is."""
    from sqlalchemy import and_, exists, not_, or_
    from app.core.models import CalendarEvent, CalendarTime
    timed = exists().where(CalendarTime.event_id == CalendarEvent.id)
    comes = timed.where(CalendarTime.starts_at > now, CalendarTime.what == TAKES_PLACE)
    begun = timed.where(CalendarTime.starts_at <= now)
    month = month_of(now)
    return (or_(comes, and_(not_(timed), CalendarEvent.month_to >= month)),
            or_(begun, and_(not_(timed), CalendarEvent.month_from < month)))


def coming_with_others(db, user_id) -> int:
    """How many events ``user_id`` organises that others are in and that are not over: what whoever switches the
    account off, or deletes it, should know. A series counts once."""
    from app.core.models import CalendarEvent
    comes, _begun = to_come(_now())
    return db.query(CalendarEvent.id).filter(
        CalendarEvent.organiser_id == user_id, CalendarEvent.state != CANCELLED, comes,
        _has_people(CalendarEvent, other_than=user_id)).count()


def person_leaves(db, user_id, by=None) -> None:
    """Called by whatever deletes an account, right before it does and in its transaction. Of the events the person
    organised: those nobody else is in go; of the others, what is still to come is cancelled, and what has passed stays
    as it was. The pages of everybody who has something else to read now are told after the commit: where an event does
    not say who is in it, only its organiser.

    The events are held first and the account's row after them, as every write here does; then nobody can add an event
    of theirs any more, and those that came meanwhile are held as well. A deletion that takes the account's row before
    it calls this holds the events before that (``hold``), or a save of theirs under way and it wait for each other.
    ``by``: who deletes the account, whom what a legal hold keeps of the events names (app/core/kept_calendar.py)."""
    from sqlalchemy import or_
    from app.core import kept_tables
    from app.core.models import CalendarEvent, CalendarPerson, User
    kept_tables.mark_deletes(db, kept_tables.DEFAULT_REASON, by)
    for _ in range(2):
        hold(db, user_id)
        db.query(User.id).filter(User.id == user_id).with_for_update(of=User).all()
    now, others = _now(), CalendarPerson.user_id != user_id
    tell = {str(row[0]) for row in db.query(CalendarPerson.user_id).join(
        CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(others, _of(user_id), or_(
            CalendarEvent.people_visible.is_(True), CalendarEvent.organiser_id == user_id,
            CalendarEvent.organiser_id == CalendarPerson.user_id)).distinct()}
    news = _off(db, db.query(CalendarEvent.id).filter(CalendarEvent.organiser_id == user_id), user_id)
    _cancel(db, CalendarEvent.organiser_id == user_id, now)
    in_it = _of(user_id)
    _new_marks(db, in_it, or_(CalendarEvent.people_visible.is_(True), CalendarEvent.organiser_id == user_id),
               everybody=True)
    _new_marks(db, in_it, CalendarEvent.people_visible.is_(False), CalendarEvent.organiser_id != user_id,
               everybody=False)
    db.query(CalendarPerson).filter(CalendarPerson.user_id == user_id).delete(synchronize_session=False)
    # The organiser's own list was sealed for a key that goes with the account.
    db.query(CalendarEvent).filter(CalendarEvent.organiser_id == user_id).update(
        {name: None for name in ("organiser_id", *ITS_LIST)}, synchronize_session=False)
    clear(db)
    if tell:
        after_commit.later(db, TOLD, tell)
    if news:
        after_commit.later(db, NEWS, news)


def key_was_made(db, user_id) -> None:
    """After ``user_id`` set up an encryption key, in a transaction of its own: the organisers of the events they are
    in have something to read, that the event can be wrapped for them now (calendar_read._event, ``stale``). They are
    told that something is new, not whose key; and those who may not invite the person any more hear nothing."""
    from app.api.api_server import _directory_search_scope
    from app.core.models import CalendarEvent, User
    scope = _directory_search_scope(db)
    hold(db, user_id)
    tell = [organiser.id for organiser in db.query(User).filter(User.id.in_(
        db.query(CalendarEvent.organiser_id).filter(_of(user_id), CalendarEvent.organiser_id.isnot(None))))
        if organiser.id == user_id or in_reach(db, organiser, [user_id], scope)]
    if tell:
        _new_marks(db, _of(user_id), CalendarEvent.organiser_id.in_(tell), everybody=False)
    db.commit()
    if tell:
        nudge({str(id_) for id_ in tell})


def hold(db, user_id) -> None:
    """The events of ``user_id``, as every write here holds them (calendar.hold_all), and those they are not in any
    more: what is written down of that goes with the account, the database holds the event for it, and somebody who
    comes back to one holds it and then wants the account's row."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarEvent, CalendarPastPerson
    hold_all(db, or_(_of(user_id), CalendarEvent.id.in_(
        select(CalendarPastPerson.event_id).where(CalendarPastPerson.user_id == user_id))))


def _cancel(db, whose, now: datetime) -> int:
    """Of the events ``whose``: what is still to come is cancelled, and what has passed stays as it was."""
    from app.core.models import CalendarEvent
    comes, begun = to_come(now)
    open_ = db.query(CalendarEvent).filter(whose, comes, CalendarEvent.state != CANCELLED,
                                           CalendarEvent.cancelled_from.is_(None))
    some = open_.filter(begun, CalendarEvent.state == PLANNED).update({"cancelled_from": now},
                                                                      synchronize_session=False)
    return some + open_.update({"state": CANCELLED, "vote_ends": None, "was_at": None}, synchronize_session=False)


def _new_marks(db, *which, everybody: bool) -> None:
    """Every event ``which`` has another mark, each its own: one that several shared would say that the same person is
    in all of them."""
    from sqlalchemy import Text, cast, func
    from app.core.models import CalendarEvent
    drawn = (func.substr(cast(func.gen_random_uuid(), Text), 1, 8) if db.get_bind().dialect.name == "postgresql"
             else func.lower(func.hex(func.randomblob(4))))
    names = ("mark", "organiser_mark") if everybody else ("organiser_mark",)
    db.query(CalendarEvent).filter(*which).update({name: drawn for name in names}, synchronize_session=False)


def after_an_older_release(db) -> int:
    """At the start. A release that does not know the calendar deletes an account without ``person_leaves``: its events
    have no organiser then, and still stand as if they took place, and the list only their organiser could open is
    still there. How many were cancelled; the caller commits."""
    from app.core.models import CalendarEvent
    clear(db)
    db.query(CalendarEvent).filter(CalendarEvent.organiser_id.is_(None), CalendarEvent.list_text.isnot(None)).update(
        {name: None for name in ITS_LIST}, synchronize_session=False)
    return _cancel(db, CalendarEvent.organiser_id.is_(None), _now())


def clear(db) -> None:
    """Deletes the events without an organiser that nobody has anything of any more. Not only who is in it counts: an
    event that stands for one time of a series says to the series' people that this time is not theirs, and a series
    is what the events for its times belong to."""
    from sqlalchemy import exists, not_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarEvent
    one, series = aliased(CalendarEvent), aliased(CalendarEvent)
    db.query(CalendarEvent).filter(
        CalendarEvent.organiser_id.is_(None), not_(_has_people(CalendarEvent)),
        not_(exists().where(one.series_id == CalendarEvent.id, _has_people(one))),
        not_(exists().where(series.id == CalendarEvent.series_id, _has_people(series)))).delete(
        synchronize_session=False)


def _tell_news(several) -> None:
    from app.core import calendar_notices
    calendar_notices.send(one for news in several for one in news)


after_commit.handler(TOLD, lambda sets: nudge(set().union(*sets)))
after_commit.handler(NEWS, _tell_news)
