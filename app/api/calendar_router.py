"""The calendar's routes (app/core/calendar.py), for signed-in people.

A body holds what its route reads and nothing else: a field this version does not know is refused, so a page that is
newer than its server is told, instead of believing that something was kept. Every write that carries a sealed text
has a part ``copies``: who can open it, as the page has just shown (app/core/readers.py).

Nothing about single events is written to the audit log or to the server's log, but one thing: that the server handed
out a key from its own copy, to whom and of which events (POST /calendar/keys).
"""
from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Dict, List, Literal, Optional, Tuple

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import calendar_busy, calendar_lists, calendar_settings, readers
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Calendar"])

READ_LIMIT = (240, 60, "calendar_read")
SAVE_LIMIT = (60, 60, "calendar_save")
BUSY_LIMIT = (60, 3600, "calendar_busy")
UNAVAILABLE = "The calendar is temporarily unavailable."

Seconds = Annotated[StrictInt, Field(ge=0, le=4102444800)]          # to 2100
Month = Annotated[StrictInt, Field(ge=200001, le=209912)]
Number = Annotated[StrictInt, Field(ge=1, le=2 ** 31 - 1)]
Sha384 = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{96}$")]
Wrap = Annotated[StrictStr, Field(max_length=(cf.WRAP_BYTES + 2) // 3 * 4)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Copies(Body):
    """Who can open the text of this write, as the page has just shown it (``shown``), for a change what the page showed
    before it (``before``), and with "Vault" the text's key for the server (base64, 32 bytes)."""
    shown: Optional[StrictStr] = Field(default=None, max_length=16)
    before: Optional[StrictStr] = Field(default=None, max_length=16)
    key: Optional[StrictStr] = Field(default=None, pattern=r"^[A-Za-z0-9+/]{43}=$", repr=False)


class Key(Body):
    """A key wrapped for one person, and which of their keys it was wrapped for."""
    key: Wrap
    key_sha384: Sha384


class Person(Body):
    id: uuid.UUID
    key: Optional[Wrap] = None
    key_sha384: Optional[Sha384] = None


People = Annotated[List[Person], Field(min_length=1, max_length=cal.MOST_PEOPLE)]


class Event(Body):
    text: StrictStr = Field(max_length=(cf.MOST[cf.EVENT] + cf.AROUND + 2) // 3 * 4)
    sender_key_sha384: Sha384
    copies: Copies = Copies()
    people: People
    times: List[Tuple[Seconds, Seconds, StrictBool]] = Field(default_factory=list, max_length=cal.MOST_TIMES)
    months: Optional[Tuple[Month, Month]] = None
    state: Literal["planned", "vote"] = "planned"
    all_day: StrictBool = False
    people_visible: StrictBool = True

    def save(self) -> cal.Save:
        return cal.Save(text=self.text, sender_key=self.sender_key_sha384, shown=_shown(self.copies),
                        people=_wraps(self.people), times=[(_moment(a), _moment(b), out) for a, b, out in self.times],
                        months=self.months, state=self.state, all_day=self.all_day,
                        people_visible=self.people_visible)


class NewEvent(Event):
    id: uuid.UUID
    series: Optional[uuid.UUID] = None
    replaces: Optional[Annotated[StrictInt, Field(ge=0, le=100000)]] = None


class ChangedEvent(Event):
    revision: Number


class MorePeople(Body):
    revision: Number
    copies: Copies = Copies()
    people: People


class AnswerNote(Body):
    text: StrictStr = Field(max_length=(cf.MOST[cf.NOTE] + cf.AROUND + 2) // 3 * 4)
    number: Number
    organiser_key: Key
    own_key: Key
    copies: Copies = Copies()


class Answer(Body):
    revision: Number
    answer: Literal["yes", "no", "maybe"]
    time: Annotated[StrictInt, Field(ge=-1, le=cal.MOST_TIMES)] = cal.ALL_TIMES
    note: Optional[AnswerNote] = None


class Mine(Body):
    shows_as: Literal["busy", "free"]
    reminder_minutes: Optional[Annotated[StrictInt, Field(ge=-1, le=40320)]]


class SealedBook(Body):
    revision: Annotated[StrictInt, Field(ge=0, le=2 ** 31 - 2)]
    text: StrictStr = Field(max_length=(cf.MOST[cf.BOOK] + cf.AROUND + 2) // 3 * 4)
    own_key: Key


class MyHabits(Body):
    working_days: Annotated[StrictInt, Field(ge=0, le=127)]
    work_from: Annotated[StrictInt, Field(ge=0, le=1439)]
    work_to: Annotated[StrictInt, Field(ge=1, le=1440)]
    zone: Optional[StrictStr] = Field(max_length=64)
    pause_minutes: Annotated[StrictInt, Field(ge=0, le=30)]
    reminder_minutes: Annotated[StrictInt, Field(ge=-1, le=40320)]
    busy_shown: StrictBool


class Ids(Body):
    ids: List[uuid.UUID] = Field(min_length=1, max_length=cal.READ_AT_ONCE)


class Busy(Body):
    people: List[uuid.UUID] = Field(min_length=1, max_length=calendar_busy.MOST_PEOPLE)
    first: Seconds = Field(alias="from")
    last: Seconds = Field(alias="to")
    without: Optional[uuid.UUID] = None


def _moment(seconds: int) -> datetime:
    return datetime(1970, 1, 1) + timedelta(seconds=seconds)


def _shown(copies: Copies) -> cal.Shown:
    return cal.Shown(copies.shown, copies.before, base64.b64decode(copies.key) if copies.key else None)


def _wraps(people: List[Person]) -> Dict[uuid.UUID, Optional[Tuple[str, str]]]:
    if len({p.id for p in people}) != len(people) or any((p.key is None) != (p.key_sha384 is None) for p in people):
        raise cal.CalendarError(422, cal.NOT_A_TEXT, "not_sealed")
    return {p.id: (p.key, p.key_sha384) if p.key is not None else None for p in people}


def _scope(db) -> str:
    from app.api.api_server import _directory_search_scope
    return _directory_search_scope(db)


def _run(db, user, limits, work):
    """``work()`` for ``user``, counted against ``limits`` and run again after a deadlock that ended it; its refusal as
    the answer, with ``reason`` for the page."""
    from app.api.api_server import RefusedWithMore, _busy_try_again
    from app.core import deadlock_retry
    try:
        cal.require(user)
        _charge(user, limits)
        return deadlock_retry.run(db, work)
    except cal.CalendarError as exc:
        db.rollback()
        raise RefusedWithMore(exc.status, exc.detail, {**({"reason": exc.code} if exc.code else {}), **exc.more})
    except deadlock_retry.DeadlockedTooOften:
        raise _busy_try_again() from None


def _charge(user, limits) -> None:
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = limits
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail=UNAVAILABLE)
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many requests; please slow down.",
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


def _told(done: cal.Done) -> dict:
    cal.nudge(done.tell, done.id)
    return {"id": str(done.id)}


# --------------------------------------------------------------------------- reading

@router.get("/calendar/config")
def calendar_config(current_user: User = Depends(get_current_user)):
    """Whether this account has a calendar (``available``, and ``reason`` when not), who may open what it writes here
    (``readers``: the choices, in words, and which one a new event starts with), whether this version saves events
    (``saving``), and the calendar's limits."""
    why = cal.refusal(current_user)
    if why is not None:
        return {"available": False, "reason": why}
    return {"available": True, "reason": None, "me": str(current_user.id), "saving": cf.READY,
            "readers": {**readers.for_page(calendar_settings.EVENT, current_user), "own_labels": readers.OWN_LABELS},
            "limits": {"people": cal.MOST_PEOPLE, "times": cal.MOST_TIMES, "vote_times": cal.MOST_VOTE_TIMES,
                       "years_ahead": cal.MOST_YEARS_AHEAD, "window_days": cal.WINDOW_DAYS,
                       "read_at_once": cal.READ_AT_ONCE, "busy_people": calendar_busy.MOST_PEOPLE,
                       "busy_days": calendar_busy.MOST_DAYS}}


@router.get("/calendar")
async def calendar_window(first: datetime = Query(alias="from"), last: datetime = Query(alias="to"),
                          current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's events in the months that hold ``from`` to ``to`` (at most 62 days), each only as ``id`` and
    ``tag``: a page then reads those it does not have with that tag, and forgets those that are not here."""
    bounds = [moment.astimezone(timezone.utc).replace(tzinfo=None) if moment.tzinfo else moment
              for moment in (first, last)]
    return await calendar_lists.answer(db, current_user.id, cal.WINDOW_BYTES, lambda: {
        "events": [one._asdict() for one in _run(
            db, current_user, READ_LIMIT, lambda: cal.window(db, current_user, *bounds))]})


@router.post("/calendar/read")
async def calendar_read(body: Ids, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The events ``ids`` the caller is in, whole, as they stand at one moment; ``more``: ids to ask for again, where
    one answer did not hold all. An id in neither is no event of the caller's."""
    return await calendar_lists.answer(db, current_user.id, cal.READ_BYTES, lambda: _run(
        db, current_user, READ_LIMIT, lambda: cal.read(db, current_user, body.ids, scope=_scope(db))))


@router.post("/calendar/busy")
async def calendar_when_busy(body: Busy, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
    """When ``people`` are busy between ``from`` and ``to`` (at most 50 people, 14 days): times, never what
    (app/core/calendar_busy.py). ``without``: an event of the caller's own that is being moved."""
    return await calendar_lists.answer(db, current_user.id, calendar_busy.answer_size(len(body.people)), lambda: {
        "people": _run(db, current_user, BUSY_LIMIT, lambda: calendar_busy.read(
            db, current_user, body.people, body.first, body.last, scope=_scope(db), without=body.without))})


@router.post("/calendar/keys")
def calendar_keys(body: Ids, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The keys of events the vault can open too, for somebody in them whose own key opens none of them (they have no
    encryption key, or a new one): ``{"keys": [{"id", "revision", "key"}]}``, or ``why`` instead of ``key``. Each time,
    the activity log says who asked and for which events."""
    return {"keys": _run(db, current_user, READ_LIMIT, lambda: cal.keys_from_the_vault(db, current_user, body.ids)),
            "cannot_open": readers.CANNOT_OPEN_SAYS}


# --------------------------------------------------------------------------- the organiser

@router.post("/calendar/events", status_code=201)
def create_event(body: NewEvent, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.create(
        db, current_user, body.id, body.save(), scope=_scope(db), series=body.series, replaces=body.replaces)))


@router.put("/calendar/events/{event_id}")
def change_event(event_id: uuid.UUID, body: ChangedEvent, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """The event as the caller's page sealed it again, from ``revision``. Refused (409) when another change came first;
    a page that got no answer reads the event before it saves again."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.change(
        db, current_user, event_id, body.revision, body.save(), scope=_scope(db))))


@router.post("/calendar/events/{event_id}/people")
def add_event_people(event_id: uuid.UUID, body: MorePeople, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """More people for the event as it stands, or its key for people in it who had no encryption key."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.add_people(
        db, current_user, event_id, body.revision, _shown(body.copies), _wraps(body.people), scope=_scope(db))))


@router.post("/calendar/events/{event_id}/cancel")
def cancel_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The event does not take place; everybody in it still sees it, crossed out."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.cancel(db, current_user, event_id)))


@router.delete("/calendar/events/{event_id}")
def delete_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The event is gone, for everybody in it."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.delete(db, current_user, event_id)))


@router.get("/calendar/of/{user_id}")
def coming_events_of(user_id: uuid.UUID, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """For whoever is about to switch an account off or delete it: how many coming events with others it organises. A
    number, and nothing of the events."""
    from app.api.api_server import _admin_or_403
    _admin_or_403(db, current_user, interactive=True)
    return {"coming_with_others": cal.coming_with_others(db, user_id)}


# --------------------------------------------------------------------------- the invited, and one's own

@router.put("/calendar/events/{event_id}/answer")
def answer_event(event_id: uuid.UUID, body: Answer, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """The caller's answer to all of an event (``time`` -1) or to one of its times, with or without a sealed note."""
    note = body.note and cal.Note(body.note.text, body.note.number, _pair(body.note.organiser_key),
                                  _pair(body.note.own_key), _shown(body.note.copies))
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.answer(
        db, current_user, event_id, body.revision, body.answer, time_number=body.time, note=note)))


def _pair(key: Key) -> Tuple[str, str]:
    return key.key, key.key_sha384


@router.put("/calendar/events/{event_id}/mine")
def keep_mine(event_id: uuid.UUID, body: Mine, current_user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """How the caller has the event: busy or free, and how long before they are reminded (null: as their calendar
    says; -1: not at all)."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.keep_mine(
        db, current_user, event_id, shows_as=body.shows_as, reminder_minutes=body.reminder_minutes)))


@router.get("/calendar/book")
def my_book(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's own calendar: their working hours, zone and reminders, and the part only their browser reads."""
    return _run(db, current_user, READ_LIMIT, lambda: cal.read_book(db, current_user))


@router.put("/calendar/book")
def keep_my_book(body: SealedBook, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The sealed part of the caller's calendar, from ``revision``; the revision it is now."""
    return {"revision": _run(db, current_user, SAVE_LIMIT, lambda: cal.keep_book(
        db, current_user, body.revision, body.text, _pair(body.own_key)))}


@router.put("/calendar/habits")
def keep_my_habits(body: MyHabits, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's working hours, time zone, reminders, and whether others see when they are busy."""
    if body.work_from >= body.work_to:
        raise HTTPException(status_code=422, detail="Working hours end after they begin.")
    _run(db, current_user, SAVE_LIMIT, lambda: cal.keep_habits(db, current_user, cal.Habits(**body.model_dump())))
    return {"status": "saved"}
