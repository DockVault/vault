"""The calendar's routes (app/core/calendar.py), for signed-in people.

A body holds what its route reads and nothing else: a field this version does not know is refused, so a page that is
newer than its server is told, instead of believing that something was kept. Every write that carries a sealed text
has a part ``copies``: who can open it, as the page has just shown (app/core/readers.py).

A long answer waits for its turn (app/core/calendar_lists.py) after the request was counted and looked at, so whoever
is refused hears it at once and stands in nobody's way.

Nothing about single events is written to the audit log or to the server's log, but one thing: that the server handed
out a key from its own copy, to whom and of which events (POST /calendar/keys). How many events somebody brought in from
a calendar file stands there as a number (POST /calendar/events/bring-in).
"""
from __future__ import annotations

import base64
import dataclasses
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Dict, List, Literal, Optional, Tuple

from fastapi import Depends, HTTPException, Query, Request
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import (calendar_busy, calendar_gone, calendar_lists, calendar_notices, calendar_read,
                      calendar_reminders, calendar_settings, off_loop, readers)
from app.core import settings_registry
from app.core.database import get_db
from app.core.endpoint_permissions import check_endpoint_permission
from app.core.models import User

router = api_router(tags=["Calendar"])

READ_LIMIT = (240, 60, "calendar_read")
SAVE_LIMIT = (60, 60, "calendar_save")
BRING_IN_LIMIT = (30, 60, "calendar_bring_in")
ANSWER_LIMIT = (30, 60, "calendar_answer")
# What is written over something that stood there, in an hour, whoever writes and whatever the event is.
AGAIN_LIMIT = (300, 3600, "calendar_again")
AGAIN = ("You have changed your events and answers very often in the last hour. Nothing was saved now. Try again in a "
         "few minutes.")
OWN_LIMIT = (60, 60, "calendar_own")
KEYS_LIMIT = (120, 3600, "calendar_public_keys")
VAULT_KEYS_LIMIT = (120, 3600, "calendar_keys")
BUSY_LIMIT = (60, 3600, "calendar_busy")
UNAVAILABLE = "The calendar is temporarily unavailable."

Seconds = Annotated[StrictInt, Field(ge=0, le=4102444800)]          # to 2100
Month = Annotated[StrictInt, Field(ge=200001, le=209912)]
Number = Annotated[StrictInt, Field(ge=1, le=2 ** 31 - 1)]
What = Annotated[StrictInt, Field(ge=0, le=2)]
Sha384 = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{96}$")]
Wrap = Annotated[StrictStr, Field(max_length=(cf.WRAP_BYTES + 2) // 3 * 4)]


def _one_that_is_told(minutes: int) -> int:
    if minutes != calendar_reminders.NOT_AT_ALL and minutes not in calendar_reminders.AHEAD:
        raise ValueError("Nobody is reminded so long before an event.")
    return minutes


RemindAt = Annotated[StrictInt, AfterValidator(_one_that_is_told)]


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


class OwnList(Body):
    """The organiser's own list of whom the event's key was wrapped for, sealed for them alone. ``before``: the SHA-384
    of the one it replaces, whose number was one less."""
    text: StrictStr = Field(max_length=(cf.MOST[cf.LIST] + cf.AROUND + 2) // 3 * 4)
    number: Number
    own_key: Key
    before: Optional[Sha384] = None

    def listed(self) -> cal.Listed:
        return cal.Listed(self.text, self.number, _pair(self.own_key), self.before)


class Event(Body):
    text: StrictStr = Field(max_length=(cf.MOST[cf.EVENT] + cf.AROUND + 2) // 3 * 4)
    sender_key_sha384: Sha384
    copies: Copies = Copies()
    people: People
    list: OwnList
    times: List[Tuple[Seconds, Seconds, What]] = Field(default_factory=list, max_length=cal.MOST_TIMES)
    months: Optional[Tuple[Month, Month]] = None
    state: Literal["planned", "vote", "cancelled"] = "planned"
    vote_ends: Optional[Seconds] = None
    all_day: StrictBool = False
    people_visible: StrictBool = True
    asked: Number

    def takes_out(self) -> List[uuid.UUID]:
        return []

    def save(self) -> cal.Save:
        return cal.Save(text=self.text, sender_key=self.sender_key_sha384, shown=_shown(self.copies),
                        people=_wraps(self.people), list=self.list.listed(),
                        times=[(_moment(a), _moment(b), what) for a, b, what in self.times], months=self.months,
                        state=self.state, vote_ends=None if self.vote_ends is None else _moment(self.vote_ends),
                        all_day=self.all_day, people_visible=self.people_visible, asked=self.asked,
                        out=frozenset(self.takes_out()))


class SavedAgain(Event):
    """``revision`` and ``text_sha384``: what the page had read. ``out``: whom this save takes out of the event; it is
    refused where somebody is in it whom it neither keeps nor takes out."""
    revision: Number
    text_sha384: Sha384
    out: List[uuid.UUID] = Field(default_factory=list, max_length=cal.MOST_PEOPLE)

    def takes_out(self) -> List[uuid.UUID]:
        return self.out


class Suggested(Body):
    """Whose suggestion of another time is taken or put aside, and the number of the answer it came with."""
    person: uuid.UUID
    number: Number


class ChangedEvent(SavedAgain):
    """``drops``: events that stood for times of this one, a series, and are deleted with this save."""
    drops: List[uuid.UUID] = Field(default_factory=list, max_length=cal.MOST_TIMES)
    takes: Optional[Suggested] = None

    def save(self) -> cal.Save:
        taken = self.takes and (self.takes.person, self.takes.number)
        return dataclasses.replace(super().save(), takes=taken)


class SavedSeries(SavedAgain):
    id: uuid.UUID


class NewEvent(Event):
    """``series``: the event stands for the time of that series that began at ``replaces``, and the series is saved
    with it."""
    id: uuid.UUID
    series: Optional[SavedSeries] = None
    replaces: Optional[Seconds] = None


class BroughtEvent(Event):
    id: uuid.UUID
    shows_as: Literal["busy", "free"] = "busy"


class BroughtEvents(Body):
    events: List[BroughtEvent] = Field(min_length=1, max_length=cal.MOST_AT_ONCE)


class MorePeople(Body):
    revision: Number
    text_sha384: Sha384
    sender_key_sha384: Sha384
    copies: Copies = Copies()
    people: People
    list: OwnList


class AnswerNote(Body):
    text: StrictStr = Field(max_length=(cf.MOST[cf.NOTE] + cf.AROUND + 2) // 3 * 4)
    number: Number
    organiser_key: Key
    own_key: Key
    copies: Copies = Copies()


class Answer(Body):
    revision: Number
    text_sha384: Sha384
    answer: Literal["yes", "no", "maybe"]
    time: Annotated[StrictInt, Field(ge=-1, le=4102444800)] = -1
    suggests: StrictBool = False
    note: Optional[AnswerNote] = None


class Mine(Body):
    shows_as: Literal["busy", "free"]
    reminder_minutes: Optional[RemindAt]


class Reminded(Body):
    starts_at: Seconds


class SealedBook(Body):
    revision: Annotated[StrictInt, Field(ge=0, le=2 ** 31 - 2)]
    text_sha384: Optional[Sha384]
    text: StrictStr = Field(max_length=(cf.MOST[cf.BOOK] + cf.AROUND + 2) // 3 * 4)
    own_key: Key


class MyHabits(Body):
    working_days: Annotated[StrictInt, Field(ge=0, le=127)]
    work_from: Annotated[StrictInt, Field(ge=0, le=1439)]
    work_to: Annotated[StrictInt, Field(ge=1, le=1440)]
    zone: Optional[StrictStr] = Field(max_length=64)
    pause_minutes: Annotated[StrictInt, Field(ge=0, le=30)]
    reminder_minutes: RemindAt
    busy_shown: StrictBool


class Ids(Body):
    ids: List[uuid.UUID] = Field(min_length=1, max_length=calendar_read.READ_AT_ONCE)


class Own(Body):
    starts: Optional[List[Seconds]] = Field(None, max_length=2000)


class Somebody(Body):
    people: List[uuid.UUID] = Field(min_length=1, max_length=calendar_read.KEYS_AT_ONCE)


class WayBack(Body):
    person: uuid.UUID
    open: StrictBool


class Whose(Body):
    organiser: uuid.UUID


class Moved(Body):
    event: uuid.UUID
    first: Optional[Seconds] = Field(None, alias="from")
    until: Optional[Seconds] = None


class Busy(Body):
    people: List[uuid.UUID] = Field(min_length=1, max_length=calendar_busy.MOST_PEOPLE)
    first: Seconds = Field(alias="from")
    last: Seconds = Field(alias="to")
    without: Optional[Moved] = None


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


def _run(db, user, limits, work, *, again=False):
    """``work()`` for ``user``, counted against ``limits`` (None: it was) and run again after a deadlock that ended it;
    its refusal as the answer, with ``reason`` for the page. ``again``: it writes over what stands there, which has a
    limit for the hour too. Cancelling and deleting have none, so an event can always be called off."""
    from app.api.api_server import RefusedWithMore, _busy_try_again
    from app.core import deadlock_retry
    try:
        cal.require(user)
        if limits is not None:
            _charge(user, limits)
        if again:
            _charge(user, AGAIN_LIMIT, AGAIN)
        return deadlock_retry.run(db, work)
    except cal.CalendarError as exc:
        db.rollback()
        raise RefusedWithMore(exc.status, exc.detail, {**({"reason": exc.code} if exc.code else {}), **exc.more})
    except deadlock_retry.DeadlockedTooOften:
        raise _busy_try_again() from None


def _charge(user, limits, refusal="Too many requests; please slow down.") -> None:
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = limits
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail=UNAVAILABLE)
    if not allowed:
        raise HTTPException(status_code=429, detail=refusal,
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


async def _long(db, user, limits, size, make, line=None):
    """A long answer of ``make()``: counted, looked at and measured (``size()``, bytes) first, then made in its
    turn (``line``, or that of the answers)."""
    def before() -> int:
        return _run(db, user, limits, size)
    bytes_ = await off_loop.run_to_end(before)
    return await calendar_lists.answer(db, user.id, bytes_, lambda: _run(db, user, None, make), line)


def _told(done: cal.Done, by=None) -> dict:
    """The answer of a write, once the open pages of those concerned know. With who wrote it, ``by``, those in the event
    are told what is new too (app/core/calendar_notices.py). ``told``: how many of what."""
    cal.nudge(done.tell, done.id)
    if done.news and by is not None:
        calendar_notices.send(done.news, by)
    told: Dict[str, int] = {}
    for one in done.news:
        told[one.kind] = told.get(one.kind, 0) + len(one.people)
    return {"id": str(done.id), "told": {kind: count for kind, count in told.items() if count}}


# --------------------------------------------------------------------------- reading

@router.get("/calendar/config")
def calendar_config(current_user: User = Depends(get_current_user)):
    """Whether this account has a calendar (``available``, and ``reason`` when not), who may open what it writes here
    (``readers``: the choices, in words, and which one a new event starts with), whether this version saves events
    (``saving``), and the calendar's limits (``kept_days``: an event is deleted that many days after it is over; 0,
    never)."""
    why = cal.refusal(current_user)
    if why is not None:
        return {"available": False, "reason": why}
    return {"available": True, "reason": None, "me": str(current_user.id), "saving": cf.READY,
            "readers": {**readers.for_page(calendar_settings.EVENT, current_user), "own_labels": readers.OWN_LABELS},
            "limits": {"people": cal.MOST_PEOPLE, "times": cal.MOST_TIMES, "vote_times": cal.MOST_VOTE_TIMES,
                       "years_ahead": cal.MOST_YEARS_AHEAD, "window_days": calendar_read.WINDOW_DAYS,
                       "read_at_once": calendar_read.READ_AT_ONCE, "busy_people": calendar_busy.MOST_PEOPLE,
                       "busy_days": calendar_busy.MOST_DAYS,
                       "kept_days": settings_registry.resolve(calendar_settings.RETENTION_DAYS)}}


@router.get("/calendar")
async def calendar_window(first: datetime = Query(alias="from"), last: datetime = Query(alias="to"),
                          current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's events in the months that hold ``from`` to ``to`` (at most 62 days), each only as ``id`` and
    ``tag``: a page then reads those it does not have with that tag, and forgets those that are not here."""
    def bounds():
        try:
            return [moment.astimezone(timezone.utc).replace(tzinfo=None) if moment.tzinfo else moment
                    for moment in (first, last)]
        except OverflowError:               # the first or the last day there is, in another time zone
            raise cal.CalendarError(422, cal.NOT_A_TIME, "not_a_time") from None
    return await _long(db, current_user, READ_LIMIT,
                       lambda: calendar_read.window_size(db, current_user, *bounds()),
                       lambda: {"events": [one._asdict() for one in calendar_read.window(
                           db, current_user, *bounds())]})


@router.get("/calendar/waiting")
async def what_waits(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What waits for the caller, of what is still to come: ``answers``, invitations they have not answered, and
    ``suggestions``, events of theirs for which somebody suggests another time. Each with how many there are
    (``count``) and the soonest of them as ``id`` and ``tag``."""
    return await _long(db, current_user, READ_LIMIT, calendar_read.waiting_size, lambda: {
        name: {"count": its.count, "events": [one._asdict() for one in its.events]}
        for name, its in calendar_read.waiting(db, current_user).items()}, calendar_lists.WAITS)


@router.post("/calendar/read")
async def calendar_events(body: Ids, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The events ``ids`` the caller is in, whole, as they stand at one moment; ``more``: ids to ask for again, where
    one answer did not hold all. An id in neither is no event of the caller's."""
    return await _long(db, current_user, READ_LIMIT, lambda: calendar_read.read_size(db, current_user, body.ids),
                       lambda: calendar_read.read(db, current_user, body.ids, scope=_scope(db)))


@router.post("/calendar/own")
async def own_events(body: Own, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """``ids`` of the events the caller organises, for a calendar file of all of them. With ``starts`` (seconds, at most
    2,000) those alone that have a time that begins then, or that tell the server no times: by them a page finds what
    of a file is there already."""
    starts = None if body.starts is None else [_moment(at) for at in body.starts]
    return await _long(db, current_user, READ_LIMIT, lambda: cal.MOST_EVENTS * calendar_read.AN_ID,
                       lambda: {"ids": calendar_read.own(db, current_user, starts)})


@router.get("/calendar/events/{event_id}/notes")
async def calendar_notes(event_id: uuid.UUID, after: Optional[uuid.UUID] = None,
                         current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The sealed notes to the answers of one event: for its organiser all, for anybody else in it their own.
    ``more``: what to send as ``after`` for the rest."""
    return await _long(db, current_user, READ_LIMIT,
                       lambda: calendar_read.notes_size(db, current_user, event_id, after),
                       lambda: calendar_read.notes(db, current_user, event_id, after))


@router.post("/calendar/busy")
async def calendar_when_busy(body: Busy, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
    """When ``people`` are busy between ``from`` and ``to`` (at most 50 people, 14 days): times, never what
    (app/core/calendar_busy.py). ``without``: an event of the caller's own that is being moved, or of a series the
    times ``from`` one on and before ``until``."""
    without = calendar_busy.Without(*body.without.model_dump().values()) if body.without else None
    return await _long(db, current_user, BUSY_LIMIT, lambda: calendar_busy.answer_size(len(body.people)), lambda: {
        "people": calendar_busy.read(db, current_user, body.people, body.first, body.last, scope=_scope(db),
                                     without=without)}, calendar_lists.BUSY)


@router.post("/calendar/keys")
def calendar_keys(body: Ids, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The keys of events the vault can open too, for somebody in them whose own key opens none of them (they have no
    encryption key, or a new one): ``{"keys": [{"id", "revision", "key"}]}``, or ``why`` instead of ``key``. Each time,
    the activity log says who asked and for which events."""
    return {"keys": _run(db, current_user, VAULT_KEYS_LIMIT,
                         lambda: calendar_read.keys_from_the_vault(db, current_user, body.ids)),
            "cannot_open": readers.CANNOT_OPEN_SAYS}


@router.post("/calendar/public-keys")
def calendar_public_keys(body: Somebody, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
    """The public encryption keys of people the caller's page seals for: those they may invite, those in their events,
    and the organisers of the events they are in. ``public_key`` is null for everybody else, whatever the reason."""
    return {"keys": _run(db, current_user, KEYS_LIMIT, lambda: calendar_read.public_keys(
        db, current_user, body.people, scope=_scope(db)))}


# --------------------------------------------------------------------------- the organiser

@router.post("/calendar/events", status_code=201)
def create_event(body: NewEvent, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """A new event, under the id the caller's page chose and sealed it for."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.create(
        db, current_user, body.id, body.save(), scope=_scope(db), series=body.series and cal.Series(
            body.series.id, cal.Seen(body.series.revision, body.series.text_sha384), body.series.save()),
        replaces=None if body.replaces is None else _moment(body.replaces))), current_user)


@router.post("/calendar/events/bring-in", status_code=201)
async def bring_events_in(body: BroughtEvents, request: Request, current_user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
    """Up to 20 new events the caller has alone, as their page read them from a calendar file: all of them are saved, or
    none. The same request sent again, after an answer that was lost, is answered as the first was. ``ids``: the events,
    as they were named. One such request is worked on at a time, whoever sends it."""
    account = str(current_user.id)

    def bring_in():
        done = _run(db, current_user, None, lambda: cal.bring_in(
            db, current_user, [(one.id, one.save(), one.shows_as) for one in body.events], scope=_scope(db)))
        if not done.again:
            cal.nudge([account])                                # one word for all of them
            _record(db, request, current_user, "calendar_events_brought_in", {"events": len(done.ids)})
        return {"ids": [str(id_) for id_ in done.ids]}
    await off_loop.run_to_end(_run, db, current_user, BRING_IN_LIMIT, db.rollback)     # who waits holds no connection
    async with calendar_lists.BROUGHT_IN.turn(account):
        return await off_loop.run_to_end(bring_in)


def _record(db, request, user, action: str, details: dict) -> None:
    from app.api.api_server import get_client_ip
    from app.services.audit_logger import AuditLogger
    try:
        AuditLogger(db).log_action(action=action, status="success", user=user, ip_address=get_client_ip(request),
                                   resource_type="calendar", details=details)
    except Exception as exc:  # noqa: BLE001 -- what was saved stands without its row
        print(f"⚠ calendar record not written: {type(exc).__name__}")


@router.put("/calendar/events/{event_id}")
def change_event(event_id: uuid.UUID, body: ChangedEvent, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """The event as the caller's page sealed it again, from the ``revision`` and the text it had read. Refused (409)
    when another change came first; a page that got no answer reads the event before it saves again."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.change(
        db, current_user, event_id, cal.Seen(body.revision, body.text_sha384), body.save(), scope=_scope(db),
        drops=body.drops), again=True), current_user)


@router.post("/calendar/events/{event_id}/people")
def add_event_people(event_id: uuid.UUID, body: MorePeople, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """More people for the event as it stands, or its key for people in it who had none that opens it."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.add_people(
        db, current_user, event_id, cal.Seen(body.revision, body.text_sha384), _shown(body.copies), _wraps(body.people),
        body.sender_key_sha384, body.list.listed(), scope=_scope(db)), again=True), current_user)


@router.post("/calendar/events/{event_id}/cancel")
def cancel_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The event does not take place, says the vault; everybody in it still sees it, crossed out. A page that has the
    event's key saves it as cancelled instead (PUT), which says that the organiser did it."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.cancel(db, current_user, event_id)), current_user)


@router.put("/calendar/events/{event_id}/way-back")
def way_back_to_event(event_id: uuid.UUID, body: WayBack, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """Whether ``person``, who left the caller's event by themselves, can come back to it (``open``)."""
    return _told(_run(db, current_user, OWN_LIMIT, lambda: cal.way_back(
        db, current_user, event_id, body.person, open_=body.open)))


@router.put("/calendar/events/{event_id}/keep-time")
def keep_the_time(event_id: uuid.UUID, body: Suggested, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """The caller's event stays when it is, for the ``person`` whose answer ``number`` suggests another time."""
    return _told(_run(db, current_user, OWN_LIMIT, lambda: cal.keep_time(
        db, current_user, event_id, body.person, body.number)), current_user)


@router.delete("/calendar/events/{event_id}")
def delete_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The event is gone, for everybody in it."""
    return _told(_run(db, current_user, SAVE_LIMIT, lambda: cal.delete(db, current_user, event_id)), current_user)


@router.get("/calendar/of/{user_id}")
def coming_events_of(user_id: uuid.UUID, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """For whoever is about to switch an account off, delete it or make it external: how many coming events with others
    it organises. A number, and nothing of the events. Theirs who may do that: an administrator's to ask."""
    from app.api.api_server import _admin_or_403
    check_endpoint_permission(db, current_user, "USER_MANAGE")
    _admin_or_403(db, current_user, interactive=True)
    return {"coming_with_others": calendar_gone.coming_with_others(db, user_id)}


# --------------------------------------------------------------------------- the invited, and one's own

@router.put("/calendar/events/{event_id}/answer")
def answer_event(event_id: uuid.UUID, body: Answer, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """The caller's answer to all of an event (``time`` -1) or to the time of it that begins then, with a sealed note
    wherever they and the organiser have an encryption key. ``suggests``: the note suggests another time."""
    note = body.note and cal.Note(body.note.text, body.note.number, _pair(body.note.organiser_key),
                                  _pair(body.note.own_key), _shown(body.note.copies))
    return _told(_run(db, current_user, ANSWER_LIMIT, lambda: cal.answer(
        db, current_user, event_id, cal.Seen(body.revision, body.text_sha384), body.answer, time_at=_moment(body.time),
        note=note, suggests=body.suggests), again=True), current_user)


def _pair(key: Key) -> Tuple[str, str]:
    return key.key, key.key_sha384


@router.put("/calendar/events/{event_id}/mine")
def keep_mine(event_id: uuid.UUID, body: Mine, current_user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """How the caller has the event: busy or free, and how long before they are reminded (null: as their calendar
    says; -1: not at all)."""
    return _told(_run(db, current_user, OWN_LIMIT, lambda: cal.keep_mine(
        db, current_user, event_id, shows_as=body.shows_as, reminder_minutes=body.reminder_minutes)))


@router.post("/calendar/events/{event_id}/leave")
def leave_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller is not in the event any more. The organiser sees that they left, and only they can come back."""
    return _told(_run(db, current_user, OWN_LIMIT, lambda: cal.leave(db, current_user, event_id)))


@router.post("/calendar/events/{event_id}/come-back")
def come_back_to_event(event_id: uuid.UUID, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """The caller, who left the event, is in it again. 404 where they cannot come back, whatever the reason."""
    return _told(_run(db, current_user, OWN_LIMIT, lambda: cal.come_back(
        db, current_user, event_id, scope=_scope(db))))


@router.post("/calendar/events/{event_id}/reminded")
def reminded_of_event(event_id: uuid.UUID, body: Reminded, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """A page in front of the caller has shown the reminder of the time of the event that begins at ``starts_at``: it
    goes to none of their devices, and to no page again. The same answer where nothing waited."""
    _run(db, current_user, OWN_LIMIT, lambda: calendar_reminders.shown(db, current_user.id, event_id, body.starts_at))
    return {"status": "saved"}


@router.post("/calendar/leave-all")
def leave_all_events(body: Whose, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller leaves every event ``organiser`` made, those too that are cancelled or over: ``left``, how many, at
    most 200; ``more``: there are others, for the same request again."""
    done = _run(db, current_user, OWN_LIMIT, lambda: cal.leave_all(db, current_user, body.organiser))
    if done.count:
        cal.nudge(done.tell)                                    # one word for all of them
    return {"left": done.count, "more": done.more}


@router.get("/calendar/left")
async def events_left(after: Optional[str] = Query(None, max_length=80),
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The events the caller left and can come back to: whose each is, when it began and when they left it, as it was
    then. ``more``: what to send as ``after`` for the rest."""
    return await _long(db, current_user, READ_LIMIT, lambda: calendar_read.LEFT_SHOWN * calendar_read.AN_EVENT_LEFT,
                       lambda: calendar_read.left(db, current_user, after, scope=_scope(db)))


@router.get("/calendar/book")
def my_book(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's own calendar: their working hours, zone and reminders, and the part only their browser reads."""
    return _run(db, current_user, READ_LIMIT, lambda: calendar_read.book(db, current_user))


@router.put("/calendar/book")
def keep_my_book(body: SealedBook, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The sealed part of the caller's calendar, from the ``revision`` and the text (null: none) the page had read; the
    revision it is now."""
    return {"revision": _run(db, current_user, OWN_LIMIT, lambda: cal.keep_book(
        db, current_user, cal.Seen(body.revision, body.text_sha384), body.text, _pair(body.own_key)))}


@router.put("/calendar/habits")
def keep_my_habits(body: MyHabits, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's working hours, time zone, reminders, and whether others see when they are busy."""
    if body.work_from >= body.work_to:
        raise HTTPException(status_code=422, detail="Working hours end after they begin.")
    _run(db, current_user, OWN_LIMIT, lambda: cal.keep_habits(db, current_user, cal.Habits(**body.model_dump())))
    return {"status": "saved"}
