"""The calendar: events people make, invite each other to and answer, and each person's own calendar beside them.

**Who.** The deployment's own people while the calendar is on (``refusal``): no account from outside, no temporary
credential. An event is its organiser's, who alone changes it, cancels it and says who is in it; whom they may invite is
whom they may share with (app/core/contacts.py). Somebody who is not in an event is told that there is none, an
administrator too.

**What the server knows.** When an event takes place, who is invited and what they answered. What people write is sealed
in their browser and kept as it came; who can open it is app/core/readers.py's to say, and every write that carries a
text names what its page has just shown.

**One write at a time.** Whoever writes to an event holds its row first, a series' before that of an event that stands
for one of its times. A change names the revision it began from and is refused when another came first: nothing written
on a second device is lost without a word.

**What a page asks.** ``window``: the events of at most 62 days, each only as its id and a tag that is another one
after any change. ``read``: the events it does not have, or has with another tag, whole, all as of one moment. So
nothing has to be remembered about what was deleted, and a page that was away for a week asks the same as any other.

**When an account is deleted** (``person_leaves``), what its person organised and others are in is not taken from them:
what is still to come is cancelled, what has passed stays as it was.

Functions take the request's session and commit; they raise CalendarError with a status and words for the person, and
give back whose open pages to tell.
"""
from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from app.core import after_commit
from app.core import calendar_format as cf
from app.core import calendar_settings as cs
from app.core import readers

PLANNED, VOTE, CANCELLED = "planned", "vote", "cancelled"
ANSWERS = ("yes", "no", "maybe")
ALL_TIMES = -1

MOST_PEOPLE = 200
MOST_TIMES = 400
MOST_VOTE_TIMES = 10
MOST_DAYS_LONG = 31
MOST_YEARS_AHEAD = 10
EARLIEST = datetime(2000, 1, 1)
MOST_EVENTS = 5000                  # of one person, their own and those they are invited to
MOST_OPEN_INVITATIONS = 500         # of one person, to what is still to come, without an answer
MOST_INVITED_A_DAY = 500            # by one person
WINDOW_DAYS = 62
READ_AT_ONCE = 50
INVITER_LOCK = 0x6361               # the class of an inviter's turn (app/core/one_at_a_time.py lists every class)
READ_BYTES = 1024 * 1024            # of one answer; one event always fits
# What an event takes of an answer, about: itself with its key, and each person, time, answer and note beside its text.
AN_EVENT, A_PERSON, A_TIME, AN_ANSWER, A_NOTE = 4096, 160, 32, 64, 3072
WINDOW_BYTES = 100 * MOST_EVENTS    # of the ids and tags of a window

NOT_FOUND = "Event not found."
CHANGED = "This event was changed meanwhile. Nothing was saved."
IS_CANCELLED = "This event was cancelled."
NO_ORGANISER = "The organiser's account was deleted. Nobody can change this event or answer it any more."
NOT_INVITED = "Some of these people cannot be invited. Take them out and save again."
KEYS_CHANGED = "Somebody's encryption key is another one by now. Nothing was saved. Save again."
NOT_A_TEXT = "This is not an event as the calendar page writes it. Nothing was saved."
NOT_READY = "Events cannot be saved in this version."


class CalendarError(Exception):
    """``status`` and ``detail`` for the answer, ``code`` for what a page tells apart, ``more`` beside it."""

    def __init__(self, status: int, detail: str, code: Optional[str] = None, **more):
        super().__init__(detail)
        self.status, self.detail, self.code, self.more = status, detail, code, more


@dataclass(frozen=True)
class Shown:
    """The part of a write that says who can open it: what the page has just shown its person; for a change what it said
    before; and with "Vault" the key of the text for the server."""
    readers: Optional[str] = None
    before: Optional[str] = None
    key: Optional[bytes] = field(default=None, repr=False)


@dataclass(frozen=True)
class Save:
    """An event as its organiser's page sends it. ``people``: everybody in it, the organiser too, each with the event's
    key wrapped for them, or None for somebody who has no encryption key. ``times``: (start, end, left out) in UTC.
    ``months``: the first and last, only where no times are sent."""
    text: str
    sender_key: str
    shown: Shown
    people: Mapping[uuid.UUID, Optional[Tuple[str, str]]]
    times: Sequence[Tuple[datetime, datetime, bool]] = ()
    months: Optional[Tuple[int, int]] = None
    state: str = PLANNED
    all_day: bool = False
    people_visible: bool = True


@dataclass(frozen=True)
class Note:
    """What somebody writes to their answer: the sealed text, its number, and its key wrapped for the organiser and for
    themselves, each with the key it was wrapped for."""
    text: str
    number: int
    organiser_key: Tuple[str, str]
    own_key: Tuple[str, str]
    shown: Shown


@dataclass
class Done:
    """What a write did: the event as it stands and whose open pages have something to read."""
    id: uuid.UUID
    tell: Set[str] = field(default_factory=set)
    invited: Set[str] = field(default_factory=set)


# --------------------------------------------------------------------------- who

def refusal(user) -> Optional[str]:
    """Why ``user`` has no calendar now, or None."""
    if not cs.enabled():
        return "The calendar is turned off on this vault."
    if getattr(user, "_is_temp_session", False):
        return "A temporary credential cannot use the calendar."
    if not getattr(user, "is_active", False):
        return "This account is not active."
    from app.core import run_admins
    from app.core.models import RoleEnum
    if run_admins.is_one(user) or getattr(user, "role", None) == RoleEnum.EXTERNAL:
        return "This account has no calendar."
    return None


def require(user) -> None:
    why = refusal(user)
    if why:
        raise CalendarError(403, why)


def _says_who_reads(work):
    """``work``, with a refusal of app/core/readers.py and of app/core/calendar_format.py in this module's words."""
    @functools.wraps(work)
    def run(*args, **kwargs):
        try:
            return work(*args, **kwargs)
        except readers.ReadersRefused as exc:
            raise CalendarError(exc.status, exc.detail, exc.code) from None
        except cf.NotReady:
            raise CalendarError(503, NOT_READY, "not_ready") from None
        except cf.ShapeError:
            raise CalendarError(422, NOT_A_TEXT, "not_sealed") from None
    return run


# --------------------------------------------------------------------------- one event

def _held(db, user, event_id, *, own: bool):
    """The event ``event_id`` with its row held for a write, when ``user`` is in it (``own``: is its organiser), and
    their place in it. The series it belongs to is held first."""
    from app.core.models import CalendarEvent, CalendarPerson
    id_ = _uuid(event_id)
    series = db.query(CalendarEvent.series_id).filter(CalendarEvent.id == id_).scalar()
    if series is not None:
        _hold(db, series)
    event = _hold(db, id_)
    mine = event and db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.event_id == id_, CalendarPerson.user_id == user.id).first()
    if mine is None or (own and event.organiser_id != user.id):
        raise CalendarError(404, NOT_FOUND)
    return event, mine


def _hold(db, id_):
    from app.core.models import CalendarEvent
    return (db.query(CalendarEvent).populate_existing().filter(CalendarEvent.id == id_)
            .with_for_update(of=CalendarEvent).first())


def _uuid(value) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except ValueError:
        raise CalendarError(404, NOT_FOUND) from None


def _people_of(db, event_id) -> Set[str]:
    from app.core.models import CalendarPerson
    return {str(row[0]) for row in db.query(CalendarPerson.user_id).filter(CalendarPerson.event_id == event_id)}


def _points_of(db, ids) -> Dict[uuid.UUID, bytes]:
    """The public encryption key (its point) of each of ``ids`` who has one."""
    from app.core.models import UserKeyPair
    from app.services import zk_key_proof
    found = {}
    for user_id, pem in db.query(UserKeyPair.user_id, UserKeyPair.public_key).filter(UserKeyPair.user_id.in_(ids)):
        with contextlib.suppress(zk_key_proof.MalformedProof):
            found[user_id] = zk_key_proof.public_point(pem)
    return found


def _keys_of(db, ids) -> Dict[uuid.UUID, str]:
    """The SHA-384 of the encryption key of each of ``ids`` who has one."""
    return {id_: hashlib.sha384(point).hexdigest() for id_, point in _points_of(db, ids).items()}


def _sender(db, user, named: str) -> str:
    """The key ``user`` seals with now, for whoever opens what they sealed; it has to be the one their page named."""
    point = _points_of(db, [user.id]).get(user.id)
    if point is None or hashlib.sha384(point).hexdigest() != named:
        raise CalendarError(409, KEYS_CHANGED, "keys_changed", people=[str(user.id)])
    return base64.b64encode(point).decode("ascii")


def _check_keys(db, kind: str, wrapped: Mapping[uuid.UUID, Optional[Tuple[str, str]]]) -> None:
    """Every key is wrapped for the encryption key its person has now, and nobody who has one goes without: an event
    they could not open would look damaged to them."""
    keys = _keys_of(db, list(wrapped))
    wrong = [str(id_) for id_, wrap in wrapped.items() if (wrap[1] if wrap else None) != keys.get(id_)]
    if wrong:
        raise CalendarError(409, KEYS_CHANGED, "keys_changed", people=wrong)
    for wrap in wrapped.values():
        if wrap:
            cf.wrap_of(kind, wrap[0])


def _check_invited(db, user, new: Iterable[uuid.UUID], scope: str) -> None:
    """``user`` may invite each of ``new``: people they may share with, whose calendar has room. One answer for every
    reason, so it tells nobody whether an account exists, or why its person cannot be reached."""
    from sqlalchemy import and_, exists, func, not_
    from app.core import contacts
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    new = [id_ for id_ in new if id_ != user.id]
    if not new:
        return
    may = contacts.may_reach(db, user, new, contacts.policy(db), standing=True, scope=scope)
    now = _month_of(datetime.utcnow())
    answered = exists().where(CalendarAnswer.event_id == CalendarPerson.event_id,
                              CalendarAnswer.user_id == CalendarPerson.user_id)
    open_ = and_(CalendarEvent.month_to >= now, CalendarEvent.organiser_id != CalendarPerson.user_id, not_(answered))
    full = {str(id_) for id_, all_, waiting in db.query(
        CalendarPerson.user_id, func.count(), func.count().filter(open_)).join(
            CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
            CalendarPerson.user_id.in_(new)).group_by(CalendarPerson.user_id)
        if all_ >= MOST_EVENTS or waiting >= MOST_OPEN_INVITATIONS}
    wrong = [str(id_) for id_ in new if str(id_) not in may or str(id_) in full]
    if wrong:
        raise CalendarError(422, NOT_INVITED, "not_invited", people=wrong)
    _turn(db, user)
    today = db.query(func.count()).select_from(CalendarPerson).join(
        CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
        CalendarEvent.organiser_id == user.id, CalendarPerson.user_id != user.id,
        CalendarPerson.added_at > datetime.utcnow() - timedelta(days=1)).scalar()
    if today + len(new) > MOST_INVITED_A_DAY:
        raise CalendarError(429, f"You can invite {MOST_INVITED_A_DAY} people a day. Try again tomorrow.", "too_many")


def _turn(db, user) -> None:
    """Invitations of ``user`` one after the other, so two requests at once do not both count the same day. Taken after
    the event's row, and nothing of the calendar is waited for in it."""
    from sqlalchemy import text
    from app.core import settings_store
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": INVITER_LOCK, "k": str(user.id)})
        settings_store.forget(db)


def _month_of(moment: datetime) -> int:
    return moment.year * 100 + moment.month


def _check_times(save: Save) -> Tuple[int, int]:
    """The first and the last month of ``save``, whose times are ones an event can have."""
    ahead = _month_of(datetime.utcnow()) + MOST_YEARS_AHEAD * 100
    if save.times:
        most = MOST_VOTE_TIMES if save.state == VOTE else MOST_TIMES
        if len(save.times) > most:
            raise CalendarError(422, f"An event can have at most {most} times.", "too_many_times")
        for start, end, _out in save.times:
            whole = timedelta(days=1) if save.all_day else timedelta(minutes=1)
            if (not EARLIEST <= start <= end or end - start > timedelta(days=MOST_DAYS_LONG)
                    or (start - EARLIEST) % whole or (end - EARLIEST) % whole or (save.all_day and start == end)):
                raise CalendarError(422, "This is not a time an event can have.", "not_a_time")
        if save.months is not None:
            raise CalendarError(422, NOT_A_TEXT, "not_sealed")
        months = (_month_of(min(t[0] for t in save.times)), _month_of(max(t[1] for t in save.times)))
    else:
        months = save.months or (0, 0)
        if (not months[0] <= months[1] or months[0] < _month_of(EARLIEST)
                or any(not 1 <= month % 100 <= 12 for month in months)):
            raise CalendarError(422, "This is not a time an event can have.", "not_a_time")
    if months[1] > ahead or months[1] - months[0] > MOST_YEARS_AHEAD * 100:
        raise CalendarError(422, f"An event can be at most {MOST_YEARS_AHEAD} years ahead.", "too_far")
    return months


def _beside(event, save: Save) -> dict:
    """What the server holds beside the text, for the look inside it (calendar_format.open_event)."""
    return {"organiser": event.organiser_id, "id": event.id, "revision": event.revision, "readers": event.readers,
            "people": set(save.people), "times": list(save.times), "months": save.months, "all_day": event.all_day,
            "state": event.state, "people_visible": event.people_visible, "series": event.series_id,
            "replaces": event.replaces}


def _write(db, user, event, save: Save, *, scope: str) -> Done:
    """``save`` becomes ``event``, whose row is held or new and whose revision and readers are set."""
    from app.core.models import CalendarPerson, CalendarTime
    months = _check_times(save)
    if save.state not in (PLANNED, VOTE):
        raise CalendarError(422, NOT_A_TEXT, "not_sealed")
    if user.id not in save.people or save.people[user.id] is None:
        raise CalendarError(422, "Set up your encryption key first.", "no_key")
    if len(save.people) > MOST_PEOPLE:
        raise CalendarError(422, f"An event can have at most {MOST_PEOPLE} people.", "too_many_people")
    standing = {row.user_id: row for row in db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.event_id == event.id)}
    new = [id_ for id_ in save.people if id_ not in standing]
    gone = [id_ for id_ in standing if id_ not in save.people]
    _check_invited(db, user, new, scope)
    _check_keys(db, cf.EVENT, save.people)
    sender = _sender(db, user, save.sender_key)
    text = cf.text_of(cf.EVENT, save.text)
    before = [(t.starts_at, t.ends_at, t.left_out) for t in db.query(CalendarTime).filter(
        CalendarTime.event_id == event.id).order_by(CalendarTime.number)]
    if before != list(save.times) or (event.month_from, event.month_to) != months or event.all_day != save.all_day:
        event.asked_revision = event.revision
    event.sealed_text, event.sender_key = text, sender
    event.state, event.all_day, event.people_visible = save.state, save.all_day, save.people_visible
    event.month_from, event.month_to = months
    event.changed_at = datetime.utcnow()
    db.add(event)
    db.flush()
    if before != list(save.times):
        db.query(CalendarTime).filter(CalendarTime.event_id == event.id).delete(synchronize_session=False)
        db.add_all([CalendarTime(event_id=event.id, number=n, starts_at=start, ends_at=end, left_out=out)
                    for n, (start, end, out) in enumerate(save.times)])
    if gone:
        db.query(CalendarPerson).filter(CalendarPerson.event_id == event.id, CalendarPerson.user_id.in_(gone)).delete(
            synchronize_session=False)
    for id_, wrap in save.people.items():
        _wrap(standing.get(id_) or _place(db, event.id, id_), wrap, event.revision)
    db.flush()
    readers.settle(db, readers.Item(cs.EVENT, event.id, event.revision, text), event.readers, save.shown.key,
                   opens=lambda key, sealed: cf.open_event(key, sealed, _beside(event, save)), by=user.id)
    return Done(event.id, {str(i) for i in (*save.people, *gone)}, {str(i) for i in new if i != user.id})


def _place(db, event_id, user_id):
    from app.core.models import CalendarPerson
    row = CalendarPerson(event_id=event_id, user_id=user_id)
    db.add(row)
    return row


def _wrap(person, wrap: Optional[Tuple[str, str]], revision: int) -> None:
    person.sealed_key, person.key_sha384 = wrap or (None, None)
    person.key_revision = revision if wrap else None


@_says_who_reads
def create(db, user, event_id, save: Save, *, scope: str, series=None, replaces: Optional[int] = None) -> Done:
    """A new event, with the id its organiser's page sealed it under. ``series`` and ``replaces``: it stands for that
    time of that series, which is theirs too."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import CalendarEvent, CalendarPerson, CalendarTime
    require(user)
    id_, tell = _uuid(event_id), set()
    if series is not None:
        whole, _mine = _held(db, user, series, own=True)
        times = {row[0] for row in db.query(CalendarTime.number).filter(CalendarTime.event_id == whole.id)}
        if whole.series_id is not None or whole.state != PLANNED or (times and replaces not in times):
            raise CalendarError(409, CHANGED, "changed")
        whole.change_no += 1
        tell = _people_of(db, whole.id)
    readers.check_new(cs.EVENT, save.shown.readers, person=user)
    if db.query(CalendarPerson).filter(CalendarPerson.user_id == user.id).count() >= MOST_EVENTS:
        raise CalendarError(422, f"Your calendar holds {MOST_EVENTS:,} events. Delete some first.", "full")
    event = CalendarEvent(id=id_, organiser_id=user.id, made_by=user.id, revision=1, asked_revision=1, change_no=0,
                          readers=save.shown.readers, series_id=series and _uuid(series), replaces=replaces)
    try:
        done = _write(db, user, event, save, scope=scope)
        db.commit()
    except IntegrityError:
        db.rollback()
        if db.query(CalendarEvent.id).filter(CalendarEvent.id == id_).first() is not None:
            raise CalendarError(409, "This event is there already. Reload the page.", "exists") from None
        raise CalendarError(409, CHANGED, "changed") from None      # an account in it, or its series, went meanwhile
    done.tell |= tell
    return done


@_says_who_reads
def change(db, user, event_id, began_from: int, save: Save, *, scope: str) -> Done:
    """The event, sealed again: what it says, when it is and who is in it, all as ``save`` has it."""
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    if event.revision != began_from:
        raise CalendarError(409, CHANGED, "changed")
    readers.check_change(cs.EVENT, save.shown.readers, before=save.shown.before, standing=event.readers, person=user)
    event.revision += 1
    event.readers = save.shown.readers
    done = _write(db, user, event, save, scope=scope)
    db.commit()
    return done


@_says_who_reads
def add_people(db, user, event_id, revision: int, shown: Shown, people: Mapping[uuid.UUID, Tuple[str, str]], *,
               scope: str) -> Done:
    """More people for the event as it stands, or the key for people in it who had none: nothing is sealed again, so
    everybody else's answer stays. Each gets the key of the text their organiser's page has opened."""
    from app.core.models import CalendarPerson
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    if event.revision != revision:
        raise CalendarError(409, CHANGED, "changed")
    readers.check_beside(shown.readers, standing=event.readers)
    standing = {row.user_id: row for row in db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.event_id == event.id)}
    new = [id_ for id_ in people if id_ not in standing]
    if len(standing) + len(new) > MOST_PEOPLE:
        raise CalendarError(422, f"An event can have at most {MOST_PEOPLE} people.", "too_many_people")
    _check_invited(db, user, new, scope)
    _check_keys(db, cf.EVENT, people)
    for id_, wrap in people.items():
        _wrap(standing.get(id_) or _place(db, event.id, id_), wrap, event.revision)
    event.change_no += 1
    db.commit()
    return Done(event.id, {str(i) for i in (*standing, *new)}, {str(i) for i in new})


def cancel(db, user, event_id) -> Done:
    """The event does not take place. It stays, crossed out, with what it said."""
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.state != CANCELLED:
        event.state = CANCELLED
        event.change_no += 1
        event.changed_at = datetime.utcnow()
    db.commit()
    return Done(event.id, _people_of(db, event.id))


def delete(db, user, event_id) -> Done:
    """The event and all that stood for one of its times are gone, for everybody. One whose organiser's account was
    deleted is nobody's to delete: whoever is in it takes it out of their own calendar."""
    from app.core.models import CalendarEvent
    require(user)
    event, mine = _held(db, user, event_id, own=False)
    if event.organiser_id is None:
        event.change_no += 1
        db.delete(mine)
        db.flush()
        done = Done(event.id, _people_of(db, event.id) | {str(user.id)})
        _clear(db)
        db.commit()
        return done
    if event.organiser_id != user.id:
        raise CalendarError(404, NOT_FOUND)
    tell = _people_of(db, event.id)
    if event.series_id is not None:
        db.query(CalendarEvent).filter(CalendarEvent.id == event.series_id).update(
            {CalendarEvent.change_no: CalendarEvent.change_no + 1}, synchronize_session=False)
        tell |= _people_of(db, event.series_id)
    for (one,) in db.query(CalendarEvent.id).filter(CalendarEvent.series_id == event.id):
        tell |= _people_of(db, one)
    done = Done(event.id, tell)
    db.query(CalendarEvent).filter(CalendarEvent.id == event.id).delete(synchronize_session=False)
    db.commit()
    return done


# --------------------------------------------------------------------------- an account goes

def _now() -> datetime:
    return datetime.utcnow().replace(microsecond=0)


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
    from sqlalchemy import exists, or_
    from app.core.models import CalendarEvent, CalendarPerson
    return or_(CalendarEvent.organiser_id == user_id,
               exists().where(CalendarPerson.event_id == CalendarEvent.id, CalendarPerson.user_id == user_id))


def _to_come(now: datetime):
    """Two conditions on an event: something of it begins after ``now``, and something of it has begun. One that tells
    only its months has begun when its first month is over, and is to come until its last one is."""
    from sqlalchemy import and_, exists, not_, or_
    from app.core.models import CalendarEvent, CalendarTime
    timed = exists().where(CalendarTime.event_id == CalendarEvent.id)
    comes = timed.where(CalendarTime.starts_at > now, CalendarTime.left_out.is_(False))
    begun = timed.where(CalendarTime.starts_at <= now)
    month = _month_of(now)
    return (or_(comes, and_(not_(timed), CalendarEvent.month_to >= month)),
            or_(begun, and_(not_(timed), CalendarEvent.month_from < month)))


def coming_with_others(db, user_id) -> int:
    """How many events ``user_id`` organises that others are in and that are not over: what whoever switches the
    account off, or deletes it, should know. A series counts once."""
    from app.core.models import CalendarEvent
    comes, _begun = _to_come(_now())
    return db.query(CalendarEvent.id).filter(
        CalendarEvent.organiser_id == user_id, CalendarEvent.state != CANCELLED, comes,
        _has_people(CalendarEvent, other_than=user_id)).count()


def person_leaves(db, user_id) -> None:
    """Called by whatever deletes an account, right before it does and in its transaction. Of the events the person
    organised: those nobody else is in go; of the others, what is still to come is cancelled, and what has passed stays
    as it was. The pages of everybody who was in an event with them are told after the commit.

    The events are held first and the account's row after them, as every write here does; then nobody can add an event
    of theirs any more, and those that came meanwhile are held as well."""
    from app.core.models import CalendarEvent, CalendarPerson, User
    for _ in range(2):
        db.query(CalendarEvent.id).filter(_of(user_id)).order_by(
            CalendarEvent.series_id.isnot(None), CalendarEvent.id).with_for_update(of=CalendarEvent).all()
        db.query(User.id).filter(User.id == user_id).with_for_update(of=User).all()
    now = _now()
    tell = {str(row[0]) for row in db.query(CalendarPerson.user_id).filter(
        CalendarPerson.user_id != user_id, CalendarPerson.event_id.in_(
            db.query(CalendarEvent.id).filter(_of(user_id)))).distinct()}
    comes, begun = _to_come(now)
    theirs = db.query(CalendarEvent).filter(CalendarEvent.organiser_id == user_id)
    open_ = theirs.filter(comes)
    open_.filter(begun, CalendarEvent.state == PLANNED).update({"cancelled_from": now}, synchronize_session=False)
    open_.filter(CalendarEvent.cancelled_from.is_(None)).update({"state": CANCELLED}, synchronize_session=False)
    db.query(CalendarEvent).filter(_of(user_id)).update(
        {CalendarEvent.change_no: CalendarEvent.change_no + 1}, synchronize_session=False)
    db.query(CalendarPerson).filter(CalendarPerson.user_id == user_id).delete(synchronize_session=False)
    theirs.update({"organiser_id": None}, synchronize_session=False)
    _clear(db)
    if tell:
        after_commit.later(db, TOLD, tell)


def _clear(db) -> None:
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


def nudge(user_ids: Iterable[str], event_id=None) -> None:
    """The open pages of ``user_ids`` are told that ``event_id`` is another one, or, without one, that several are: its
    id, nothing else. Best-effort: a page that hears nothing asks again when it is opened."""
    import json
    from app.core import socket_frames
    try:
        from app.api.api_server import _guarded_publish_many
        frames = [{"type": "calendar", "event_id": str(event_id) if event_id else None, "owner_user_id": uid}
                  for uid in sorted(user_ids)]
        _guarded_publish_many(socket_frames.EVENTS_CHANNEL, [json.dumps(frame) for frame in frames])
    except Exception as exc:  # noqa: BLE001 -- what was done stands
        print(f"⚠ calendar nudge not published: {type(exc).__name__}")


after_commit.handler(TOLD, lambda sets: nudge(set().union(*sets)))


# --------------------------------------------------------------------------- what the invited do

@_says_who_reads
def answer(db, user, event_id, revision: int, word: str, *, time_number: int = ALL_TIMES,
           note: Optional[Note] = None) -> Done:
    """``user`` answers all of the event, which replaces what they said to single times of it, or one time."""
    from app.core.models import CalendarAnswer, CalendarTime
    require(user)
    event, mine = _held(db, user, event_id, own=False)
    if event.organiser_id == user.id:
        raise CalendarError(409, "This is your own event.", "own_event")
    if event.organiser_id is None:
        raise CalendarError(409, NO_ORGANISER, "no_organiser")
    if event.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    if event.revision != revision:
        raise CalendarError(409, CHANGED, "changed")
    if word not in ANSWERS or (time_number != ALL_TIMES and db.get(CalendarTime, (event.id, time_number)) is None):
        raise CalendarError(422, "This is not an answer to this event.", "not_an_answer")
    said = db.query(CalendarAnswer).filter(CalendarAnswer.event_id == event.id, CalendarAnswer.user_id == user.id)
    row = said.filter(CalendarAnswer.time_number == time_number).populate_existing().first()
    if time_number == ALL_TIMES:
        said.filter(CalendarAnswer.time_number != ALL_TIMES).delete(synchronize_session=False)
    if row is None:
        row = CalendarAnswer(id=uuid.uuid4(), event_id=event.id, user_id=user.id, time_number=time_number)
        db.add(row)
    mine.answer_no += 1
    row.answer, row.revision, row.number, row.answered_at = word, revision, mine.answer_no, datetime.utcnow()
    text, who, key, sender = None, None, None, None
    if note is not None:
        readers.check_beside(note.shown.readers, standing=event.readers)
        if note.number != mine.answer_no:
            raise CalendarError(409, CHANGED, "changed")
        _check_keys(db, cf.NOTE, {event.organiser_id: note.organiser_key, user.id: note.own_key})
        sender = _sender(db, user, note.own_key[1])
        text, who, key = cf.text_of(cf.NOTE, note.text), event.readers, note.shown.key
    row.sealed_note, row.readers, row.sender_key = text, who, sender
    row.sealed_organiser_key, row.organiser_key_sha384 = note.organiser_key if note else (None, None)
    row.sealed_own_key, row.own_key_sha384 = note.own_key if note else (None, None)
    event.change_no += 1
    db.flush()
    beside = {"event": event.id, "person": user.id, "number": row.number, "revision": revision, "answer": word,
              "time_number": time_number, "readers": who}
    readers.settle(db, readers.Item(cs.ANSWER, row.id, row.number, text or b""), who or readers.NOBODY, key,
                   opens=lambda k, sealed: cf.open_note(k, sealed, beside), by=user.id)
    db.commit()
    return Done(event.id, {str(event.organiser_id), str(user.id)} | (
        _people_of(db, event.id) if event.people_visible else set()))


def keep_mine(db, user, event_id, *, shows_as: str, reminder_minutes: Optional[int]) -> Done:
    """How ``user`` has the event in their own calendar: busy or free, and how long before they are reminded."""
    require(user)
    event, mine = _held(db, user, event_id, own=False)
    mine.shows_as, mine.reminder_minutes = shows_as, reminder_minutes
    mine.change_no += 1
    db.commit()
    return Done(event.id, {str(user.id)})


# --------------------------------------------------------------------------- one's own calendar

@dataclass(frozen=True)
class Habits:
    """What a person says of their days, for the server to work with (models.CalendarBook)."""
    working_days: int
    work_from: int
    work_to: int
    zone: Optional[str]
    pause_minutes: int
    reminder_minutes: int
    busy_shown: bool


def _book(db, user):
    """The person's row, held for a write; made with what a calendar starts with where there is none."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import CalendarBook
    held = db.query(CalendarBook).populate_existing().filter(CalendarBook.user_id == user.id).with_for_update()
    row = held.first()
    if row is None:
        with contextlib.suppress(IntegrityError), db.begin_nested():       # another tab made it at the same moment
            db.add(CalendarBook(user_id=user.id))
        row = held.first()
    if row is None:
        raise CalendarError(409, CHANGED, "changed")
    return row


def keep_habits(db, user, habits: Habits) -> None:
    require(user)
    if habits.zone is not None and not _is_zone(habits.zone):
        raise CalendarError(422, "This time zone is not known.", "not_a_zone")
    row = _book(db, user)
    for name, value in vars(habits).items():
        setattr(row, name, value)
    row.changed_at = datetime.utcnow()
    db.commit()


def _is_zone(name: str) -> bool:
    import zoneinfo
    try:
        return len(name) <= 64 and zoneinfo.ZoneInfo(name) is not None
    except (KeyError, ValueError, OSError):
        return False


@_says_who_reads
def keep_book(db, user, began_from: int, text: str, wrap: Tuple[str, str]) -> int:
    """The sealed part of ``user``'s calendar (the names of their kinds of event, which event has which): one text and
    its key, for nobody but them. The revision it is now."""
    require(user)
    row = _book(db, user)
    if row.revision != began_from:
        raise CalendarError(409, "Your calendar was changed meanwhile. Nothing was saved.", "changed")
    _check_keys(db, cf.BOOK, {user.id: wrap})
    row.sealed_text = cf.text_of(cf.BOOK, text)
    row.sealed_key, row.key_sha384 = wrap
    row.revision += 1
    row.changed_at = datetime.utcnow()
    db.commit()
    return began_from + 1


def read_book(db, user) -> dict:
    from app.core.models import CalendarBook
    require(user)
    row = db.get(CalendarBook, user.id)
    starts = {c.name: c.default.arg for c in CalendarBook.__table__.columns if c.default is not None}
    return {**{name: getattr(row, name) if row else starts.get(name) for name in Habits.__dataclass_fields__},
            "revision": row.revision if row else 0,
            "text": base64.b64encode(row.sealed_text).decode("ascii") if row and row.sealed_text else None,
            "key": row.sealed_key if row else None, "key_sha384": row.key_sha384 if row else None}


# --------------------------------------------------------------------------- reading

class Tagged(NamedTuple):
    id: str
    tag: str


def _tag(event, mine) -> str:
    """Another value after any change ``mine``'s person can see."""
    return f"{event.revision}.{event.change_no}.{mine.change_no}"


def window(db, user, first: datetime, last: datetime) -> List[Tagged]:
    """The events of ``user`` in the months that hold ``first`` to ``last`` (at most 62 days), as (id, tag)."""
    from app.core.models import CalendarEvent, CalendarPerson
    require(user)
    if not timedelta(0) <= last - first <= timedelta(days=WINDOW_DAYS):
        raise CalendarError(422, f"Ask for at most {WINDOW_DAYS} days at once.", "too_long")
    rows = db.query(CalendarEvent, CalendarPerson).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == user.id, CalendarEvent.month_from <= _month_of(last),
        CalendarEvent.month_to >= _month_of(first)).with_entities(
        CalendarEvent.id, CalendarEvent.revision, CalendarEvent.change_no, CalendarPerson.change_no).order_by(
        CalendarEvent.id)
    return [Tagged(str(id_), f"{revision}.{changed}.{own}") for id_, revision, changed, own in rows]


def one_moment(db) -> None:
    """From here to its end, everything on ``db`` is read as the database stood at the next statement: an event's text,
    its key, its times and its people are then of one revision, whatever is written meanwhile. What was open on it ends
    here, unsaved."""
    db.rollback()
    if db.get_bind().dialect.name == "postgresql":
        db.connection(execution_options={"isolation_level": "REPEATABLE READ"})


def read(db, user, ids: Sequence[str], *, scope: str) -> dict:
    """The events among ``ids`` that ``user`` is in, whole, all of one moment. ``more``: ids left for the next request,
    where these were as much as one answer takes. An id that is in neither is no event of theirs any more."""
    require(user)
    if len(ids) > READ_AT_ONCE:
        raise CalendarError(422, f"Ask for at most {READ_AT_ONCE} events at once.", "too_long")
    one_moment(db)
    return _read(db, user, list(dict.fromkeys(_uuid(i) for i in ids)), scope)


def _read(db, user, ids, scope: str) -> dict:
    sizes = _sizes(db, user, ids)
    now, more, taken = [], [], 0
    for id_ in ids:
        if id_ in sizes:
            taken += sizes[id_]
            (more if now and taken > READ_BYTES else now).append(id_)
    return {"events": _whole(db, user, now, scope), "more": [str(id_) for id_ in more]}


def _sizes(db, user, ids) -> Dict[uuid.UUID, int]:
    """About how many bytes of an answer each event of ``ids`` takes that ``user`` is in, from numbers the database
    knows without reading the texts."""
    from sqlalchemy import func
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    length = func.octet_length if db.get_bind().dialect.name == "postgresql" else func.length
    sizes = {id_: AN_EVENT + text * 4 // 3 for id_, text in db.query(
        CalendarEvent.id, length(CalendarEvent.sealed_text)).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == user.id, CalendarEvent.id.in_(ids))}
    for table, each in ((CalendarPerson, A_PERSON), (CalendarTime, A_TIME), (CalendarAnswer, AN_ANSWER)):
        for id_, count in db.query(table.event_id, func.count()).filter(table.event_id.in_(sizes)).group_by(
                table.event_id):
            sizes[id_] += count * each
    for id_, count, text in db.query(CalendarAnswer.event_id, func.count(), func.sum(length(
            CalendarAnswer.sealed_note))).filter(*_notes_for(user, sizes)).group_by(CalendarAnswer.event_id):
        sizes[id_] += count * A_NOTE + text * 4 // 3
    return sizes


def _notes_for(user, ids) -> list:
    """Conditions: the notes in the events ``ids`` that ``user`` may read, their own and those to them as organiser."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarAnswer, CalendarEvent
    return [CalendarAnswer.event_id.in_(ids), CalendarAnswer.sealed_note.isnot(None),
            or_(CalendarAnswer.user_id == user.id, CalendarAnswer.event_id.in_(
                select(CalendarEvent.id).where(CalendarEvent.organiser_id == user.id)))]


def keys_from_the_vault(db, user, ids: Sequence[str]) -> List[dict]:
    """For somebody in an event that the vault can open too, and who has no encryption key, or another one than the
    event was wrapped for: its key from the server's copy, with the revision it opens; or ``why`` there is none
    (``cannot_open``, never as if there were no text). Who asked is written down before a key is handed out
    (readers.open_copies). An id left out is no event of theirs, one that is for its people only, or one whose key they
    have."""
    from app.core.models import CalendarEvent, CalendarPerson
    require(user)
    if len(ids) > READ_AT_ONCE:
        raise CalendarError(422, f"Ask for at most {READ_AT_ONCE} events at once.", "too_long")
    own = _keys_of(db, [user.id]).get(user.id)
    items = [readers.Item(cs.EVENT, id_, revision, text) for id_, revision, text, wrapped_for in db.query(
        CalendarEvent.id, CalendarEvent.revision, CalendarEvent.sealed_text, CalendarPerson.key_sha384).join(
            CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
            CalendarPerson.user_id == user.id, CalendarEvent.readers == readers.SERVER,
            CalendarEvent.id.in_([_uuid(i) for i in ids])) if own is None or wrapped_for != own]
    opened = readers.open_copies(db, items, why=readers.FOR_A_PERSON_WITHOUT_A_KEY, person=user)
    return [{"id": str(item.id), "revision": item.number, **(
        {"why": opened[item.id].why} if isinstance(opened[item.id], readers.NoKey)
        else {"key": base64.b64encode(opened[item.id]).decode("ascii")})} for item in items]


def _whole(db, user, ids, scope: str) -> List[dict]:
    from app.core import contacts
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime, User
    events = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    people, times, answers, replaced = ({id_: [] for id_ in ids} for _ in range(4))
    # Only the reader's own key is read, and only the notes for them: those of 200 people are megabytes.
    own = {p.event_id: p for p in db.query(CalendarPerson).filter(
        CalendarPerson.event_id.in_(ids), CalendarPerson.user_id == user.id)}
    for row in db.query(CalendarPerson.event_id, CalendarPerson.user_id,
                        CalendarPerson.sealed_key.isnot(None).label("has_key")).filter(
            CalendarPerson.event_id.in_(ids)).order_by(CalendarPerson.added_at, CalendarPerson.user_id):
        people[row.event_id].append(row)
    for row in db.query(CalendarTime).filter(CalendarTime.event_id.in_(ids)).order_by(CalendarTime.number):
        times[row.event_id].append([_seconds(row.starts_at), _seconds(row.ends_at), row.left_out])
    notes = {(n.event_id, n.user_id, n.time_number): n for n in db.query(CalendarAnswer).filter(*_notes_for(user, ids))}
    for row in db.query(CalendarAnswer.event_id, CalendarAnswer.user_id, CalendarAnswer.time_number,
                        CalendarAnswer.answer, CalendarAnswer.revision, CalendarAnswer.number).filter(
            CalendarAnswer.event_id.in_(ids)).order_by(CalendarAnswer.time_number):
        answers[row.event_id].append((row, notes.get((row.event_id, row.user_id, row.time_number))))
    for series, number in db.query(CalendarEvent.series_id, CalendarEvent.replaces).filter(
            CalendarEvent.series_id.in_(ids)).order_by(CalendarEvent.replaces):
        replaced[series].append(number)
    listed = {row.user_id for rows in people.values() for row in rows}
    named = contacts.names_shown(db, user, [str(i) for i in listed], contacts.policy(db), scope=scope)
    names = {id_: name if named is None or str(id_) in named or id_ == user.id else None
             for id_, name in db.query(User.id, User.username).filter(User.id.in_(listed))}
    return [_event(user, events[id_], own[id_], people[id_], times[id_], answers[id_], replaced[id_], names)
            for id_ in ids]


def _seconds(moment: datetime) -> int:
    return int((moment - datetime(1970, 1, 1)).total_seconds())


def _event(user, event, mine, people, times, answers, replaced, names) -> dict:
    """One event as ``user`` sees it. The others in it and what they answered: the organiser always, the invited where
    the organiser lets them; a note only its writer and the organiser, each with the key wrapped for them."""
    own = event.organiser_id == user.id
    seen = {row.user_id for row in people} if own or event.people_visible else {user.id, event.made_by}
    said: Dict[uuid.UUID, list] = {}
    for row, note in answers:
        said.setdefault(row.user_id, []).append(_answer(own, row, note))
    return {
        "id": str(event.id), "tag": _tag(event, mine), "revision": event.revision, "state": event.state,
        "asked_revision": event.asked_revision, "all_day": event.all_day, "own": own,
        "organiser": str(event.made_by), "organiser_deleted": event.organiser_id is None,
        "cancelled_from": _seconds(event.cancelled_from) if event.cancelled_from else None,
        "readers": event.readers, "people_visible": event.people_visible,
        "series": str(event.series_id) if event.series_id else None, "replaces": event.replaces, "replaced": replaced,
        "text": base64.b64encode(event.sealed_text).decode("ascii"), "sender_key": event.sender_key,
        "key": mine.sealed_key, "key_sha384": mine.key_sha384, "key_revision": mine.key_revision,
        "times": times, "months": [event.month_from, event.month_to],
        "people": [{"id": str(row.user_id), "name": names.get(row.user_id), "has_key": row.has_key,
                    "answers": said.get(row.user_id, [])} for row in people if row.user_id in seen],
        "invited": sum(row.user_id != event.made_by for row in people),
        "mine": {"shows_as": mine.shows_as, "reminder_minutes": mine.reminder_minutes, "answers": mine.answer_no},
        "changed_at": event.changed_at.isoformat() + "Z"}


def _answer(own: bool, row, note) -> dict:
    said = {"answer": row.answer, "time": row.time_number, "revision": row.revision, "number": row.number}
    if note is not None:
        said["note"] = {"text": base64.b64encode(note.sealed_note).decode("ascii"), "readers": note.readers,
                        "sender_key": note.sender_key,
                        "key": note.sealed_organiser_key if own else note.sealed_own_key,
                        "key_sha384": note.organiser_key_sha384 if own else note.own_key_sha384}
    return said
