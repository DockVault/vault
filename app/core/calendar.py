"""The calendar: events people make, invite each other to and answer, and each person's own calendar beside them.

**Who.** The deployment's own people while the calendar is on (``refusal``): no account from outside, no temporary
credential. An event is its organiser's, who alone changes it, cancels it and says who is in it. Whom they may invite
is whom they may both share with (app/core/contacts.py) and write to in the chat (app/core/chat.py); that is asked
again at every save, also of who is in it already. Who was invited can leave, and then only they can come back, as
long as the organiser may still reach them and does not close the way (``way_back``).
Somebody who is not in an event is told that there is none, an administrator too.

**What the server knows.** When an event takes place, who is invited and what they answered. What people write is sealed
in their browser and kept as it came; who can open it is app/core/readers.py's to say, and every write that carries a
text names what its page has just shown.

**One write at a time.** Whoever writes to an event holds its row first, a series' before those of the events that stand
for its times, then their own account's, then their own calendar's (``_turn``). Whoever holds an event that stands for
a time of a series holds the series too, and nobody holds an event that is not theirs to write to. A change names the
revision it began from and the hash of the text it saw, and is refused when that is not what there is: nothing written
on a second device is lost without a word, and nothing is written over what came back with a restored database.

**A series and its times.** A time is named by the moment it begins. One that has an event of its own is marked in the
series as well, in its sealed text too; so the series is saved in the request that makes or deletes such an event, and
the two always agree (``_check_moved``).

What a page asks: app/core/calendar_read.py. What becomes of all this with a deleted account: calendar_gone.py.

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
from typing import Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from app.core import calendar_format as cf
from app.core import calendar_settings as cs
from app.core import readers

PLANNED, VOTE, CANCELLED = "planned", "vote", "cancelled"
# What people are told of an event (News).
INVITED, NEW_TIME, OFF, SUGGESTED, TAKEN = "invited", "changed", "cancelled", "suggested", "taken"
# A time somebody suggested with their answer. Its organiser took it (TAKEN), or keeps the time as it is (KEPT).
MADE, KEPT = "made", "kept"
ANSWERS = ("yes", "no", "maybe")
TAKES_PLACE, LEFT_OUT, ON_ITS_OWN = 0, 1, 2     # what a time of an event is (models.CalendarTime.what)
EPOCH = datetime(1970, 1, 1)
ALL_TIMES = EPOCH - timedelta(seconds=1)        # the time of an answer to all of an event: -1 in its sealed text

MOST_PEOPLE = 200
MOST_TIMES = 400
MOST_VOTE_TIMES = 10
MOST_DAYS_LONG = 31
MOST_YEARS_AHEAD = 10
EARLIEST = datetime(2000, 1, 1)
MOST_EVENTS = 5000                  # that one person organises; and, apart, of others' that are not over
MOST_OPEN_INVITATIONS = 100         # from one person to another, to what is not over, unanswered: cancelled ones too
MOST_INVITED_A_DAY = 500            # by one person, whatever became of the events
MOST_BYTES = 50 * 1024 * 1024       # of one person: the events they organise, their notes and their own calendar
MOST_AT_ONCE = 20                   # new events in one request, all of the person alone (bring_in)
MOST_NOTE_BYTES = 40 * 1024         # of one person's notes to one event, sealed: what they take past the shortest
MOST_LEFT_AT_ONCE = 200             # events of one organiser, left in one request (leave_all)
# What an event takes beside its texts, about: its row, and each person, time and note.
AN_EVENT, A_PERSON, A_TIME, A_NOTE = 1024, 1024, 128, 1024

NOT_FOUND = "Event not found."
CHANGED = "This event was changed meanwhile. Nothing was saved."
TAKEN_OUT = "This time was taken out of its series, or has an event of its own already. Nothing was saved."
IS_CANCELLED = "This event was cancelled."
NO_ORGANISER = "The organiser's account was deleted. Nobody can change this event or answer it any more."
NOT_INVITED = "Some of these people cannot be invited. Take them out and save again."
HAS_LEFT = "Somebody has left this event. Only they can come back. Take them out and save again."
KEYS_CHANGED = "Somebody set up their passphrase anew meanwhile. Nothing was saved. Save again."
NO_WAY_BACK = "You cannot come back to this event."
NOT_SAVED = "Nothing was saved: somebody's account, or the series, was deleted at this moment. Reload the page."
NOT_A_TEXT = "This is not an event as the calendar page writes it. Nothing was saved."
NOT_READY = "Events cannot be saved in this version."
NOT_A_TIME = "This is not a time an event can have."
MOVED_TIMES = ("One of these times has an event of its own. Delete that event first, or keep its time. Nothing was "
               "saved.")
FULL = "Your calendar holds 50 MiB. Delete some events first."
NO_SPACE = "Your storage is full. Delete files or events first."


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


class Seen(NamedTuple):
    """What a page had read when it wrote: the number, and the SHA-384 of the sealed text (None: there was none)."""
    number: int
    sha384: Optional[str]


Wrapped = Tuple[str, str]           # a key wrapped for somebody, and the SHA-384 of the public key it was wrapped for


@dataclass(frozen=True)
class Listed:
    """The organiser's own list of whom the event's key was wrapped for, sealed for them alone: its new number, and
    which one it replaces."""
    text: str
    number: int
    key: Wrapped
    before: Optional[str] = None


@dataclass(frozen=True)
class Save:
    """An event as its organiser's page sends it. ``people``: everybody in it, the organiser too, each with the event's
    key wrapped for them, or None for who has no encryption key, or one the organiser did not say yes to.
    ``times``: (start, end, what) in UTC, by their start. ``months``: the first and last, only where no times are
    sent. ``out``: whom this change takes out; where they left by themselves meanwhile, they cannot come back.
    ``asked``: the revision since which answers count, as the text says it.
    Somebody who is in the event and in neither came back after the page had read it, and is not put out by a page that
    does not know of them. ``takes``: whose suggestion of another time this change takes, and the number of the answer
    it came with."""
    text: str
    sender_key: str
    shown: Shown
    people: Mapping[uuid.UUID, Optional[Wrapped]]
    list: Listed
    times: Sequence[Tuple[datetime, datetime, int]] = ()
    months: Optional[Tuple[int, int]] = None
    state: str = PLANNED
    vote_ends: Optional[datetime] = None
    all_day: bool = False
    people_visible: bool = True
    out: FrozenSet[uuid.UUID] = frozenset()
    takes: Optional[Tuple[uuid.UUID, int]] = None
    asked: int = 1


@dataclass(frozen=True)
class Series:
    """A series as it is saved with the event that stands for one of its times."""
    id: uuid.UUID
    seen: Seen
    save: Save


@dataclass(frozen=True)
class Note:
    """What somebody writes to their answer: the sealed text, its number, and its key wrapped for the organiser and for
    themselves, each with the key it was wrapped for."""
    text: str
    number: int
    organiser_key: Wrapped
    own_key: Wrapped
    shown: Shown


class News(NamedTuple):
    """Something of an event that people are told (app/core/calendar_notices.py): that they are INVITED, that its time
    is another one (NEW_TIME; ``again``: whose answers that takes away, so they are asked anew) or that it is cancelled
    (OFF). Never its organiser, and never of what is over. The organiser is told that somebody suggests another time
    (SUGGESTED), and whoever did that it was taken (TAKEN) or that the time stays (KEPT; ``starts``: when, where it is
    one time): they are asked nothing."""
    kind: str
    event_id: uuid.UUID
    people: FrozenSet[str]
    again: FrozenSet[str] = frozenset()
    starts: Optional[datetime] = None


@dataclass
class Done:
    """What a write did: the event as it stands and whose open pages have something to read."""
    id: uuid.UUID
    tell: Set[str] = field(default_factory=set)
    invited: Set[str] = field(default_factory=set)
    news: List[News] = field(default_factory=list)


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


def in_reach(db, user, ids: Iterable[uuid.UUID], scope: str, *, in_it: bool = False,
             as_admin: Optional[bool] = None) -> Set[str]:
    """Those of ``ids`` that ``user`` may invite: whom they may share with and write to in the chat, both. Somebody's
    own "who may add me to a group" is not asked. ``in_it``: they are in the event already; then an account that is
    switched off is no reason to lose their place. ``as_admin`` False: as anybody else, whatever power ``user`` has."""
    from app.core import chat, contacts
    from app.core.models import User
    ids = [id_ for id_ in ids if id_ != user.id]
    if not ids:
        return set()
    may = contacts.may_reach(db, user, ids, contacts.policy(db), standing=True, scope=scope, as_admin=as_admin)
    may &= chat.may_message(db, user, ids, as_admin=as_admin)
    if in_it:
        may |= {str(id_) for (id_,) in db.query(User.id).filter(User.id.in_(ids), User.is_active.is_(False))}
    return may


def says_who_reads(work):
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
    their place in it. The series it belongs to is held first. Nobody else holds it, not even for a moment."""
    from app.core.models import CalendarEvent, CalendarPerson
    id_ = as_id(event_id)

    def mine():
        row = db.query(CalendarEvent, CalendarPerson).populate_existing().join(
            CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
            CalendarEvent.id == id_, CalendarPerson.user_id == user.id).first()
        if row is None or (own and row[0].organiser_id != user.id):
            raise CalendarError(404, NOT_FOUND)
        return row
    series = mine()[0].series_id
    _as_whom(db, user)
    for one in (series, id_):
        if one is not None:
            _hold(db, one)
    return mine()


def _as_whom(db, user) -> None:
    """Whatever this transaction changes or deletes of the calendar, ``user`` did it: what a legal hold keeps of an
    event names them (app/core/kept_calendar.py)."""
    from app.core import kept_tables
    kept_tables.mark_deletes(db, kept_tables.DEFAULT_REASON, user)


def _hold(db, id_) -> None:
    from app.core.models import CalendarEvent
    db.query(CalendarEvent.id).filter(CalendarEvent.id == id_).with_for_update(of=CalendarEvent).all()


def hold_all(db, which) -> None:
    """The events that ``which``, a condition on them, is true of, held, and with those that stand for a time of a
    series the series too: every series before what stands for the times of any, and by their ids. A series that
    ``which`` is not true of may go with what is held here (calendar_gone.clear), and must not be asked for only
    then: whoever deletes a series holds it, and wants what stands for its times next."""
    from sqlalchemy import or_, select
    from app.core.models import CalendarEvent
    found, series = (select(column).where(which).correlate(None) for column in (
        CalendarEvent.id, CalendarEvent.series_id))
    db.query(CalendarEvent.id).filter(or_(CalendarEvent.id.in_(found), CalendarEvent.id.in_(series))).order_by(
        CalendarEvent.series_id.isnot(None), CalendarEvent.id).with_for_update(of=CalendarEvent).all()


def _turn(db, user):
    """The row of ``user``'s own calendar, held for a write, after that of their account; made with what a calendar
    starts with where there is none. What counts against a person's limits is counted in it, one request at a time."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import CalendarBook, User
    db.query(User.id).filter(User.id == user.id).with_for_update(read=True, key_share=True).all()
    held = db.query(CalendarBook).populate_existing().filter(CalendarBook.user_id == user.id).with_for_update()
    row = held.first()
    if row is None:
        with contextlib.suppress(IntegrityError), db.begin_nested():       # another tab made it at the same moment
            db.add(CalendarBook(user_id=user.id))
        row = held.first()
    if row is None:
        raise CalendarError(409, CHANGED, "changed")
    return row


def as_id(value) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except ValueError:
        raise CalendarError(404, NOT_FOUND) from None


def month_of(moment: datetime) -> int:
    return moment.year * 100 + moment.month


def _check_seen(row, seen: Seen, said: str = CHANGED) -> None:
    if (row.revision, row.text_sha384) != tuple(seen):
        raise CalendarError(409, said, "changed")


def _new_marks(event, *, everybody: bool) -> None:
    """Something else changed in ``event``: for ``everybody`` in it, or in what only its organiser is shown."""
    from app.core.models import calendar_mark
    event.organiser_mark = calendar_mark()
    if everybody:
        event.mark = calendar_mark()


def people_of(db, event_id) -> Set[str]:
    from app.core.models import CalendarPerson
    return {str(row[0]) for row in db.query(CalendarPerson.user_id).filter(CalendarPerson.event_id == event_id)}


def _told(db, event, user) -> Set[str]:
    """Whose pages have something to read after ``user`` did something in ``event`` that shows who is in it."""
    return {str(user.id), str(event.organiser_id or user.id)} | (
        people_of(db, event.id) if event.people_visible else set())


# --------------------------------------------------------------------------- keys

Points = Mapping[uuid.UUID, bytes]


def _points_of(db, ids) -> Points:
    """The public encryption key (its point) of each of ``ids`` who has one."""
    from app.core.models import UserKeyPair
    from app.services import zk_key_proof
    found = {}
    for user_id, pem in db.query(UserKeyPair.user_id, UserKeyPair.public_key).filter(UserKeyPair.user_id.in_(ids)):
        with contextlib.suppress(zk_key_proof.MalformedProof):
            found[user_id] = zk_key_proof.public_point(pem)
    return found


def keys_of(db, ids) -> Dict[uuid.UUID, str]:
    """The SHA-384 of the encryption key of each of ``ids`` who has one."""
    return _hashes(_points_of(db, ids))


def _hashes(points: Points) -> Dict[uuid.UUID, str]:
    return {id_: hashlib.sha384(point).hexdigest() for id_, point in points.items()}


def _sender(db, user, named: str, points: Optional[Points] = None) -> str:
    """The key ``user`` seals with now, for whoever opens what they sealed; it has to be the one their page named.
    ``points``: _points_of them, where the caller has read it."""
    point = (_points_of(db, [user.id]) if points is None else points).get(user.id)
    if point is None or hashlib.sha384(point).hexdigest() != named:
        raise CalendarError(409, KEYS_CHANGED, "keys_changed", people=[str(user.id)])
    return base64.b64encode(point).decode("ascii")


def _check_keys(db, kind: str, wrapped: Mapping[uuid.UUID, Optional[Wrapped]],
                points: Optional[Points] = None) -> None:
    """Every key is wrapped for the encryption key its person has now: with another one the event would look damaged to
    them. Who goes without one is the organiser's to say: they are asked before anything is wrapped for somebody new,
    or for somebody's new key."""
    points = _points_of(db, [id_ for id_, wrap in wrapped.items() if wrap]) if points is None else points
    keys = _hashes(points)
    wrong = [str(id_) for id_, wrap in wrapped.items() if wrap and wrap[1] != keys.get(id_)]
    if wrong:
        raise CalendarError(409, KEYS_CHANGED, "keys_changed", people=wrong)
    for wrap in wrapped.values():
        if wrap:
            cf.wrap_of(kind, wrap[0])


def _wrap(person, wrap: Optional[Wrapped], revision: int, sender: str) -> None:
    person.sealed_key, person.key_sha384 = wrap or (None, None)
    person.key_revision, person.sender_key = (revision, sender) if wrap else (None, None)


# --------------------------------------------------------------------------- how much

def length(db, column):
    from sqlalchemy import func
    return (func.octet_length if db.get_bind().dialect.name == "postgresql" else func.length)(column)


def space_used(db, user_id) -> int:
    """About how many bytes the calendar keeps for ``user_id``: the events they organise, their notes in others', and
    their own calendar."""
    from sqlalchemy import func
    from app.core.models import CalendarAnswer, CalendarBook, CalendarEvent
    events = db.query(func.coalesce(func.sum(CalendarEvent.bytes), 0)).filter(CalendarEvent.organiser_id == user_id)
    notes = db.query(func.coalesce(func.sum(length(db, CalendarAnswer.sealed_note) + A_NOTE), 0)).filter(
        CalendarAnswer.user_id == user_id)
    book = db.query(func.coalesce(func.sum(length(db, CalendarBook.sealed_text)), 0)).filter(
        CalendarBook.user_id == user_id)
    return sum(int(part.scalar()) for part in (events, notes, book))


@contextlib.contextmanager
def _within_their_space(db, user):
    """What is written here may not take ``user`` past what their calendar may hold; under the personal profile it is
    part of the storage their account has. Whoever is past it already can still make things smaller."""
    before = space_used(db, user.id)
    yield
    db.flush()
    used = space_used(db, user.id)
    if used <= before:
        return
    if used > MOST_BYTES:
        raise CalendarError(422, FULL, "full")
    from app.core import account_limits, deployment_profile
    if deployment_profile.is_personal():
        stored, given = account_limits.owned_room(db, user.id)          # the calendar counted in
        limit = account_limits.effective_limits(db, user).stored_limit
        if limit is not None and stored > limit + given:
            raise CalendarError(422, NO_SPACE, "full")


def _check_invited(db, user, book, new: Sequence[uuid.UUID], scope: str, series_id=None) -> None:
    """``user`` may invite each of ``new``: people in reach (in_reach), whose calendar has room. One answer for every
    reason, so it tells nobody whether an account exists, or why its person cannot be reached. Counted in ``book``, the
    inviter's own calendar: what was sent today, also where the event is gone by now.

    Nobody can fill somebody's calendar: what is cancelled and was never answered takes no room in it, but stays one of
    the inviter's own open invitations. ``series_id``: the event stands for a time of that series; whoever is in the
    series is not invited anew, and such an event of theirs is counted with its series. Two people who invite somebody
    at the same moment may both take the last room: it is a bound on how much there is, and no promise."""
    from sqlalchemy import and_, exists, func, not_, or_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    new = [id_ for id_ in new if id_ != user.id]
    if not new:
        return
    may = in_reach(db, user, new, scope)
    already = {id_ for (id_,) in db.query(CalendarPerson.user_id).filter(
        CalendarPerson.event_id == series_id, CalendarPerson.user_id.in_(new))} if series_id else set()
    answered = exists().where(CalendarAnswer.event_id == CalendarPerson.event_id,
                              CalendarAnswer.user_id == CalendarPerson.user_id)
    place = aliased(CalendarPerson)
    with_its_series = exists().where(place.event_id == CalendarEvent.series_id,
                                     place.user_id == CalendarPerson.user_id)
    unanswered = and_(not_(answered), not_(with_its_series))
    full = {str(id_) for id_, all_, waiting in db.query(
        CalendarPerson.user_id,
        func.count().filter(or_(answered, and_(unanswered, CalendarEvent.state != CANCELLED))),
        func.count().filter(CalendarEvent.organiser_id == user.id, unanswered)).join(
            CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
            CalendarPerson.user_id.in_(new), CalendarEvent.made_by != CalendarPerson.user_id,
            CalendarEvent.month_to >= month_of(datetime.utcnow())).group_by(CalendarPerson.user_id)
        if all_ >= MOST_EVENTS or waiting >= MOST_OPEN_INVITATIONS}
    wrong = [str(id_) for id_ in new if str(id_) not in may or (str(id_) in full and id_ not in already)]
    if wrong:
        raise CalendarError(422, NOT_INVITED, "not_invited", people=wrong)
    today = datetime.utcnow().date()
    if book.invited_on != today:
        book.invited_on, book.invited = today, 0
    book.invited += len(new) - len(already)
    if book.invited > MOST_INVITED_A_DAY:
        raise CalendarError(429, f"You can invite {MOST_INVITED_A_DAY} people a day. Try again tomorrow.", "too_many")


def _check_times(save: Save) -> Tuple[int, int]:
    """The first and the last month of ``save``, whose times are ones an event can have."""
    ahead = month_of(datetime.utcnow()) + MOST_YEARS_AHEAD * 100
    ends = () if save.vote_ends is None else ((save.vote_ends, save.vote_ends, TAKES_PLACE),)
    for start, end, _what in (*save.times, *ends):
        whole = timedelta(days=1) if save.all_day and start is not save.vote_ends else timedelta(minutes=1)
        if (not EARLIEST <= start <= end or end - start > timedelta(days=MOST_DAYS_LONG)
                or (start - EARLIEST) % whole or (end - EARLIEST) % whole
                or (whole.days and start == end)):
            raise CalendarError(422, NOT_A_TIME, "not_a_time")
    if save.times:
        most = MOST_VOTE_TIMES if save.state == VOTE else MOST_TIMES
        if len(save.times) > most:
            raise CalendarError(422, f"An event can have at most {most} times.", "too_many_times")
        starts = [time[0] for time in save.times]
        if save.months is not None or any(one >= two for one, two in zip(starts, starts[1:])):
            raise CalendarError(422, NOT_A_TEXT, "not_sealed")
        months = (month_of(starts[0]), month_of(max(time[1] for time in save.times)))
    else:
        months = save.months or (0, 0)
        if (not months[0] <= months[1] or months[0] < month_of(EARLIEST)
                or any(not 1 <= month % 100 <= 12 for month in months)):
            raise CalendarError(422, NOT_A_TIME, "not_a_time")
    vote = save.state == VOTE
    if (vote and not (save.times and all(time[2] == TAKES_PLACE for time in save.times))) or (
            save.vote_ends is not None and not vote):
        raise CalendarError(422, NOT_A_TEXT, "not_sealed")
    last = max(months[1], month_of(save.vote_ends)) if save.vote_ends else months[1]
    if last > ahead or months[1] - months[0] > MOST_YEARS_AHEAD * 100:
        raise CalendarError(422, f"An event can be at most {MOST_YEARS_AHEAD} years ahead.", "too_far")
    return months


# --------------------------------------------------------------------------- the organiser

def _beside(event, save: Save) -> dict:
    """What the server holds beside the text, for the look inside it (calendar_format.open_event)."""
    return {"organiser": event.organiser_id, "id": event.id, "revision": event.revision, "readers": event.readers,
            "people": set(save.people), "times": list(save.times), "months": save.months, "all_day": event.all_day,
            "state": event.state, "vote_ends": event.vote_ends, "people_visible": event.people_visible,
            "series": event.series_id, "replaces": event.replaces, "asked": save.asked}


def _write(db, user, event, book, save: Save, *, scope: str, together: Optional[Points] = None) -> Done:
    """``save`` becomes ``event``, whose row is held or new and whose revision and readers are set. ``together``: it is
    one of several, for ``user`` alone, whose caller looks around all of them at what their calendar may hold
    (_within_their_space) and has read their key, given here."""
    from app.core.models import CalendarPerson, CalendarTime
    months = _check_times(save)
    if save.people.get(user.id) is None:
        if keys_of(db, [user.id]):
            raise CalendarError(422, NOT_A_TEXT, "not_sealed")
        raise CalendarError(422, "Set up your passphrase first.", "no_key")
    if len(save.people) > MOST_PEOPLE:
        raise CalendarError(422, f"An event can have at most {MOST_PEOPLE} people.", "too_many_people")
    is_new = event.sealed_text is None
    was = None if is_new else (event.state, event.all_day, (event.month_from, event.month_to))
    standing = {} if is_new else {row.user_id: row for row in db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.event_id == event.id)}
    if any(id_ not in save.people and id_ not in save.out for id_ in standing):
        raise CalendarError(409, CHANGED, "changed")
    new = [id_ for id_ in save.people if id_ not in standing]
    if new and save.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    past = {} if is_new else _past(db, event.id, new)
    stay = [id_ for id_ in save.people if id_ in standing and id_ != user.id]
    may = in_reach(db, user, stay, scope, in_it=True)
    if not may.issuperset(map(str, stay)):
        raise CalendarError(422, NOT_INVITED, "not_invited", people=[str(id_) for id_ in stay if str(id_) not in may])
    _check_invited(db, user, book, new, scope, event.series_id)
    points = _points_of(db, [*save.people]) if together is None else together
    _check_keys(db, cf.EVENT, save.people, points)
    sender = _sender(db, user, save.sender_key, points)
    text = cf.text_of(cf.EVENT, save.text)
    with _within_their_space(db, user) if together is None else contextlib.nullcontext():
        before = [] if is_new else _times_of(db, event.id)
        # Where only the months are told, the page alone knows that the time is another one.
        moved = save.asked == event.revision
        again = _asks_again(event, before, save, months) or moved
        asked = _answered(db, event) if again and not is_new else frozenset()
        taken = _take(db, event, save, again) if save.takes else None
        if again:
            event.asked_revision = event.revision
            event.was_at = _one_time(was, before, save)
        # 0 stands for 1 where answers went along (_take_along). What the text says is what every page counts by.
        if save.asked != max(1, event.asked_revision):
            raise CalendarError(409, CHANGED, "changed")
        if save.people_visible and not event.people_visible:
            event.open_since = event.revision
        event.sealed_text, event.text_sha384 = text, cf.text_sha384(text)
        event.state, event.vote_ends = save.state, save.vote_ends
        event.was_at = None if save.state == CANCELLED else event.was_at
        event.all_day, event.people_visible = save.all_day, save.people_visible
        event.month_from, event.month_to = months
        event.changed_at = datetime.utcnow()
        _keep_list(db, user, event, save.list, sender, points)
        event.bytes = (AN_EVENT + len(text) + len(event.list_text) + len(save.people) * A_PERSON
                       + len(save.times) * A_TIME)
        db.add(event)
        db.flush()
        if before != list(save.times):
            if before:
                db.query(CalendarTime).filter(CalendarTime.event_id == event.id).delete(synchronize_session=False)
            db.add_all([CalendarTime(event_id=event.id, starts_at=start, ends_at=end, what=what)
                        for start, end, what in save.times])
        gone = [row for id_, row in standing.items() if id_ not in save.people]
        _out(db, gone)
        for id_ in save.out - standing.keys():
            _close_way(db, event.id, id_)
        for id_, wrap in save.people.items():
            _wrap(standing.get(id_) or _place(db, event.id, id_, past.get(id_)), wrap, event.revision, sender)
    _check_moved(db, event, save, is_new)
    readers.settle(db, readers.Item(cs.EVENT, event.id, event.revision, text), event.readers, save.shown.key,
                   opens=lambda key, sealed: cf.open_event(key, sealed, _beside(event, save)), by=user.id)
    invited = {str(i) for i in new if i != user.id}
    return Done(event.id, {str(i) for i in (*save.people, *(row.user_id for row in gone))}, invited,
                _news(event.id, was, before, save, months, invited, {str(i) for i in stay}, asked, taken,
                      moved and not save.times))


def _take(db, event, save: Save, again: bool) -> str:
    """The time somebody suggested is the event's now, so that person has said yes to it: they are not asked again.
    Which time they suggested stands in their note alone, so this is the organiser's word until a page reads the note
    (static/js/calendar_desk.js). Only what they suggested to the event as it was, and nothing they said since. One
    that the organiser had put aside (KEPT) can still be taken."""
    from app.core.models import CalendarAnswer
    person, number = save.takes
    row = db.query(CalendarAnswer).populate_existing().filter(
        CalendarAnswer.event_id == event.id, CalendarAnswer.user_id == person,
        CalendarAnswer.time_at == ALL_TIMES).first()
    if (row is None or row.number != number or row.suggestion not in (MADE, KEPT) or row.revision < event.asked_revision
            or person not in save.people or save.state != PLANNED or len(save.times) != 1 or not again):
        raise CalendarError(409, CHANGED, "changed")
    row.answer, row.revision, row.suggestion = "yes", event.revision, TAKEN
    return str(person)


def _news(id_, was, before, save: Save, months, invited: Set[str], stay: Set[str],
          again: FrozenSet[str] = frozenset(), taken: Optional[str] = None, within: bool = False) -> List[News]:
    """What a save tells the people of the event. ``was``: its state, whether of whole days, and its months before;
    ``again``: those of them whose answers do not count any more, but for the one whose time was ``taken``.
    ``within``: the page says that it is at another time, and the months it told are the same."""
    now = datetime.utcnow()
    has = _ahead(save.times, months, now)
    had = _ahead(before, was[2], now) if was else set()
    if save.state == CANCELLED:
        return [News(OFF, id_, frozenset(stay))] if had and was[0] != CANCELLED else []
    news = [News(INVITED, id_, frozenset(invited))] if has and invited else []
    # A time that got an event of its own is told with that one.
    own = {start for start, _end, what in save.times if what == ON_ITS_OWN}
    had = {time for time in had if time[0] not in own}
    if stay and (had != has or (has and (within or was[:2] != (save.state, save.all_day)))):
        told = frozenset(stay - {taken})
        news.append(News(NEW_TIME, id_, told, told & again))
    if taken and has:
        news.append(News(TAKEN, id_, frozenset({taken})))
    return news


def _ahead(times, months, now: datetime) -> set:
    """What of an event is still to come: the times that begin after ``now``, or its months where it tells no times."""
    if not times:
        return {months} if months[1] >= month_of(now) else set()
    return {(start, end) for start, end, what in times if what == TAKES_PLACE and start > now}


def _off(db, ids, but) -> List[News]:
    """That the events ``ids`` do not take place, for everybody in them but their organiser ``but``: of those that were
    not cancelled before and have something to come. Read before they are."""
    from app.core.calendar_gone import to_come
    from app.core.models import CalendarEvent, CalendarPerson
    comes, _begun = to_come(datetime.utcnow())
    people: Dict[uuid.UUID, Set[str]] = {}
    for id_, person in db.query(CalendarEvent.id, CalendarPerson.user_id).join(
            CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
            CalendarEvent.id.in_(ids), CalendarEvent.state != CANCELLED, comes, CalendarPerson.user_id != but):
        people.setdefault(id_, set()).add(str(person))
    return [News(OFF, id_, frozenset(people[id_])) for id_ in sorted(people)]


def _times_of(db, event_id) -> list:
    from app.core.models import CalendarTime
    return [tuple(row) for row in db.query(CalendarTime.starts_at, CalendarTime.ends_at, CalendarTime.what).filter(
        CalendarTime.event_id == event_id).order_by(CalendarTime.starts_at)]


def _one_time(was, before, save: Save) -> Optional[datetime]:
    """When an event began that takes place at another time now, for whoever had answered it: where it had one time, and
    is of hours or of whole days as it was. Not where this save tells only the months: then no time is to stand here.
    ``was``: as for _news."""
    if not save.times:
        return None
    starts = [start for start, _end, what in before if what == TAKES_PLACE]
    return starts[0] if was and was[:2] == (PLANNED, save.all_day) and len(before) == len(starts) == 1 else None


def _asks_again(event, before, save: Save, months) -> bool:
    """Whether ``save`` gives the event a time it did not have. A time that is left out, or gets an event of its own,
    is none: whoever said yes to the others said it."""
    if event.all_day != save.all_day or bool(before) != bool(save.times):
        return True
    if not save.times:
        return (event.month_from, event.month_to) != months
    had = {time[:2] for time in before if time[2] == TAKES_PLACE}
    return any(tuple(time[:2]) not in had for time in save.times if time[2] == TAKES_PLACE)


def _answered(db, event, time_at: Optional[datetime] = None) -> FrozenSet[str]:
    """Who has answered ``event`` as it is now, or this time of it."""
    from app.core.models import CalendarAnswer
    rows = db.query(CalendarAnswer.user_id).filter(
        CalendarAnswer.event_id == event.id, CalendarAnswer.revision >= event.asked_revision)
    if time_at is not None:
        rows = rows.filter(CalendarAnswer.time_at.in_((time_at, ALL_TIMES)))
    return frozenset(str(row[0]) for row in rows.distinct())


def _keep_list(db, user, event, listed: Listed, sender: str, points: Optional[Points] = None) -> None:
    if (listed.number, listed.before) != ((event.list_number or 0) + 1, event.list_sha384):
        raise CalendarError(409, CHANGED, "changed")
    _check_keys(db, cf.LIST, {user.id: listed.key}, points)
    event.list_text = cf.text_of(cf.LIST, listed.text)
    event.list_sha384, event.list_number = cf.text_sha384(event.list_text), listed.number
    (event.list_key, event.list_key_sha384), event.list_sender_key = listed.key, sender


def _past(db, event_id, new) -> dict:
    """Of ``new``, who was in the event before. Somebody who left by themselves cannot be put back in."""
    from app.core.models import CalendarPastPerson
    past = {row.user_id: row for row in db.query(CalendarPastPerson).populate_existing().filter(
        CalendarPastPerson.event_id == event_id, CalendarPastPerson.user_id.in_(new))}
    left = [str(id_) for id_, row in past.items() if row.left_with is not None]
    if left:
        raise CalendarError(422, HAS_LEFT, "has_left", people=left)
    return past


def _place(db, event_id, user_id, past=None):
    """A new place for ``user_id``. The number of their answers goes on from where it was."""
    from app.core.models import CalendarPerson
    row = CalendarPerson(event_id=event_id, user_id=user_id, answer_no=past.answer_no if past else 0)
    db.add(row)
    if past is not None:
        db.delete(past)
    return row


KEY_OF_A_PLACE = ("sealed_key", "key_sha384", "key_revision", "sender_key")


def _out(db, places, **left) -> None:
    """These people's places go, with their answers. ``left``: they leave by themselves, so their key is kept for when
    they come back, with what else stands there (CalendarPastPerson). That is written first: by it a case that covers
    them tells who left from who was taken out (app/core/kept_calendar.py)."""
    from app.core.models import CalendarPastPerson, CalendarPerson
    for row in places:
        kept = {name: getattr(row, name) for name in KEY_OF_A_PLACE} if left else {}
        db.add(CalendarPastPerson(event_id=row.event_id, user_id=row.user_id, answer_no=row.answer_no, **left, **kept))
        db.expunge(row)
    db.flush()
    for row in places:
        db.query(CalendarPerson).filter(CalendarPerson.event_id == row.event_id,
                                        CalendarPerson.user_id == row.user_id).delete(synchronize_session=False)
    db.flush()


@says_who_reads
def create(db, user, event_id, save: Save, *, scope: str, series: Optional[Series] = None,
           replaces: Optional[datetime] = None) -> Done:
    """A new event, with the id its organiser's page sealed it under. ``series`` and ``replaces``: it stands for the
    time that begins then of that series, which is theirs too and is saved with it."""
    from sqlalchemy.exc import IntegrityError
    require(user)
    id_ = as_id(event_id)
    _check_new(db, user, id_, save)
    if (series is None) != (replaces is None):
        raise CalendarError(422, NOT_A_TEXT, "not_sealed")
    whole = _held(db, user, series.id, own=True)[0] if series else None
    if whole is not None and whole.series_id is not None:
        raise CalendarError(409, CHANGED, "changed")
    try:
        book = _turn(db, user)
        _check_count(db, user, 1)
        if whole is not None:
            _check_seen(whole, series.seen)
            _check_takes_place(db, whole.id, replaces)
        done = _add(db, user, id_, book, save, scope=scope, whole=whole, replaces=replaces)
        if whole is not None:
            moved = _is_moved(db, whole.id, replaces, save)
            done.news = _news_of_its_own(db, whole, replaces, moved, done.news)
            if not moved:
                _take_along(db, id_, whole, replaces, save)
            again = _save_again(db, user, whole, book, series.seen, series.save, scope=scope)
            done.tell |= again.tell
            done.news += again.news
        db.commit()
    except IntegrityError:
        db.rollback()
        _check_free(db, id_)
        raise CalendarError(409, NOT_SAVED, "changed") from None    # an account in it, or its series, went meanwhile
    return done


def _check_new(db, user, id_, save: Save) -> None:
    """What is asked of every new event before its organiser's calendar is held."""
    _check_free(db, id_)
    if save.state == CANCELLED:
        raise CalendarError(422, NOT_A_TEXT, "not_sealed")
    readers.check_new(cs.EVENT, save.shown.readers, person=user)


def _check_count(db, user, more: int) -> None:
    """``user``'s calendar, which is held, has room for ``more`` events."""
    from app.core.models import CalendarEvent
    if db.query(CalendarEvent).filter(CalendarEvent.organiser_id == user.id).count() + more > MOST_EVENTS:
        raise CalendarError(422, f"Your calendar holds {MOST_EVENTS:,} events. Delete some first.", "full")


def _add(db, user, id_, book, save: Save, *, scope: str, whole=None, replaces: Optional[datetime] = None,
         together: Optional[Points] = None) -> Done:
    """The new event ``id_``, while its organiser's calendar ``book`` is held."""
    from app.core.models import CalendarEvent
    return _write(db, user, CalendarEvent(
        id=id_, organiser_id=user.id, made_by=user.id, revision=1, asked_revision=1, open_since=1, list_number=0,
        readers=save.shown.readers, series_id=whole and whole.id, replaces=replaces), book, save, scope=scope,
        together=together)


class Brought(NamedTuple):
    """``again``: the same request came before, and nothing was written now."""
    ids: List[uuid.UUID]
    again: bool


@says_who_reads
def bring_in(db, user, events: Sequence[Tuple[uuid.UUID, Save, str]], *, scope: str) -> Brought:
    """Up to MOST_AT_ONCE new events (id, event, what they show ``user`` as) that ``user`` has alone, as a page brings
    them in from a calendar file: all of them, or none. Each is held to everything one new event is held to.

    A page that got no answer sends the same request again: where every one of these events is there with this very
    text, nothing is written and the answer is what it was."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import CalendarPerson
    require(user)
    if not 1 <= len(events) <= MOST_AT_ONCE or len({id_ for id_, _save, _as in events}) != len(events):
        raise CalendarError(422, f"Bring in at most {MOST_AT_ONCE} events at once.", "too_long")
    if any(save.state != PLANNED or set(save.people) != {user.id} for _id, save, _as in events):
        raise CalendarError(422, "Events are brought in for yourself alone.", "not_alone")
    ids = [id_ for id_, _save, _as in events]
    try:
        book = _turn(db, user)
        if _stand_already(db, user, events):
            db.rollback()
            return Brought(ids, True)
        _check_count(db, user, len(events))
        points = _points_of(db, [user.id])
        with _within_their_space(db, user):
            for id_, save, shows_as in events:
                _check_new(db, user, id_, save)
                _add(db, user, id_, book, save, scope=scope, together=points)
                if shows_as != "busy":
                    db.flush()
                    db.query(CalendarPerson).filter(CalendarPerson.event_id == id_).update(
                        {"shows_as": shows_as}, synchronize_session=False)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise CalendarError(409, CHANGED, "changed") from None
    return Brought(ids, False)


def _stand_already(db, user, events) -> bool:
    from app.core.models import CalendarEvent
    there = {id_: text for id_, text in db.query(CalendarEvent.id, CalendarEvent.text_sha384).filter(
        CalendarEvent.organiser_id == user.id, CalendarEvent.id.in_([id_ for id_, _save, _as in events]))}
    return len(there) == len(events) and all(
        there[id_] == cf.text_sha384(cf.text_of(cf.EVENT, save.text)) for id_, save, _as in events)


def _check_takes_place(db, series_id, replaces: datetime) -> None:
    """A time of a series gets an event of its own only while it takes place there. One that was left out does not come
    back with the answers people gave to the others."""
    from app.core.models import CalendarTime
    if db.query(CalendarTime.what).filter(CalendarTime.event_id == series_id,
                                          CalendarTime.starts_at == replaces).scalar() != TAKES_PLACE:
        raise CalendarError(409, TAKEN_OUT, "left_out")


def _is_moved(db, series_id, replaces: datetime, save: Save) -> bool:
    """Whether the new event for the time ``replaces`` of a series is at another time than that one: whole days in the
    place of the same hours are another time too, as they are where an event is saved again."""
    from app.core.models import CalendarEvent, CalendarTime
    all_day, ends = db.query(CalendarEvent.all_day, CalendarTime.ends_at).filter(
        CalendarEvent.id == series_id, CalendarTime.event_id == series_id, CalendarTime.starts_at == replaces).one()
    return (save.state, save.all_day) != (PLANNED, all_day) or [time[:2] for time in save.times] != [(replaces, ends)]


def _take_along(db, id_, whole, replaces: datetime, save: Save) -> None:
    """What the people of the new event ``id_`` said to the time ``replaces`` of its series ``whole`` stands for it too:
    it is at that very time, so nobody is asked again. Their notes go along as they are. A note stays bound to the
    series it was written to, and a page opens it as that (docs/design/vault-calendar-encryption-v1.md, 3.2).

    An answer the others in the series could not see gets a revision from before there was one that they can. So it is
    not shown to them here either, and still counts. What this adds to the storage of whoever answered is counted, and
    refuses the organiser nothing."""
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    said = {row.user_id: row for row in db.query(CalendarAnswer).populate_existing().filter(
        CalendarAnswer.event_id == whole.id, CalendarAnswer.user_id.in_(save.people),
        CalendarAnswer.revision >= whole.asked_revision, CalendarAnswer.time_at.in_((ALL_TIMES, replaces))).order_by(
        CalendarAnswer.time_at)}                        # one to that very time comes after one to all, and counts
    same = [column.name for column in CalendarAnswer.__table__.columns
            if column.name not in ("id", "event_id", "time_at", "revision")]
    for row in said.values():
        seen = whole.people_visible and row.revision >= whole.open_since
        along = CalendarAnswer(id=uuid.uuid4(), event_id=id_, time_at=ALL_TIMES, revision=1 if seen else 0,
                               **{name: getattr(row, name) for name in same})
        db.add(along)
        db.query(CalendarPerson).filter(CalendarPerson.event_id == id_, CalendarPerson.user_id == row.user_id).update(
            {"answer_no": row.number}, synchronize_session=False)
        if not seen:
            db.get(CalendarEvent, id_).asked_revision = 0
        if row.readers == readers.SERVER == save.shown.readers:
            readers.copy_along(db, readers.Item(cs.ANSWER, row.id, row.number, row.sealed_note), along.id)


def _news_of_its_own(db, whole, replaces: datetime, moved: bool, news: List[News]) -> List[News]:
    """``news`` of a new event for one time of the series ``whole``, as they are for those in the series already: no
    invitation, and a change only where the time is another one."""
    there, said = people_of(db, whole.id), _answered(db, whole, replaces)
    out = []
    for one in news:
        out += [one._replace(people=one.people - there)] + (
            [News(NEW_TIME, one.event_id, one.people & there, one.people & said)] if moved else [])
    return out


def _check_free(db, id_) -> None:
    """Asked before anything else is said of the request: whoever knows the id of somebody's event learns that it is
    one, and nothing of it. The id of a deleted event stays spent, or a text written for it could be shown again."""
    from app.core.models import CalendarEvent, RetiredObjectId
    if db.get(CalendarEvent, id_) is not None or db.get(RetiredObjectId, id_) is not None:
        raise CalendarError(409, "This event is there already. Reload the page.", "exists")


@says_who_reads
def change(db, user, event_id, seen: Seen, save: Save, *, scope: str, drops: Iterable[uuid.UUID] = ()) -> Done:
    """The event, sealed again: what it says, when it is and who is in it, all as ``save`` has it. A cancellation the
    organiser seals is one too. ``drops``: events that stood for times of it, deleted with this save."""
    from app.core.models import CalendarEvent
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    drops, tell = set(drops), set()
    # Held: only what stands for a time of this one. A save can name any id, and holds nobody else's event by that.
    its = [id_ for (id_,) in db.query(CalendarEvent.id).filter(
        CalendarEvent.series_id == event.id, CalendarEvent.id.in_(drops)).order_by(CalendarEvent.id).with_for_update(
        of=CalendarEvent)] if drops else []
    if len(its) != len(drops):
        raise CalendarError(409, CHANGED, "changed")
    off = _off(db, its, user.id) if its else []
    for id_ in its:
        tell |= people_of(db, id_)
    if its:
        db.query(CalendarEvent).filter(CalendarEvent.id.in_(its)).delete(synchronize_session=False)
    done = _save_again(db, user, event, _turn(db, user), seen, save, scope=scope)
    done.tell |= tell
    done.news += off
    db.commit()
    return done


def _save_again(db, user, event, book, seen: Seen, save: Save, *, scope: str) -> Done:
    if event.state == CANCELLED and save.state != CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    _check_seen(event, seen)
    readers.check_change(cs.EVENT, save.shown.readers, before=save.shown.before, standing=event.readers, person=user)
    if event.readers == readers.SERVER and save.shown.readers == readers.NOBODY:
        _drop_note_copies(db, event.id)
    event.revision += 1
    event.readers = save.shown.readers
    return _write(db, user, event, book, save, scope=scope)


def _drop_note_copies(db, event_id) -> None:
    """The server's copies of the notes to an event that the vault may not open any more."""
    from sqlalchemy import select
    from app.core.models import CalendarAnswer
    readers.drop_copies(db, cs.ANSWER, select(CalendarAnswer.id).where(CalendarAnswer.event_id == event_id))


def _check_moved(db, series, save: Save, is_new: bool) -> None:
    """The times of ``series`` that say they have an event of their own are those that have one."""
    from app.core.models import CalendarEvent
    moved = set() if is_new else {row[0] for row in db.query(CalendarEvent.replaces).filter(
        CalendarEvent.series_id == series.id)}
    if moved != {start for start, _end, what in save.times if what == ON_ITS_OWN}:
        raise CalendarError(409, MOVED_TIMES, "moved_times")


@says_who_reads
def add_people(db, user, event_id, seen: Seen, shown: Shown, people: Mapping[uuid.UUID, Optional[Wrapped]],
               sender_key: str, listed: Listed, *, scope: str) -> Done:
    """More people for the event as it stands, or its key for people in it who had none that opens it: nothing but the
    organiser's own list is sealed again. Each gets the key of the text their organiser's page has opened."""
    from app.core.models import CalendarPerson
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    _check_seen(event, seen)
    readers.check_beside(shown.readers, standing=event.readers)
    if shown.key is not None:
        raise readers.ReadersRefused(422, "copy_not_wanted", readers.COPY_NOT_WANTED)
    book = _turn(db, user)
    standing = {row.user_id: row for row in db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.event_id == event.id)}
    if any(wrap is None and id_ in standing for id_, wrap in people.items()):
        raise CalendarError(422, NOT_A_TEXT, "not_sealed")      # it would take the key they have from them
    new = [id_ for id_ in people if id_ not in standing]
    if len(standing) + len(new) > MOST_PEOPLE:
        raise CalendarError(422, f"An event can have at most {MOST_PEOPLE} people.", "too_many_people")
    past = _past(db, event.id, new)
    stay = [id_ for id_ in people if id_ in standing and id_ != user.id]
    may = in_reach(db, user, stay, scope, in_it=True)
    if not may.issuperset(map(str, stay)):
        raise CalendarError(422, NOT_INVITED, "not_invited", people=[str(id_) for id_ in stay if str(id_) not in may])
    _check_invited(db, user, book, new, scope, event.series_id)
    _check_keys(db, cf.EVENT, people)
    sender = _sender(db, user, sender_key)
    with _within_their_space(db, user):
        event.bytes += len(new) * A_PERSON - len(event.list_text)
        _keep_list(db, user, event, listed, sender)
        event.bytes += len(event.list_text)
        for id_, wrap in people.items():
            _wrap(standing.get(id_) or _place(db, event.id, id_, past.get(id_)), wrap, event.revision, sender)
    invited = {str(i) for i in new}
    news = _ahead(_times_of(db, event.id), (event.month_from, event.month_to), datetime.utcnow()) and invited
    seen_by_all = bool(new) and event.people_visible
    _new_marks(event, everybody=seen_by_all)
    for id_ in people:
        if id_ in standing:
            _mark_mine(standing[id_])
    db.commit()
    return Done(event.id, {str(i) for i in ((*standing, *new) if seen_by_all else (*people, user.id))},
                invited, [News(INVITED, event.id, frozenset(news))] if news else [])


def _mark_mine(person) -> None:
    from app.core.models import calendar_mark
    person.mark = calendar_mark()


def cancel(db, user, event_id) -> Done:
    """The event does not take place, says the vault: for an organiser whose page cannot seal it. It stays, crossed
    out, with what it said."""
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.state == CANCELLED:            # nobody is told a second time
        db.commit()
        return Done(event.id)
    off = _off(db, [event.id], user.id)
    event.state, event.vote_ends, event.was_at = CANCELLED, None, None
    event.changed_at = datetime.utcnow()
    _new_marks(event, everybody=True)
    db.commit()
    return Done(event.id, people_of(db, event.id), news=off)


def delete(db, user, event_id) -> Done:
    """The event and all that stood for its times are gone, for everybody. One that stands for a time of a series goes
    with a save of the series (``change``), which says what becomes of that time."""
    from app.core.models import CalendarEvent
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    if event.series_id is not None:
        raise CalendarError(409, "This event belongs to a series. Save the series with it.", "part_of_a_series")
    ids = [event.id, *(one.id for one in _held_of(db, event.id))]
    tell = set().union(*(people_of(db, one) for one in ids))
    done = Done(event.id, tell, news=_off(db, ids, user.id))
    db.query(CalendarEvent).filter(CalendarEvent.id == event.id).delete(synchronize_session=False)
    db.commit()
    return done


# --------------------------------------------------------------------------- what the invited do

@says_who_reads
def answer(db, user, event_id, seen: Seen, word: str, *, time_at: datetime = ALL_TIMES,
           note: Optional[Note] = None, suggests: bool = False) -> Done:
    """``user`` answers all of the event, which replaces what they said to single times of it, or one time. Whoever has
    an encryption key seals a note with it, so that the answer is theirs and not only the server's word. ``suggests``:
    the note suggests another time, which its organiser is told."""
    from app.core.models import CalendarAnswer, CalendarTime
    require(user)
    event, mine = _held(db, user, event_id, own=False)
    if event.organiser_id == user.id:
        raise CalendarError(409, "This is your own event.", "own_event")
    if event.organiser_id is None:
        raise CalendarError(409, NO_ORGANISER, "no_organiser")
    if event.state == CANCELLED:
        raise CalendarError(409, IS_CANCELLED, "cancelled")
    _check_seen(event, seen)
    if word not in ANSWERS or (time_at != ALL_TIMES and db.query(CalendarTime).filter(
            CalendarTime.event_id == event.id, CalendarTime.starts_at == time_at,
            CalendarTime.what == TAKES_PLACE).first() is None):
        raise CalendarError(422, "This is not an answer to this event.", "not_an_answer")
    if suggests and (note is None or word == "yes" or event.state != PLANNED or event.all_day):
        raise CalendarError(422, "This is not an answer to this event.", "not_an_answer")
    said = db.query(CalendarAnswer).filter(CalendarAnswer.event_id == event.id, CalendarAnswer.user_id == user.id)
    row = said.filter(CalendarAnswer.time_at == time_at).populate_existing().first()
    singles = said.filter(CalendarAnswer.time_at != ALL_TIMES)
    as_before = (row is not None and (row.answer, row.revision) == (word, event.revision)
                 and not (time_at == ALL_TIMES and singles.first() is not None))
    if note is None:
        if as_before and row.sealed_note is None:
            db.commit()
            return Done(event.id)
        if len(keys_of(db, [user.id, event.organiser_id])) == 2:
            raise CalendarError(422, "This answer needs a sealed note. Reload the page.", "note_needed")
    _turn(db, user)
    if time_at == ALL_TIMES:
        singles.delete(synchronize_session=False)
        if event.was_at and db.query(CalendarAnswer).filter(
                CalendarAnswer.event_id == event.id, CalendarAnswer.user_id != user.id,
                CalendarAnswer.revision < event.asked_revision).first() is None:
            event.was_at = None                             # nobody is left who has to know when it was before
    if row is None:
        row = CalendarAnswer(id=uuid.uuid4(), event_id=event.id, user_id=user.id, time_at=time_at)
    with _within_their_space(db, user):
        mine.answer_no += 1
        row.answer, row.revision, row.number = word, event.revision, mine.answer_no
        row.answered_at, row.suggestion = datetime.utcnow(), None
        text, key = _keep_note(db, user, event, row, note)
        row.suggestion = MADE if suggests else None
        db.add(row)
    if note is not None and _notes_too_long(db, event.id, user.id):
        raise CalendarError(422, "Your notes to this event are too long together. Shorten them.", "too_long")
    beside = {"event": event.id, "person": user.id, "number": row.number, "revision": event.revision, "answer": word,
              "time": cf.seconds(time_at), "readers": row.readers, "suggests": suggests}
    readers.settle(db, readers.Item(cs.ANSWER, row.id, row.number, text), row.readers or readers.NOBODY, key,
                   opens=lambda k, sealed: cf.open_note(k, sealed, beside), by=user.id)
    others = event.people_visible and not as_before
    _new_marks(event, everybody=others)
    _mark_mine(mine)
    comes = suggests and _ahead(_times_of(db, event.id), (event.month_from, event.month_to), datetime.utcnow())
    news = [News(SUGGESTED, event.id, frozenset({str(event.organiser_id)}))] if comes else []
    db.commit()
    return Done(event.id, _told(db, event, user) if others else {str(event.organiser_id), str(user.id)}, news=news)


def keep_time(db, user, event_id, person, number: int) -> Done:
    """``user`` keeps the time of their event as it is. ``person``, whose answer ``number`` suggests another one, is
    told so, and their answer stays. Only that very suggestion: with one they made since, nothing is done."""
    from app.core.models import CalendarAnswer, CalendarPerson, CalendarTime
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    row = db.query(CalendarAnswer).populate_existing().filter(
        CalendarAnswer.event_id == event.id, CalendarAnswer.user_id == as_id(person),
        CalendarAnswer.number == number).first()
    if row is None or row.suggestion not in (MADE, KEPT) or row.revision < event.asked_revision \
            or event.state != PLANNED:
        raise CalendarError(409, CHANGED, "changed")
    if row.suggestion == KEPT:              # nobody is told a second time
        db.commit()
        return Done(event.id)
    row.suggestion = KEPT
    _new_marks(event, everybody=False)
    _mark_mine(db.query(CalendarPerson).filter(CalendarPerson.event_id == event.id,
                                               CalendarPerson.user_id == row.user_id).one())
    news = []
    if _ahead(_times_of(db, event.id), (event.month_from, event.month_to), datetime.utcnow()):
        times = [row.time_at] if row.time_at != ALL_TIMES else [starts for (starts,) in db.query(
            CalendarTime.starts_at).filter(CalendarTime.event_id == event.id,
                                           CalendarTime.what == TAKES_PLACE).limit(2)]
        news.append(News(KEPT, event.id, frozenset({str(row.user_id)}), starts=times[0] if len(times) == 1 else None))
    tell = {str(user.id), str(row.user_id)}
    db.commit()
    return Done(event.id, tell, news=news)


def answers(*, older: bool = False):
    """What each person of an event said to each of its times, for a query over the three tables (CalendarPerson,
    CalendarEvent, CalendarTime): their word ("" for none), and what joins it to the query. An answer to the time comes
    before one to all of the event; one from before the times it has now is none. ``older``: then some from before still
    count, where they have said nothing since (what_counts)."""
    from sqlalchemy import and_, func
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    to_this, to_all = aliased(CalendarAnswer), aliased(CalendarAnswer)

    def said(one, time_at):
        return and_(one.event_id == CalendarPerson.event_id, one.user_id == CalendarPerson.user_id,
                    one.time_at == time_at, *([] if older else [one.revision >= CalendarEvent.asked_revision]))
    words = [to_this.answer, to_all.answer]
    if older:
        words = [what_counts(one, asked) for asked in (CalendarEvent.asked_revision, None)
                 for one in (to_this, to_all)]
    return func.coalesce(*words, ""), lambda rows: rows.outerjoin(
        to_this, said(to_this, CalendarTime.starts_at)).outerjoin(to_all, said(to_all, ALL_TIMES))


def what_counts(one, asked):
    """The word of the answer ``one`` if it was given to the revision ``asked`` or a later one. Without that, whenever
    they said it: a yes or a maybe, and what they said to one time alone, also a no. It is about that very time, and an
    answer to all would have taken it away. An older no to all is none."""
    from sqlalchemy import case, or_
    return case((one.revision >= asked if asked is not None else or_(
        one.answer.in_(("yes", "maybe")), one.time_at != ALL_TIMES), one.answer))


def takes_place(time=None):
    """The times at which an event takes place, for a query over it and its times (``time``: an alias of them): not one
    left out, nor one that has an event of its own, nor one cancelled when the organiser's account went."""
    from sqlalchemy import and_, or_
    from app.core.models import CalendarEvent, CalendarTime
    time = CalendarTime if time is None else time
    return and_(time.what == TAKES_PLACE, or_(
        CalendarEvent.cancelled_from.is_(None), time.starts_at <= CalendarEvent.cancelled_from))


def _keep_note(db, user, event, row, note: Optional[Note]) -> Tuple[bytes, Optional[bytes]]:
    """``note`` becomes the note of the answer ``row``, or it has none: its sealed text and its key for the server."""
    if note is None:
        row.sealed_note = row.readers = row.sender_key = None
        row.sealed_organiser_key = row.organiser_key_sha384 = row.sealed_own_key = row.own_key_sha384 = None
        return b"", None
    readers.check_beside(note.shown.readers, standing=event.readers)
    if note.number != row.number:
        raise CalendarError(409, CHANGED, "changed")
    _check_keys(db, cf.NOTE, {event.organiser_id: note.organiser_key, user.id: note.own_key})
    row.sender_key = _sender(db, user, note.own_key[1])
    row.sealed_note, row.readers = cf.text_of(cf.NOTE, note.text), event.readers
    row.sealed_organiser_key, row.organiser_key_sha384 = note.organiser_key
    row.sealed_own_key, row.own_key_sha384 = note.own_key
    return row.sealed_note, note.shown.key


def _notes_too_long(db, event_id, user_id) -> bool:
    """An answer without words is a note too, of cf.SHORTEST bytes. Those are not counted, or somebody who answers each
    time of a long series would be told to shorten what is empty."""
    from sqlalchemy import func
    from app.core.models import CalendarAnswer
    return (db.query(func.sum(length(db, CalendarAnswer.sealed_note) - cf.SHORTEST)).filter(
        CalendarAnswer.event_id == event_id, CalendarAnswer.user_id == user_id).scalar() or 0) > MOST_NOTE_BYTES


def keep_mine(db, user, event_id, *, shows_as: str, reminder_minutes: Optional[int]) -> Done:
    """How ``user`` has the event in their own calendar: busy or free, and how long before they are reminded."""
    require(user)
    event, mine = _held(db, user, event_id, own=False)
    mine.shows_as, mine.reminder_minutes = shows_as, reminder_minutes
    _mark_mine(mine)
    db.commit()
    return Done(event.id, {str(user.id)})


def leave(db, user, event_id) -> Done:
    """``user`` is not in the event any more, nor in those that stand for its times: their place, answers and notes go.
    The organiser is told that they left, and only they can come back."""
    require(user)
    event, _mine = _held(db, user, event_id, own=False)
    if event.organiser_id == user.id:
        raise CalendarError(409, "This is your own event.", "own_event")
    _left, tell = _leave(db, user, [event, *_held_of(db, event.id)], lambda _one: event.id)
    done = Done(event.id, tell)                             # before the commit: the event can be gone with the last one
    db.commit()
    return done


def _leave(db, user, events, with_) -> Tuple[List[uuid.UUID], Set[str]]:
    """``user`` has no place in ``events``, which are held, any more; ``with_(event)``: with which one they left it.
    Which of them they were still in, and whose open pages to tell."""
    from sqlalchemy import func
    from app.core import calendar_gone
    from app.core.models import CalendarPerson, CalendarTime
    rows = {row.event_id: row for row in db.query(CalendarPerson).populate_existing().filter(
        CalendarPerson.user_id == user.id, CalendarPerson.event_id.in_([one.id for one in events]))}
    first = dict(tuple(row) for row in db.query(CalendarTime.event_id, func.min(CalendarTime.starts_at)).filter(
        CalendarTime.event_id.in_([*rows])).group_by(CalendarTime.event_id))
    tell = {str(user.id)} if rows else set()
    for one in events:
        if one.id in rows:
            _out(db, [rows[one.id]], left_with=with_(one), first_at=first.get(one.id), first_month=one.month_from)
            _new_marks(one, everybody=one.people_visible)
            tell |= _told(db, one, user)
    if any(one.organiser_id is None for one in events):
        db.flush()
        calendar_gone.clear(db)
    return [*rows], tell


class LeftAll(NamedTuple):
    """``count``: how many they were in until then; two requests at once count none twice. ``more``: there are others,
    for the same request again. ``tell``: whose open pages have something to read."""
    count: int
    more: bool
    tell: Set[str]


def leave_all(db, user, organiser_id) -> LeftAll:
    """``user`` leaves every event that ``organiser_id`` made, whatever became of it, at most MOST_LEFT_AT_ONCE in one
    request: for somebody whose calendar another one fills. As ``leave`` does for one: they can come back to each."""
    from app.core.models import CalendarEvent, CalendarPerson
    require(user)
    if as_id(organiser_id) == user.id:
        raise CalendarError(409, "These are your own events.", "own_event")
    _as_whom(db, user)
    theirs = db.query(CalendarEvent).join(CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == user.id, CalendarEvent.made_by == as_id(organiser_id)).order_by(
        CalendarEvent.series_id.isnot(None), CalendarEvent.id)
    ids = [id_ for (id_,) in theirs.with_entities(CalendarEvent.id).limit(MOST_LEFT_AT_ONCE + 1)]
    # An event for one time of a series that comes with a later request is left with the series all the same (with_).
    if ids:
        hold_all(db, CalendarEvent.id.in_(ids[:MOST_LEFT_AT_ONCE]))
    events = theirs.filter(CalendarEvent.id.in_(ids[:MOST_LEFT_AT_ONCE])).populate_existing().all() if ids else []
    left, tell = _leave(db, user, events, _left_with(db, user, events)) if events else ([], set())
    db.commit()
    return LeftAll(len(left), len(ids) > MOST_LEFT_AT_ONCE, tell)


def _left_with(db, user, events):
    """For each of ``events`` the event it is left with: its series, where they are in that or left it by themselves,
    else itself."""
    from app.core.models import CalendarPastPerson, CalendarPerson
    series = {one.series_id for one in events if one.series_id is not None}
    its = {id_ for (id_,) in db.query(CalendarPerson.event_id).filter(
        CalendarPerson.user_id == user.id, CalendarPerson.event_id.in_(series))} | {
        id_ for (id_,) in db.query(CalendarPastPerson.event_id).filter(
            CalendarPastPerson.user_id == user.id, CalendarPastPerson.event_id.in_(series),
            CalendarPastPerson.left_with == CalendarPastPerson.event_id)}
    return lambda one: one.series_id if one.series_id in its else one.id


def _held_of(db, series_id) -> list:
    """The events that stand for times of ``series_id``, whose row is held already, held as well."""
    from app.core.models import CalendarEvent
    return db.query(CalendarEvent).populate_existing().filter(CalendarEvent.series_id == series_id).order_by(
        CalendarEvent.id).with_for_update(of=CalendarEvent).all()


def come_back(db, user, event_id, *, scope: str) -> Done:
    """``user`` left the event and is in it again, as long as it is there, its organiser may still reach them and did
    not close the way: with the key they had, where it opens what there is now; else their organiser's page gives them
    one. What they had answered is not there any more. One answer for every reason why they cannot: an event does not
    say how many are in it where that is hidden, nor what its organiser chose."""
    from app.core.models import CalendarEvent, CalendarPastPerson, CalendarPerson, User
    require(user)
    _as_whom(db, user)
    id_ = as_id(event_id)
    left = db.query(CalendarPastPerson.event_id).filter(
        CalendarPastPerson.user_id == user.id, CalendarPastPerson.left_with == id_)
    series = [row[0] for row in db.query(CalendarEvent.series_id).filter(
        CalendarEvent.id.in_(left), CalendarEvent.series_id.isnot(None)).distinct()]
    for one in sorted({*series, *(row[0] for row in left)}, key=lambda one: (one not in series, one != id_, one)):
        _hold(db, one)
    rows = db.query(CalendarPastPerson).populate_existing().filter(
        CalendarPastPerson.user_id == user.id, CalendarPastPerson.left_with == id_).all()
    if id_ not in {row.event_id for row in rows} or any(row.closed for row in rows):
        raise CalendarError(404, NO_WAY_BACK)
    organiser = db.query(User).join(CalendarEvent, CalendarEvent.organiser_id == User.id).filter(
        CalendarEvent.id == id_).first()
    if organiser is None or not in_reach(db, organiser, [user.id], scope):
        raise CalendarError(404, NO_WAY_BACK)
    tell = {str(user.id)}
    for row in rows:
        event = db.get(CalendarEvent, row.event_id, populate_existing=True)
        if db.query(CalendarPerson).filter(CalendarPerson.event_id == event.id).count() >= MOST_PEOPLE:
            raise CalendarError(404, NO_WAY_BACK)
        kept = {name: getattr(row, name) for name in KEY_OF_A_PLACE} if row.key_revision == event.revision else {}
        db.add(CalendarPerson(event_id=event.id, user_id=user.id, answer_no=row.answer_no, **kept))
        db.delete(row)
        db.flush()
        _new_marks(event, everybody=event.people_visible)
        tell |= _told(db, event, user)
    db.commit()
    return Done(id_, tell)


def way_back(db, user, event_id, person, *, open_: bool) -> Done:
    """Whether ``person``, who left ``user``'s event by themselves, can come back to it, and to what they left with it.
    Closed, nobody can bring them back either: they left, and are not invited again."""
    require(user)
    event, _mine = _held(db, user, event_id, own=True)
    changed = _close_way(db, event.id, as_id(person), open_=open_)
    if changed is None:                     # they are back already
        raise CalendarError(409, CHANGED, "changed")
    if changed:
        _new_marks(event, everybody=False)
    db.commit()
    return Done(event.id, {str(user.id)} if changed else set())


def _close_way(db, event_id, person, *, open_: bool = False) -> Optional[int]:
    """Whoever left ``event_id``, which is held with its series, by themselves cannot come back to it and to what they
    left with it, or can again. How many rows that changed; None: they did not leave it by themselves."""
    from app.core.models import CalendarPastPerson
    row = db.query(CalendarPastPerson).populate_existing().filter(
        CalendarPastPerson.event_id == event_id, CalendarPastPerson.user_id == person,
        CalendarPastPerson.left_with.isnot(None)).first()
    if row is None:
        return None
    # What they left with it is this event or its series: held, both, and so by whoever comes back.
    return db.query(CalendarPastPerson).filter(
        CalendarPastPerson.user_id == row.user_id, CalendarPastPerson.left_with == row.left_with,
        CalendarPastPerson.closed.is_(open_)).update({"closed": not open_}, synchronize_session=False)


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


def keep_habits(db, user, habits: Habits) -> None:
    require(user)
    if habits.zone is not None and not _is_zone(habits.zone):
        raise CalendarError(422, "This time zone is not known.", "not_a_zone")
    row = _turn(db, user)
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


@says_who_reads
def keep_book(db, user, seen: Seen, text: str, wrap: Wrapped) -> int:
    """The sealed part of ``user``'s calendar (the names of their kinds of event, which event has which): one text and
    its key, for nobody but them. The revision it is now."""
    require(user)
    row = _turn(db, user)
    _check_seen(row, seen, "Your calendar was changed meanwhile. Nothing was saved.")
    _check_keys(db, cf.BOOK, {user.id: wrap})
    with _within_their_space(db, user):
        row.sealed_text = cf.text_of(cf.BOOK, text)
        row.text_sha384 = cf.text_sha384(row.sealed_text)
        (row.sealed_key, row.key_sha384), row.sender_key = wrap, _sender(db, user, wrap[1])
        row.revision += 1
        row.changed_at = datetime.utcnow()
    db.commit()
    return row.revision


# --------------------------------------------------------------------------- telling

def nudge(user_ids: Iterable[str], event_id=None) -> None:
    """The open pages of ``user_ids`` are told that ``event_id`` is another one, or, without one, that several are: its
    id, nothing else. Best-effort: a page that hears nothing asks again when it is opened."""
    publish({"event_id": str(event_id) if event_id else None, "owner_user_id": uid} for uid in sorted(user_ids))


def publish(frames: Iterable[dict]) -> None:
    """Calendar frames for the open pages of their owners, in one round trip. Best-effort."""
    import json
    from app.core import socket_frames
    try:
        from app.api.api_server import _guarded_publish_many
        frames = [{"type": "calendar", **frame} for frame in frames]
        _guarded_publish_many(socket_frames.EVENTS_CHANNEL, [json.dumps(frame) for frame in frames])
    except Exception as exc:  # noqa: BLE001 -- what was done stands
        print(f"⚠ calendar nudge not published: {type(exc).__name__}")
