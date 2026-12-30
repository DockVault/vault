"""Reminders of events: a word to each person before an event of theirs begins.

Every full minute one process of the deployment (app/core/one_at_a_time.py) asks which times begin so long from now as
somebody wants to be told before. The server knows when an event is and who is in it, and nothing of what it is: a
reminder says "in 10 minutes", and the person's page, which can open the event, shows what (static/js/calendar.js).
Where an event gave the server only its months nobody is reminded.

- Who: everybody in the event, its organiser too, but those who said no to that time or to all of it; asked again when
  the notice is sent (still_wanted). Nobody of a vote or of something cancelled, and nobody whose account has no
  calendar (calendar.refusal).
- How often: whoever organises it, or said yes or maybe, of each time. A yes or a maybe from before the event got a new
  time counts here too, though they are asked again: somebody who wanted to come is better told once too often than not
  at all. So does a no to one time that is still there. Of one event nobody is told more often than once in BETWEEN for
  the same time ahead ("in 10 minutes" does not hold back "tomorrow"). What is held back comes after that, if it has
  not begun by then and is not LATE; of an event with more times than that in one hour, some are never told. Whoever
  has not answered is told of the first time alone that begins after they were invited, once, also where they say yes
  because of it: an invitation nobody asked for does not make their phone sound day and night. An event that stands for
  a time of a series counts as that series: for what was answered, where it has no answer of its own, and for how
  often.
- When: as the person set it for the event, else as their calendar says, always one of AHEAD. A whole day has no
  moment: it is counted from when the person begins to work (CalendarBook), in the time zone they gave, and without one
  the server cannot know their day and does not remind them of it.
- Once, and at one place at least: what is told is written down first (the notice ledger, one row for each person, time
  and choice), and the person's open pages hear of it at once. A second row says that nobody knows of anywhere where
  it was told (unsent). A page in front of the person takes that row away once it has shown the reminder (shown), and
  whoever sends it to their devices puts it out of the looks' sight right before one of them is asked (take).
  While the row is in sight, each look offers the reminder again, to the pages and to the devices, with the words that
  are right by then and for as long as it is of use: whether a page was closed, no room was found, the process ended,
  or the person comes only now. Where a device's push service did not take it the row comes back in sight (put_back),
  unless a page has shown the reminder meanwhile, and the next look asks that device alone (push_notices._Reminders). A
  page that has shown it lets it pass (``once``), so two processes, a restart or a slow minute tell nobody twice. Only
  what is on its way at the very moment a process is killed is lost: it is not sent twice either
  (docs/resource-budgets.md).
- Not late: after a pause what was missed is told while it is of use: at most LATE after its moment, and not later than
  AFTER_BEGIN after the event began. An event made or moved after its moment is not told: those in it learn that it
  was.
- After a start the first look waits PAGES_BACK seconds: the pages of a vault that was restarted come back one after
  another, and what is told before reaches none of them. What fell due meanwhile is told then, once.
- A vote about to end: those who have no answer to the times it has now are told once, a day before its end, or an hour
  before where it was opened, or changed, less than two days before (votes). In the bell too: it asks for something.
- Many at once: they are told in handfuls of HANDFUL, with a pause of SPREAD seconds between two while the minute lasts.
  What is due is read PAGE at a time, not anew for each handful; whether a handful is still to be told is asked again
  right before it is, as somebody may have said no meanwhile (_there_still).

What was looked at last, and since when something is held back, is remembered only to look at less; it decides nothing.
"""
from __future__ import annotations

import asyncio
import hashlib
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from typing import AbstractSet, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple
from zoneinfo import ZoneInfo

from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import calendar_settings as cs

EVERY = 60
# How long before an event somebody may be told, in minutes: what the page offers (static/js/calendar_form.js REMIND).
AHEAD = (0, 5, 10, 15, 30, 60, 1440, 10080)
NOT_AT_ALL = -1
UNLESS_SAID = 10
LATE = timedelta(minutes=60)
AFTER_BEGIN = timedelta(minutes=5)
# An event that is made, or gets another time, this long after a reminder's moment is still told: the look at that
# moment may not have come yet (_there_in_time).
JUST_SAVED = timedelta(minutes=2)
OVERLAP = timedelta(minutes=2)
HANDFUL = 50
PAGE = 2000
SPREAD = 2.0
SPREAD_MOST = 45.0
# How long the pages of a vault that was restarted take to come back at most (static/js/app.js, the waits between two
# tries), and a little for the way: before that nobody would hear.
PAGES_BACK = 65
KEY = "calendar"
A_DAY, AN_HOUR = timedelta(days=1), timedelta(hours=1)
# Of one event nobody is told more often, for the same time ahead. The looks come at full minutes, but not to the
# second (A_BIT).
BETWEEN, A_BIT = timedelta(minutes=15), timedelta(seconds=30)
FIRST = "first"                      # what the ledger has for somebody who has not answered, in place of a time
UNSENT = f"{KEY}:unsent"             # before an event and one time of it: nobody knows yet that it was told anywhere
# While a device of the person is asked, that row is dated so long before its look: no look finds it there (take).
ASKED = A_DAY
# "Tomorrow" is wrong once it is: how long a browser's push service may keep such a word at most.
KEPT = timedelta(hours=6)


class Due(NamedTuple):
    """One reminder: to whom, of which time of which event, how long before they wanted it, and how soon that is."""
    user_id: uuid.UUID
    event_id: uuid.UUID
    starts_at: datetime
    ahead: int
    says: str
    until: datetime                  # from then on it is of no use
    whole_id: uuid.UUID              # the series the event stands for a time of, or the event
    moment: datetime                 # when they were to be told
    held_until: datetime             # held back, it is told until then: until it begins, or its day is over
    answered: bool = True            # they organise it, or said yes or maybe

    @property
    def keys(self) -> Tuple[str, ...]:
        """What the ledger gets, and what must not stand there yet. For somebody who has not answered the time as well:
        they may answer now, and have been told of it."""
        time_ = f"{_of(self.whole_id)}:{self.event_id}:{cf.seconds(self.starts_at)}:{self.ahead}"
        return (time_,) if self.answered else (f"{_of(self.whole_id)}:{FIRST}", time_)

    @property
    def unsent(self) -> Tuple[uuid.UUID, str]:
        return self.user_id, unsent(self.event_id, cf.seconds(self.starts_at))

    @property
    def once(self) -> str:
        return once(self.event_id, cf.seconds(self.starts_at), self.ahead)


def _of(whole_id) -> str:
    return f"{KEY}:{whole_id}"


def unsent(event_id, starts: int) -> str:
    """What the ledger has until a reminder of that time was shown by a page or goes to the person's devices, whatever
    they wished: of two that wait the later one is told."""
    return f"{UNSENT}:{event_id}:{starts}"


def once(event_id, starts: int, ahead: int) -> str:
    """What a page and the cache know a reminder by when it comes again. It says nothing of the event or of when it
    is."""
    return hashlib.sha256(f"{event_id}:{starts}:{ahead}".encode()).hexdigest()[:16]


def on() -> bool:
    """Whether anybody is reminded here: there is a calendar, and it saves events."""
    return cf.READY and cs.enabled()


# --------------------------------------------------------------------------- how soon

def soon(starts: datetime, now: datetime, ahead: int, zone: Optional[ZoneInfo] = None) -> str:
    """How soon something with a time of the clock begins, in words. Told in time it is what the person asked for. A day
    or more is said by the two dates in their ``zone``: where the clocks change, 24 hours before a quarter past midnight
    is not the day before."""
    left = starts - now
    minutes = ahead if timedelta(minutes=ahead) - left < JUST_SAVED else round(left.total_seconds() / 60)
    if minutes <= 0:
        return "now"
    if minutes < 60:
        return "in 1 minute" if minutes == 1 else f"in {minutes} minutes"
    hours = round(minutes / 60)
    if hours < 24:
        return "in 1 hour" if hours == 1 else f"in {hours} hours"
    return in_days((_day_there(starts, zone) - _day_there(now, zone)).days if zone else round(hours / 24))


def in_days(days: int) -> str:
    return {0: "today", 1: "tomorrow", 7: "in a week"}.get(days, f"in {days} days")


def work_begins(day: date, minute: int, zone: ZoneInfo) -> datetime:
    """When somebody who begins to work at ``minute`` of the day does so on ``day``, in UTC."""
    local = datetime(day.year, day.month, day.day, minute // 60, minute % 60, tzinfo=zone)
    return local.astimezone(timezone.utc).replace(tzinfo=None)


# --------------------------------------------------------------------------- what is due

def _to_its_series():
    """For an event that stands for a time of a series: what its person said to that time, or to all, of the series. (An
    answer to all takes those to single times away, so one to that time is never older.)"""
    from sqlalchemy import func, or_, select
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    said, series = aliased(CalendarAnswer), aliased(CalendarEvent)
    since, ever = cal.what_counts(said, series.asked_revision), cal.what_counts(said, None)
    return select(func.coalesce(since, ever)).join(series, series.id == said.event_id).where(
        said.event_id == CalendarEvent.series_id, said.user_id == CalendarPerson.user_id,
        or_(said.time_at == CalendarEvent.replaces, said.time_at == cal.ALL_TIMES),
        func.coalesce(since, ever).isnot(None)).order_by(said.time_at.desc()).limit(1).correlate(
        CalendarEvent, CalendarPerson).scalar_subquery()


def _those(db, *more):
    """The times at which events take place with each person of them who is to be told of them, and what is asked of
    them."""
    from sqlalchemy import and_, exists, func, not_, or_
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarBook, CalendarEvent, CalendarPerson, CalendarTime
    its_own, with_answers = cal.answers(older=True)
    word = func.coalesce(func.nullif(its_own, ""), _to_its_series(), "")
    answered = or_(CalendarEvent.organiser_id == CalendarPerson.user_id, word != "")
    earlier = aliased(CalendarTime)
    first = not_(exists().where(earlier.event_id == CalendarEvent.id, cal.takes_place(earlier),
                                earlier.starts_at < CalendarTime.starts_at,
                                earlier.starts_at > CalendarPerson.added_at))
    ahead = func.coalesce(CalendarPerson.reminder_minutes, CalendarBook.reminder_minutes, UNLESS_SAID)
    rows = with_answers(db.query(
        CalendarTime.starts_at, CalendarPerson.event_id, CalendarPerson.user_id, CalendarPerson.added_at,
        CalendarEvent.changed_at, CalendarEvent.revision, CalendarEvent.asked_revision, answered.label("answered"),
        CalendarBook.zone,
        func.coalesce(CalendarEvent.series_id, CalendarEvent.id).label("whole_id")).select_from(CalendarTime).join(
        CalendarEvent, CalendarEvent.id == CalendarTime.event_id).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).outerjoin(
        CalendarBook, CalendarBook.user_id == CalendarPerson.user_id))
    return rows.filter(CalendarEvent.state == cal.PLANNED, cal.takes_place(), word != "no", or_(answered, first),
                       *more), ahead


def _in_handfuls(rows) -> Iterable[list]:
    """``rows`` of _those in order, HANDFUL at a time. They are read PAGE at a time, each page from the last row of the
    one before it on."""
    from sqlalchemy import tuple_
    from app.core.models import CalendarPerson, CalendarTime
    order = CalendarTime.starts_at, CalendarPerson.event_id, CalendarPerson.user_id
    after = None
    while True:
        page = (rows if after is None else rows.filter(tuple_(*order) > tuple_(*after))).order_by(*order).limit(
            PAGE).all()
        for n in range(0, len(page), HANDFUL):
            yield page[n:n + HANDFUL]
        if len(page) < PAGE:
            return
        after = page[-1].starts_at, page[-1].event_id, page[-1].user_id


def due(db, first: datetime, now: datetime, waiting: AbstractSet = frozenset()) -> Iterable[List[Due]]:
    """What is due after ``first`` and up to ``now``, the soonest events first, in handfuls. ``waiting``: what an
    earlier look found due and nobody has been told yet (_waiting)."""
    from app.core.models import CalendarEvent, CalendarTime
    days = _their_days(db)
    rows, wanted = _those(db)                      # put together once: that takes longer than most of the reading
    for ahead in AHEAD:
        before = timedelta(minutes=ahead)
        kept = KEPT if before >= A_DAY else LATE + A_DAY
        for some in _in_handfuls(rows.filter(
                wanted == ahead, CalendarEvent.all_day.is_(False), CalendarTime.starts_at > first + before,
                CalendarTime.starts_at <= now + before, CalendarTime.starts_at > now - AFTER_BEGIN)):
            yield [Due(row.user_id, row.event_id, row.starts_at, ahead,
                       soon(row.starts_at, now, ahead, _zone(row.zone)),
                       min(row.starts_at + AFTER_BEGIN, now + kept), row.whole_id, row.starts_at - before,
                       row.starts_at, row.answered)
                   for row in some if _there_in_time(row, row.starts_at - before, waiting)]
        yield from _whole_days(rows.filter(wanted == ahead), days, ahead, first, now, waiting)


def _there_in_time(row, moment: datetime, waiting: AbstractSet) -> bool:
    """Whether the person was in the event, and it was at that time, when they were to be told. Not everything saved
    later takes a reminder away: other words leave the time as it was (CalendarEvent.asked_revision), and what waits
    already was in time when it was found due."""
    since = max(row.added_at, row.changed_at) if row.asked_revision == row.revision else row.added_at
    return since <= moment + JUST_SAVED or (row.user_id, unsent(row.event_id, cf.seconds(row.starts_at))) in waiting


def _their_days(db) -> List[Tuple[str, ZoneInfo, int]]:
    """Every time zone with every minute of the day at which somebody in it begins to work."""
    from app.core.models import CalendarBook
    found = []
    for name, minute in db.query(CalendarBook.zone, CalendarBook.work_from).filter(
            CalendarBook.zone.isnot(None)).distinct().order_by(CalendarBook.zone, CalendarBook.work_from):
        zone = _zone(name)
        if zone is not None:
            found.append((name, zone, minute))
    return found


def _zone(name: Optional[str]) -> Optional[ZoneInfo]:
    """None where they gave none, or one that this server's list of zones does not have."""
    try:
        return ZoneInfo(name) if name else None
    except (KeyError, ValueError, OSError):
        return None


def _whole_days(rows, days, ahead: int, first: datetime, now: datetime, waiting: AbstractSet) -> Iterable[List[Due]]:
    """A day before is the day before, at the hour they begin to work: 23 or 25 hours, where the clocks change."""
    from app.core.models import CalendarBook, CalendarEvent, CalendarTime
    whole, rest = ahead // 1440, timedelta(minutes=ahead % 1440)
    for name, zone, minute in days:
        today = _day_there(now, zone)
        begins = _day_there(now + rest, zone)
        moment = work_begins(begins, minute, zone) - rest
        if moment > now:
            begins -= A_DAY
            moment = work_begins(begins, minute, zone) - rest
        day = begins + timedelta(days=whole)
        if moment <= first or day < today:              # a look that comes past midnight: that day is over
            continue
        over = work_begins(today + A_DAY, 0, zone)
        for some in _in_handfuls(rows.filter(
                CalendarEvent.all_day.is_(True), CalendarBook.zone == name, CalendarBook.work_from == minute,
                CalendarTime.starts_at == datetime(day.year, day.month, day.day))):
            yield [Due(row.user_id, row.event_id, row.starts_at, ahead, in_days((day - today).days), over,
                       row.whole_id, moment, over, row.answered)
                   for row in some if _there_in_time(row, moment, waiting)]


def _day_there(moment: datetime, zone: ZoneInfo) -> date:
    return moment.replace(tzinfo=timezone.utc).astimezone(zone).date()


def still_wanted(db, about: Iterable[Tuple[str, str, int]]) -> Set[str]:
    """Of the people in ``about`` (person, event, which time of it), those who are to be told at this moment: in the
    event, not with a no, at a time at which it still takes place, and with a calendar."""
    from app.core.models import User
    about = {(uuid.UUID(person), uuid.UUID(event), starts) for person, event, starts in about}
    if not about or not on():
        return set()
    people = {person for person, _event, _starts in _there_still(db, about)}
    return {str(user.id) for user in db.query(User).filter(User.id.in_(people)) if cal.refusal(user) is None}


def _there_still(db, about: Set[Tuple[uuid.UUID, uuid.UUID, int]]) -> Set[Tuple[uuid.UUID, uuid.UUID, int]]:
    """Of ``about`` (person, event, which time of it), what is to be told at this moment, whatever their accounts."""
    from app.core.models import CalendarPerson
    rows, _wanted = _those(db, CalendarPerson.event_id.in_({event for _p, event, _s in about}),
                           CalendarPerson.user_id.in_({person for person, _e, _s in about}))
    return about & {(row.user_id, row.event_id, cf.seconds(row.starts_at)) for row in rows}


# --------------------------------------------------------------------------- telling

class Told:
    """When some people were told of which events, and how long ahead, not long before ``now``, and of which of that
    nobody knows yet that it was told anywhere."""

    def __init__(self, db, people, keys, now: datetime):
        from sqlalchemy import or_
        from app.core.models import NoticeLedger
        self.keys, self.when, self.unsent = set(), {}, {}
        for user_id, key, at in db.query(
                NoticeLedger.user_id, NoticeLedger.dedup_key, NoticeLedger.created_at).filter(
                NoticeLedger.user_id.in_(people), NoticeLedger.dedup_key.like(f"{KEY}:%"),
                or_(NoticeLedger.dedup_key.in_(keys), NoticeLedger.created_at > now - LATE - BETWEEN)):
            if key.startswith(f"{UNSENT}:"):
                self.unsent[cal.as_id(user_id), key] = at
                continue
            self.keys.add((cal.as_id(user_id), key))
            self.add(cal.as_id(user_id), key, at)

    def add(self, user_id, key: str, at: datetime) -> None:
        whole_id, ahead = key.split(":")[1], key.rsplit(":", 1)[1]
        self.when.setdefault((user_id, whole_id, ahead), []).append(at)

    def since(self, one: Due, moment: datetime) -> bool:
        """Whether somebody was told of the event of ``one``, for the same time ahead, after ``moment``. The one word to
        who has not answered counts for every time ahead."""
        return any(at > moment for ahead in (str(one.ahead), FIRST)
                   for at in self.when.get((one.user_id, str(one.whole_id), ahead), ()))


class Claimed(NamedTuple):
    now: List[Due]                   # to be told now, and written down as told
    again: List[Due]                 # offered by an earlier look, but not shown by a page or sent to a device since
    held: List[Due]                  # held back: the person was told of the event less than BETWEEN before


def _rows(db, those: Iterable[Tuple[uuid.UUID, str]], at: datetime):
    """An insert of ``those`` (person, key) into the ledger, as written at ``at``."""
    from app.core.models import NoticeLedger
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert(NoticeLedger).values([
        {"id": uuid.uuid4(), "user_id": user_id, "dedup_key": key, "created_at": at} for user_id, key in those])


def _claim(db, some: List[Due], first: datetime, now: datetime) -> Claimed:
    """What becomes of ``some``. What has been told is left out before anything is held back, so it holds nothing back
    by itself. Whose moment came by ``first`` is told only if it was held back then. The accounts are held so that one
    deleted meanwhile is left out and takes nobody else's word with it."""
    from sqlalchemy import tuple_, update
    from app.core.models import NoticeLedger, User
    people = {user.id for user in db.query(User).filter(User.id.in_({one.user_id for one in some})).order_by(
        User.id).with_for_update(read=True, key_share=True) if cal.refusal(user) is None}
    told = Told(db, people, {key for one in some for key in one.keys}, now)
    mine, again, held = [], [], []
    for one in some:
        if one.user_id not in people:
            continue
        if any((one.user_id, key) in told.keys for key in one.keys):
            if told.unsent.pop(one.unsent, now) < now - A_BIT:
                again.append(one)
            continue
        if one.moment <= first and not (one.held_until > now and told.since(one, one.moment - BETWEEN)):
            continue
        if told.since(one, now - BETWEEN + A_BIT):
            held.append(one)
            continue
        mine.append(one)
        for key in one.keys:
            told.keys.add((one.user_id, key))
            told.add(one.user_id, key, now)
    where = NoticeLedger.user_id, NoticeLedger.dedup_key
    if mine:
        there = _there_still(db, {(one.user_id, one.event_id, cf.seconds(one.starts_at)) for one in mine})
        mine = [one for one in mine if (one.user_id, one.event_id, cf.seconds(one.starts_at)) in there]

    def which(result) -> set:
        return {(cal.as_id(user_id), key) for user_id, key in result}
    if mine:
        new = which(db.execute(_rows(db, ((one.user_id, key) for one in mine for key in one.keys), now
                                     ).on_conflict_do_nothing().returning(*where)))
        mine = [one for one in mine if all((one.user_id, key) in new for key in one.keys)]
    if mine:
        # One that waits still, of a wish for another time ahead, is this one from now on.
        db.execute(_rows(db, {one.unsent for one in mine}, now).on_conflict_do_update(
            index_elements=where, set_={"created_at": now}))
    if again:
        # Only what is in sight still: whoever shows or sends it meanwhile has taken it.
        there = which(db.execute(update(NoticeLedger).where(
            tuple_(*where).in_([one.unsent for one in again]), NoticeLedger.created_at < now - A_BIT,
            NoticeLedger.created_at > now - LATE - BETWEEN).values(
            created_at=now).returning(*where).execution_options(synchronize_session=False)))
        again = [one for one in again if one.unsent in there]
    return Claimed(mine, again, held)


def _waiting(db, now: datetime) -> Set[Tuple[uuid.UUID, str]]:
    """What the looks before this one offered and nobody has shown or sent since (Due.unsent)."""
    from app.core.models import NoticeLedger
    return {(cal.as_id(user_id), key) for user_id, key in db.query(NoticeLedger.user_id, NoticeLedger.dedup_key).filter(
        NoticeLedger.created_at > now - LATE, NoticeLedger.created_at < now - A_BIT,
        NoticeLedger.dedup_key.like(f"{UNSENT}:%"))}


def _unsent_rows(db, about: Iterable[Tuple[str, str, int]], *written: datetime):
    from sqlalchemy import tuple_
    from app.core.models import NoticeLedger
    return db.query(NoticeLedger).filter(NoticeLedger.created_at.in_(written), tuple_(
        NoticeLedger.user_id, NoticeLedger.dedup_key).in_(
        [(uuid.UUID(person), unsent(event, starts)) for person, event, starts in about]))


def still_unsent(db, about: Iterable[Tuple[str, str, int]], written: datetime) -> Set[Tuple[str, str, int]]:
    """Of ``about`` (person, event, which time of it), what the look at ``written`` left to be sent and nobody has sent
    or taken up since."""
    about = set(about)
    there = {(str(row.user_id), row.dedup_key) for row in _unsent_rows(db, about, written)} if about else set()
    return {one for one in about if (one[0], unsent(*one[1:])) in there}


def take(db, about: Iterable[Tuple[str, str, int]], written: datetime) -> bool:
    """``about`` counts as sent from now on. Whether any of it was still to be sent: False where another process, or a
    later look, has it, or a page has shown it. The rows stay, out of every look's sight, so that a page's word that
    comes meanwhile still finds them (shown). Does not commit."""
    about = list(about)
    return bool(about) and _unsent_rows(db, about, written).update(
        {"created_at": written - ASKED}, synchronize_session=False) > 0


def put_back(db, about: Iterable[Tuple[str, str, int]], written: datetime) -> None:
    """Of ``about``, which was taken (take), what no page has shown since is still to be told: the look after the one at
    ``written`` offers it again. What a later look has written down stays as it is. Does not commit."""
    _unsent_rows(db, about, written - ASKED).update({"created_at": written}, synchronize_session=False)


def forget(db, about: Iterable[Tuple[str, str, int]], written: datetime) -> None:
    """``about`` waits for nothing any more, taken or not. What a later look has written down stays. Does not commit."""
    about = list(about)
    if about:
        _unsent_rows(db, about, written, written - ASKED).delete(synchronize_session=False)


def shown(db, user_id, event_id, starts: int) -> None:
    """A page in front of the person has shown them the reminder of that time: it goes nowhere else any more."""
    from app.core.models import NoticeLedger
    db.query(NoticeLedger).filter(NoticeLedger.user_id == user_id,
                                  NoticeLedger.dedup_key == unsent(event_id, starts)).delete(synchronize_session=False)
    db.commit()


def _tell(some: List[Due], again: List[Due], now: datetime) -> None:
    """``some`` are told on their open pages and on their devices, and so are ``again``; but what one device has got is
    no news on a page any more, and goes only to the others. Whatever no page shows and finds no room there stays
    unsent."""
    from app.core import push_notices
    cal.publish({"event_id": str(one.event_id), "starts_at": cf.seconds(one.starts_at), "says": one.says,
                 "once": one.once, "owner_user_id": str(one.user_id)}
                for one in some + [one for one in again if not push_notices.has_reminder(one.user_id, one.once)])
    alike: Dict[tuple, List[Due]] = {}
    for one in some + again:
        alike.setdefault((one.says, one.until, one.ahead), []).append(one)
    for (says, until, ahead), ones in alike.items():
        push_notices.after_event_soon(says, until, [(str(one.user_id), str(one.event_id), cf.seconds(one.starts_at))
                                                    for one in ones], now, ahead)


class Swept(NamedTuple):
    """How many were told, and since when something is held back, for the next look."""
    count: int
    held: Optional[datetime]


def sweep_once(now: Optional[datetime] = None, since: Optional[datetime] = None, held: Optional[datetime] = None, *,
               wait=time.sleep) -> Swept:
    """Tell everybody whose moment came since ``since`` (at most LATE ago), whom the look before held back, and who has
    not been told anywhere yet. ``wait`` is the pause between two handfuls: it answers True where the server is ending,
    and then the rest is left to the first look after the next start."""
    from app.core.database import get_db_context
    if not on():
        return Swept(0, None)
    now = now or datetime.utcnow()
    first = max(now - LATE, since - OVERLAP) if since is not None else now - LATE
    count, back, began = 0, [], time.monotonic()
    with get_db_context() as db:
        look_from = max(now - LATE, min(first, held - A_BIT) if held is not None else first)
        waiting = _waiting(db, now)
        for some in due(db, now - LATE if waiting else look_from, now, waiting):
            # Of what came before that, only what waits is looked at.
            mine, again, later = _claim(db, [one for one in some if one.moment > look_from or one.unsent in waiting],
                                        first, now)
            db.commit()                       # written down before anybody is told
            back += [one.moment for one in later]
            if mine or again:
                _tell(mine, again, now)
                count += len(mine)
                # Not between the two above: who is written down is told at once. What waits holds up nothing new: the
                # pages that have shown it let it pass.
                if mine and len(some) == HANDFUL and time.monotonic() - began < SPREAD_MOST and wait(SPREAD):
                    break
    return Swept(count, min(back, default=None))


def votes(now: Optional[datetime] = None, since: Optional[datetime] = None) -> int:
    """Tell those who have not voted that a vote ends soon. Returns how many were told."""
    from sqlalchemy import and_, or_
    from app.core import calendar_notices
    from app.core.database import get_db_context
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, User
    if not on():
        return 0
    now = now or datetime.utcnow()
    first, soon_over = max(now - LATE, since - OVERLAP) if since is not None else now - LATE, []
    with get_db_context() as db:
        # Never whole events: a vote is up to 40 KiB of text, and this looks every minute.
        for event in db.query(
                CalendarEvent.id, CalendarEvent.vote_ends, CalendarEvent.changed_at, CalendarEvent.asked_revision,
                User.id.label("organiser"), User.username).join(User, User.id == CalendarEvent.organiser_id).filter(
                CalendarEvent.vote_ends > now, or_(*(and_(
                    CalendarEvent.vote_ends > first + before, CalendarEvent.vote_ends <= now + before)
                    for before in (A_DAY, AN_HOUR)))).order_by(CalendarEvent.vote_ends, CalendarEvent.id):
            long = event.vote_ends - event.changed_at >= 2 * A_DAY
            moment = event.vote_ends - (A_DAY if long else AN_HOUR)
            if not (first < moment <= now and event.changed_at <= moment + JUST_SAVED):
                continue
            voted = db.query(CalendarAnswer.id).filter(
                CalendarAnswer.event_id == event.id, CalendarAnswer.user_id == CalendarPerson.user_id,
                CalendarAnswer.revision >= event.asked_revision)
            people = {str(row[0]) for row in db.query(CalendarPerson.user_id).filter(
                CalendarPerson.event_id == event.id, CalendarPerson.user_id != event.organiser,
                CalendarPerson.added_at <= moment + JUST_SAVED, ~voted.exists())}
            soon_over.append((event.id, cf.seconds(event.vote_ends), people, event.organiser, event.username))
    return sum(len(calendar_notices.tell_of_vote(*one)) for one in soon_over)


# --------------------------------------------------------------------------- the loop

_executor: Optional[ThreadPoolExecutor] = None
_looked: Optional[datetime] = None
_held: Optional[datetime] = None
_ending = threading.Event()          # the server ends: nothing more is written down as told


def _one_round() -> None:
    global _looked, _held
    now = datetime.utcnow()
    _held = sweep_once(now, _looked, _held, wait=_ending.wait).held
    votes(now, _looked)
    _looked = now


def _minute() -> None:
    from app.core import one_at_a_time
    if on():
        one_at_a_time.run_alone(one_at_a_time.CALENDAR_REMINDERS, _one_round)


async def run_forever() -> None:
    """The web process's loop: a look at every full minute, on a thread of its own. Survives any error. Ended, it ends
    the look that is under way at its next pause: nobody's page would hear of the rest."""
    global _executor
    from app.core.safe_log import safe_event
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="calendar-reminders")
    loop = asyncio.get_running_loop()
    _ending.clear()
    try:
        await asyncio.sleep(PAGES_BACK)
        while True:
            await asyncio.sleep(EVERY - time.time() % EVERY + 0.2)
            try:
                await loop.run_in_executor(_executor, _minute)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                safe_event("calendar-reminders.loop.failed", e)
    finally:
        _ending.set()
