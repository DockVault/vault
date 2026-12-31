"""The reminders of events (app/core/calendar_reminders.py), offline on a real database: who is told, when, once, and
what goes to their devices (app/core/push_notices.py) and to their open pages. The minute's look is run by the test,
with a clock of its own. tests/test_calendar_pg.py: two processes at once, and what the database reads for a look.
"""
import heapq
import json
import queue
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import event

from _own_names import own_names
from test_calendar_core import (  # noqa: F401
    DAY, NINE, SCOPE, WEEKLY, _answer, _change, _create, _me, _move, _row, _save, _times, w)
from test_host_accounts import _person, _rows, world  # noqa: F401
from test_push_notices import FakeRedis, _at, _device, _sign_in, _to, _turned_on_through_the_route

from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import calendar_reminders as rem
from app.core import calendar_settings, push_settings
from app.core import models as m
from app.core import push_notices as pn
from app.core import web_push as wp

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
LATER = pn.later
AT = NINE[0]
PERHAPS = "perhaps"
WHOLE = ((DAY, DAY + timedelta(days=1), 0),)


def before(minutes, seconds=0):
    return AT - timedelta(minutes=minutes, seconds=-seconds)


@pytest.fixture
def told(w, monkeypatch):  # noqa: F811
    """``w`` with the clock at a quarter to nine of the event's day: ``told.look(now)`` is one look, and gives who heard
    something new on a page that is open all the time, and in which words: such a page lets pass what it has shown
    (static/js/calendar.js). ``told.frames``: what went to open pages, ``told.jobs`` to the devices."""
    w.redis, w.on, w.sent, w.jobs, w.frames, w.answer = FakeRedis(), True, [], [], [], {}
    w.seen = set()
    from app.core import rate_limiter, redis_guard
    monkeypatch.setattr(redis_guard, "_guard_open_until", 0.0)
    monkeypatch.setattr(rate_limiter, "_cb_is_open", lambda now: False)
    monkeypatch.setattr(pn, "_redis", lambda: w.redis)
    monkeypatch.setattr(push_settings, "enabled", lambda: w.on)
    monkeypatch.setattr(wp, "extra_hosts", lambda: ("push.test",))
    monkeypatch.setattr(pn, "_brand_name", lambda db: "Team Vault")
    monkeypatch.setattr(pn, "_backoff", {})
    monkeypatch.setattr(pn, "_busy_seen", {})
    monkeypatch.setattr(pn, "_failed", {})
    monkeypatch.setattr(pn, "later", w.jobs.append)
    monkeypatch.setattr(cal, "publish", lambda frames: w.frames.extend(frames))
    w.pauses = []

    def send(sub, notice, *, ttl, urgency="normal", private_key=None, timeout=8, answer=None):
        w.sent.append((sub.endpoint, json.loads(notice.decode("utf-8")), ttl, urgency))
        got = w.answer.get(sub.endpoint, wp.SENT)
        if got == PERHAPS:                  # it went out, and no answer came
            answer["perhaps"] = True
        return wp.FAILED if got == PERHAPS else got
    w.send = send

    def look(now, since=None, held=None):
        w.frames.clear()
        monkeypatch.setattr(pn.time, "time", lambda: now.replace(tzinfo=timezone.utc).timestamp())
        w.count, w.held = rem.sweep_once(now, since, held, wait=w.pauses.append)
        w.now = now
        names = {str(getattr(w, name)): name for name in ("ada", "bob", "cyd", "dan", "eve")}
        new = [frame for frame in w.frames if (frame["owner_user_id"], frame["once"]) not in w.seen]
        w.seen |= {(frame["owner_user_id"], frame["once"]) for frame in new}
        return sorted((names.get(frame["owner_user_id"], "somebody"), frame["says"]) for frame in new)
    w.look = look

    def deliver(now=None):
        jobs = list(w.jobs)
        w.jobs.clear()
        for job in jobs:
            pn.deliver(job, send=w.send, now=now or w.now)
        return w.sent
    w.deliver = deliver
    return w


def _event(w, *people, times=(NINE,), saved=None, **more):  # noqa: F811
    """An event of ada's, saved an hour or more before anybody is told of it."""
    id_ = _create(w, w.ada, *people, times=times, **more).id
    return _saved(w, id_, saved or datetime(2027, 1, 1))


def _saved(w, id_, at, people=True):  # noqa: F811
    with w.factory() as db:
        db.query(m.CalendarEvent).filter_by(id=id_).update({"changed_at": at})
        if people:
            db.query(m.CalendarPerson).filter_by(event_id=id_).update({"added_at": at})
        db.commit()
    return id_


def _mine(w, who, id_, minutes):  # noqa: F811
    with w.factory() as db:
        cal.keep_mine(db, _me(db, who), id_, shows_as="busy", reminder_minutes=minutes)


def _book(w, who, **habits):  # noqa: F811
    has = {"working_days": 31, "work_from": 540, "work_to": 1020, "zone": None, "pause_minutes": 5,
           "reminder_minutes": 10, "busy_shown": True, **habits}
    with w.factory() as db:
        cal.keep_habits(db, _me(db, who), cal.Habits(**has))


def _phone(w, who, *, kept=30, lives=False):  # noqa: F811
    """A device of ``who`` whose sign-in ended yesterday (``lives``: ends tomorrow), and which is reminded for ``kept``
    days more."""
    end = DAY + timedelta(days=1 if lives else -1)
    browser, _, _ = _device(w, who, session=_sign_in(w, who), kept_until=end, until=end)
    with w.factory() as db:
        db.query(m.PushSubscription).filter_by(endpoint=browser.endpoint).update(
            {"reminders_until": None if kept is None else DAY + timedelta(days=kept)})
        db.commit()
    return browser


@pytest.fixture(autouse=True)
def _browsers_host(monkeypatch):
    from _fake_push_service import HOST
    monkeypatch.setattr(wp, "extra_hosts", lambda: (HOST,))


# --------------------------------------------------------------------------- who, and when

def test_everybody_who_did_not_say_no_is_told_ten_minutes_before_unless_they_said_otherwise(told):
    id_ = _event(told, told.bob, told.cyd, told.dan)
    _answer(told, told.cyd, id_, 1, "no")
    _answer(told, told.dan, id_, 1, "yes")
    assert told.look(before(11)) == []
    assert told.look(before(10)) == [("ada", "in 10 minutes"), ("bob", "in 10 minutes"), ("dan", "in 10 minutes")]
    assert told.frames[0] == {"event_id": str(id_), "starts_at": cf.seconds(AT), "says": "in 10 minutes",
                              "once": rem.once(id_, cf.seconds(AT), 10),
                              "owner_user_id": told.frames[0]["owner_user_id"]}


def test_a_person_is_told_when_they_said_for_the_event_else_as_their_calendar_says_or_not_at_all(told):
    id_ = _event(told, told.bob, told.cyd, told.dan)
    _mine(told, told.ada, id_, -1)
    _mine(told, told.bob, id_, 60)
    _book(told, told.bob, reminder_minutes=30)
    _book(told, told.cyd, reminder_minutes=1440)
    _book(told, told.dan, reminder_minutes=-1)
    heard = {minutes: told.look(before(minutes)) for minutes in (10080, 1440, 60, 30, 15, 10, 5, 0)}
    assert {minutes: said for minutes, said in heard.items() if said} == {
        1440: [("cyd", "tomorrow")], 60: [("bob", "in 1 hour")]}


@pytest.mark.parametrize("ahead, says", [(0, "now"), (5, "in 5 minutes"), (15, "in 15 minutes"), (30, "in 30 minutes"),
                                        (60, "in 1 hour"), (1440, "tomorrow"), (10080, "in a week")])
def test_every_choice_of_the_page_is_told_at_its_moment_and_in_its_words(told, ahead, says):
    id_ = _event(told)
    _mine(told, told.ada, id_, ahead)
    assert told.look(before(ahead, -1)) == []
    assert told.look(before(ahead)) == [("ada", says)]


def test_the_page_offers_exactly_what_the_server_tells():
    form = (ROOT / "static/js/calendar_form.js").read_text(encoding="utf-8")
    offered = re.findall(r"\['(-?\d*)', '", form[form.index("const REMIND = ["):form.index("function remindOptions")])
    assert offered == ["", "-1", *map(str, rem.AHEAD)]


def test_no_to_one_time_of_a_series_is_no_to_that_time_and_an_old_no_is_none(told):
    id_ = _event(told, told.bob, told.cyd, times=WEEKLY)
    _answer(told, told.bob, id_, 1, "yes")
    _answer(told, told.bob, id_, 1, "no", time_at=WEEKLY[1][0])
    _answer(told, told.cyd, id_, 1, "no")
    week = timedelta(weeks=1)
    assert told.look(before(10)) == [("ada", "in 10 minutes"), ("bob", "in 10 minutes")]
    assert told.look(before(10) + week) == [("ada", "in 10 minutes")]
    # Another time makes the answers old ones: cyd did not say no to what it is now.
    later = tuple((start + 5 * week, end + 5 * week, what) for start, end, what in WEEKLY)
    _change(told, told.ada, id_, 1, told.bob, told.cyd, times=later, before="nobody")
    _saved(told, id_, datetime(2027, 1, 1))
    assert told.look(before(10) + 5 * week) == [
        ("ada", "in 10 minutes"), ("bob", "in 10 minutes"), ("cyd", "in 10 minutes")]


@pytest.mark.parametrize("change, says", [
    ("a week more", "no"), ("the last one later", "no"), ("this one moved", "yes"), ("this one longer", "no")])
def test_a_no_to_one_time_stays_one_when_the_organiser_changes_the_series(told, change, says):
    """Bob comes every week but the second. That he is asked again takes only his answers to times that are no more.
    Mutation: an older no to one time counts for nothing, as one to all: caught."""
    id_ = _event(told, told.bob, times=WEEKLY)
    _answer(told, told.bob, id_, 1, "yes")
    (start, end, _), (last, over, _) = WEEKLY[1], WEEKLY[-1]
    _answer(told, told.bob, id_, 1, "no", time_at=start)
    week, hour = timedelta(weeks=1), timedelta(hours=1)
    times = {"a week more": (*WEEKLY, (last + week, over + week, 0)),
             "the last one later": (*WEEKLY[:-1], (last + hour, over + hour, 0)),
             "this one moved": (WEEKLY[0], (start + hour, end + hour, 0), *WEEKLY[2:]),
             "this one longer": (WEEKLY[0], (start, end + hour, 0), *WEEKLY[2:])}[change]
    _change(told, told.ada, id_, 1, told.bob, times=times, before="nobody")
    _saved(told, id_, AT + timedelta(days=1), people=False)
    second = before(10) + week + (hour if says == "yes" else timedelta(0))
    assert [who for who, _says in told.look(second)] == ["ada", *(["bob"] if says == "yes" else [])]
    assert [who for who, _says in told.look(before(10) + 2 * week)] == ["ada", "bob"]


EVERY_MINUTE = tuple((AT + timedelta(minutes=n), AT + timedelta(minutes=n + 1), 0) for n in range(40))


@pytest.mark.parametrize("ahead", [10, 15, 30, 60, 1440])
@pytest.mark.parametrize("after", [1, 14])
def test_whoever_says_yes_because_of_the_reminder_does_not_get_it_again(told, ahead, after):
    """Nor after a new start of the program within the hour. The next time of the series is told as to anybody who
    comes. Mutation: the ledger has the word for who has not answered alone, and not the time: caught."""
    id_ = _event(told, told.bob, times=WEEKLY[:2])
    _mine(told, told.ada, id_, rem.NOT_AT_ALL)
    _mine(told, told.bob, id_, ahead)
    start, heard, last, held = before(ahead), [], before(ahead) - timedelta(minutes=1), None
    for n in range(50):
        if n == after:
            _answer(told, told.bob, id_, 1, "yes")
        now = start + timedelta(minutes=n)
        heard += [n for _one in told.look(now, last, held)]
        last, held = now, told.held
    assert heard == [0] and told.look(start + timedelta(minutes=50)) == []
    assert [who for who, _says in told.look(start + timedelta(weeks=1))] == ["bob"]


def test_who_has_not_answered_is_told_of_the_first_time_alone(told):
    """An invitation nobody asked for does not make a phone sound for each of its four hundred times."""
    id_ = _event(told, told.bob, told.cyd, times=WEEKLY)
    with told.factory() as db:              # cyd was invited after the first of them
        db.query(m.CalendarPerson).filter_by(event_id=id_, user_id=told.cyd).update(
            {"added_at": AT + timedelta(days=1)})
        db.commit()
    heard = [[who for who, _ in told.look(before(10) + timedelta(weeks=n))] for n in range(4)]
    assert heard == [["ada", "bob"], ["ada", "cyd"], ["ada"], ["ada"]]
    # Told of the first, they hear nothing of another that becomes the first; with an answer they are told of each.
    times = ((*WEEKLY[0][:2], 1), *WEEKLY[1:])
    _change(told, told.ada, id_, 1, told.bob, told.cyd, times=times, before="nobody")
    _saved(told, id_, datetime(2027, 1, 1))
    assert told.look(before(9) + timedelta(weeks=1)) == []
    _answer(told, told.cyd, id_, 2, "maybe")
    assert ("cyd", "in 10 minutes") in told.look(before(10) + timedelta(weeks=3, seconds=1))


def test_whoever_comes_too_late_for_the_first_reminder_gets_none_of_the_next(told):
    """They want to know a week before, and were invited a day before it begins."""
    id_ = _event(told, told.bob, times=WEEKLY)
    with told.factory() as db:
        db.query(m.CalendarPerson).filter_by(event_id=id_, user_id=told.bob).update(
            {"added_at": AT - timedelta(days=1), "reminder_minutes": 7 * 24 * 60})
        db.commit()
    heard = [who for n in range(4) for who, _ in told.look(before(10) + timedelta(weeks=n))
             + told.look(AT + timedelta(weeks=n - 1))]
    assert "bob" not in heard and "ada" in heard


def test_a_first_time_that_does_not_take_place_is_none(told):
    _event(told, told.bob, times=((*WEEKLY[0][:2], 1), *WEEKLY[1:]))
    assert told.look(before(10)) == []
    assert told.look(before(10) + timedelta(weeks=1)) == [("ada", "in 10 minutes"), ("bob", "in 10 minutes")]


@pytest.mark.parametrize("word", ["yes", "maybe"])
def test_of_one_event_nobody_is_told_more_than_once_in_a_quarter_of_an_hour(told, word):
    id_ = _event(told, told.bob, told.cyd, times=EVERY_MINUTE)
    _answer(told, told.bob, id_, 1, word)
    heard = {}
    for minute in range(-10, 40):
        for who, _says in told.look(AT + timedelta(minutes=minute, milliseconds=(minute % 4) * 40)):
            heard.setdefault(who, []).append(minute)
    assert heard == {"ada": [-10, 5, 20, 35], "bob": [-10, 5, 20, 35], "cyd": [-10]}


def _each_minute(told, start, minutes, away=()):
    """A look at each of ``minutes`` minutes from ``start`` as the loop does it: whom it told, when and what. While the
    program is ``away`` there is none, and the one after it starts anew."""
    heard, last, held = [], start - timedelta(minutes=1), None
    for n in range(minutes):
        now = start + timedelta(minutes=n)
        if n in away:
            last = held = None
            continue
        heard += [(now.strftime("%H:%M"), *one) for one in told.look(now, last, held)]
        last, held = now, told.held
    return heard


def _times_at(*starts, long=10):
    return tuple((DAY + timedelta(hours=h, minutes=n), DAY + timedelta(hours=h, minutes=n + long), 0)
                 for h, n in starts)


def test_a_yes_still_counts_for_reminders_after_a_running_series_got_a_new_time(told):
    """It is asked again, but somebody who wanted to come is reminded. A no from before is none, and neither is a yes
    after which they said no. Mutation: only answers to the times it has now counted: caught."""
    more = (WEEKLY[-1][0] + timedelta(weeks=1), WEEKLY[-1][1] + timedelta(weeks=1), 0)
    id_ = _event(told, told.bob, told.cyd, told.dan, times=WEEKLY)
    for who, word in ((told.bob, "yes"), (told.cyd, "no"), (told.dan, "maybe")):
        _answer(told, who, id_, 1, word)
    _change(told, told.ada, id_, 1, told.bob, told.cyd, told.dan, times=(*WEEKLY, more), before="nobody")
    _saved(told, id_, AT + timedelta(days=1), people=False)
    weeks = [before(10) + timedelta(weeks=n) for n in range(1, len(WEEKLY) + 1)]
    assert [[who for who, _ in told.look(now)] for now in weeks[:-1]] == [["ada", "bob", "dan"]] * (len(weeks) - 1)
    _answer(told, told.dan, id_, 2, "no")
    assert [who for who, _ in told.look(weeks[-1])] == ["ada", "bob"]


def test_a_yes_to_a_series_from_before_counts_for_a_time_of_it_that_was_moved(told):
    series = _event(told, told.bob, times=WEEKLY[:-1])
    _answer(told, told.bob, series, 1, "yes")
    _change(told, told.ada, series, 1, told.bob, times=WEEKLY, before="nobody")
    moved = [_move(told, told.ada, series, n, told.bob, in_series=(told.bob,)).id for n in (0, 1)]
    for id_ in (series, *moved):
        _saved(told, id_, datetime(2027, 1, 1))
    assert [[who for who, _ in told.look(before(10) + timedelta(weeks=n))] for n in (0, 1)] == [["ada", "bob"]] * 2


@pytest.mark.parametrize("away", [(), tuple(range(47, 53))])
def test_what_was_told_before_a_new_start_of_the_program_holds_nothing_back(told, away):
    """At 10:00 and at 10:50, to be told an hour before; the program is away around ten to ten. Mutation: the first of
    an event picked before what the ledger has is left out: caught."""
    id_ = _event(told, told.bob, times=_times_at((10, 0), (10, 50)))
    _answer(told, told.bob, id_, 1, "yes")
    _mine(told, told.bob, id_, 60)
    _mine(told, told.ada, id_, -1)
    heard = _each_minute(told, DAY + timedelta(hours=8, minutes=59), 130, away)
    late = ("09:52", "bob", "in 58 minutes") if away else ("09:50", "bob", "in 1 hour")
    assert heard == [("09:00", "bob", "in 1 hour"), late]


@pytest.mark.parametrize("shift", [0, 5, 10, 14, 15, 16, 30])
def test_a_word_for_tomorrow_holds_back_none_for_soon(told, shift):
    """A daily series told a day before, one time of which was moved and is told ten minutes before. Mutation: held
    back by the event alone: caught."""
    daily = tuple((NINE[0] + timedelta(days=n), NINE[1] + timedelta(days=n), 0) for n in range(3))
    series = _event(told, told.bob, times=daily)
    _answer(told, told.bob, series, 1, "yes")
    _mine(told, told.bob, series, 1440)
    _mine(told, told.ada, series, -1)
    start = daily[1][0] + timedelta(minutes=shift)
    moved = _move(told, told.ada, series, 1, told.bob, in_series=(told.bob,),
                  times=((start, start + timedelta(minutes=30), 0),)).id
    _mine(told, told.ada, moved, -1)
    for id_ in (series, moved):
        _saved(told, id_, datetime(2027, 1, 1))
    heard = _each_minute(told, daily[1][0] - timedelta(minutes=20), 60)
    ten = (start - timedelta(minutes=10)).strftime("%H:%M")
    assert sorted(heard) == sorted([("09:00", "bob", "tomorrow"), (ten, "bob", "in 10 minutes")])


def test_what_is_held_back_comes_after_the_quarter_of_an_hour_unless_it_has_begun(told):
    """Mutations: what is held back forgotten; told though it has begun: both caught."""
    id_ = _event(told, told.bob, times=_times_at((10, 0), (10, 5), (10, 10), (10, 50)))
    _answer(told, told.bob, id_, 1, "yes")
    _mine(told, told.ada, id_, 10)
    _mine(told, told.bob, id_, 30)
    heard = _each_minute(told, DAY + timedelta(hours=9, minutes=25), 90)
    assert [one for one in heard if one[1] == "bob"] == [
        ("09:30", "bob", "in 30 minutes"), ("09:45", "bob", "in 20 minutes"), ("10:00", "bob", "in 10 minutes"),
        ("10:20", "bob", "in 30 minutes")]
    # The one at five past has begun by then.
    assert [one for one in heard if one[1] == "ada"] == [
        ("09:50", "ada", "in 10 minutes"), ("10:05", "ada", "in 5 minutes"), ("10:40", "ada", "in 10 minutes")]
    assert told.held is None


def test_the_one_word_to_who_has_not_answered_holds_the_next_back_too(told):
    """Told as somebody who has not answered, they say yes at once; the next of it begins ten minutes later. Mutation:
    that first word not looked for: caught."""
    id_ = _event(told, told.bob, times=_times_at((10, 0), (10, 10)))
    _mine(told, told.ada, id_, -1)
    now = DAY + timedelta(hours=9, minutes=50)
    assert told.look(now) == [("bob", "in 10 minutes")]
    _answer(told, told.bob, id_, 1, "yes")
    assert _each_minute(told, now + timedelta(minutes=1), 25) == [("10:05", "bob", "in 5 minutes")]


def test_a_yes_said_after_the_moment_is_not_told_because_something_else_is_held_back(told):
    held = _event(told, times=_times_at((10, 0), (10, 5)))
    _mine(told, told.ada, held, 60)
    other = _event(told, told.bob, times=_times_at((9, 30)))
    _answer(told, told.bob, other, 1, "no")
    _mine(told, told.ada, other, -1)
    now = DAY + timedelta(hours=9, minutes=5)
    assert told.look(DAY + timedelta(hours=9)) == [("ada", "in 1 hour")]
    assert told.look(now, now - timedelta(minutes=1)) == [] and told.held == now
    _mine(told, told.bob, other, 30)
    _answer(told, told.bob, other, 1, "yes")
    now += timedelta(minutes=5)
    assert told.look(now, now - timedelta(minutes=1), DAY + timedelta(hours=9)) == []


def test_another_event_is_told_of_in_the_same_quarter_of_an_hour(told):
    for minutes in (0, 5):
        _event(told, times=((AT + timedelta(minutes=minutes), NINE[1], 0),))
    assert [len(told.look(before(minutes))) for minutes in (10, 5)] == [1, 1]


@pytest.mark.parametrize("said, told_of", [("no", [False] * 2), ("yes", [True] * 2), (None, [True, False])])
def test_what_was_said_to_a_series_holds_for_its_times_that_were_moved(told, said, told_of):
    """A moved time is an event of its own: with neither the no nor the yes, each would sound once more."""
    series = _event(told, told.bob, times=WEEKLY)
    if said:
        _answer(told, told.bob, series, 1, said)
    moved = [_move(told, told.ada, series, n, told.bob, in_series=(told.bob,)).id for n in (0, 1)]
    for id_ in (series, *moved):
        _saved(told, id_, datetime(2027, 1, 1))
    heard = [[who for who, _ in told.look(before(10) + timedelta(weeks=n))] for n in (0, 1)]
    assert heard == [["ada", *(["bob"] if one else [])] for one in told_of]


def test_an_answer_to_what_a_series_was_before_holds_for_none_of_its_moved_times(told):
    series = _event(told, told.bob, times=[(start - timedelta(hours=1), end, 0) for start, end, _ in WEEKLY])
    _answer(told, told.bob, series, 1, "no")
    _change(told, told.ada, series, 1, told.bob, times=WEEKLY, before="nobody")
    moved = _move(told, told.ada, series, 0, told.bob, in_series=(told.bob,)).id
    for id_ in (series, moved):
        _saved(told, id_, datetime(2027, 1, 1))
    assert [who for who, _ in told.look(before(10))] == ["ada", "bob"]


def test_an_answer_to_the_moved_time_itself_goes_before_what_was_said_to_the_series(told):
    series = _event(told, told.bob, told.cyd, times=WEEKLY)
    _answer(told, told.bob, series, 1, "no")
    _answer(told, told.cyd, series, 1, "yes")
    _answer(told, told.cyd, series, 1, "no", time_at=WEEKLY[1][0])
    moved = [_move(told, told.ada, series, n, told.bob, told.cyd, in_series=(told.bob, told.cyd)).id for n in (0, 1)]
    _answer(told, told.bob, moved[0], 1, "yes")
    for id_ in (series, *moved):
        _saved(told, id_, datetime(2027, 1, 1))
    assert [who for who, _ in told.look(before(10))] == ["ada", "bob", "cyd"]
    assert [who for who, _ in told.look(before(10) + timedelta(weeks=1))] == ["ada"], "no to that time, no to all"


def test_a_time_left_out_a_vote_and_something_cancelled_remind_nobody(told):
    _event(told, told.bob, times=((*NINE[:2], 1), WEEKLY[1]))
    _event(told, told.bob, state="vote")
    gone_ = _event(told, told.bob)
    with told.factory() as db:
        cal.cancel(db, _me(db, told.ada), gone_)
    _saved(told, gone_, datetime(2027, 1, 1))
    left = _event(told, told.bob)
    with told.factory() as db:
        db.query(m.CalendarEvent).filter_by(id=left).update({"cancelled_from": AT - timedelta(seconds=1)})
        db.commit()
    assert told.look(before(10)) == []


def test_a_time_with_an_event_of_its_own_is_told_once_and_to_those_in_that_event(told):
    series = _event(told, told.bob, times=WEEKLY)
    moved = _move(told, told.ada, series, 0, told.cyd, in_series=(told.bob,)).id
    for id_ in (series, moved):
        _saved(told, id_, datetime(2027, 1, 1))
    assert told.look(before(10)) == [("ada", "in 10 minutes"), ("cyd", "in 10 minutes")]
    assert {frame["event_id"] for frame in told.frames} == {str(moved)}


@pytest.mark.parametrize("change", [{"is_active": False}, {"role": m.RoleEnum.EXTERNAL}])
def test_an_account_without_a_calendar_is_not_reminded(told, change):
    _event(told, told.bob)
    with told.factory() as db:
        db.query(m.User).filter_by(id=told.bob).update(change)
        db.commit()
    assert told.look(before(10)) == [("ada", "in 10 minutes")]


@pytest.mark.parametrize("off", ["the calendar", "saving"])
def test_nobody_is_reminded_while_there_is_no_calendar(told, monkeypatch, off):
    _event(told, told.bob)
    if off == "saving":
        monkeypatch.setattr(cf, "READY", False)
    else:
        monkeypatch.setattr(calendar_settings, "enabled", lambda: False)
    assert told.look(before(10)) == []
    assert _rows(told, "notice_ledger") == []


# --------------------------------------------------------------------------- whole days

def test_a_whole_day_is_counted_from_when_the_person_begins_to_work_where_they_are(told):
    id_ = _event(told, told.bob, told.cyd, told.dan, times=WHOLE, all_day=True)
    _mine(told, told.ada, id_, 0)
    _book(told, told.ada, zone="Europe/Athens", work_from=600)              # 10:00 there is 8:00 in UTC
    _book(told, told.bob, zone="America/New_York", work_from=540)           # 9:00 there is 14:00
    _book(told, told.cyd, zone="Pacific/Auckland", work_from=540, reminder_minutes=1440)     # 20:00 the day before
    _book(told, told.dan)                                                   # told the server no zone
    heard = {}
    for quarter in range(-60 * 4, 24 * 4):
        now = DAY + timedelta(minutes=15 * quarter)
        for one in told.look(now, now - timedelta(minutes=13)) + told.look(now + timedelta(minutes=5), now):
            heard[one] = heard.get(one, []) + [quarter / 4]
    assert heard == {("ada", "today"): [8], ("bob", "today"): [13.75], ("cyd", "tomorrow"): [-28]}


def test_a_whole_day_that_is_over_is_not_told_as_yesterday(told):
    """Whoever begins to work just before midnight, and a look that comes after it."""
    _event(told, times=WHOLE, all_day=True)
    _book(told, told.ada, zone="UTC", work_from=23 * 60 + 55, work_to=24 * 60, reminder_minutes=0)
    assert told.look(DAY + timedelta(days=1, minutes=5)) == []
    assert told.look(DAY + timedelta(hours=23, minutes=59)) == [("ada", "today")]


def test_a_whole_day_missed_for_an_hour_is_not_told_and_a_zone_nobody_knows_holds_up_no_other(told):
    _event(told, told.bob, times=WHOLE, all_day=True)
    _book(told, told.ada, zone="UTC", work_from=540)
    _book(told, told.bob, zone="UTC", work_from=540)
    with told.factory() as db:                  # a list of zones that is older than the one it was chosen from
        db.query(m.CalendarBook).filter_by(user_id=told.ada).update({"zone": "Nowhere/Atall"})
        db.commit()
    assert told.look(DAY + timedelta(hours=9, minutes=50)) == []
    assert told.look(DAY + timedelta(hours=9, minutes=49)) == [("bob", "today")]


@pytest.mark.parametrize("day", [datetime(2027, 3, 28), datetime(2027, 3, 29), datetime(2027, 10, 31),
                                 datetime(2027, 11, 1)])
@pytest.mark.parametrize("begins", [0, 540])
def test_the_day_before_is_tomorrow_where_the_clocks_change(told, day, begins):
    """In Athens, also for whoever begins to work at midnight. Mutation: a day counted as 24 hours: caught."""
    _book(told, told.ada, zone="Europe/Athens", work_from=begins, reminder_minutes=1440)
    _event(told, times=((day, day + timedelta(days=1), 0),), all_day=True)
    start = day - timedelta(days=2)
    heard = [(start + timedelta(minutes=15 * n), says) for n in range(4 * 24 * 3)
             for _who, says in told.look(start + timedelta(minutes=15 * n))]
    moment = rem.work_begins((day - timedelta(days=1)).date(), begins, rem.ZoneInfo("Europe/Athens"))
    assert heard == [(moment, "tomorrow")]


@pytest.mark.parametrize("zone, day, hour, minute, says", [
    ("Europe/Athens", (2027, 3, 29), 0, 15, "in 2 days"), ("Europe/Athens", (2027, 3, 29), 10, 0, "tomorrow"),
    ("Europe/Athens", (2027, 10, 31), 23, 15, "today"), ("Europe/Athens", (2027, 10, 31), 22, 45, "tomorrow"),
    ("Europe/Athens", (2027, 3, 27), 0, 15, "tomorrow"), (None, (2027, 3, 29), 0, 15, "tomorrow")])
def test_a_day_before_a_time_of_the_clock_is_said_by_the_two_dates(told, zone, day, hour, minute, says):
    """24 hours before a quarter past midnight, on the night the clocks went forward, is not the day before. Who gave no
    zone hears it by the hours. Mutation: by the hours for everybody: caught."""
    local = datetime(*day, hour, minute, tzinfo=rem.ZoneInfo("Europe/Athens"))
    at = local.astimezone(timezone.utc).replace(tzinfo=None)
    _book(told, told.ada, zone=zone, reminder_minutes=1440)
    _event(told, times=((at, at + timedelta(minutes=30), 0),))
    assert told.look(at - timedelta(days=1)) == [("ada", says)]


def test_a_whole_day_is_told_at_each_persons_own_moment_and_never_for_what_was_made_after_it(told):
    for who, begins in ((told.ada, 540), (told.bob, 600)):
        _book(told, who, zone="UTC", work_from=begins)
    _event(told, told.bob, times=WHOLE, all_day=True)
    # A meeting at midnight has a time of the clock, however much it looks like a day's first moment.
    midnight = _event(told, told.bob, times=((DAY, DAY + timedelta(hours=1), 0),))
    assert told.look(DAY + timedelta(hours=8, minutes=50)) == [("ada", "today")]
    assert str(midnight) not in {frame["event_id"] for frame in told.frames}
    late = _event(told, times=WHOLE, all_day=True, saved=DAY + timedelta(hours=9))
    assert told.look(DAY + timedelta(hours=9, minutes=5)) == []
    _saved(told, late, DAY + timedelta(hours=8, minutes=51))
    assert told.look(DAY + timedelta(hours=9, minutes=6)) == [("ada", "today")]


# --------------------------------------------------------------------------- once, and not late

def test_nobody_is_told_twice_whatever_was_looked_at_last(told):
    _event(told, told.bob)
    assert len(told.look(before(10))) == 2
    for look in ((before(9),), (before(10),), (before(2), before(10))):
        assert told.look(*look) == [] and told.count == 0
    assert {row["dedup_key"].split(":")[0] for row in _rows(told, "notice_ledger")} == {"calendar"}


def test_two_wishes_for_one_event_are_two_words(told):
    id_ = _event(told)
    _mine(told, told.ada, id_, 60)
    assert told.look(before(60)) == [("ada", "in 1 hour")]
    _mine(told, told.ada, id_, 5)
    assert told.look(before(5)) == [("ada", "in 5 minutes")]


def test_what_was_missed_is_told_as_it_is_now_until_five_minutes_after_it_began(told):
    ids = [_event(told) for _ in range(4)]
    for id_ in ids[1:]:
        _mine(told, told.ada, id_, -1)
    assert told.look(before(3)) == [("ada", "in 3 minutes")]
    # A look that comes a little late says what the person asked for.
    _mine(told, told.ada, _event(told), 30)
    assert told.look(before(28, -5)) == [("ada", "in 30 minutes")]
    _mine(told, told.ada, ids[1], 10)
    assert told.look(before(-4)) == [("ada", "now")]
    _mine(told, told.ada, ids[2], 10)
    assert told.look(before(-5)) == []
    # Last night's are not told in the morning: a day before, an hour late at most.
    _mine(told, told.ada, ids[3], 1440)
    assert told.look(before(1440 - 60)) == [] == told.look(before(1440 - 61), before(1440 + 30))
    assert told.look(before(1440 - 59)) == [("ada", "in 23 hours")]


def test_an_event_made_or_moved_after_its_moment_is_not_told_and_one_saved_just_then_is(told):
    id_ = _event(told, told.bob, saved=before(7))
    assert told.look(before(6)) == []
    _saved(told, id_, before(8))
    with told.factory() as db:              # bob came in later than that
        db.query(m.CalendarPerson).filter_by(event_id=id_, user_id=told.bob).update({"added_at": before(7)})
        db.commit()
    assert told.look(before(6)) == [("ada", "in 6 minutes")]
    moved = _event(told, told.bob)
    _saved(told, moved, before(7), people=False)            # those in it were there long before
    assert told.look(before(6)) == []


def _saved_again(told, id_, at, **more):
    """ada saves the event at ``at``, with everybody who is in it."""
    with told.factory() as db:
        began, people = db.query(m.CalendarEvent.revision).filter_by(id=id_).scalar(), [
            row.user_id for row in db.query(m.CalendarPerson).filter_by(event_id=id_) if row.user_id != told.ada]
    _change(told, told.ada, id_, began, *people, **more)
    _saved(told, id_, at, people=False)


LONGER = ((NINE[0], NINE[1] + timedelta(minutes=30), 0),)


@pytest.mark.parametrize("saved, says", [({"words": "Lunch in the park"}, [("ada", "in 6 minutes")]),
                                         ({"times": LONGER}, [])])
def test_other_words_after_its_moment_take_no_reminder_away(told, saved, says):
    """The look at that moment did not come, as the vault was off. Mutations: the last save counts whatever it was; or
    no save does: both caught."""
    id_ = _event(told)
    _saved_again(told, id_, before(7), **saved)
    assert told.look(before(6)) == says


@pytest.mark.parametrize("saved", [{"words": "Lunch in the park"}, {"times": LONGER}])
def test_what_waits_to_be_told_waits_on_when_the_event_is_saved_again(told, saved):
    """Also with another end, which is another time to whoever answered. Mutation: what waits is left out as what is
    late is: caught."""
    id_ = _event(told)
    phone = _phone(told, told.ada)
    told.answer[phone.endpoint] = wp.FAILED
    _minutes(told, 10)
    _saved_again(told, id_, before(7), **saved)
    told.answer.clear()
    _minutes(told, 6)
    assert _bodies(told, phone)[-1] == "You have an event in 6 minutes" and _unsent(told) == []


def test_what_comes_from_a_file_reminds_only_of_what_is_still_to_come(told):
    """Events of the past, and one whose moment to be reminded has passed, stay silent; the others follow the usual
    rule, each at its own moment and not all of them at once."""
    begin = [NINE[0] + timedelta(minutes=minutes) for minutes in (-60 * 24, -30, 5, 30, 90)]
    events = [(uuid.uuid4(), _save(told, told.ada, times=((at, at + timedelta(minutes=45), 0),)), "busy")
              for at in begin]
    with told.factory() as db:
        ids = cal.bring_in(db, _me(db, told.ada), events, scope=SCOPE).ids
    for id_ in ids:
        _saved(told, id_, NINE[0])
    assert told.look(NINE[0]) == [] and told.look(NINE[0] + timedelta(minutes=1)) == []
    assert len(told.look(NINE[0] + timedelta(minutes=20))) == 1
    assert len(told.look(NINE[0] + timedelta(minutes=80))) == 1


def test_a_look_goes_back_an_hour_or_to_a_little_before_the_last_one(told):
    first = _event(told)
    assert told.look(before(4), before(5)) == []            # looked at five minutes ago: that was told then
    assert told.look(before(4), before(9)) == [("ada", "in 4 minutes")]
    assert told.look(before(3)) == []
    assert _row(told, first) is not None


def test_what_is_told_is_saved_first_and_an_end_right_after_that_loses_nothing(told, monkeypatch):
    """Mutation: the next look offers it to the devices alone: caught."""
    _event(told, told.bob)

    def broken(*_what):
        # Another connection reads it already: two of them bob's, and for each that nobody knows of a place yet.
        assert (len(_rows(told, "notice_ledger")), len(_unsent(told))) == (5, 2)
        raise RuntimeError("the process ends")
    with monkeypatch.context() as patch:
        patch.setattr(rem, "_tell", broken)
        with pytest.raises(RuntimeError):
            told.look(before(10))
    assert told.look(before(9), before(10)) == [("ada", "in 10 minutes"), ("bob", "in 10 minutes")]
    assert told.count == 0 and len(_rows(told, "notice_ledger")) == 5


def _unsent(w):  # noqa: F811
    return [row for row in _rows(w, "notice_ledger") if row["dedup_key"].startswith("calendar:unsent:")]


def _shown(w, who, id_, at=AT):  # noqa: F811
    """A page in front of ``who`` has shown the reminder of that time, and says so."""
    with w.factory() as db:
        rem.shown(db, who, id_, cf.seconds(at))


def _bobs(w, **more):  # noqa: F811
    """An event of which bob alone is told."""
    id_ = _event(w, w.bob, **more)
    _mine(w, w.ada, id_, rem.NOT_AT_ALL)
    return id_


def _bodies(w, phone):  # noqa: F811
    return [notice["body"] for notice in _to(w, phone)]


@pytest.mark.parametrize("when", ["no room was found", "the process ended", "the look and the sending"])
def test_a_page_that_comes_to_the_front_only_then_hears_what_was_told_nowhere(told, when):
    """At the first look no page of bob's was open, and then one is in front, so that no device is told either. It
    shows the reminder at the next look, says so, and that was all. Mutations: a page in front takes away what waits,
    or what waits goes to the devices alone: each caught."""
    id_ = _bobs(told)
    phone = _phone(told, told.bob)
    told.look(before(10))
    if when != "the look and the sending":
        told.jobs.clear()
    pn.mark_here(told.bob, "a" * 16, True)
    told.deliver()
    assert told.sent == [] and len(_unsent(told)) == 1
    told.look(before(9), before(10))
    assert [(frame["event_id"], frame["says"]) for frame in told.frames] == [(str(id_), "in 10 minutes")]
    _shown(told, told.bob, id_)
    told.deliver()
    for minutes in (8, 7, 3):
        told.look(before(minutes), before(minutes + 1))
        told.deliver()
        assert told.frames == [], minutes
    assert _to(told, phone) == [] and _unsent(told) == []


def test_a_page_that_is_closed_as_its_devices_are_passed_over_leaves_the_reminder_to_them(told):
    id_ = _bobs(told)
    phones = [_phone(told, told.bob) for _ in range(2)]
    told.look(before(10))
    pn.mark_here(told.bob, "a" * 16, True)
    told.deliver()
    assert told.sent == []
    pn.mark_here(told.bob, "a" * 16, False)
    told.look(before(9), before(10))
    told.deliver()
    assert [_bodies(told, phone) for phone in phones] == [["You have an event in 10 minutes"]] * 2
    _shown(told, told.bob, id_)
    told.look(before(8), before(9))
    assert told.frames == told.jobs == []


def test_a_page_in_front_that_never_says_it_showed_it_keeps_the_devices_waiting_for_two_looks(told):
    """It may have lost its way to the vault. Two events are two reminders, and each is counted once at each look.
    Mutations: the devices wait for as long as a page is in front, or each event by itself: both caught."""
    _bobs(told), _bobs(told)
    phone, heard = _phone(told, told.bob), []
    for minutes in (10, 9, 8, 7):
        told.look(before(minutes), before(minutes + 1))
        pn.mark_here(told.bob, "a" * 16, True)
        told.deliver()
        heard.append(len(_to(told, phone)))
    assert heard == [0, 0, 1, 1] and _unsent(told) == []


@pytest.mark.parametrize("notices", [True, False], ids=["", "notices are off"])
def test_whoever_has_neither_a_page_nor_a_device_hears_it_on_the_first_one_that_comes(told, notices):
    """Also where the vault sends no notices at all."""
    told.on = notices
    id_ = _bobs(told)
    told.look(before(10))
    for minutes in range(9, 5, -1):
        told.deliver()
        told.look(before(minutes), before(minutes + 1))
        assert [frame["says"] for frame in told.frames] == [
            "in 10 minutes" if minutes == 9 else f"in {minutes} minutes"]
    if notices:
        phone = _phone(told, told.bob)
    else:
        _shown(told, told.bob, id_)
    told.deliver()
    assert not notices or _bodies(told, phone) == ["You have an event in 6 minutes"]
    told.look(before(5), before(6))
    assert told.frames == told.jobs == [] == _unsent(told)


def test_what_nobody_heard_is_offered_until_five_minutes_after_it_began_or_for_an_hour(told):
    _bobs(told)
    day = _event(told)
    _mine(told, told.ada, day, 1440)
    offered = [minutes for minutes in (*range(1445, 1370, -5), *range(15, -15, -5))
               if (told.look(before(minutes), before(minutes + 5)), told.frames)[1]]
    assert offered == [*range(1440, 1440 - 60, -5), 10, 5, 0]


def test_a_page_says_only_for_its_own_person_and_that_time_what_it_showed(told):
    id_ = _event(told, told.bob, times=WEEKLY)
    told.look(before(10))
    _shown(told, told.bob, id_, at=WEEKLY[1][0])
    _shown(told, told.bob, uuid.uuid4())
    _shown(told, told.cyd, id_)
    assert len(_unsent(told)) == 2
    _shown(told, told.bob, id_)
    assert [row["user_id"] for row in _unsent(told)] == [told.ada]


@pytest.mark.parametrize("since", [None, 10])
def test_what_waited_for_the_devices_when_its_process_ended_goes_out_once_with_the_right_words(told, since):
    """The pages heard it before. ``since``: another process that runs on looks next, or one that has just started.
    Mutations: the next look takes nothing up, or the first process sends what the second has taken up: each caught."""
    _bobs(told)
    phone = _phone(told, told.bob)
    assert len(told.look(before(10))) == len(_unsent(told)) == 1
    from_the_first = list(told.jobs)
    told.jobs.clear()
    assert told.look(before(10, 20), before(10)) == [] and told.jobs == [], "the first may be at it still"
    assert told.look(before(8), since and before(since)) == [], "their pages have heard it"
    told.jobs[:0] = from_the_first
    told.deliver()
    told.jobs += from_the_first
    told.deliver()
    assert [notice["body"] for notice in _to(told, phone)] == ["You have an event in 8 minutes"]
    assert _unsent(told) == []
    assert told.look(before(7), before(8)) == [] and told.jobs == []


def test_a_reminder_that_finds_no_room_goes_out_at_the_next_look_and_nobody_hears_it_twice(told, monkeypatch, capsys):
    """And what people are told of an event otherwise takes no room from it."""
    _bobs(told)
    phone = _phone(told, told.bob)
    lanes = {"events": queue.Queue(maxsize=1), "reminders": pn._Lines(1)}
    for lane in lanes.values():
        lane.put("full")
    monkeypatch.setattr(pn, "_lanes", lanes)
    monkeypatch.setattr(pn, "later", LATER)
    assert len(told.look(before(10))) == 1
    assert "waits for the next look" in capsys.readouterr().out
    lanes["reminders"].get_nowait()
    assert told.look(before(9), before(10)) == []
    told.jobs.append(lanes["reminders"].get_nowait())
    told.deliver()
    assert [notice["body"] for notice in _to(told, phone)] == ["You have an event in 10 minutes"]
    assert told.look(before(8), before(9)) == [] and lanes["reminders"].empty()


@pytest.mark.parametrize("why", ["they said no", "it has begun"])
def test_nothing_waits_any_more_for_somebody_who_is_not_to_be_told(told, monkeypatch, why):
    id_ = _bobs(told)
    _phone(told, told.bob)
    told.look(before(10))
    assert len(_unsent(told)) == 1
    if why == "they said no":
        _answer(told, told.bob, id_, 1, "no")
    else:
        (job,) = told.jobs
        monkeypatch.setattr(pn.time, "time", lambda: job.until - 0.5)
    assert told.deliver() == [] and _unsent(told) == []


def test_a_reminder_waits_while_the_push_service_asked_to_be_left_alone(told):
    _bobs(told)
    phone = _phone(told, told.bob)
    told.look(before(10))
    pn._backoff[phone.endpoint] = pn._monotonic() + 600, 600
    told.deliver()
    assert _to(told, phone) == [] and len(_unsent(told)) == 1
    pn._backoff.clear()
    told.look(before(8), before(9))
    told.deliver()
    assert len(_to(told, phone)) == 1 and _unsent(told) == []


def _minutes(told, *minutes):
    """A look at each of ``minutes`` before the event, and what is to be sent with it is sent."""
    for one in minutes:
        told.look(before(one), before(one + 1))
        told.deliver()


@pytest.mark.parametrize("answer", [wp.FAILED, wp.BUSY])
def test_a_device_whose_push_service_did_not_take_a_reminder_is_asked_again_and_no_other(told, monkeypatch, answer):
    """Each minute until it takes it. A page that is opened meanwhile, from the notice that came, hears nothing of it
    again. Mutations: what was not taken waits no more; a device that has it is asked again; what one device has got
    goes to the pages again: each caught."""
    monkeypatch.setattr(pn, "_told_to_wait", lambda *what: None)
    _bobs(told)
    first, slow, last = (_phone(told, told.bob) for _ in range(3))
    told.answer[slow.endpoint] = answer
    _minutes(told, 10, 9, 8)
    assert told.frames == [] and len(_unsent(told)) == 1
    assert [len(_to(told, phone)) for phone in (first, slow, last)] == [1, 3, 1]
    del told.answer[slow.endpoint]
    _minutes(told, 7, 6)
    assert [len(_to(told, phone)) for phone in (first, slow, last)] == [1, 4, 1]
    assert _bodies(told, slow)[-1] == "You have an event in 7 minutes" and _unsent(told) == []


def test_a_reminder_that_went_out_without_an_answer_is_not_sent_twice_but_a_page_may_still_say_it(told):
    """The device may have it. Mutations: it is asked again; or the person counts as told: both caught."""
    id_ = _bobs(told)
    phone = _phone(told, told.bob)
    told.answer[phone.endpoint] = PERHAPS
    _minutes(told, 10, 9, 8)
    assert len(_to(told, phone)) == 1 and [frame["says"] for frame in told.frames] == ["in 8 minutes"]
    _shown(told, told.bob, id_)
    _minutes(told, 7)
    assert told.frames == [] == _unsent(told)


def test_a_person_whose_only_device_is_gone_still_hears_it_on_a_page(told):
    _bobs(told)
    phone = _phone(told, told.bob)
    told.answer[phone.endpoint] = wp.GONE
    _minutes(told, 10)
    assert _rows(told, "push_subscriptions") == [] and len(_unsent(told)) == 1
    _minutes(told, 9)
    assert len(told.frames) == 1 == len(_to(told, phone))


@pytest.mark.parametrize("then", ["its device goes", "a page is in front", "they say no"])
def test_whoever_has_it_on_one_device_waits_for_nothing_where_no_other_is_to_be_asked(told, then):
    id_ = _bobs(told)
    first, slow = (_phone(told, told.bob) for _ in range(2))
    told.answer[slow.endpoint] = wp.FAILED
    _minutes(told, 10)
    assert len(_unsent(told)) == 1
    if then == "its device goes":
        told.answer[slow.endpoint] = wp.GONE
    elif then == "they say no":
        _answer(told, told.bob, id_, 1, "no")
    told.look(before(9), before(10))
    if then == "a page is in front":
        pn.mark_here(told.bob, "a" * 16, True)
    told.deliver()
    _minutes(told, 8)
    assert told.frames == told.jobs == [] and len(_to(told, first)) == 1
    assert (_unsent(told) == []) is (then != "they say no")     # and that row is not looked at any more


# ---- whose turn it is, where push services are slow, or do not answer ----

class _Clock:
    """Several threads of which one runs at a time: whoever waits gives the turn to whoever wakes next."""

    def __init__(self):
        self.now, self.waiting, self.n = 0.0, [], 0

    def wakes(self, at):
        self.n += 1
        heapq.heappush(self.waiting, (at, self.n, threading.Event()))
        return next(event for _at, n, event in self.waiting if n == self.n)

    def sleep(self, seconds):
        mine = self.wakes(self.now + seconds)
        self.go_on()
        mine.wait()

    def go_on(self):
        if self.waiting:
            self.now, _n, event = heapq.heappop(self.waiting)
            event.set()

    def runs(self, does):
        mine = self.wakes(self.now)

        def run():
            mine.wait()
            try:
                does()
            finally:
                self.go_on()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread


def _people_with_a_phone(w, at_another_service, how_many, begins=10):  # noqa: F811
    """``how_many`` more people of one event, each with a device. Those whose number ``at_another_service`` says have it
    at a push service of its own. ``begins``: so many minutes after the first look at which they are told."""
    with w.factory() as db:
        like = db.get(m.User, w.bob)
        same = {c.name: getattr(like, c.name) for c in m.User.__table__.c if c.name not in ("id", "username", "email")}
        ids = [_person(w, f"p{begins}n{n}") for n in range(how_many)]
        db.query(m.User).filter(m.User.id.in_(ids)).update(same)
        db.commit()
    id_ = _event(w, *ids, times=((before(10 - begins), before(9 - begins), 0),))
    _mine(w, w.ada, id_, rem.NOT_AT_ALL)
    if begins != 10:
        with w.factory() as db:
            db.query(m.CalendarPerson).filter(m.CalendarPerson.user_id.in_(ids)).update({"reminder_minutes": begins})
            db.commit()
    phones = [_phone(w, who).endpoint for who in ids]
    for n in filter(at_another_service, range(how_many)):
        other = phones[n].replace("https://", "https://other.")
        with w.factory() as db:
            db.query(m.PushSubscription).filter_by(endpoint=phones[n]).update({"endpoint": other})
            db.commit()
        phones[n] = other
    return ids, phones


def _while_the_lane_sends(told, monkeypatch, takes, minutes):
    """A look at each full minute from ten before the event on, and meanwhile the lane's threads send what they find.
    ``takes``: how long a push service takes for a device at that second, and how that ends. The clock goes on by
    that alone. Gives when each device was told, in seconds after the first look."""
    clock, lane, heard, over = _Clock(), pn._Lines(pn.REMINDER_QUEUE_SIZE), {}, []

    def now():
        return before(10) + timedelta(seconds=clock.now)
    monkeypatch.setattr(pn, "_monotonic", lambda: clock.now)
    own_names(monkeypatch, pn, "time", time=lambda: now().replace(tzinfo=timezone.utc).timestamp())
    monkeypatch.setattr(pn, "later", lane.put_nowait)

    def send(sub, *_args, answer, **_kwargs):
        seconds, got = takes(sub.endpoint, clock.now)
        clock.sleep(seconds)
        if got in (wp.SENT, PERHAPS):
            heard.setdefault(sub.endpoint, []).append(clock.now)
        answer["perhaps"] = got == PERHAPS
        return wp.FAILED if got == PERHAPS else got

    def looks():
        try:
            for minute in range(minutes):
                clock.sleep(60 * minute - clock.now)
                rem.sweep_once(before(10 - minute), before(11 - minute) if minute else None, wait=clock.sleep)
            clock.sleep(60 * minutes - clock.now)
        finally:
            over.append(True)

    def sends():
        while not over:
            if lane.empty():
                clock.sleep(0.1)
            else:
                lane.take_up(lane.get_nowait(), now=now(), send=send)
    threads = [clock.runs(looks), *(clock.runs(sends) for _ in range(pn.REMINDER_WORKERS))]
    clock.go_on()
    for thread in threads:
        thread.join(300)
        assert not thread.is_alive()
    return heard


@pytest.mark.parametrize("other", ["is away", "takes its time"])
def test_a_push_service_that_is_away_or_slow_holds_up_nobody_at_another(told, monkeypatch, other):
    """Half of the people have their device at one that does not answer for some minutes, or that takes a while for
    each. Everybody else hears at once, and those people soon after it is back. Mutation: the next is whoever is next,
    wherever the others are asked: caught."""
    _ids, phones = _people_with_a_phone(told, lambda n: n % 2, 60)
    away = 2 * 60

    def takes(endpoint, second):
        if "other." not in endpoint:
            return 0.2, wp.SENT
        return (8, wp.FAILED) if other == "is away" and second < away else (3, wp.SENT)
    heard = _while_the_lane_sends(told, monkeypatch, takes, minutes=5)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(phones, 1)
    assert max(heard[one][0] for one in phones[::2]) < 15
    assert max(heard[one][0] for one in phones[1::2]) < away + 2 * 60


def test_a_push_service_that_answers_too_late_is_asked_for_everybody_once(told, monkeypatch):
    """The notices arrive. Mutation: such a service is asked for one after the other alone: caught."""
    _ids, phones = _people_with_a_phone(told, lambda n: False, 60)
    heard = _while_the_lane_sends(told, monkeypatch, lambda _endpoint, _second: (8, PERHAPS), minutes=4)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(phones, 1)
    assert max(times[0] for times in heard.values()) < 3 * 60


@pytest.mark.parametrize("whose", ["one person's", "half of all people's"])
def test_devices_that_do_not_work_cost_nobody_else_a_reminder(told, monkeypatch, whose):
    """At a push service that does: everybody whose device works hears within two minutes, wherever their turn is.
    Mutation: a push service is left alone for what some devices there did: caught."""
    ids, phones = _people_with_a_phone(told, lambda n: False, 60)
    if whose == "one person's":
        dead = {phones[0], *(_phone(told, ids[0]).endpoint for _ in range(9))}
    else:
        dead = set(phones[:30])
    heard = _while_the_lane_sends(
        told, monkeypatch, lambda endpoint, _second: (8, wp.FAILED) if endpoint in dead else (0.2, wp.SENT), minutes=3)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(set(phones) - dead, 1)
    assert max(times[0] for times in heard.values()) < 2 * 60


@pytest.mark.parametrize("once", ["they take it", "they do not take the first one"])
def test_whose_event_begins_now_is_not_told_after_those_who_have_time(told, monkeypatch, once):
    """At a push service that answers too late, and also where their devices did not take the first notice: they may be
    told until five minutes after it began, the others for ten minutes more. Mutations: it does not count how soon it
    is; or whose device failed comes after everybody else: each caught."""
    _ids, now = _people_with_a_phone(told, lambda n: False, 12, begins=0)
    _ids, in_ten = _people_with_a_phone(told, lambda n: False, 60)

    def takes(endpoint, second):
        return (0.1, wp.FAILED) if endpoint in now and second < 30 and "not" in once else (8, PERHAPS)
    heard = _while_the_lane_sends(told, monkeypatch, takes, minutes=4)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(now + in_ten, 1)
    assert max(heard[one][0] for one in now) < 60 * ("not" in once) + 5 * 8


def test_many_devices_that_fail_do_not_hold_up_those_who_have_more_time(told, monkeypatch):
    """Whose event begins soonest is next, but a thread is kept for the others while devices that failed are asked
    again. Mutation: none is kept: caught, they hear as their event begins."""
    _ids, away = _people_with_a_phone(told, lambda n: False, 40, begins=5)
    _ids, good = _people_with_a_phone(told, lambda n: False, 20)
    heard = _while_the_lane_sends(
        told, monkeypatch, lambda endpoint, _second: (8, wp.FAILED) if endpoint in away else (0.2, wp.SENT), minutes=10)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(good, 1)
    assert max(times[0] for times in heard.values()) < 3 * 60


def test_a_push_service_that_works_does_not_wait_for_many_that_are_away(told, monkeypatch):
    """Also where it says no to some at once. Mutation: a push service where a device failed comes after the others, and
    a device that failed only after those at its own: caught."""
    _ids, phones = _people_with_a_phone(told, lambda n: False, 86)
    good, no, away = phones[:20], set(phones[20:50]), phones[50:]
    with told.factory() as db:                              # three at each of twelve
        for n, endpoint in enumerate(away):
            db.query(m.PushSubscription).filter_by(endpoint=endpoint).update(
                {"endpoint": endpoint.replace("https://", f"https://away{n % 12}.")})
        db.commit()

    def takes(endpoint, _second):
        return (8, wp.FAILED) if "away" in endpoint else (0.05, wp.FAILED) if endpoint in no else (0.2, wp.SENT)
    heard = _while_the_lane_sends(told, monkeypatch, takes, minutes=4)
    assert {endpoint: len(times) for endpoint, times in heard.items()} == dict.fromkeys(good, 1)
    assert max(times[0] for times in heard.values()) < 2 * 60


def _waits(lane, who, host, mixed, sooner=0, told=(), **of):
    """``who`` has a device at ``host`` that waits for its turn. ``sooner``: their event begins so many minutes before
    the others'."""
    item = pn._Send(who, f"{who}'s", host, wp.Subscription(f"https://{host}/{who}", "", ""), b"", None)
    lane.put(pn._Turn(item, SimpleNamespace(job=SimpleNamespace(until=-60 * sooner), told=told, **of), mixed))


@pytest.mark.parametrize("sooner, failed, order", [
    ({}, {}, "ada dan bob eve cyd"),
    ({"bob": 5, "cyd": 5}, {}, "bob cyd dan eve ada"),
    ({}, {"ada": 3, "bob": 5}, "cyd dan eve bob ada"),
    ({"ada": 5, "bob": 4}, {"ada": 3, "bob": 5}, "ada dan cyd eve bob"),
    (dict.fromkeys(("ada", "bob", "cyd", "dan"), 10), {"ada": 3, "bob": 5, "cyd": 4, "dan": 2}, "bob dan cyd eve ada"),
    ({}, {"ada": 16, "bob": 20}, "ada dan bob eve cyd"),
], ids=["they are alike", "some begin sooner", "two failed", "two that failed begin sooner",
        "many that failed begin sooner", "that was long ago"])
def test_whom_a_free_thread_asks_next(told, monkeypatch, sooner, failed, order):
    """Whose event begins soonest; where the device failed in the last quarter of an hour, it counts as one that begins
    almost five minutes later, and is not next while three such are asked and another waits. Then somebody at the push
    service with the fewest on their way, and whose failure is the longest ago. Mutation: any of these left out:
    caught."""
    lane = pn._Lines()
    monkeypatch.setattr(pn, "_monotonic", lambda: 10_000.0)
    for mixed, (who, host) in enumerate([("ada", "one"), ("bob", "one"), ("cyd", "one"), ("dan", "two"),
                                         ("eve", "two")]):
        _waits(lane, who, host, mixed, sooner.get(who, 0))
        if who in failed:
            pn._failed[f"https://{host}/{who}"] = 10_000.0 - 60 * failed[who]
    assert " ".join(lane.get_nowait().item.user_id for _ in range(5)) == order


@pytest.mark.parametrize("have, sooner, failed, order", [
    ("ada", {}, {}, "bob dan cyd eve ada"),
    ("dan eve", {}, {}, "ada dan bob eve cyd"),
    ("ada", {"ada": 5}, {}, "ada dan bob eve cyd"),
    ("bob", {}, {"ada": 3, "bob": 5}, "cyd dan eve ada bob"),
], ids=["at one push service", "at another one", "whose event begins sooner", "two failed"])
def test_who_has_theirs_already_comes_after_those_alike_in_all_else(told, monkeypatch, have, sooner, failed, order):
    """After whoever is at the same push service, begins as soon and failed or did not, as they. Mutations: not looked
    at, for devices that failed or for the others; looked at before the event or the push service: each caught."""
    lane = pn._Lines()
    monkeypatch.setattr(pn, "_monotonic", lambda: 10_000.0)
    for mixed, (who, host) in enumerate([("ada", "one"), ("bob", "one"), ("cyd", "one"), ("dan", "two"),
                                         ("eve", "two")]):
        _waits(lane, who, host, mixed, sooner.get(who, 0), told=have.split())
        if who in failed:
            pn._failed[f"https://{host}/{who}"] = 10_000.0 - 60 * failed[who]
    assert " ".join(lane.get_nowait().item.user_id for _ in range(5)) == order


def test_of_one_persons_devices_one_is_asked_at_a_time(told):
    """Whichever push services they are at, and until then another person's comes first. Mutation: caught."""
    lane, asked = pn._Lines(), []
    _waits(lane, "ada", "one", 0, ask=lambda *what: asked.append("ada"))
    _waits(lane, "ada", "two", 0)
    _waits(lane, "bob", "one", 1)
    ada, bob = lane.get_nowait(), lane.get_nowait()
    assert (ada.item.host, bob.item.user_id) == ("one", "bob") and lane.empty()
    with pytest.raises(queue.Empty):
        lane.get_nowait()
    lane.take_up(ada)
    assert asked == ["ada"] and lane.get_nowait().item.host == "two"


def test_everybody_is_told_once_before_anybody_is_told_twice(told):
    """At a push service so slow that a look does not come to all of them, and at the look after it. Mutations: a
    person's second device has the place of the first; what an earlier look told is not known: each caught."""
    ids, _phones = _people_with_a_phone(told, lambda n: False, 12)
    for who in ids:
        _phone(told, who)
    lane, heard = pn._Lines(), []

    def look(minutes, turns):
        told.look(before(minutes))
        lane.take_up(told.jobs.pop(), now=told.now)
        for _ in range(turns):
            turn = lane.get_nowait()
            assert lane.take_up(turn, now=told.now, send=lambda *a, **k: wp.SENT) == wp.SENT
            heard.append(turn.item.user_id)
    look(10, 6)
    assert len(set(heard)) == 6
    look(9, 18)
    assert len(set(heard[:12])) == 12 and len(heard) == 24 and not lane.turns


@pytest.mark.parametrize("later", [False, True], ids=["in the same look", "at the next look"])
@pytest.mark.parametrize("perhaps", [False, True], ids=["did not take it", "gave no answer"])
def test_who_was_told_on_no_device_yet_comes_before_anybodys_second(told, perhaps, later):
    """One person's first device did not take it, or gave no answer and perhaps has it; everybody else has theirs. Their
    other device is asked next. Mutations: a device that failed, or that perhaps has it, says that its person was told,
    in the same look or at the next one: each caught."""
    ids, _phones = _people_with_a_phone(told, lambda n: False, 20)
    for who in ids:
        _phone(told, who)
    lane = pn._Lines()
    told.look(before(10))
    lane.take_up(told.jobs.pop(), now=told.now)

    def bad(*_a, answer, **_k):
        answer["perhaps"] = perhaps
        return wp.FAILED
    for _ in range(19):
        assert lane.take_up(lane.get_nowait(), now=told.now, send=lambda *a, **k: wp.SENT) == wp.SENT
    turn = lane.get_nowait()        # the last in this look's order, so it is not the order that puts them first now
    who = turn.item.user_id
    assert lane.take_up(turn, now=told.now, send=bad) == wp.FAILED
    if later:
        told.look(before(9))
        lane.take_up(told.jobs.pop(), now=told.now)
    assert len(lane.turns) == 20 + (later and not perhaps)
    assert lane.get_nowait().item.user_id == who


def test_the_order_is_another_one_at_each_look(told):
    """Mutation: people are asked in the order the database gives them: caught."""
    ids, _phones = _people_with_a_phone(told, lambda n: False, 12)
    for who in ids:
        _phone(told, who)
    orders = []
    for _ in range(3):
        lane = pn._Lines()
        told.look(before(10))
        (job,) = told.jobs
        lane.take_up(job, now=told.now)
        places = {(one.item.user_id, one.mixed) for one in lane.turns}
        assert len(lane.turns) == 24 and len(places) == 12, "a person's devices are at one place"
        orders.append([who for who, _mixed in sorted(places, key=lambda one: one[1])])
    assert orders[0] != orders[1] != orders[2]


def test_a_device_that_did_not_take_a_reminder_gets_every_other_notice_and_that_ends_it(told):
    """A call has to ring there all the same. Mutations: a device that failed is asked later for all notices; or only a
    reminder it takes ends that: each caught."""
    id_ = _event(told, told.bob)
    phones = [_phone(told, who, lives=True) for who in (told.ada, told.bob)]
    told.answer.update({phone.endpoint: wp.FAILED for phone in phones})
    _minutes(told, 10, 9, 8)
    assert set(pn._failed) == {phones[0].endpoint, phones[1].endpoint}
    assert pn._backoff == pn._busy_seen == {}
    told.answer.clear()
    told.sent.clear()
    pn.after_event("calendar_invited", told.ada, id_, [told.bob])
    told.deliver()
    assert len(_to(told, phones[1])) == 1 and set(pn._failed) == {phones[0].endpoint}


def test_a_push_service_that_limits_some_devices_is_asked_for_the_others_all_the_same(told, monkeypatch):
    """And those are left alone for as long as it says. Other notices leave the whole service alone, as ever. Mutation:
    so do reminders: caught."""
    _ids, phones = _people_with_a_phone(told, lambda n: False, 10)
    asked = []

    def takes(endpoint, _second):
        asked.append(endpoint)
        return 0.2, wp.BUSY if endpoint in phones[:4] else wp.SENT
    monkeypatch.setattr(pn, "_failed", dict.fromkeys(phones[4:], 1.0))       # so that they come last
    heard = _while_the_lane_sends(told, monkeypatch, takes, minutes=1)
    assert set(heard) == set(phones[4:]) and sorted(asked) == sorted(phones)
    for phone in phones[:3]:
        pn._told_to_wait("push.test", phone, 600)
    assert pn._waiting_on("push.test", phones[5]) and not pn._waiting_on(None, phones[5])


@pytest.mark.parametrize("handful", [50, 1])
def test_who_had_no_turn_by_the_next_look_comes_first_then_with_the_words_of_that_one(
        told, monkeypatch, capsys, handful):
    """And the log says how many they were, and nothing of who. ``handful`` 1: the look comes to them one by one, and
    whoever it has not come to yet keeps their place. Mutations: what waits of the look before is sent too, or nobody
    waits any more: each caught."""
    monkeypatch.setattr(rem, "HANDFUL", handful)
    _ids, phones = _people_with_a_phone(told, lambda n: False, 4)
    lane, asked = pn._Lines(), []
    monkeypatch.setattr(pn, "later", lane.put)

    def send(sub, *args, **kwargs):
        asked.append(sub.endpoint)
        return wp.FAILED if len(asked) == 1 else told.send(sub, *args, **kwargs)

    def plans(how_many=99):
        while lane.queue and how_many:
            lane.take_up(lane.get_nowait(), now=told.now)
            how_many -= 1
    told.look(before(10))
    plans()
    lane.take_up(lane.get_nowait(), now=told.now, send=send)
    assert len(lane.turns) == 3 and capsys.readouterr().out == ""
    told.look(before(8), before(9))
    plans(1)
    assert "1 failed, 3 had no turn" in capsys.readouterr().out
    assert len(lane.turns) == (4 if handful == 50 else 3 + (lane.turns[-1].item.subscription.endpoint == asked[0]))
    plans()
    assert len(lane.turns) == 4
    while not lane.empty():
        lane.take_up(lane.get_nowait(), now=told.now, send=send)
    assert asked[-1] == asked[0] and sorted(asked[:4]) == sorted(phones)
    assert [notice["body"] for _e, notice, _t, _u in told.sent] == ["You have an event in 8 minutes"] * 4
    assert _unsent(told) == [] and "wait" not in capsys.readouterr().out


def test_a_lane_that_is_full_takes_no_more_jobs_and_every_device_of_those_it_has(told):
    lane = pn._Lines(2)
    told.look(before(10))
    _bobs(told)
    _phone(told, told.bob)
    told.look(before(10))
    (job,) = told.jobs
    lane.put_nowait(job)
    lane.put_nowait(job)
    with pytest.raises(queue.Full):
        lane.put_nowait(job)
    for n in range(3):
        _waits(lane, f"p{n}", "one", n)
    assert len(lane.turns) == 3


@pytest.mark.parametrize("meanwhile", ["notices are switched off", "the calendar is switched off", "they say no",
                                       "they take the device away", "it is of no use any more", "nothing"])
def test_what_changes_until_a_device_has_its_turn_counts(told, monkeypatch, meanwhile):
    """Mutations: a device is asked as it was when the look came; or the push service is told to keep the notice for
    as long as it was then: each caught."""
    id_ = _bobs(told)
    phone, lane = _phone(told, told.bob), pn._Lines()
    told.look(before(10))
    (job,) = told.jobs
    lane.take_up(job, now=told.now)
    later = time.monotonic() + pn.RECHECK_SECONDS
    monkeypatch.setattr(pn, "_monotonic", lambda: later)
    own_names(monkeypatch, pn, "time", time=lambda: job.until - 90.5)
    if meanwhile == "notices are switched off":
        told.on = False
    elif meanwhile == "the calendar is switched off":
        monkeypatch.setattr(calendar_settings, "enabled", lambda: False)
    elif meanwhile == "they say no":
        _answer(told, told.bob, id_, 1, "no")
    elif meanwhile == "they take the device away":
        with told.factory() as db:
            db.query(m.PushSubscription).delete()
            db.commit()
    elif meanwhile == "it is of no use any more":
        own_names(monkeypatch, pn, "time", time=lambda: job.until)
    lane.take_up(lane.get_nowait(), now=told.now, send=told.send)
    assert [ttl for _e, _notice, ttl, _u in told.sent] == [90] * (meanwhile == "nothing") and lane.empty()
    assert len(_unsent(told)) == (meanwhile != "nothing") and len(_to(told, phone)) == (meanwhile == "nothing")


def test_an_error_at_one_device_stops_nobody_elses_turn(told, monkeypatch, capsys):
    """Nobody knows whether it was written down that they are being sent to: they are offered theirs at the next look.
    Mutations: they count as sent; or the error ends the line: each caught."""
    _ids, _phones = _people_with_a_phone(told, lambda n: False, 5)
    saves, cut = pn._ours_to_send, []

    def the_line_is_cut_once(*what):
        assert saves(*what)
        if not cut:
            cut.append(what)
            raise ConnectionError
        return True
    monkeypatch.setattr(pn, "_ours_to_send", the_line_is_cut_once)
    told.look(before(10))
    told.deliver()
    assert len(told.sent) == 4 and len(_unsent(told)) == 1
    assert "offered again at the next look: 1 ConnectionError" in capsys.readouterr().out
    _minutes(told, 9, 8)
    assert len({endpoint for endpoint, *_ in told.sent}) == len(told.sent) == 5 and _unsent(told) == []


def test_nothing_is_held_of_the_database_while_a_push_service_is_asked(told, monkeypatch):
    """A slow one would keep it from everybody. Mutation: the device is asked where it is read: caught."""
    from contextlib import contextmanager

    from app.core import database
    real, open_, send = database.get_db_context, [], told.send

    @contextmanager
    def counted():
        with real() as db:
            open_.append(db)
            try:
                yield db
            finally:
                open_.remove(db)

    def asks(*args, **kwargs):
        assert open_ == []
        return send(*args, **kwargs)
    monkeypatch.setattr(database, "get_db_context", counted)
    told.send = asks
    _people_with_a_phone(told, lambda n: False, 3)
    _minutes(told, 10)
    assert len(told.sent) == 3 and _unsent(told) == []


@pytest.fixture
def lane(told, monkeypatch):
    """The real hand-over, with one thread, that asks through ``told.send``."""
    monkeypatch.setattr(pn, "_lanes", {})
    monkeypatch.setattr(pn, "_lane_threads", {})
    monkeypatch.setattr(pn, "_stopping", False)
    monkeypatch.setattr(pn, "later", LATER)
    monkeypatch.setattr(pn, "REMINDER_WORKERS", 1)
    monkeypatch.setattr(wp, "send", lambda *args, **kwargs: told.send(*args, **kwargs))
    return told


@pytest.mark.parametrize("answers", [6, 2, 0], ids=["it answers", "it answers no more", "it does not answer"])
def test_when_the_server_stops_the_lane_goes_on_for_its_time_and_the_rest_is_told_after_the_start(
        lane, request, monkeypatch, capsys, answers):
    """The push service answers for so many of the six devices: these are told before the process ends, as the start may
    come too late for them. The one that is being asked then may have the notice; the person's other device has it not.
    Nobody hears it twice. Mutations: the lane tells nobody any more once it is to stop; it goes on when its time is up;
    its thread does not end; what is being asked is lost for the other device too; or is asked again: each caught."""
    told, asked, entered, ends, gate, send = lane, [], *(threading.Event() for _ in range(3)), lane.send
    request.addfinalizer(gate.set)
    request.addfinalizer(ends.set)
    ids, phones = _people_with_a_phone(told, lambda n: False, 3)
    phones += [_phone(told, who, kept=3650).endpoint for who in ids]
    with told.factory() as db:
        db.query(m.PushSubscription).update({"reminders_until": datetime(2060, 1, 1)})
        db.commit()

    def asks(sub, *args, **kwargs):
        asked.append(sub.endpoint)
        entered.set()
        assert ends.wait(60) and (len(asked) <= answers or gate.wait(60))
        return send(sub, *args, **kwargs)
    told.send = asks
    told.look(before(10))
    assert entered.wait(20)
    (thread,) = pn._lane_threads["reminders"]
    capsys.readouterr()
    threading.Timer(0.2, ends.set).start()
    began = time.monotonic()
    pn.stop(10 if answers == 6 else 2)
    assert time.monotonic() - began < 5 and thread.is_alive() is (answers < 6)
    left = f"stopped before {6 - answers} notice(s) were sent"
    assert (left in capsys.readouterr().out) is (answers < 6)
    assert len(told.sent) == answers and bool(_unsent(told)) is (answers < 6)
    told.sent.clear()
    told.send = send
    monkeypatch.setattr(pn, "later", told.jobs.append)      # the next process
    _minutes(told, 8, 7)
    assert sorted(endpoint for endpoint, *_ in told.sent) == sorted(set(phones) - set(asked))
    assert len(asked) == min(answers + 1, 6) and _unsent(told) == []
    gate.set()
    thread.join(20)
    assert not thread.is_alive() and len(asked) == min(answers + 1, 6)


def test_nobody_of_a_job_that_is_read_as_the_time_is_up_gets_a_turn(told):
    """The process is about to end, and they are told after the start. Mutation: a closed lane takes turns: caught."""
    _people_with_a_phone(told, lambda n: False, 3)
    lane = pn._Lines()
    told.look(before(10))
    (job,) = told.jobs
    lane.put(job)
    lane.put(pn._STOP)
    taken = lane.get_nowait()
    assert lane.close() == 0
    lane.take_up(taken, now=told.now)
    assert lane.turns == [] and lane.get_nowait() is pn._STOP and lane.empty() and len(_unsent(told)) == 3


def test_the_sends_that_hang_are_counted_for_each_push_service(lane):
    """So that one whose name nobody can look up stops the reminders at no other. Mutation: caught."""
    told, seen, both = lane, set(), threading.Event()

    def asks(sub, *_args, **_kwargs):
        seen.add((wp._here.lane, pn._host(sub.endpoint)))
        if len(seen) == 2:
            both.set()
        return wp.SENT
    told.send = asks
    _people_with_a_phone(told, lambda n: n % 2, 2)
    with told.factory() as db:
        db.query(m.PushSubscription).update({"reminders_until": datetime(2060, 1, 1)})
        db.commit()
    told.look(before(10))
    assert both.wait(20)
    assert seen == {(f"reminders {host}", host) for host in ("push.test", "other.push.test")}


def test_no_device_is_asked_again_once_the_reminder_is_of_no_use(told):
    _bobs(told)
    phone = _phone(told, told.bob)
    told.answer[phone.endpoint] = wp.FAILED
    _minutes(told, *range(10, -12, -1))
    assert _bodies(told, phone)[-1] == "You have an event now" and len(_to(told, phone)) == 15


@pytest.mark.parametrize("meanwhile", ["a page shows it", "a later look has it"])
def test_what_is_told_elsewhere_while_others_are_sent_theirs_is_not_sent_too(told, meanwhile):
    """Mutation: what the plan found unsent is sent whatever became of it since: caught for both."""
    id_ = _event(told, told.bob)
    people = {_phone(told, who): who for who in (told.ada, told.bob)}
    phones, send = [], told.send

    def takes_long(sub, *args, **kwargs):
        phones.extend(sorted(people, key=lambda phone: phone.endpoint != sub.endpoint))
        if meanwhile == "a page shows it":
            _shown(told, people[phones[1]], id_)
        else:
            told.look(before(9), before(10))
        return send(sub, *args, **kwargs)
    told.send = takes_long
    told.look(before(10))
    told.deliver()
    assert [len(_to(told, phone)) for phone in phones] == [1, 0]
    told.send = send
    told.deliver()
    assert [len(_to(told, phone)) for phone in phones] == [1, int(meanwhile == "a later look has it")]
    assert _unsent(told) == []


@pytest.mark.parametrize("answer", [wp.FAILED, wp.BUSY, PERHAPS])
def test_what_a_page_shows_while_a_device_is_asked_goes_to_no_device_again(told, monkeypatch, answer):
    """The page's word comes before the push service's. Mutation: what was not taken waits again whatever the page
    said: caught."""
    monkeypatch.setattr(pn, "_told_to_wait", lambda *what: None)
    id_ = _bobs(told)
    phone, send = _phone(told, told.bob), told.send
    told.answer[phone.endpoint] = answer

    def asks(*args, **kwargs):
        _shown(told, told.bob, id_)
        return send(*args, **kwargs)
    told.send = asks
    _minutes(told, 10)
    told.send = send
    _minutes(told, 9, 8)
    assert len(_to(told, phone)) == 1 and told.frames == told.jobs == _unsent(told) == []


def test_a_look_does_not_find_what_is_being_sent_at_that_moment(told):
    """Mutation: a look takes up again what another process has just taken to send: caught."""
    _bobs(told)
    phone, send = _phone(told, told.bob), told.send

    def asks(*args, **kwargs):
        for seconds in (40, 70):
            told.look(before(10, seconds), before(10))
            assert told.frames == told.jobs == []
        return send(*args, **kwargs)
    told.send = asks
    _minutes(told, 10)
    told.send = send
    _minutes(told, 8, 7)
    assert len(_to(told, phone)) == 1 and _unsent(told) == []


def _database_away(monkeypatch, name, times):
    """The next ``times`` that ``rem``'s ``name`` is saved, the database cannot be reached."""
    does, left = getattr(rem, name), [times]

    def fails(db, *what):
        done = does(db, *what)
        if left[0]:
            left[0] -= 1
            raise ConnectionError("no database")
        return done
    monkeypatch.setattr(rem, name, fails)


@pytest.mark.parametrize("away, comes_back", [(1, True), (3, True), (4, False)])
def test_what_no_device_took_is_written_down_again_also_after_the_database_was_away(
        told, monkeypatch, capsys, away, comes_back):
    """For a quarter of a minute. Mutation: it is tried once: caught."""
    waited = []
    monkeypatch.setattr(pn, "_told_to_wait", lambda *what: None)
    own_names(monkeypatch, pn, "time", sleep=waited.append)
    _bobs(told)
    phone = _phone(told, told.bob)
    told.answer[phone.endpoint] = wp.FAILED
    _database_away(monkeypatch, "put_back", away)
    _minutes(told, 10)
    assert waited == [0, *pn.PUT_BACK_WAITS][:away + 1] and sum(waited) < 15
    assert ("does not wait for the next look (ConnectionError)" in capsys.readouterr().out) is not comes_back
    told.answer.clear()
    _minutes(told, 9, 8)
    assert len(_to(told, phone)) == 1 + comes_back


def test_what_no_device_took_waits_for_a_page_also_where_notices_are_switched_off_meanwhile(told):
    _bobs(told)
    phone, send = _phone(told, told.bob), told.send
    told.answer[phone.endpoint] = wp.FAILED

    def asks(*args, **kwargs):
        told.on = False
        return send(*args, **kwargs)
    told.send = asks
    _minutes(told, 10, 9)
    assert [frame["says"] for frame in told.frames] == ["in 10 minutes"]


def test_a_process_that_ends_while_it_sends_leaves_the_others_their_reminders(told):
    """Device by device: who was told before is told once, and who came after waits as before. Mutation: all are taken
    before the first is asked: caught."""
    _event(told, told.bob, told.cyd)
    phones = {phone.endpoint: phone for phone in (_phone(told, who) for who in (told.ada, told.bob, told.cyd))}
    send, asked = told.send, []

    def ends(sub, *args, **kwargs):
        asked.append(sub.endpoint)
        if len(asked) == 2:
            raise SystemExit
        return send(sub, *args, **kwargs)
    told.send = ends
    told.look(before(10))
    (job,) = told.jobs
    with pytest.raises(SystemExit):
        told.deliver()
    assert len(_unsent(told)) == 2
    told.send = send
    _minutes(told, 9, 8)
    assert [len(_to(told, phone)) for phone in phones.values()] == [1, 1, 1] and _unsent(told) == []


def test_of_two_wishes_that_wait_the_later_one_goes_out(told):
    id_ = _event(told)
    phone = _phone(told, told.ada)
    _mine(told, told.ada, id_, 15)
    assert told.look(before(15)) == [("ada", "in 15 minutes")]
    _mine(told, told.ada, id_, 10)
    assert told.look(before(10), before(11)) == [("ada", "in 10 minutes")] and len(told.jobs) == 2
    told.deliver()
    assert [notice["body"] for notice in _to(told, phone)] == ["You have an event in 10 minutes"]


def test_a_look_ends_at_its_next_pause_when_the_server_ends_and_the_first_one_after_the_start_tells_the_rest(
        told, monkeypatch):
    monkeypatch.setattr(rem, "HANDFUL", 2)
    for _ in range(3):
        _event(told, told.bob, told.cyd)
    with monkeypatch.context() as patch:
        patch.setattr(told, "pauses", SimpleNamespace(append=lambda seconds: True))
        assert len(told.look(before(10))) == told.count == 2
    assert len(told.look(before(8))) == 7


def test_many_are_read_in_handfuls_with_a_pause_between_and_each_is_told_once(told, monkeypatch):
    monkeypatch.setattr(rem, "HANDFUL", 2)
    for _ in range(3):
        _event(told, told.bob, told.cyd)
    assert len(told.look(before(10))) == told.count == 9
    assert [len(job.about) for job in told.jobs] == [2, 2, 2, 2, 1] and told.pauses == [rem.SPREAD] * 4
    # What waits is offered again without a pause: it would hold up what is due by then.
    told.look(before(9), before(10))
    assert len(told.frames) == 9 and len(told.pauses) == 4


def test_a_second_process_that_looks_some_seconds_later_takes_up_nothing(told):
    """The first is at it. Found, it would be read again with all of the hour before, and offered twice in a minute.
    Mutations: what waits is found, or taken up, right after it was written down: each caught."""
    _event(told, told.bob)
    told.look(before(10))
    with told.factory() as db:
        some = [one for part in rem.due(db, before(11), before(10)) for one in part]
        looks = [(rem._waiting(db, before(10, seconds)), rem._claim(db, some, before(11), before(10, seconds)).again)
                 for seconds in (0, 1, 29, 31)]
    assert [(len(found), len(again)) for found, again in looks] == [(0, 0), (0, 0), (0, 0), (2, 2)]


def test_what_is_due_is_read_once_and_whoever_says_no_meanwhile_is_not_told(told, monkeypatch):
    """Mutations: what is due is read again for each handful, a page begins at a wrong row, or nobody asks again: each
    caught."""
    monkeypatch.setattr(rem, "HANDFUL", 2)
    monkeypatch.setattr(rem, "PAGE", 6)
    ids = [_event(told, told.bob, told.cyd) for _ in range(3)]
    read = []

    def keep(conn, cursor, statement, parameters, context, many):
        if "calendar_times" in statement and re.search(r"LIMIT \?( OFFSET \?)?\s*$", statement):
            read.append(statement)
    event.listen(told.engine, "before_cursor_execute", keep)

    def pause(_seconds):
        for id_ in ids:                     # while the first ones are told
            _answer(told, told.cyd, id_, 1, "no")
    with monkeypatch.context() as patch:
        patch.setattr(told, "pauses", SimpleNamespace(append=pause))
        heard = told.look(before(10))
    event.remove(told.engine, "before_cursor_execute", keep)
    assert sorted(who for who, _says in heard if who != "cyd") == ["ada"] * 3 + ["bob"] * 3
    assert sum(who == "cyd" for who, _says in heard) <= 1, "of the first handful at most"
    assert len(read) == len(rem.AHEAD) + 1, "nine are two pages"


# --------------------------------------------------------------------------- the notice

def test_a_device_is_told_that_something_begins_and_nothing_of_it(told):
    id_ = _event(told, told.bob, words="Divorce lawyer")
    signed_in = _phone(told, told.bob, lives=True)
    ended = _phone(told, told.bob)
    told.look(before(10))
    told.deliver()
    made = int(before(10).replace(tzinfo=timezone.utc).timestamp()) * 1000
    said = {"v": 1, "kind": "calendar_soon", "title": "Team Vault", "body": "You have an event in 10 minutes",
            "tag": "calendar-soon", "ring": False, "at": made}
    assert _to(told, signed_in) == [{**said, "url": "/#calendar"}]
    assert _to(told, ended) == [{**said, "url": "/"}]
    assert {(ttl, urgency) for _e, _n, ttl, urgency in told.sent} == {(900, "high")}
    everything = json.dumps([notice for _e, notice, _t, _u in told.sent])
    for private in ("ada", "bob", "Divorce", str(id_), str(id_)[:8], str(cf.seconds(AT))):
        assert private not in everything


def test_two_events_at_one_moment_are_one_notice(told):
    _event(told, told.bob)
    _event(told, told.bob)
    phone = _phone(told, told.bob)
    assert len(told.look(before(10))) == 4
    told.deliver()
    assert len(_to(told, phone)) == 1


@pytest.mark.parametrize("read_again", [False, True])
def test_a_device_is_reminded_for_as_long_as_it_says_and_no_message_goes_there(told, monkeypatch, read_again):
    if read_again:                          # the devices, before each send
        monkeypatch.setattr(pn, "RECHECK_SENDS", 0)
    _event(told, told.bob)
    kept, over, never = (_phone(told, told.bob, kept=days) for days in (1, -1, None))
    told.look(before(10))
    told.deliver()
    assert [len(_to(told, phone)) for phone in (kept, over, never)] == [1, 0, 0]
    with told.factory() as db:
        assert pn._devices(db, [told.bob], before(10), second_factor_only=False) == []


def test_nothing_is_sent_that_has_less_than_a_second_left(told, monkeypatch):
    """The push service would keep a notice with no time left for whoever is connected at that moment only."""
    _phone(told, told.bob)
    id_ = _event(told, told.bob)
    _mine(told, told.ada, id_, -1)
    told.look(before(10))
    (job,) = told.jobs
    monkeypatch.setattr(pn.time, "time", lambda: job.until - 0.5)
    assert told.deliver(before(-5)) == []


@pytest.mark.parametrize("gone", ["the switch", "the table"])
def test_no_words_are_made_once_notices_are_off_or_there_are_no_devices_to_keep(told, monkeypatch, gone):
    _phone(told, told.bob)
    _event(told, told.bob)
    told.look(before(10))
    (job,) = told.jobs
    with told.factory() as db:
        assert pn._plan_event(db, job, before(10)) is not None
        told.on = gone != "the switch"
        monkeypatch.setattr(pn, "_present", lambda db: gone != "the table")
        monkeypatch.setattr(pn, "_devices", lambda *a, **k: pytest.fail("the devices are read"))
        assert pn._plan_event(db, job, before(10)) is None


def test_no_device_is_told_while_a_page_is_in_front_of_the_person(told):
    _event(told, told.bob)
    phones = [_phone(told, who) for who in (told.ada, told.bob)]
    told.look(before(10))
    pn.mark_here(told.bob, "a" * 16, True)
    told.deliver()
    assert [len(_to(told, phone)) for phone in phones] == [1, 0]


@pytest.mark.parametrize("what", ["left", "said no", "cancelled", "moved", "suspended", "the calendar is off",
                                  "notices are off", "begun", "no calendar of theirs"])
def test_who_is_not_to_be_told_any_more_when_it_is_sent_is_not_told(told, monkeypatch, what):
    id_ = _event(told, told.bob)
    phone = _phone(told, told.bob)
    told.look(before(10))
    now = before(10)
    with told.factory() as db:
        if what == "left":
            cal.leave(db, _me(db, told.bob), id_)
        elif what == "cancelled":
            cal.cancel(db, _me(db, told.ada), id_)
        elif what == "suspended":
            db.query(m.User).filter_by(id=told.bob).update({"is_active": False})
            db.commit()
        elif what == "no calendar of theirs":
            db.query(m.User).filter_by(id=told.bob).update({"role": m.RoleEnum.EXTERNAL})
            db.commit()
    if what == "said no":
        _answer(told, told.bob, id_, 1, "no")
    elif what == "moved":
        _change(told, told.ada, id_, 1, told.bob, times=(WEEKLY[1],), before="nobody")
    elif what == "the calendar is off":
        monkeypatch.setattr(calendar_settings, "enabled", lambda: False)
    elif what == "notices are off":
        told.on = False
    elif what == "begun":
        now = before(-5)
        monkeypatch.setattr(pn.time, "time", lambda: now.replace(tzinfo=timezone.utc).timestamp())
    told.deliver(now)
    assert _to(told, phone) == []


def test_somebody_taken_out_while_many_are_being_told_is_not_told(told, monkeypatch):
    id_ = _event(told, told.bob, told.cyd)
    phones = {who: _phone(told, who) for who in (told.ada, told.bob, told.cyd)}
    monkeypatch.setattr(pn, "RECHECK_SENDS", 1)
    send, out = told.send, []

    def and_then(sub, *args, **kwargs):
        first = next(who for who, phone in phones.items() if phone.endpoint == sub.endpoint)
        if not out:
            out.extend(who for who in (told.bob, told.cyd) if who != first)
            with told.factory() as db:
                cal.leave(db, _me(db, out[0]), id_)
        return send(sub, *args, **kwargs)
    told.send = and_then
    told.look(before(10))
    told.deliver()
    assert _to(told, phones[out[0]]) == []


def test_reminders_have_a_lane_of_their_own(told, monkeypatch):
    assert {kind: pn._lane_of(kind) for kind in (pn.EVENT_SOON, pn.MESSAGE, pn.RING, pn.MISSED)} == {
        pn.EVENT_SOON: "reminders", pn.MESSAGE: "messages", pn.RING: "rings", pn.MISSED: "calls"}
    assert {pn._lane_of(kind) for kind in pn.EVENT_WORDS} == {"events"}
    assert pn._lane_size("reminders") == (pn.REMINDER_QUEUE_SIZE, pn.REMINDER_WORKERS)
    assert pn._lane_size("events") == (pn.EVENT_QUEUE_SIZE, pn.EVENT_WORKERS)


# --------------------------------------------------------------------------- how long a device is reminded

def test_a_sign_in_on_a_device_keeps_its_reminders_for_thirty_days_and_a_renewal_does_not_move_that(told, monkeypatch):
    from app.services import auth_service, sign_in
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(auth_service, "_best_effort_cache", lambda *a, **k: None, raising=False)
    browser, claims, row = _turned_on_through_the_route(told, monkeypatch)
    signed_in = _at(claims["auth_time"])
    assert row["reminders_until"] == signed_in + timedelta(days=30) > row["kept_until"]
    with told.factory() as db:
        db.query(m.PushSubscription).update({"reminders_until": None})      # as a device from before the column
        db.commit()
        sign_in.renew(db, _me(db, told.bob), dict(claims), client_ip="127.0.0.1",
                      now=datetime.fromtimestamp(claims["exp"] - 30, tz=timezone.utc))
    (row,) = _rows(told, "push_subscriptions", user_id=told.bob)
    assert row["reminders_until"] == signed_in + timedelta(days=30)
    # A longer renewal limit is the longer one for reminders too.
    assert pn.reminded_until(signed_in, signed_in + timedelta(days=90)) == signed_in + timedelta(days=90)


@pytest.mark.parametrize("calendar_on", [True, False])
def test_a_device_is_deleted_at_the_end_of_its_reminders_and_without_a_calendar_at_its_limit(told, monkeypatch,
                                                                                            calendar_on):
    from app.core import retention
    monkeypatch.setattr(calendar_settings, "enabled", lambda: calendar_on)
    kept, over, never = (_phone(told, told.bob, kept=days) for days in (1, -1, None))
    lives = _device(told, told.bob, kept_until=DAY + timedelta(days=1))[0]
    conditions = []
    p = SimpleNamespace(now=DAY, delete_in_batches=lambda model, which, order: conditions.append(which))
    monkeypatch.setattr(retention, "deletable", lambda model, now, *which: which)
    retention.prune_push_devices(p)
    with told.factory() as db:
        gone = {row.endpoint for row in db.query(m.PushSubscription).filter(*conditions[0])}
    assert gone == {over.endpoint, never.endpoint} | (set() if calendar_on else {kept.endpoint})
    assert lives.endpoint not in gone


def test_the_dialog_says_how_long_reminders_come_only_where_there_is_a_calendar(told, monkeypatch):
    from app.api import push_router
    with told.factory() as db:
        ada = _me(db, told.ada)
        assert push_router._reminders_for(ada) == "30 days"
        assert push_router._reminders_for(_me(db, told.bob, role=m.RoleEnum.EXTERNAL)) is None
        db.rollback()
        monkeypatch.setattr(cf, "READY", False)
        assert push_router._reminders_for(ada) is None


def test_the_page_says_it_and_opens_the_calendar_from_a_notice_of_its_own_account_only():
    """The dialog's sentence (static/js/push.js) and the address of a notice (static/js/app.js), run as they are."""
    import subprocess
    from test_rooms_page_source import _function
    push, app = ((ROOT / "static/js" / name).read_text(encoding="utf-8") for name in ("push.js", "app.js"))
    script = "function lasts(keptFor, remindersFor) " + _function(push, "lasts") + """
    function tells(events) """ + _function(push, "tells") + """
    function openPageFromHash() """ + _function(app, "openPageFromHash") + """
    let currentUser, isScopedTemp, sessionAccess = null;
    const window = { Rooms: {}, Calendar: {} }, history = { replaceState: () => { location.hash = ''; } };
    const location = { pathname: '/', search: '' }, went = [];
    const navigateToSection = (name) => went.push(name);
    const open = (hash, who = {}, temporary = false) => {
        [location.hash, currentUser, isScopedTemp] = [hash, who, temporary];
        return [openPageFromHash(), location.hash];
    };
    console.log(JSON.stringify([lasts('24 hours', '30 days'), lasts('24 hours', null),
        [open('#calendar'), open('#rooms'), open('#calendar', null), open('#calendar', {}, true),
         open('#users')], went, tells(true), tells(false)]));
    """
    done = subprocess.run(["node", "-e", script], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    with_it, without, answers, went, events, none = json.loads(done.stdout)
    assert events == none + (" You also get one when someone invites you to an event, and when an event of yours "
                             "gets another time, is cancelled or begins soon. It never says which event.")
    assert "event" not in none and "tells(!!config && !!config.reminders_for)" in push
    assert with_it == without + (" Only reminders of your events reach it for 30 days: they say that something begins "
                                 "soon, and never what.")
    assert answers == [[True, ""], [True, ""], [False, ""], [False, ""], [False, "#users"]]
    assert went == ["calendar", "rooms"]


# --------------------------------------------------------------------------- the loop

def test_the_loop_looks_at_every_full_minute_and_goes_on_after_an_error(monkeypatch):
    import asyncio
    from _async_run import run_coroutine
    slept, looked = [], []

    async def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 5:
            raise asyncio.CancelledError
    own_names(monkeypatch, rem, "asyncio", sleep=sleep)

    def look():
        looked.append(1)
        if len(looked) == 2:
            raise RuntimeError("one bad minute")
    monkeypatch.setattr(rem, "_minute", look)
    monkeypatch.setattr(rem, "_ending", threading.Event())
    rem._ending.set()                       # an earlier server's
    asked = []
    own_names(monkeypatch, rem, "time", time=lambda: asked.append(rem._ending.is_set()) or 1_000_000_060.5)
    with pytest.raises(asyncio.CancelledError):
        run_coroutine(rem.run_forever())
    assert not any(asked) and rem._ending.is_set()
    server = (ROOT / "app/api/api_server.py").read_text(encoding="utf-8")
    assert server.index("calendar_reminders_task.cancel()") < server.index("await asyncio.gather(_stop_live_sockets()")
    assert len(looked) == 3 and slept[1] == pytest.approx(19.7)
    # Before the first one the pages of a vault that was restarted are given the time to come back.
    longest = re.search(r"^const APP_SOCKET_RETRY_MAX_MS = (\d+);$",
                        (Path(rem.__file__).parents[2] / "static/js/app.js").read_text(encoding="utf-8"), re.M)
    assert slept[0] * 1000 > int(longest.group(1))


def test_a_minute_takes_its_turn_and_remembers_only_a_look_that_went_well(told, monkeypatch):
    from app.core import one_at_a_time
    turns, since = [], []
    monkeypatch.setattr(one_at_a_time, "run_alone", lambda lock, fn: turns.append(lock) or fn())
    monkeypatch.setattr(rem, "_looked", None)
    monkeypatch.setattr(rem, "_held", None)

    def sweep(now, last, held, *, wait):
        since.append(last)
        assert wait == rem._ending.wait
        if len(since) == 2:
            assert held == AT, "what the look before held back"
            raise RuntimeError
        return rem.Swept(1, AT)
    monkeypatch.setattr(rem, "sweep_once", sweep)
    rem._minute()
    first = rem._looked
    assert first is not None
    with pytest.raises(RuntimeError):
        rem._minute()
    assert rem._looked == first and rem._held == AT and since == [None, first]
    assert turns == [one_at_a_time.CALENDAR_REMINDERS] * 2
    monkeypatch.setattr(cf, "READY", False)
    rem._minute()
    assert len(turns) == 2
