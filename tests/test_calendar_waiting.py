"""What waits for somebody in their calendar (app/core/calendar_read.py waiting): the invitations they have not
answered, and the events of theirs for which somebody suggests another time. Of what is still to come, and only that."""
import json
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_calendar_core import (  # noqa: E402,F401
    DAY, LATER, NINE, WEEKLY, _answer, _change, _create, _me, _move, _one, w, world)
from test_calendar_routes import r  # noqa: E402,F401

from app.core import calendar as cal  # noqa: E402
from app.core import calendar_lists, calendar_read  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def at(w, monkeypatch):  # noqa: F811
    """Sets the clock that says what is still to come."""
    def set_(now):
        monkeypatch.setattr(calendar_read, "datetime", type("Clock", (datetime,), {
            "utcnow": classmethod(lambda cls: now)}))
    set_(DAY)
    return set_


def _waits(w, who):  # noqa: F811
    """(the ids of the invitations, those of the suggestions) that wait for ``who``."""
    with w.factory() as db:
        found = calendar_read.waiting(db, _me(db, who))
    assert all(its.count == len(its.events) for its in found.values())
    return tuple([uuid.UUID(one.id) for one in found[name].events] for name in ("answers", "suggestions"))


def test_an_invitation_waits_until_it_is_answered_and_again_when_the_time_changed(w):  # noqa: F811
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    alone = _create(w, w.ada).id
    assert _waits(w, w.bob) == _waits(w, w.cyd) == ([id_], []) and _waits(w, w.ada) == ([], [])
    _answer(w, w.bob, id_, 1, "maybe")
    assert _waits(w, w.bob) == ([], []) and _waits(w, w.cyd) == ([id_], []), "each person's own"
    _change(w, w.ada, id_, 1, w.bob, w.cyd, words="Dinner")
    assert _waits(w, w.bob) == ([], [])
    _change(w, w.ada, id_, 2, w.bob, w.cyd, times=(LATER,))
    assert _waits(w, w.bob) == ([id_], [])
    assert alone not in _waits(w, w.ada)[0]


def test_what_is_cancelled_or_over_waits_for_nobody(w, at):  # noqa: F811
    id_ = _create(w, w.ada, w.bob).id
    at(NINE[1] - timedelta(minutes=1))
    assert _waits(w, w.bob) == ([id_], []), "it is not over yet"
    at(NINE[1])
    assert _waits(w, w.bob) == ([], [])
    at(DAY)
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), id_)
    assert _waits(w, w.bob) == ([], [])


def test_an_answer_nobody_would_hear_is_not_asked_for(w):  # noqa: F811
    """The organiser's account is gone."""
    from app.core import models as m
    id_ = _create(w, w.ada, w.bob).id
    with w.factory() as db:
        db.get(m.CalendarEvent, id_).organiser_id = None
        db.commit()
    assert _waits(w, w.bob) == ([], [])


def test_a_series_waits_for_one_answer_and_not_for_one_each_week(w, at):  # noqa: F811
    id_ = _create(w, w.ada, w.bob, times=WEEKLY).id
    assert _waits(w, w.bob) == ([id_], [])
    _answer(w, w.bob, id_, 1, "no", time_at=WEEKLY[2][0])
    assert _waits(w, w.bob) == ([], [])
    one = _move(w, w.ada, id_, 1, w.bob, in_series=[w.bob], times=((LATER[0] + timedelta(weeks=1),
                                                                   LATER[1] + timedelta(weeks=1), 0),)).id
    assert _waits(w, w.bob) == ([one], []), "the week that was moved is asked for by itself"
    other = _create(w, w.ada, w.cyd, times=WEEKLY[:1] + ((*WEEKLY[1][:2], 1),)).id
    at(WEEKLY[0][1])
    assert other not in _waits(w, w.cyd)[0], "all that is to come of it is left out"


def test_an_event_that_tells_only_its_months_waits_until_the_last_is_over(w, at):  # noqa: F811
    id_ = _create(w, w.ada, w.bob, times=(), months=(202703, 202704)).id
    for now, waits in ((DAY, [id_]), (datetime(2027, 4, 30, 23, 59), [id_]), (datetime(2027, 5, 1), [])):
        at(now)
        assert _waits(w, w.bob) == (waits, [])


def test_a_suggestion_waits_for_the_organiser_until_the_time_or_the_answer_is_another_one(w):  # noqa: F811
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    _answer(w, w.bob, id_, 1, "no", suggests=True)
    assert _waits(w, w.ada) == ([], [id_])
    assert _waits(w, w.bob) == ([], []) and _waits(w, w.cyd) == ([id_], [])
    _answer(w, w.bob, id_, 1, "yes")
    assert _waits(w, w.ada) == ([], [])
    _answer(w, w.bob, id_, 1, "no", suggests=True)
    _change(w, w.ada, id_, 1, w.bob, w.cyd, times=(LATER,), takes=(w.bob, 3))
    assert _waits(w, w.ada) == ([], [])


def test_what_began_long_ago_and_is_not_over_waits_still(w, at):  # noqa: F811
    """As long as an event may last."""
    id_ = _create(w, w.ada, w.bob, times=((NINE[0], NINE[0] + timedelta(days=cal.MOST_DAYS_LONG), 0),)).id
    at(NINE[0] + timedelta(days=cal.MOST_DAYS_LONG, minutes=-1))
    assert _waits(w, w.bob) == ([id_], [])
    at(NINE[0] + timedelta(days=cal.MOST_DAYS_LONG))
    assert _waits(w, w.bob) == ([], [])


def test_the_soonest_come_first_and_all_are_counted(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(calendar_read, "WAITING_SHOWN", 2)
    days = [tuple(moment + timedelta(days=n) for moment in NINE[:2]) + (0,) for n in range(4)]
    third, first, _last, second = [_create(w, w.ada, w.bob, times=(days[n],)).id for n in (2, 0, 3, 1)]
    months = _create(w, w.ada, w.bob, times=(), months=(202703, 202703)).id
    with w.factory() as db:
        got = calendar_read.waiting(db, _me(db, w.bob))["answers"]
    assert (got.count, [uuid.UUID(one.id) for one in got.events]) == (5, [first, second])
    monkeypatch.setattr(calendar_read, "WAITING_SHOWN", 5)
    assert _waits(w, w.bob)[0][2:3] + _waits(w, w.bob)[0][-1:] == [third, months], "what tells no day comes last"


def test_it_is_said_in_a_line_of_its_own(r, monkeypatch):  # noqa: F811
    """One at a time, and beside the calendar's long answers."""
    asked, real = [], calendar_lists.answer
    monkeypatch.setattr(calendar_lists, "answer", lambda db, account, size, make, line: asked.append(
        (account, size, line)) or real(db, account, size, make, line))
    _create(r, r.ada, r.bob)
    r.counted.clear()
    status, got = r.ask(r.bob, "GET", "/calendar/waiting")
    assert status == 200 and got["answers"]["count"] == 1 and r.counted == ["calendar_read"]
    assert asked == [(r.bob, calendar_read.waiting_size(), calendar_lists.WAITS)]
    assert calendar_lists.WAITS not in (calendar_lists.ANSWERS, calendar_lists.BUSY)
    assert len(json.dumps(got)) < calendar_read.waiting_size()


def test_a_page_knows_by_the_tag_what_it_has_read_already(r):  # noqa: F811
    """The same one as in the list of the days and with the event itself, for the organiser and for who is invited."""
    id_ = _create(r, r.ada, r.bob).id
    for who, name in ((r.bob, "answers"), (r.ada, "suggestions")):
        if who == r.ada:
            _answer(r, r.bob, id_, 1, "no", suggests=True)
        status, got = r.ask(who, "GET", "/calendar/waiting")
        assert status == 200 and set(got) == {"answers", "suggestions"}
        assert got[name] == {"count": 1, "events": [{"id": str(id_), "tag": _one(r, who, id_)["tag"]}]}
