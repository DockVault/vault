"""When people are busy (app/core/calendar_busy.py): which events count, that no answer says more than times, and that
who cannot be reached, who switched it off and who does not exist are told apart by nobody."""
import json
import uuid
from datetime import datetime, timedelta

import pytest
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_calendar_core import (  # noqa: E402,F401
    DAY, NINE, SCOPE, WEEKLY, Toy, _answer, _change, _create, _me, _refused, w, world)
from test_calendar_routes import r  # noqa: E402,F401
from app.core import calendar as cal  # noqa: E402
from app.core import calendar_busy as busy  # noqa: E402
from app.core import calendar_gone, calendar_lists  # noqa: E402
from app.core import contacts, models as m, settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

MIDNIGHT = int((DAY - datetime(1970, 1, 1)).total_seconds())


def _at(hours, day=0):
    return MIDNIGHT + day * busy.DAY + int(hours * 3600)


def _time(start, end, day=0, out=False):
    return (DAY + timedelta(days=day, hours=start), DAY + timedelta(days=day, hours=end), int(out))


def _ask(w, who, *people, first=_at(0), last=_at(24), **more):  # noqa: F811
    with w.factory() as db:
        return busy.read(db, _me(db, who), people, first, last, scope=SCOPE, **more)


def _of(w, who, person, **more):  # noqa: F811
    (one,) = _ask(w, who, person, **more)
    assert one["id"] == str(person) and one["shown"] is True
    return {name: one[name] for name in ("busy", "maybe", "busy_days", "maybe_days") if one[name]}


def _hide(w, who, shown=False):  # noqa: F811
    with w.factory() as db:
        cal.keep_habits(db, _me(db, who), cal.Habits(working_days=15, work_from=480, work_to=960, zone="Europe/Athens",
                                                     pause_minutes=0, reminder_minutes=10, busy_shown=shown))


# --------------------------------------------------------------------------- which events count

def test_an_event_counts_as_its_person_answered_it(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    nine = [[_at(9), _at(10)]]
    assert _of(w, w.cyd, w.ada) == {"busy": nine} and _of(w, w.cyd, w.bob) == {"maybe": nine}
    for word, there in (("yes", {"busy": nine}), ("maybe", {"maybe": nine}), ("no", {})):
        _answer(w, w.bob, done.id, 1, word)
        assert _of(w, w.cyd, w.bob) == there, word


def test_nobodys_answer_counts_for_somebody_else(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, w.dan)
    _answer(w, w.bob, done.id, 1, "yes")
    _answer(w, w.cyd, done.id, 1, "no")
    nine = [[_at(9), _at(10)]]
    assert [(one["busy"], one["maybe"]) for one in _ask(w, w.ada, w.bob, w.cyd, w.dan)] == [
        (nine, []), ([], []), ([], nine)]


def test_an_answer_to_one_time_goes_before_the_answer_to_all(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, times=(_time(9, 10), _time(11, 12), _time(13, 14)))
    _answer(w, w.bob, done.id, 1, "yes")
    _answer(w, w.bob, done.id, 1, "no", time_at=DAY + timedelta(hours=9))
    _answer(w, w.bob, done.id, 1, "maybe", time_at=DAY + timedelta(hours=13))
    assert _of(w, w.cyd, w.bob) == {"busy": [[_at(11), _at(12)]], "maybe": [[_at(13), _at(14)]]}


def test_a_yes_to_other_times_than_the_event_has_now_is_a_maybe(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1, "yes")
    _change(w, w.ada, done.id, 1, w.bob, times=(_time(15, 16),))
    assert _of(w, w.cyd, w.bob) == {"maybe": [[_at(15), _at(16)]]}


def test_what_is_shown_as_free_left_out_or_cancelled_does_not_count(w):  # noqa: F811
    free = _create(w, w.ada, w.bob)
    with w.factory() as db:
        cal.keep_mine(db, _me(db, w.ada), free.id, shows_as="free", reminder_minutes=None)
    assert _of(w, w.cyd, w.ada) == {}
    _create(w, w.ada, times=(_time(11, 12, out=True), _time(12, 13)))
    gone = _create(w, w.ada, times=(_time(17, 18),))
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), gone.id)
    assert _of(w, w.cyd, w.ada) == {"busy": [[_at(12), _at(13)]]}


def test_a_proposed_time_is_a_maybe_for_its_organiser_and_for_who_said_yes_to_it(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, w.dan, times=(_time(9, 10), _time(14, 15), _time(17, 18)), state=cal.VOTE)
    for who, words in ((w.bob, ("yes", "no", "maybe")), (w.cyd, ("no", "yes", "yes"))):
        for hour, word in zip((9, 14, 17), words):
            _answer(w, who, done.id, 1, word, time_at=DAY + timedelta(hours=hour))
    nine, two, five = [_at(9), _at(10)], [_at(14), _at(15)], [_at(17), _at(18)]
    assert [(one["busy"], one["maybe"]) for one in _ask(w, w.dan, w.ada, w.bob, w.cyd, w.dan)] == [
        ([], [nine, two, five]), ([], [nine]), ([], [two, five]), ([], [])]


def test_of_a_series_whose_organiser_is_gone_the_times_that_were_do_count(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob, times=WEEKLY)
    _answer(w, w.bob, done.id, 1, "yes")
    monkeypatch.setattr(calendar_gone, "_now", lambda: NINE[0] + timedelta(days=8))
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.ada)
        db.delete(_me(db, w.ada))
        db.commit()
    assert _of(w, w.cyd, w.bob, last=_at(24, day=13)) == {"busy": [[_at(9), _at(10)], [_at(9, 7), _at(10, 7)]]}
    assert _of(w, w.cyd, w.bob, first=_at(0, 10), last=_at(24, 21)) == {}


# --------------------------------------------------------------------------- stretches of time

def test_what_touches_or_overlaps_is_one_stretch_in_steps_of_a_quarter_of_an_hour(w):  # noqa: F811
    for time in (_time(9, 10), _time(10, 11), _time(10.5, 11.1), _time(13.3, 13.4), _time(13.6, 13.7), _time(20, 20)):
        _create(w, w.ada, times=(time,))
    assert _of(w, w.bob, w.ada) == {"busy": [[_at(9), _at(11.25)], [_at(13.25), _at(13.75)]]}


def test_a_certain_event_goes_before_an_uncertain_one(w):  # noqa: F811
    _create(w, w.ada, w.bob, times=(_time(9, 12),))
    _create(w, w.bob, times=(_time(10, 11),))
    assert _of(w, w.cyd, w.bob) == {"busy": [[_at(10), _at(11)]], "maybe": [[_at(9), _at(10)], [_at(11), _at(12)]]}


def test_only_the_part_between_the_two_moments_is_said_rounded_to_whole_steps(w):  # noqa: F811
    _create(w, w.ada, times=(_time(-30, 30),))
    _create(w, w.ada, times=(_time(40, 41),))
    assert _of(w, w.bob, w.ada, first=_at(9) + 60, last=_at(10) + 60) == {"busy": [[_at(9), _at(10.25)]]}
    longest = _create(w, w.cyd, times=(_time(0, 24 * cal.MOST_DAYS_LONG),))
    assert longest and _of(w, w.bob, w.cyd, first=_at(23, 30), last=_at(26, 30)) == {
        "busy": [[_at(23, 30), _at(24, 30)]]}


def test_whole_days_are_days_and_reach_into_every_zone(w):  # noqa: F811
    _create(w, w.ada, w.bob, times=(_time(0, 24, day=1),), all_day=True)
    first, second = [_at(0, 1), _at(0, 2)], [_at(0, 2), _at(0, 3)]
    assert _of(w, w.cyd, w.ada) == {"busy_days": [first]} and _of(w, w.cyd, w.bob) == {"maybe_days": [first]}
    _create(w, w.bob, times=(_time(0, 48, day=1),), all_day=True)
    assert _of(w, w.cyd, w.bob) == {"busy_days": [first]}
    assert _of(w, w.cyd, w.bob, last=_at(24, 1)) == {"busy_days": [[first[0], second[1]]]}
    assert _of(w, w.cyd, w.ada, first=_at(12, 2), last=_at(13, 2)) == {"busy_days": [first]}
    assert _of(w, w.cyd, w.ada, first=_at(0, 4), last=_at(1, 4)) == {}


# --------------------------------------------------------------------------- who is told what

def test_nobody_can_tell_why_somebody_is_not_shown(w, monkeypatch):  # noqa: F811
    _create(w, w.ada, w.bob, w.cyd)
    _hide(w, w.bob)
    real = contacts.may_reach
    monkeypatch.setattr(contacts, "may_reach", lambda db, actor, ids, *a, **k: real(
        db, actor, ids, *a, **k) - {str(w.cyd)})
    nobody = uuid.uuid4()
    got = _ask(w, w.dan, w.ada, w.bob, w.cyd, nobody)
    assert [one["shown"] for one in got] == [True, False, False, False]
    assert got[1:] == [{"id": str(id_), "shown": False} for id_ in (w.bob, w.cyd, nobody)]


@pytest.mark.parametrize("rule", ["contacts only", "one's department", "whom the chat reaches"])
def test_an_administrator_sees_no_more_than_anybody_else(w, monkeypatch, rule):  # noqa: F811
    """Their power is over accounts and settings, and the days of the people in them are neither."""
    scope = SCOPE
    if rule == "contacts only":
        monkeypatch.setattr(settings, "share_with_contacts_only", True)
    elif rule == "one's department":
        scope = "same_department"
    else:
        settings_registry._cache.rows = {**settings_registry._cache.rows, "chat_reach": ("contacts", 1)}
    _create(w, w.bob)
    for role in (m.RoleEnum.USER, m.RoleEnum.ADMIN):
        with w.factory() as db:
            db.query(m.User).filter_by(id=w.ada).update({"role": role})
            db.commit()
            (bobs,) = busy.read(db, _me(db, w.ada), [w.bob], _at(0), _at(24), scope=scope)
            assert bobs == {"id": str(w.bob), "shown": False}, role
            assert busy.read(db, _me(db, w.ada), [w.ada], _at(0), _at(24), scope=scope)[0]["shown"] is True


def test_everybody_sees_themselves_and_their_own_hours(w):  # noqa: F811
    _create(w, w.bob)
    _hide(w, w.bob)
    (one,) = _ask(w, w.bob, w.bob, w.bob)
    assert one == {"id": str(w.bob), "shown": True, "busy": [[_at(9), _at(10)]], "maybe": [], "busy_days": [],
                   "maybe_days": [], "working_days": 15, "work_from": 480, "work_to": 960, "zone": "Europe/Athens"}
    _hide(w, w.bob, shown=True)
    assert _ask(w, w.ada, w.bob) == [one]
    (other,) = _ask(w, w.ada, w.cyd)
    assert {name: other[name] for name in busy.HABITS} == {
        "working_days": 31, "work_from": 540, "work_to": 1020, "zone": None}


def test_an_event_that_is_being_moved_is_left_out_for_its_organiser_alone(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _create(w, w.bob, times=(_time(11, 12),))
    assert _of(w, w.ada, w.bob, without=busy.Without(done.id)) == {"busy": [[_at(11), _at(12)]]}
    for who in (w.bob, w.cyd):
        with w.factory() as db:
            assert _refused(busy.read, db, _me(db, who), [w.bob], _at(0), _at(24), scope=SCOPE,
                            without=busy.Without(done.id))[0] == 404


def test_of_a_series_only_the_times_that_are_moved_are_left_out(w):  # noqa: F811
    """Else a meeting makes its own guests busy, or its other weeks look free. Mutations: the whole series left out,
    nothing of it left out, the last moment counted too: each caught."""
    id_ = _create(w, w.ada, w.bob, times=[_time(9, 10, day) for day in range(4)]).id
    nines = [[_at(9, day), _at(10, day)] for day in range(4)]
    last = _at(24, 13)

    def of(*times):
        return _of(w, w.ada, w.bob, last=last, without=busy.Without(id_, *times)).get("maybe", [])
    assert of(_at(9, 1), _at(9, 1) + 1) == [nines[0], *nines[2:]]
    assert of(_at(9, 1), _at(9, 2)) == [nines[0], *nines[2:]]
    assert of(_at(9, 2)) == nines[:2]
    assert of(_at(10, 3)) == nines and of() == []


def test_who_may_not_use_the_calendar_asks_nothing(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "refusal", lambda user: "The calendar is off.")
    with w.factory() as db:
        assert _refused(busy.read, db, _me(db, w.ada), [w.bob], _at(0), _at(24), scope=SCOPE)[0] == 403


def test_one_question_has_its_limits(w):  # noqa: F811
    end = _at(24, 13)
    assert _ask(w, w.ada, w.bob, last=end + 3600)
    for people, first, last in (([uuid.uuid4() for _ in range(51)], _at(0), _at(1)), ([w.bob], _at(0), end + 3601),
                                ([w.bob], _at(1), _at(1)), ([w.bob], _at(2), _at(1))):
        with w.factory() as db:
            assert _refused(busy.read, db, _me(db, w.ada), people, first, last, scope=SCOPE) == (422, "too_long")


def test_the_fullest_answer_is_not_longer_than_what_is_kept_free_for_it(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(busy, "MOST_TIMES", 1000)           # so two organisers are enough here
    times = tuple((DAY + timedelta(minutes=30 * n), DAY + timedelta(minutes=30 * n + 15), 0)
                  for n in range(busy.MOST_DAYS * 48))
    for n in range(0, len(times), cal.MOST_TIMES):
        _create(w, w.ada, times=times[n:n + cal.MOST_TIMES])
    between = tuple((start + timedelta(minutes=15), end + timedelta(minutes=15), 0) for start, end, _ in times)
    for n in range(0, len(times), cal.MOST_TIMES):
        _create(w, w.bob, w.ada, times=between[n:n + cal.MOST_TIMES])
    got = _ask(w, w.bob, w.ada, last=_at(24, 13))
    assert len(got[0]["busy"]) == 672 and len(got[0]["maybe"]) == 672
    assert len(json.dumps(got, separators=(",", ":"))) <= busy.answer_size(1)


THROUGHOUT = [[_at(0), _at(24, 13)]]


def test_who_has_more_times_of_their_own_than_a_life_has_is_busy_throughout(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(busy, "MOST_TIMES", 2)
    last = _at(24, 13)
    _create(w, w.bob, times=[_time(9, 10, day) for day in range(2)])
    assert len(_of(w, w.dan, w.bob, last=last)["busy"]) == 2
    _create(w, w.bob, times=(_time(9, 10, 5),))
    assert _of(w, w.dan, w.bob, last=last) == {"busy": THROUGHOUT}
    assert _of(w, w.dan, w.bob, first=_at(0, 4), last=last) == {"busy": [[_at(9, 5), _at(10, 5)]]}, "days asked for"


def test_an_event_that_is_being_moved_does_not_fill_its_organisers_days_either(w, monkeypatch):  # noqa: F811
    """Mutation: it counts for whether there are too many: caught."""
    monkeypatch.setattr(busy, "MOST_TIMES", 2)
    id_ = _create(w, w.ada, times=[_time(9, 10, day) for day in range(3)]).id
    assert _of(w, w.ada, w.ada, last=_at(24, 13))["busy"] == THROUGHOUT
    assert _of(w, w.ada, w.ada, last=_at(24, 13), without=busy.Without(id_)) == {}


def test_nobody_makes_somebody_else_busy_by_filling_their_calendar(w, monkeypatch):  # noqa: F811
    """At most "maybe", and what others say stands. Mutation: busy throughout, whoever made the events: caught."""
    monkeypatch.setattr(busy, "MOST_TIMES", 2)
    last, nine = _at(24, 13), [[_at(9, 7), _at(10, 7)]]
    three = _create(w, w.ada, w.bob, times=[_time(9, 10, day) for day in range(3)])
    assert _of(w, w.dan, w.bob, last=last) == {"maybe": THROUGHOUT}
    assert len(_of(w, w.dan, w.ada, last=last)["busy"]) == 1, "ada, who has more of her own"
    sure = _create(w, w.cyd, w.bob, times=(_time(9, 10, 7),))
    _answer(w, w.bob, sure.id, 1, "yes")
    assert _of(w, w.dan, w.bob, last=last) == {
        "busy": nine, "maybe": [[_at(0), _at(9, 7)], [_at(10, 7), last]]}
    # A no makes it right again, but where they said something else to one of its times.
    _answer(w, w.bob, three.id, 1, "no")
    assert _of(w, w.dan, w.bob, last=last) == {"busy": nine}
    _answer(w, w.bob, three.id, 1, "yes", time_at=DAY + timedelta(hours=9))
    assert _of(w, w.dan, w.bob, last=last)["busy"] == nine and _of(w, w.dan, w.bob, last=last)["maybe"]


def test_nobodys_own_times_say_how_many_somebody_else_has_there(w, monkeypatch):  # noqa: F811
    """Whoever fills a calendar up to the bound and adds one by one would else read there how many the others made.
    Mutation: one count for all organisers together: caught."""
    monkeypatch.setattr(busy, "MOST_TIMES", 4)
    last, seen = _at(24, 13), []
    nine = _create(w, w.ada, w.bob, times=(_time(9, 10),))
    _answer(w, w.bob, nine.id, 1, "yes")
    for others in (0, 3):
        for _ in range(others):                          # at the same hour, which one stretch says already
            _answer(w, w.bob, _create(w, w.ada, w.bob, times=(_time(9, 10),)).id, 1, "yes")
        turned = []
        for more in range(6):
            made = [_create(w, w.dan, w.bob, times=(_time(14, 15, 1 + n),)).id for n in range(more)]
            turned.append(_of(w, w.dan, w.bob, last=last))
            with w.factory() as db:
                for id_ in made:
                    cal.delete(db, _me(db, w.dan), id_)
        seen.append(turned)
    assert seen[0] == seen[1] and seen[0][5]["maybe"] != seen[0][4]["maybe"]
    assert all(one["busy"] == [[_at(9), _at(10)]] for one in seen[0])


def test_a_no_to_other_times_than_it_has_now_counts_for_nothing(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(busy, "MOST_TIMES", 2)
    last = _at(24, 13)
    id_ = _create(w, w.ada, w.bob, times=[_time(9, 10, day) for day in range(3)]).id
    _answer(w, w.bob, id_, 1, "no")
    assert _of(w, w.dan, w.bob, last=last) == {}
    _change(w, w.ada, id_, 1, w.bob, times=[_time(11, 12, day) for day in range(3)])
    assert _of(w, w.dan, w.bob, last=last) == {"maybe": THROUGHOUT}


# --------------------------------------------------------------------------- the route

def test_the_route_says_times_and_never_what(r, monkeypatch):  # noqa: F811
    asked = []
    real = calendar_lists.answer
    monkeypatch.setattr(calendar_lists, "answer", lambda db, account, size, make, line: asked.append(
        (size, line)) or real(db, account, size, make, line))
    done = _create(r, r.ada, r.bob, words="Secret")
    body = {"people": [str(r.ada), str(r.bob)], "from": _at(0), "to": _at(24)}
    r.counted.clear()
    status, answer = r.ask(r.cyd, "POST", "/calendar/busy", body)
    assert status == 200 and [one["shown"] for one in answer["people"]] == [True, True]
    assert r.counted == ["calendar_busy"] and asked == [(busy.answer_size(2), calendar_lists.BUSY)]
    assert calendar_lists.BUSY is not calendar_lists.ANSWERS, "who opens a calendar does not wait for these"
    said = json.dumps(answer)
    assert str(done.id) not in said and Toy.seal("Secret") not in said
    assert set(answer["people"][1]) == {"id", "shown", "busy", "maybe", "busy_days", "maybe_days", *busy.HABITS}
    its = {"event": str(done.id)}
    for without, there in ((its, 0), ({**its, "from": _at(9), "until": _at(9) + 1}, 0), ({**its, "from": _at(10)}, 1)):
        got = r.ask(r.ada, "POST", "/calendar/busy", {**body, "without": without})
        assert got[0] == 200 and len(got[1]["people"][0]["busy"]) == there, without
    assert r.ask(r.bob, "POST", "/calendar/busy", {**body, "without": its})[0] == 404
    for wrong in ({"people": []}, {"people": [str(uuid.uuid4())] * 51}, {"to": "x"}, {"title": 1},
                  {"without": str(done.id)}, {"without": {"from": 1}}):
        assert r.ask(r.cyd, "POST", "/calendar/busy", {**body, **wrong})[0] == 422, wrong
    r.limiter = "full"
    assert r.ask(r.cyd, "POST", "/calendar/busy", body)[0] == 429
