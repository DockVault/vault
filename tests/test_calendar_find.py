"""Finding a time (static/js/calendar_find.js): what the search offers, against a second, slower search written here."""
import json
import random
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
ATHENS = "Europe/Athens"
STEP = 900


def _find(cases: list) -> list:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not here")
    script = """
        global.window = {};
        require('./static/js/calendar_time.js');
        require('./static/js/calendar_find.js');
        const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));
        console.log(JSON.stringify(cases.map(([people, want]) => window.CalendarFind.times(people, want))));"""
    done = subprocess.run([node, "-e", script], input=json.dumps(cases), cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _at(day: int, clock: str, zone: str = ATHENS, month: int = 1) -> int:
    return int(datetime.fromisoformat(f"2027-{month:02d}-{day:02d}T{clock}").replace(tzinfo=ZoneInfo(zone)).timestamp())


def _person(id_, busy=(), maybe=(), busy_days=(), maybe_days=(), days=31, hours=(540, 1020), zone=ATHENS):
    return {"id": id_, "shown": True, "busy": list(busy), "maybe": list(maybe), "busy_days": list(busy_days),
            "maybe_days": list(maybe_days), "working_days": days, "work_from": hours[0], "work_to": hours[1],
            "zone": zone}


def _want(first=21, last=23, minutes=55, working=True, now=None, month=1, zone=ATHENS, more=False):
    begin = _at(first, "00:00", zone, month) * 1000
    return {"from": begin, "to": _at(last, "00:00", zone, month) * 1000, "minutes": minutes, "zone": zone,
            "working": working, "now": begin if now is None else now * 1000, "me": "me", "more": more}


def _said(found: list, zone=ATHENS) -> list:
    return [(datetime.fromtimestamp(one["at"] / 1000, ZoneInfo(zone)).strftime("%d %H:%M"), one["busy"], one["unsure"])
            for one in found]


def _ask(people, **want):
    (found,) = _find([[people, _want(**want)]])
    return _said(found)


# --------------------------------------------------------------------------- what is offered

def test_the_soonest_times_two_hours_apart_and_two_on_one_day():
    assert _ask([_person("me")], last=24) == [("21 09:00", [], []), ("21 11:00", [], []), ("22 09:00", [], [])]
    # A long one is never offered so that it lies over another.
    assert _ask([_person("me")], last=22, minutes=180) == [("21 09:00", [], []), ("21 12:00", [], [])]


def test_more_times_are_as_good_and_an_hour_apart_at_most_ten():
    """Mutations: two hours apart; two on one day; one at which somebody is busy is among them: each caught."""
    every = _ask([_person("me")], last=22, more=True)
    assert [one[0] for one in every] == [f"21 {hour:02}:00" for hour in range(9, 17)]
    assert len(_ask([_person("me")], last=28, more=True)) == 10
    busy = [_person("me"), _person("ben", busy=[[_at(21, "10:00"), _at(21, "15:00")]]), _person("cyd")]
    assert _ask(busy, last=22, more=True) == [("21 09:00", [], []), ("21 15:00", [], []), ("21 16:00", [], [])]
    # Those nobody is even perhaps busy at come first of all; what is shown stands in its order.
    maybe = [_person("me"), _person("ben", maybe=[[_at(21, "09:00"), _at(21, "12:00")]])]
    assert _ask(maybe, last=22, more=True)[:4] == [("21 09:00", [], ["ben"]), ("21 10:00", [], ["ben"]),
                                                   ("21 11:00", [], ["ben"]), ("21 12:00", [], [])]


def test_a_time_at_which_nobody_is_even_perhaps_busy_goes_before_the_others():
    people = [_person("me"), _person("ben", maybe=[[_at(21, "09:00"), _at(21, "15:00")]])]
    assert _ask(people, last=22) == [("21 15:00", [], []), ("21 09:00", [], ["ben"])]


def test_all_but_one_is_offered_only_where_it_is_sooner_and_never_without_who_asks():
    busy = [[_at(21, "09:00"), _at(21, "16:00")]]
    three = [_person("me"), _person("ben", busy=busy), _person("cyd")]
    assert _ask(three, last=22) == [("21 16:00", [], []), ("21 09:00", ["ben"], [])]
    assert _ask([_person("me", busy=busy), _person("ben"), _person("cyd")], last=22) == [("21 16:00", [], [])]
    assert _ask([_person("me"), _person("ben", busy=busy)], last=22) == [("21 16:00", [], [])]
    late = [_person("me"), _person("ben", busy=[[_at(21, "12:00"), _at(21, "17:00")]]), _person("cyd")]
    assert [one[1] for one in _ask(late, last=22)] == [[], []]
    # And never a time at which two are busy.
    two = [_person("me"), _person("ben", busy=busy), _person("cyd", busy=[[_at(21, "09:00"), _at(21, "12:00")]])]
    assert _ask(two, last=22) == [("21 16:00", [], []), ("21 12:00", ["ben"], [])]
    # Where no time suits all, the one that suits all but one is what there is.
    never = [_person("me"), _person("ben", busy=[[_at(21, "00:00"), _at(22, "00:00")]]), _person("cyd")]
    assert _ask(never, last=22) == [("21 09:00", ["ben"], [])]


def test_who_cannot_be_seen_counts_neither_as_free_nor_as_busy():
    unseen = {"id": "dan", "shown": False}
    assert _ask([_person("me"), unseen], last=22) == _ask([_person("me")], last=22)
    busy = [[_at(21, "09:00"), _at(21, "16:00")]]
    # Two that can be seen and one that cannot are not three.
    assert _ask([_person("me"), _person("ben", busy=busy), unseen], last=22) == [("21 16:00", [], [])]


def test_nothing_is_offered_before_now_or_after_the_end():
    assert _ask([_person("me")], last=22, now=_at(21, "12:01"))[0][0] == "21 12:15"
    assert _ask([_person("me")], last=22, minutes=480) == [("21 09:00", [], [])]
    assert _ask([_person("me")], last=22, minutes=495) == []
    assert _ask([_person("me")], last=22, now=_at(21, "23:30"), working=False) == []


def test_working_hours_are_each_persons_own_in_their_own_zone():
    lisbon = _person("ben", zone="Europe/Lisbon")               # two hours behind Athens
    assert _ask([_person("me"), lisbon], last=22) == [("21 11:00", [], []), ("21 13:00", [], [])]
    assert _ask([_person("me"), lisbon], last=22, working=False)[0] == ("21 09:00", [], [])
    # 23 January is a Saturday. Without a zone, or with one that is not known here, a person is where who asks is.
    assert _ask([_person("me")], first=23, last=25) == []
    assert _ask([_person("me", days=32)], first=23, last=25)[0] == ("23 09:00", [], [])
    for zone in (None, "Nowhere/None"):
        assert _ask([_person("me", zone=zone)], last=22) == _ask([_person("me")], last=22)
    # Until midnight is until midnight.
    assert _ask([_person("me", hours=(1320, 1440))], last=22, minutes=120) == [("21 22:00", [], [])]


def test_nobodys_night_is_offered_unless_they_work_then():
    assert _ask([_person("me")], last=22, working=False) == [("21 07:00", [], []), ("21 09:00", [], [])]
    evening = _at(21, "20:30")
    assert _ask([_person("me")], last=23, working=False, now=evening) == [
        ("21 20:30", [], []), ("22 07:00", [], []), ("22 09:00", [], [])]
    assert _ask([_person("me", hours=(1200, 1440))], last=22, working=False, now=_at(21, "22:30")) == [
        ("21 22:30", [], [])]
    # In Toronto it is seven when it is two in the afternoon in Athens, and ten in the evening is five there.
    toronto = _person("ben", zone="America/Toronto")
    assert _ask([_person("me"), toronto], last=22, working=False) == [("21 14:00", [], []), ("21 16:00", [], [])]


def test_a_whole_day_is_the_day_where_the_person_is():
    def day(n):
        return int(datetime(2027, 1, n, tzinfo=timezone.utc).timestamp())
    far = _person("ben", busy_days=[[day(21), day(22)]], zone="America/Toronto", days=127, hours=(0, 1440))
    # In Toronto the 21st lasts from 07:00 to 07:00 in Athens.
    assert _ask([far], first=21, last=23, working=False, minutes=60) == [
        ("21 00:00", [], []), ("21 02:00", [], []), ("22 07:00", [], [])]
    perhaps = {**far, "busy_days": [], "maybe_days": far["busy_days"]}
    assert _ask([perhaps], first=21, last=22, working=False, minutes=600) == [("21 00:00", [], ["ben"]),
                                                                               ("21 10:00", [], ["ben"])]


def test_on_the_days_the_clocks_change_the_working_hours_stay_on_the_clock():
    # Europe: 28 March and 31 October 2027, both Sundays, of 23 and of 25 hours.
    for month, day, hours in ((3, 28, 23), (10, 31, 25)):
        begin = _at(day, "00:00", month=month) * 1000
        want = {**_want(), "from": begin, "to": begin + hours * 3_600_000, "now": begin}
        (found,) = _find([[[_person("me", days=127)], want]])
        assert _said(found) == [(f"{day} 09:00", [], []), (f"{day} 11:00", [], [])]


# --------------------------------------------------------------------------- against a second search

def _slow(people, want):
    """The same rules, one possible time after the other, sharing nothing with the page's."""
    zone = ZoneInfo(want["zone"])
    length = -(-want["minutes"] * 60 // STEP) * STEP
    begin, end, now = want["from"] // 1000, want["to"] // 1000, want["now"] / 1000
    seen = [p for p in people if p["shown"]]

    def hit(p, name, a, b):
        theirs = ZoneInfo(p["zone"])
        spans = list(p[name])
        for x, y in p[name + "_days"]:
            days = [datetime.fromtimestamp(t, timezone.utc).replace(tzinfo=None) for t in (x, y)]
            spans.append([d.replace(tzinfo=theirs).timestamp() for d in days])
        return any(x < b and a < y for x, y in spans)

    def works(p, a, b):
        for t in range(a, b, STEP):
            there = datetime.fromtimestamp(t, ZoneInfo(p["zone"]))
            minute = there.hour * 60 + there.minute
            at_work = p["working_days"] >> there.weekday() & 1 and p["work_from"] <= minute < p["work_to"]
            if not at_work and (want["working"] or not 420 <= minute < 1320):
                return False
        return True

    fits = []
    for t in range(begin, end - length + 1, STEP):
        if t < now:
            continue
        busy = [p["id"] for p in seen if hit(p, "busy", t, t + length)]
        unsure = [p["id"] for p in seen if p["id"] not in busy and hit(p, "maybe", t, t + length)]
        if all(works(p, t, t + length) for p in seen):
            fits.append((t, busy, unsure))
    out = []

    def take(wanted, most):
        for one in fits:
            day = datetime.fromtimestamp(one[0], zone).date()
            near = any(abs(o[0] - one[0]) < max(length, 7200) for o in out)
            same = sum(datetime.fromtimestamp(o[0], zone).date() == day for o in out)
            if len(out) < most and wanted(one) and not near and same < 2:
                out.append(one)
    take(lambda one: not one[1] and not one[2], 3)
    take(lambda one: not one[1], 3)
    soonest = min((one[0] for one in out), default=end)
    if len(seen) > 2:
        take(lambda one: len(one[1]) == 1 and one[1] != ["me"] and one[0] < soonest, len(out) + 1)
    return [{"at": t * 1000, "busy": busy, "unsure": unsure} for t, busy, unsure in out]


def test_it_finds_what_a_second_search_finds():
    rng = random.Random(131)
    zones = (ATHENS, "Europe/Lisbon", "Asia/Kolkata", "America/Toronto")
    cases = []
    for n in range(240):
        month, first = rng.choice(((1, 21), (3, 26), (10, 28)))         # the clocks change in two of them
        want = _want(first, first + rng.randint(1, 3), rng.choice((15, 25, 55, 90, 180)), rng.random() < .6,
                     month=month, zone=rng.choice(zones))
        begin, end = want["from"] // 1000, want["to"] // 1000
        want["now"] = (begin + rng.choice((0, 0, 30_000, 47_123))) * 1000

        def spans(most):
            got = []
            for _ in range(rng.randint(0, most)):
                a = begin + rng.randrange(0, end - begin, STEP)
                got.append([a, min(end, a + rng.choice((1, 3, 8, 20)) * STEP)])
            return got

        def days():
            day = (begin // 86400 + rng.randint(0, 3)) * 86400
            return [[day, day + 86400]] if rng.random() < .12 else []
        people = [_person(id_, spans(3), spans(3), days(), days(), rng.choice((31, 127)),
                          rng.choice(((540, 1020), (480, 960), (0, 1440))), rng.choice(zones))
                  if id_ == "me" or rng.random() < .9 else {"id": id_, "shown": False}
                  for id_ in ("me", "ben", "cyd", "dan")[:rng.randint(1, 4)]]
        cases.append([people, want])
    got = _find(cases)
    for case, found in zip(cases, got):
        assert found == _slow(*case), case
    # The made cases are of every sort: nothing found, all found, one left out, somebody unsure.
    assert {len(found) for found in got} >= {0, 1, 2, 3}
    assert any(one["busy"] for found in got for one in found) and any(one["unsure"] for found in got for one in found)
