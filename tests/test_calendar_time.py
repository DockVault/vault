"""The calendar's repeat rules and time zones, offline (static/js/calendar_time.js run in Node).

The page alone works out when a series takes place: the server is given the list of moments and never the rule. So a
mistake here is a meeting at the wrong hour that nothing else would notice, and the page's answers are held to a second
reading of the same rules, written here in another way: it looks at every day one by one and asks whether the rule
means it, where the page jumps from one to the next, and takes its time zones from Python's zoneinfo, where the page
takes them from the browser. Some thousand made rules go through both. What people notice first is written out by hand
besides: the nights the clocks change in both halves of the world, the 31st, 29 February, a series cut in two.
"""
import calendar
import json
import random
import shutil
import subprocess
import zoneinfo
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
globalThis.window = globalThis;
vm.runInThisContext(fs.readFileSync('static/js/calendar_time.js', 'utf8'), { filename: 'calendar_time.js' });
const T = window.CalendarTime;
const given = JSON.parse(fs.readFileSync(0, 'utf8'));
const tried = (f) => { try { return f(); } catch (e) { return e instanceof RangeError ? e.message : `!${e}`; } };
const iso = (ms) => new Date(ms).toISOString().slice(0, 16);
const out = (o) => console.log(JSON.stringify(o));
"""
MOST_TIMES, MOST_YEARS = 400, 10
# Zones in both halves of the world, with a half hour, with a change of half an hour, with a change at midnight, and
# without any.
ZONES = ["Europe/Athens", "Europe/Lisbon", "America/Toronto", "Australia/Sydney", "Australia/Lord_Howe",
         "Asia/Kolkata", "Asia/Tokyo", "America/Santiago", "Pacific/Auckland", "UTC"]
needs_zones = pytest.mark.skipif(not zoneinfo.available_timezones(), reason="this Python has no time zone data")


def _node(script: str, given=None):
    node = shutil.which("node")
    if not node:
        pytest.fail("Node is needed to run the page's calendar_time.js")
    done = subprocess.run([node, "-e", PRELUDE + script], input=json.dumps(given), cwd=ROOT, capture_output=True,
                          text=True, encoding="utf-8", timeout=100)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _zones_both_know_alike() -> list:
    """The zones whose offsets are the same in Node's time zone data and in Python's, noon by noon, asked without the
    page's code. A country changes its rules, one of the two learns of it first, and a test must not fail for that."""
    noons = [datetime(2026, 12, 1, 12) + timedelta(days=d) for d in range(6100)]
    theirs = _node(r"""
        const named = (zone) => new Intl.DateTimeFormat('en-US', { timeZone: zone, timeZoneName: 'longOffset' });
        out(given.zones.map((zone) => { const f = named(zone); return given.noons.map((at) => {
            const m = f.format(at).match(/GMT(?:([+-])(\d\d):(\d\d))?/);
            return m[1] ? (m[1] === '-' ? -1 : 1) * (m[2] * 60 + +m[3]) : 0; }); }));""",
                  {"zones": ZONES, "noons": [int(n.replace(tzinfo=timezone.utc).timestamp() * 1000) for n in noons]})
    alike = []
    for zone, offsets in zip(ZONES, theirs, strict=True):
        there = zoneinfo.ZoneInfo(zone)
        ours = [n.replace(tzinfo=timezone.utc).astimezone(there).utcoffset() / timedelta(minutes=1) for n in noons]
        if offsets == ours:
            alike.append(zone)
    assert len(alike) >= 7, f"Node and Python agree on {alike} only"
    return alike


@needs_zones
def test_the_frozen_examples_of_what_an_entry_means():
    """The vectors' `plans`, whose times were worked out by hand: the page's, and the second reading's below."""
    plans = json.loads((ROOT / "tests" / "fixtures" / "crypto" / "calendar-v1" / "calendar-v1.json").read_text(
        encoding="utf-8"))["plans"]
    got = _node(r"""
        vm.runInThisContext(fs.readFileSync('static/js/calendar_desk.js', 'utf8'), { filename: 'calendar_desk.js' });
        out(given.map((when) => {
            try { return CalendarDesk.timesOf(when); } catch (e) { return `${e.name} ${e.message}`; }
        }));""", [plan["when"] for plan in plans])
    assert [times for plan, times in zip(plans, got, strict=True) if plan.get("refused")] == [
        "RangeError end", "RangeError end", "RangeError far", "RangeError far"]
    for plan, times in zip(plans, got, strict=True):
        if plan.get("refused"):
            continue
        assert times == plan["times"], plan["name"]
        [entry] = plan["when"]
        rule = {"weekStart": 1, **entry["rule"]} if "rule" in entry else None
        days = _expected(rule, date.fromisoformat(entry["day"])) if rule else [entry["day"]]
        left = entry.get("without", [])
        assert [what for *_time, what in times] == [int(day in left) for day in days], plan["name"]
        if "zone" in entry:
            assert [start for start, *_rest in times] == [
                int(_moment(day, entry["clock"], entry["zone"]).replace(tzinfo=timezone.utc).timestamp())
                for day in days], plan["name"]


# ---- the second reading ----

def _ten_years_on(first: date) -> date:
    year = first.year + MOST_YEARS
    return first.replace(year=year, day=min(first.day, calendar.monthrange(year, first.month)[1]))


def _means(rule: dict, first: date, day: date) -> bool:
    """Whether a rule that begins on `first` means `day`, asked of that day alone."""
    step, last = rule["step"], calendar.monthrange(day.year, day.month)[1]
    if rule["every"] == "day":
        return (day - first).days % step == 0
    if rule["every"] == "week":
        def monday(d):
            return d - timedelta(days=(d.isoweekday() - rule["weekStart"]) % 7)
        return day.isoweekday() in rule["days"] and ((monday(day) - monday(first)).days // 7) % step == 0
    if rule["every"] == "year":
        in_turn = day.month == rule["month"] and (day.year - first.year) % step == 0
    else:
        in_turn = ((day.year - first.year) * 12 + day.month - first.month) % step == 0
    if not in_turn:
        return False
    if "on" in rule:
        return day.day == rule["on"] or (day.day == last < rule["on"])
    if day.isoweekday() != rule["weekday"]:
        return False
    return day.day > last - 7 if rule["nth"] == -1 else (day.day + 6) // 7 == rule["nth"]


def _expected(rule: dict, first: date):
    horizon = _ten_years_on(first)
    end = date.fromisoformat(rule["until"]) if "until" in rule else horizon
    if end > horizon:
        return "far"
    found, day = [], first
    while day <= end and len(found) < rule.get("count", MOST_TIMES + 1):
        if _means(rule, first, day):
            found.append(day.isoformat())
        day += timedelta(days=1)
    if not found:
        return "none"
    if len(found) > MOST_TIMES:
        return "many"
    return "far" if len(found) < rule.get("count", 0) else found


def _moment(day: str, clock: str, zone: str, minutes: int = 0) -> datetime:
    shown = datetime.fromisoformat(f"{day}T{clock}") + timedelta(minutes=minutes)
    # fold 0: the first of two, and for a time that does not exist the offset from before the change.
    return shown.replace(tzinfo=zoneinfo.ZoneInfo(zone)).astimezone(timezone.utc).replace(tzinfo=None)


def _made_rule(rng: random.Random, first: date) -> dict:
    every = rng.choice(["day", "week", "month", "year"])
    rule = {"every": every, "step": rng.choice([1, 1, 1, 2, 3, rng.randint(4, 40)])}
    if every == "week":
        rule["days"] = rng.sample(range(1, 8), rng.randint(1, 5))
        rule["weekStart"] = rng.choice([1, 1, 6, 7])
    if every in ("month", "year"):
        if rng.random() < .5:
            rule["on"] = rng.choice([first.day, 28, 29, 30, 31])
        else:
            rule.update(nth=rng.choice([1, 2, 3, 4, -1]), weekday=rng.randint(1, 7))
    if every == "year":
        rule["month"] = rng.choice([first.month, 2, rng.randint(1, 12)])
    if rng.random() < .5:
        rule["count"] = rng.choice([1, 2, rng.randint(3, 60), rng.randint(100, 400)])
    else:
        lasts = rng.choice([0, rng.randint(1, 400), rng.randint(401, 3700)])
        rule["until"] = (first + timedelta(days=lasts)).isoformat()
    return rule


def _made(seed: int, n: int) -> list:
    rng, made = random.Random(seed), []
    for _ in range(n):
        first = date(2026, 12, 1) + timedelta(days=rng.randint(0, 2200))
        made.append({"day": first.isoformat(), "clock": f"{rng.randint(0, 23):02d}:{rng.choice([0, 15, 30, 45]):02d}",
                     "minutes": rng.choice([0, 25, 55, 90, 480, 1500]), "zone": rng.choice(ZONES),
                     "rule": _made_rule(rng, first)})
    return made


# ---- the page against the second reading ----

def test_three_thousand_made_rules_give_the_same_days():
    made = _made(20270120, 3000)
    got = _node("out(given.map((e) => tried(() => T.ruleDays(e.rule, e.day))));", made)
    kinds = set()
    for event, days in zip(made, got, strict=True):
        assert days == _expected(event["rule"], date.fromisoformat(event["day"])), event
        kinds.add((event["rule"]["every"], days if isinstance(days, str) else "days"))
    # The made rules reach every kind and every way a rule is refused for its length.
    assert {k for k, answer in kinds if answer == "days"} == {"day", "week", "month", "year"}
    assert {answer for _, answer in kinds} == {"days", "none", "many", "far"}


@needs_zones
def test_the_moments_are_those_of_python_s_time_zones():
    zones = _zones_both_know_alike()
    made = [e for e in _made(31, 1200) if e["zone"] in zones
            and isinstance(_expected(e["rule"], date.fromisoformat(e["day"])), list)]
    got = _node("out(given.map((e) => T.times(e).map((t) => [t.day, iso(t.from), iso(t.to)])));", made)
    seen = 0
    for event, times in zip(made, got, strict=True):
        for day, start, end in times:
            begins = _moment(day, event["clock"], event["zone"])
            ends = _moment(day, event["clock"], event["zone"], event["minutes"])
            if ends < begins or (ends == begins and event["minutes"]):
                ends = begins + timedelta(minutes=event["minutes"])
            assert (start, end) == (begins.isoformat()[:16], ends.isoformat()[:16]), (event, day)
            seen += 1
    assert seen > 15000


@needs_zones
def test_every_quarter_of_an_hour_around_a_change_of_the_clocks():
    """Where one is wrong if any is: two days around each change of ten zones, every quarter of an hour."""
    asked = []
    for zone in _zones_both_know_alike():
        there, day = zoneinfo.ZoneInfo(zone), date(2027, 1, 1)
        while day.year == 2027:
            noon = datetime(day.year, day.month, day.day, 12, tzinfo=there)
            if noon.utcoffset() != (noon + timedelta(days=1)).utcoffset():
                asked += [[(day + timedelta(days=d)).isoformat(), f"{q // 4:02d}:{q % 4 * 15:02d}", zone]
                          for d in (0, 1) for q in range(96)]
            day += timedelta(days=1)
    assert len({z for _, _, z in asked}) >= 4
    got = _node("out(given.map((a) => iso(T.moment(...a))));", asked)
    for (day, clock, zone), moment in zip(asked, got, strict=True):
        assert moment == _moment(day, clock, zone).isoformat()[:16], (day, clock, zone)


# ---- by hand ----

def test_nine_o_clock_stays_nine_o_clock_where_the_series_lives():
    """The days of 2027 on which the clocks change: Toronto 14 March and 7 November, Athens 28 March and 31 October,
    Sydney 4 April and 3 October, where summer is in January."""
    got = _node("""
        const weekly = (zone, day) => T.times({ day, clock: '09:00', minutes: 55, zone,
            rule: { ...T.ruleLike('week', day), count: 2 } })
            .map((t) => [T.local(t.from, zone).clock, iso(t.from).slice(11)]);
        out([weekly('Europe/Athens', '2027-03-24'), weekly('Europe/Athens', '2027-10-27'),
             weekly('America/Toronto', '2027-03-10'), weekly('America/Toronto', '2027-11-03'),
             weekly('Australia/Sydney', '2027-03-31'), weekly('Australia/Sydney', '2027-09-29')]);""")
    nine = "09:00"
    assert got == [[[nine, "07:00"], [nine, "06:00"]], [[nine, "06:00"], [nine, "07:00"]],
                   [[nine, "14:00"], [nine, "13:00"]], [[nine, "13:00"], [nine, "14:00"]],
                   [[nine, "22:00"], [nine, "23:00"]], [[nine, "23:00"], [nine, "22:00"]]]


def test_somebody_in_another_zone_is_told_of_the_weeks_that_differ():
    """9:00 in Athens is 2:00 in Toronto, and 3:00 in the weeks between the two changes, in March and in autumn."""
    got = _node("""
        const e = { day: '2027-03-03', clock: '09:00', minutes: 30, zone: 'Europe/Athens',
            rule: { ...T.ruleLike('week', '2027-03-03'), until: '2027-11-30' } };
        out([T.elsewhere(e, 'America/Toronto'), T.elsewhere(e, 'Europe/Helsinki').length,
             T.elsewhere({ ...e, clock: '01:00' }, 'America/Toronto')[0]]);""")
    assert [(r["clock"], r["first"], r["last"], r["count"]) for r in got[0]] == [
        ("02:00", "2027-03-03", "2027-03-10", 2), ("03:00", "2027-03-17", "2027-03-24", 2),
        ("02:00", "2027-03-31", "2027-10-27", 31), ("03:00", "2027-11-03", "2027-11-03", 1),
        ("02:00", "2027-11-10", "2027-11-24", 3)]
    assert got[1] == 1
    assert (got[2]["clock"], got[2]["shift"]) == ("18:00", -1)


def test_a_time_that_does_not_exist_or_comes_twice():
    got = _node("""
        const zone = 'Europe/Athens';
        const at = (day, clock, minutes) => { const [t] = T.times({ day, clock, minutes, zone });
            return [iso(t.from), iso(t.to), T.local(t.from, zone).clock, T.local(t.to, zone).clock]; };
        out([at('2027-03-28', '03:30', 30), at('2027-10-31', '03:30', 60), at('2027-03-27', '22:00', 480),
             at('2027-03-28', '03:45', 15), T.dayIn('2027-03-28', zone), T.dayIn('2027-10-31', zone)]);""")
    # 03:00 becomes 04:00: half past three is half past four, and lasts as long as it says.
    assert got[0] == ["2027-03-28T01:30", "2027-03-28T02:00", "04:30", "05:00"]
    # 04:00 becomes 03:00: the first half past three; the end is the only half past four.
    assert got[1] == ["2027-10-31T00:30", "2027-10-31T02:30", "03:30", "04:30"]
    # A night shift ends when the wall says so, an hour shorter that night.
    assert got[2][2:] == ["22:00", "06:00"] and got[2][:2] == ["2027-03-27T20:00", "2027-03-28T03:00"]
    # 03:45 becomes 04:45, and its end, four o'clock, would come before it.
    assert got[3][2:] == ["04:45", "05:00"]
    assert [(d["to"] - d["from"]) / 3600000 for d in got[4:]] == [23, 25]


def test_the_31st_and_29_february_and_the_last_friday():
    got = _node("""
        const days = (every, day, more) => T.ruleDays({ ...T.ruleLike(every, day, more), count: more.count }, day);
        out([days('month', '2027-01-31', { count: 5 }), days('year', '2028-02-29', { count: 5 }),
             days('month', '2027-01-29', { count: 4, byWeekday: true }),
             T.ruleLike('month', '2027-01-12', { byWeekday: true })]);""")
    assert got[0] == ["2027-01-31", "2027-02-28", "2027-03-31", "2027-04-30", "2027-05-31"]
    assert got[1] == ["2028-02-29", "2029-02-28", "2030-02-28", "2031-02-28", "2032-02-29"]
    assert got[2] == ["2027-01-29", "2027-02-26", "2027-03-26", "2027-04-30"]
    assert got[3] == {"every": "month", "step": 1, "nth": 2, "weekday": 2}


def test_a_series_cut_in_two_is_the_same_days():
    """Changing "this and later ones" cuts it: the 31st stays the 31st though it is cut in February, and every second
    week stays the same weeks."""
    made = [{**e, "at": i} for i, e in enumerate(_made(7, 900))]
    got = _node("""
        out(given.map((e) => { const all = tried(() => T.ruleDays(e.rule, e.day));
            if (typeof all === 'string') return null;
            const at = e.at % all.length; const { before, after } = T.cut(e.rule, e.day, all[at]);
            return [all, before ? T.ruleDays(before, e.day) : [], tried(() => T.ruleDays(after.rule, after.day)),
                at]; }));""", made)
    cut = [g for g in got if g]
    assert len(cut) > 500 and any(at == 0 for *_, at in cut) and sum(at > 0 for *_, at in cut) > 300
    for all_days, before, after, at in cut:
        assert (before, after) == (all_days[:at], all_days[at:])


def test_a_time_left_out_changes_no_other():
    got = _node("""
        const rule = { every: 'day', step: 1, count: 5 };
        const e = { day: '2027-01-04', clock: '09:00', minutes: 25, zone: 'UTC', rule };
        const some = (without) => T.times({ ...e, without }).map((t) => t.day);
        out([some([]), some(['2027-01-05', '2027-01-08', '2030-01-01'])]);""")
    assert got[1] == [d for d in got[0] if d not in ("2027-01-05", "2027-01-08")] and len(got[0]) == 5


def test_whole_days_have_no_zone():
    got = _node("""out([T.times({ day: '2027-03-27', days: 3, allDay: true }),
        T.times({ day: '2027-12-24', days: 1, allDay: true,
            rule: { ...T.ruleLike('year', '2027-12-24'), count: 2 } })]);""")
    assert got == [[{"day": "2027-03-27", "last": "2027-03-29"}],
                   [{"day": "2027-12-24", "last": "2027-12-24"}, {"day": "2028-12-24", "last": "2028-12-24"}]]


def test_what_a_rule_or_an_event_may_not_be():
    good = {"day": "2027-01-20", "clock": "09:00", "minutes": 55, "zone": "Europe/Athens"}
    week = {"every": "week", "step": 1, "days": [3], "count": 4}
    month = {"every": "month", "step": 1, "count": 2}
    wrong = [
        (good, None), ({**good, "rule": week}, None), ({**good, "day": "2027-02-29"}, "day"),
        ({**good, "day": "27-1-2"}, "day"), ({**good, "day": "2027-13-01"}, "day"),
        ({**good, "day": "2027-04-31"}, "day"), ({**good, "day": "2027-04-00"}, "day"),
        ({**good, "clock": "24:00"}, "clock"), ({**good, "clock": "9:00"}, "clock"),
        ({**good, "minutes": -5}, "length"), ({**good, "minutes": 31 * 1440 + 1}, "length"),
        ({**good, "minutes": "55"}, "length"),
        ({**good, "zone": "Europe/Nowhere"}, "zone"), ({**good, "zone": ""}, "zone"), ({**good, "zone": 3}, "zone"),
        ({**good, "without": ["soon"]}, "without"), ({"day": "2027-01-20", "allDay": True, "days": 0}, "length"),
        ({**good, "rule": {**week, "every": "hour"}}, "every"), ({**good, "rule": {**week, "step": 0}}, "step"),
        ({**good, "rule": {**week, "step": 1.5}}, "step"), ({**good, "rule": {**week, "days": []}}, "days"),
        ({**good, "rule": {**week, "days": [3, 3]}}, "days"), ({**good, "rule": {**week, "days": [8]}}, "days"),
        ({**good, "rule": {**month, "on": 32}}, "on"), ({**good, "rule": month}, "on"),
        ({**good, "rule": {**month, "on": 3, "nth": 1, "weekday": 1}}, "on"),
        ({**good, "rule": {**month, "nth": 5, "weekday": 1}}, "on"),
        ({**good, "rule": {**month, "every": "year", "on": 3}}, "on"),
        # No end, two ends, an end before the beginning, too many, too far.
        ({**good, "rule": {"every": "day", "step": 1}}, "end"),
        ({**good, "rule": {**week, "until": "2027-03-01"}}, "end"),
        ({**good, "rule": {"every": "day", "step": 1, "until": "2027-01-19"}}, "end"),
        ({**good, "rule": {**week, "count": 401}}, "many"),
        ({**good, "rule": {"every": "day", "step": 1, "until": "2028-02-24"}}, "many"),
        ({**good, "rule": {"every": "day", "step": 1, "until": "2028-02-23"}}, None),
        ({**good, "rule": {"every": "day", "step": 1, "until": "2037-01-21"}}, "far"),
        ({**good, "rule": {"every": "year", "step": 1, "month": 1, "on": 20, "count": 12}}, "far"),
        ({**good, "rule": {"every": "week", "step": 1, "days": [2], "until": "2027-01-25"}}, "none"),
    ]
    assert _node("out(given.map((e) => T.problem(e)));", [e for e, _ in wrong]) == [w for _, w in wrong]


def test_the_days_of_a_view():
    got = _node("""out([T.week('2027-01-20'), T.week('2027-01-20', 7, 3),
        T.month('2027-01-20').map((w) => [w[0], w[6], T.weekNumber(w[0])]),
        T.month('2027-02-10').length, T.month('2026-02-10', 7).length,
        given.map((d) => [T.weekNumber(d), T.weekday(d)])]);""",
                [(date(2026, 1, 1) + timedelta(days=d)).isoformat() for d in range(4000)])
    assert got[0] == [f"2027-01-{d}" for d in range(18, 25)]
    assert got[1] == ["2027-01-17", "2027-01-18", "2027-01-19"]
    assert got[2] == [["2026-12-28", "2027-01-03", 53], ["2027-01-04", "2027-01-10", 1],
                      ["2027-01-11", "2027-01-17", 2], ["2027-01-18", "2027-01-24", 3], ["2027-01-25", "2027-01-31", 4]]
    assert got[3:5] == [4, 4]
    expected = [(date(2026, 1, 1) + timedelta(days=d)).isocalendar() for d in range(4000)]
    assert got[5] == [[e.week, e.weekday] for e in expected]
