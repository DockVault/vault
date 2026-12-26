"""Calendar files (.ics), offline: static/js/calendar_files.js run in Node.

A file is a stranger's, and what it says ends up in somebody's day: an event at the wrong hour is worse than one that
is left out by name. So what the page reads is held to what is written out by hand here, for the files of the programs
people come from; made repeat rules are held to a second reading that looks at every day one by one (the one of
tests/test_calendar_time.py); and what the page writes is read by a second, strict reader, in Python, with Python's time
zones, before the page itself reads it back.
"""
import json
import random
import re
import zoneinfo
from datetime import date, datetime, timedelta, timezone

import pytest

import test_calendar_time as by_day
from test_calendar_time import _node as _time_node
from test_calendar_time import _zones_both_know_alike, needs_zones

pytestmark = pytest.mark.unit

START = r"""
for (const name of ['calendar_files.js', 'calendar_desk.js']) {
    vm.runInThisContext(fs.readFileSync(`static/js/${name}`, 'utf8'), { filename: name });
}
const F = window.CalendarFiles;
const NOW = Date.parse('2027-01-20T12:00:00Z');
const plain = (event) => { const { make, ...rest } = event; return rest; };
async function read(text, about = {}) {
    try {
        const got = await F.read(text, { zone: 'Europe/Athens', now: NOW, ...about });
        return { ...got, events: got.events.map(plain) };
    } catch (error) { return error.why ? { why: error.why, says: error.message } : { broken: error.stack }; }
}
const days = (when) => T.times(when).map((t) => t.day);
"""


def _js(script: str, given=None):
    return _time_node(START + "(async () => {" + script + "})().catch((e) => { console.error(e); process.exit(1); });",
                      given)


def _file(*events: str, zones: str = "") -> str:
    body = "".join(f"BEGIN:VEVENT\n{event.strip()}\nEND:VEVENT\n" for event in events)
    return f"BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n{zones}{body}END:VCALENDAR\n".replace("\n", "\r\n")


def _read(*events: str, zones: str = "", **about):
    return _js("out(await read(given.text, given.about));", {"text": _file(*events, zones=zones), "about": about})


def _when(event: str, **about):
    """When one event is, or why it was left out."""
    got = _read("SUMMARY:One\n" + event, **about)
    assert "broken" not in got, got
    if got["events"]:
        [one] = got["events"]
        [when] = one["when"]
        return when
    return got["out"][0]["why"] if got["out"] else {"over": got["over"], "cancelled": got["cancelled"]}


# ---- what stands in a file ----

def test_an_event_with_all_its_words():
    got = _read("""UID:1@elsewhere
SUMMARY;LANGUAGE=en:Lunch\\, with Bob\\; and
 more
LOCATION:The "blue" room
DESCRIPTION:First\\nSecond \\\\ third
URL:https://example.org/meet
DTSTART;TZID=Europe/Athens:20270301T090000
DTEND;TZID=Europe/Athens:20270301T103000
TRANSP:TRANSPARENT
ORGANIZER;CN=Eve:mailto:eve@example.org
ATTENDEE;CN="Bob: the; one";PARTSTAT=ACCEPTED:mailto:bob@example.org
ATTACH:https://example.org/file.pdf
BEGIN:VALARM
TRIGGER:-PT15M
DESCRIPTION:Not this
DTSTART:20270401T000000Z
END:VALARM""")
    assert got == {"events": [{
        "title": "Lunch, with Bob; andmore", "place": 'The "blue" room', "cut": False, "free": True,
        "text": "First\nSecond \\ third\n\nhttps://example.org/meet",
        "when": [{"day": "2027-03-01", "clock": "09:00", "zone": "Europe/Athens", "minutes": 90}]}],
        "out": [], "over": 0, "cancelled": 0, "people": True}


@pytest.mark.parametrize("event, when", [
    # A time for no place is shown on the reader's own clock; one without any zone means it.
    ("DTSTART:20270301T090000Z\nDTEND:20270301T093000Z",
     {"day": "2027-03-01", "clock": "11:00", "zone": "Europe/Athens", "minutes": 30}),
    ("DTSTART:20270301T090000\nDURATION:PT1H30M",
     {"day": "2027-03-01", "clock": "09:00", "zone": "Europe/Athens", "minutes": 90}),
    ("DTSTART:20270301T090000", {"day": "2027-03-01", "clock": "09:00", "zone": "Europe/Athens", "minutes": 0}),
    # It ends in another zone than it begins: a flight from Athens to Lisbon.
    ("DTSTART;TZID=Europe/Athens:20270301T090000\nDTEND;TZID=Europe/Lisbon:20270301T110000",
     {"day": "2027-03-01", "clock": "09:00", "zone": "Europe/Athens", "minutes": 240}),
    # Whole days: the end is the day after the last.
    ("DTSTART;VALUE=DATE:20270301\nDTEND;VALUE=DATE:20270304", {"day": "2027-03-01", "days": 3, "allDay": True}),
    ("DTSTART;VALUE=DATE:20270301", {"day": "2027-03-01", "days": 1, "allDay": True}),
    ("DTSTART;VALUE=DATE:20270301\nDTEND;VALUE=DATE:20270301", {"day": "2027-03-01", "days": 1, "allDay": True}),
    ("DTSTART;VALUE=DATE:20270301\nDURATION:P1W", {"day": "2027-03-01", "days": 7, "allDay": True}),
    # Days of an event's length go by the wall: the clocks change on 28 March 2027.
    ("DTSTART;TZID=Europe/Athens:20270327T120000\nDURATION:P1D",
     {"day": "2027-03-27", "clock": "12:00", "zone": "Europe/Athens", "minutes": 1440}),
    ("DTSTART;TZID=Europe/Athens:20270327T120000\nDURATION:PT24H",
     {"day": "2027-03-27", "clock": "12:00", "zone": "Europe/Athens", "minutes": 1500}),
    # 31 October 2027 has 03:30 twice in Athens. The second is told apart by UTC alone.
    ("DTSTART:20271031T003000Z\nDTEND:20271031T005000Z",
     {"day": "2027-10-31", "clock": "03:30", "zone": "Europe/Athens", "minutes": 20}),
    ("DTSTART:20271031T013000Z\nDTEND:20271031T020000Z",
     {"day": "2027-10-31", "clock": "01:30", "zone": "UTC", "minutes": 30}),
    ("DTSTART:20270301T100000Z\nDTEND:20270301T090000Z", "times"),
    ("DTSTART;VALUE=DATE:20270302\nDTEND;VALUE=DATE:20270301", "times"),
    ("DTSTART:20270230T100000Z", "times"), ("DTSTART:20270301T250000Z", "times"), ("DTSTART:tomorrow", "times"),
    ("DTEND:20270301T090000Z", "times"), ("DTSTART:20270301T100000Z\nDTEND;VALUE=DATE:20270302", "times"),
    ("DTSTART:20270301T100000Z\nDURATION:-PT1H", "times"), ("DTSTART:20270301T100000Z\nDURATION:1 hour", "times"),
    ("DTSTART:20270301T100000Z\nDTEND:20270501T100000Z", "long"),
    ("DTSTART;VALUE=DATE:20270301\nDTEND;VALUE=DATE:20270403", "long"),
    ("DTSTART:20270301T100000Z\nDTEND:20270401T093000Z", "long"),
    # A day added to an event with hours, and hours added to whole days, say no time.
    ("DTSTART:20270301T090000Z\nRDATE;VALUE=DATE:20270305", "times"),
    ("DTSTART;VALUE=DATE:20270301\nRDATE:20270305T090000Z", "times"),
    ("DTSTART:20400301T100000Z", "far"),
    ("DTSTART:20270301T100000Z\nSTATUS:CANCELLED", {"over": 0, "cancelled": 1}),
    ("DTSTART:20270101T100000Z\nDTEND:20270101T110000Z", {"over": 1, "cancelled": 0}),
    ("DTSTART;VALUE=DATE:20270119", {"over": 1, "cancelled": 0}),
    # What still goes on is not over.
    ("DTSTART;VALUE=DATE:20270119\nDTEND;VALUE=DATE:20270121", {"day": "2027-01-19", "days": 2, "allDay": True}),
    ("DTSTART:20270120T080000Z\nDTEND:20270120T130000Z",
     {"day": "2027-01-20", "clock": "10:00", "zone": "Europe/Athens", "minutes": 300}),
])
def test_when_an_event_is(event, when):
    assert _when(event) == when


def test_what_is_over_comes_along_when_it_is_asked_for():
    assert _when("DTSTART:20270101T100000Z\nDTEND:20270101T110000Z", past=True)["day"] == "2027-01-01"
    assert _when("DTSTART:19991231T100000Z", past=True) == "early"
    got = _when("DTSTART:20250101T100000Z\nRRULE:FREQ=MONTHLY;COUNT=30", past=True)
    assert (got["day"], got["rule"]["until"]) == ("2025-01-01", "2027-06-01")


ZONE = """BEGIN:VTIMEZONE
TZID:{name}
{more}BEGIN:STANDARD
DTSTART:19701025T040000
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU
TZOFFSETFROM:+0300
TZOFFSETTO:+0200
END:STANDARD
END:VTIMEZONE
"""


@pytest.mark.parametrize("name, more, zone", [
    ("Europe/Lisbon", "", "Europe/Lisbon"), ("GTB Standard Time", "", "Europe/Bucharest"),
    ("Pacific Standard Time", "", "America/Los_Angeles"), ('"Tokyo Standard Time"', "", "Asia/Tokyo"),
    ("/freeassociation.sourceforge.net/Tzfile/Europe/Rome", "", "Europe/Rome"),
    ("/mozilla.org/20050126_1/America/Argentina/Buenos_Aires", "", "America/Argentina/Buenos_Aires"),
    ("Somewhere", "X-LIC-LOCATION:Asia/Kolkata\n", "Asia/Kolkata"),
    # Known to nobody: left out by its title, never put at a guessed hour, whatever its offsets may say.
    ("Somewhere", "", None), ("Customized Time Zone", "", None), ('"+02:00"', "", None),
    ("/a/Europe/Atlantis", "", None),
])
def test_whose_clock_a_time_is_given_on(name, more, zone):
    got = _read(f"SUMMARY:One\nDTSTART;TZID={name}:20270301T090000",
                zones=ZONE.format(name=name.strip('"'), more=more))
    if zone is None:
        assert got["events"] == [] and got["out"] == [{"title": "One", "day": None, "why": "zone"}]
    else:
        [when] = got["events"][0]["when"]
        there = _js("out(new Intl.DateTimeFormat('en', { timeZone: given }).resolvedOptions().timeZone);", when["zone"])
        same = _js("out(new Intl.DateTimeFormat('en', { timeZone: given }).resolvedOptions().timeZone);", zone)
        assert (when["day"], when["clock"], there) == ("2027-03-01", "09:00", same)


def test_every_zone_windows_names_is_one_this_page_knows():
    names = _js("""const text = fs.readFileSync('static/js/calendar_files.js', 'utf8');
        const [, table] = text.match(/const WINDOWS = new Map\\(\\[([^\\]]*)\\]/);
        out(table.replace(/',\\s+'/g, '').replace(/[']|,\\s*$/g, '').trim().split('|').map((one) => {
            const [name, zone] = one.split('='); return [name, zone, T.zoneKnown(zone)]; }));""")
    assert len(names) > 130 and [name for name in names if not name[2]] == []


# ---- series ----

WEEKLY = "DTSTART;TZID=Europe/Athens:20270301T090000\nDTEND;TZID=Europe/Athens:20270301T100000\nRRULE:FREQ=WEEKLY"


def _days_of(event: str, **about):
    got = _js("""const got = await read(given.text, given.about); if (got.broken) throw got.broken;
        out(got.events.length ? [got.events[0], days(got.events[0].when[0])] : got);""",
              {"text": _file("SUMMARY:One\n" + event), "about": about})
    return got if isinstance(got, dict) else (got[0], got[1])


@pytest.mark.parametrize("rule, first, days", [
    ("FREQ=DAILY;COUNT=3", "20270301", ["2027-03-01", "2027-03-02", "2027-03-03"]),
    ("FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=6", "20270304",
     ["2027-03-04", "2027-03-05", "2027-03-08", "2027-03-09", "2027-03-10", "2027-03-11"]),
    ("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;COUNT=4", "20270302",
     ["2027-03-02", "2027-03-14", "2027-03-16", "2027-03-28"]),
    ("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=MO;COUNT=4", "20270302",
     ["2027-03-02", "2027-03-07", "2027-03-16", "2027-03-21"]),
    # The 31st: a file leaves the shorter months out, and -1 is the last day of each.
    ("FREQ=MONTHLY;COUNT=4", "20270131", ["2027-01-31", "2027-03-31", "2027-05-31", "2027-07-31"]),
    ("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", "20270131", ["2027-01-31", "2027-02-28", "2027-03-31"]),
    ("FREQ=MONTHLY;BYMONTHDAY=28,29,30;BYSETPOS=-1;COUNT=3", "20270130", ["2027-01-30", "2027-02-28", "2027-03-30"]),
    ("FREQ=MONTHLY;BYDAY=2TU;COUNT=2", "20270209", ["2027-02-09", "2027-03-09"]),
    ("FREQ=MONTHLY;BYDAY=FR;BYSETPOS=-1;COUNT=2", "20270226", ["2027-02-26", "2027-03-26"]),
    ("FREQ=YEARLY;COUNT=2", "20280229", ["2028-02-29", "2032-02-29"]),
    ("FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU;COUNT=2", "20270328", ["2027-03-28", "2028-03-26"]),
    ("FREQ=WEEKLY;UNTIL=20270315", "20270301", ["2027-03-01", "2027-03-08", "2027-03-15"]),
])
def test_the_days_of_a_series(rule, first, days):
    event, got = _days_of(f"DTSTART;VALUE=DATE:{first}\nRRULE:{rule}")
    assert got == days and not event.get("endless") and "last" not in event


@pytest.mark.parametrize("until, last", [
    # An end in UTC, to the second: the last time is one that begins by then on the event's own clock.
    ("20270315T070000Z", "2027-03-15"), ("20270315T065900Z", "2027-03-08"),
    ("20270315T090000", "2027-03-15"), ("20270315", "2027-03-15"),
])
def test_the_last_time_begins_by_the_end_of_a_series(until, last):
    assert _days_of(f"{WEEKLY};UNTIL={until}")[1][-1] == last


@pytest.mark.parametrize("rule", [
    "FREQ=HOURLY", "FREQ=WEEKLY;BYHOUR=9", "FREQ=MONTHLY;BYMONTHDAY=1,15", "FREQ=MONTHLY;BYDAY=MO",
    "FREQ=YEARLY;BYDAY=20MO", "FREQ=YEARLY;BYDAY=2TU", "FREQ=MONTHLY;BYMONTHDAY=5;BYSETPOS=2",
    "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0", "FREQ=MONTHLY;BYMONTHDAY=28,29,30", "FREQ=MONTHLY;BYMONTHDAY=28,29;BYSETPOS=1",
    "FREQ=MONTHLY;BYDAY=5FR", "FREQ=MONTHLY;BYMONTHDAY=-2", "FREQ=MONTHLY;BYMONTH=6", "FREQ=YEARLY;BYWEEKNO=20",
    "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1", "FREQ=DAILY;INTERVAL=2;BYDAY=MO", "FREQ=DAILY;INTERVAL=0",
    "FREQ=DAILY;INTERVAL=1000", "FREQ=DAILY;COUNT=0", "FREQ=DAILY;COUNT=2;UNTIL=20280101", "FREQ=DAILY;COUNT=two",
    "INTERVAL=2", "FREQ=", "nonsense", "FREQ=constructor", "FREQ=DAILY;FREQ=WEEKLY", "FREQ=WEEKLY;BYDAY=1MO",
    "FREQ=WEEKLY;WKST=XX", "FREQ=MONTHLY;BYDAY=1MO;BYSETPOS=1", "RSCALE=CHINESE;FREQ=YEARLY",
])
def test_a_repeat_this_calendar_does_not_have_is_left_out_by_name(rule):
    assert _when(f"DTSTART;VALUE=DATE:20270301\nRRULE:{rule}") == "repeat"


def test_a_series_without_an_end_gets_one_and_says_so():
    for rule, last in (("FREQ=WEEKLY", "2029-02-26"), ("FREQ=MONTHLY", "2029-03-01"), ("FREQ=YEARLY", "2036-03-01")):
        event, days = _days_of(f"DTSTART;VALUE=DATE:20270301\nRRULE:{rule}")
        assert event["endless"] is True and event["last"] == days[-1] == last, rule
        assert event["when"][0]["rule"]["until"] == last
    # Every day: as many as a series can have.
    event, days = _days_of("DTSTART;VALUE=DATE:20270301\nRRULE:FREQ=DAILY")
    assert len(days) == 400 and event["last"] == days[-1] == "2028-04-03"
    # One that has more times than that, or goes on for longer, is shortened, and that is said too.
    event, days = _days_of("DTSTART;VALUE=DATE:20270301\nRRULE:FREQ=DAILY;COUNT=500")
    assert len(days) == 400 and event["endless"] is False and event["last"] == "2028-04-03"


def test_another_last_day_for_a_series():
    got = _js("""const { events: [one] } = await F.read(given, { zone: 'Europe/Athens', now: NOW });
        const at = (day) => { const got = F.endOn(one, day); return got.says || [got.last, days(got.when[0]).length]; };
        out(['2027-03-01', '2027-06-15', '2036-01-01', '2030-01-07', '2027-02-28', 'x', '2050-01-01'].map(at));""",
              _file("SUMMARY:One\n" + WEEKLY))
    assert got[:2] == [["2027-03-01", 1], ["2027-06-14", 16]] and got[3] == ["2030-01-07", 150]
    assert got[2] == "A series can have at most 400 times and go on for 10 years."
    assert got[4] == got[5] == "The last day is before the first one."
    assert got[6] == "An event can be at most 10 years ahead."


def test_a_series_whose_next_time_is_far_away_says_that_it_ends_sooner():
    """29 February every 25 years: the next one is in 2128."""
    for count in ("", ";COUNT=2"):
        event, days = _days_of(f"DTSTART;VALUE=DATE:20280229\nRRULE:FREQ=YEARLY;INTERVAL=25{count}")
        assert (days, event["last"], event["endless"]) == (["2028-02-29"], "2028-02-29", not count)


def test_a_series_begun_long_ago_goes_on_with_its_next_time():
    event, days = _days_of("DTSTART;TZID=Europe/Athens:19980107T090000\nDURATION:PT1H\nRRULE:FREQ=WEEKLY;INTERVAL=2")
    # 7 January 1998 was a Wednesday, and 20 January 2027 is one 758 fortnights less one week after it.
    assert days[0] == ("2027-01-27" if (date(2027, 1, 27) - date(1998, 1, 7)).days % 14 == 0 else "2027-02-03")
    assert event["when"][0]["clock"] == "09:00"
    # With a number of times, those of the past count.
    assert _days_of("DTSTART;VALUE=DATE:20261201\nRRULE:FREQ=WEEKLY;COUNT=10")[1] == [
        "2027-01-26", "2027-02-02"]
    assert _days_of("DTSTART;VALUE=DATE:19800101\nRRULE:FREQ=DAILY;INTERVAL=2;COUNT=8595")[1] == [
        "2027-01-20", "2027-01-22"]
    assert _when("DTSTART;VALUE=DATE:19270101\nRRULE:FREQ=WEEKLY;COUNT=6000") == "repeat"
    assert _when("DTSTART;VALUE=DATE:20261201\nRRULE:FREQ=WEEKLY;COUNT=5") == {"over": 1, "cancelled": 0}


def test_what_was_changed_in_a_series():
    got = _js("""const got = await read(given); out([got, got.events.map((e) => days(e.when[0]))]);""", _file(
        "UID:s\nSUMMARY:Series\n" + WEEKLY + """;COUNT=5
EXDATE;TZID=Europe/Athens:20270308T090000
EXDATE:20270322T070000Z""",
        "UID:s\nSUMMARY:Later\nRECURRENCE-ID;TZID=Europe/Athens:20270315T090000\nDTSTART:20270316T120000Z",
        # The newer of two of them counts, whichever comes first.
        "UID:s\nSUMMARY:Old\nRECURRENCE-ID;TZID=Europe/Athens:20270329T090000\nDTSTART:20270330T120000Z\nSEQUENCE:1",
        "UID:s\nSUMMARY:New\nRECURRENCE-ID;TZID=Europe/Athens:20270329T090000\nDTSTART:20270331T120000Z\nSEQUENCE:2"))
    assert [(e["title"], days) for e, days in zip(got[0]["events"], got[1], strict=True)] == [
        ("Series", ["2027-03-01"]), ("Later", ["2027-03-16"]), ("New", ["2027-03-31"])]
    # One time that is called off: the series goes without it.
    got = _js("const got = await read(given); out([got.cancelled, days(got.events[0].when[0])]);", _file(
        "UID:s\n" + WEEKLY + ";COUNT=3",
        "UID:s\nRECURRENCE-ID;TZID=Europe/Athens:20270308T090000\nDTSTART:20270308T070000Z\nSTATUS:CANCELLED"))
    assert got == [1, ["2027-03-01", "2027-03-15"]]
    # A change to all the times that follow is not read, and then neither is the series.
    got = _read("UID:s\nSUMMARY:Series\n" + WEEKLY, "UID:s\nSUMMARY:From then on\n"
                "RECURRENCE-ID;RANGE=THISANDFUTURE:20270315T070000Z\nDTSTART:20270316T120000Z")
    assert got["events"] == [] and [one["why"] for one in got["out"]] == ["repeat", "repeat"]


def test_times_added_by_hand_are_events_of_their_own():
    got = _js("const got = await read(given); out(got.events.map((e) => [e.title, days(e.when[0])]));", _file(
        "SUMMARY:One\nDTSTART:20270301T090000Z\nRDATE:20270305T090000Z,20270301T090000Z\n"
        "RDATE:20270305T090000Z,20270305T150000Z"))
    assert got == [["One", ["2027-03-01"]], ["One", ["2027-03-05"]], ["One", ["2027-03-05"]]]


def _in_a_file(rule: dict) -> str:
    """A made rule of tests/test_calendar_time.py as a file has it, whose days of the month are the strict ones."""
    days = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
    out = [f"FREQ={ {'day': 'DAILY', 'week': 'WEEKLY', 'month': 'MONTHLY', 'year': 'YEARLY'}[rule['every']]}",
           f"INTERVAL={rule['step']}"]
    if rule["every"] == "week":
        out += [f"BYDAY={','.join(days[d - 1] for d in rule['days'])}", f"WKST={days[rule['weekStart'] - 1]}"]
    if "month" in rule:
        out.append(f"BYMONTH={rule['month']}")
    if "on" in rule:
        out.append(f"BYMONTHDAY={rule['on']}")
    if "nth" in rule:
        out.append(f"BYDAY={rule['nth']}{days[rule['weekday'] - 1]}")
    if "count" in rule:
        out.append(f"COUNT={rule['count']}")
    if "until" in rule:
        out.append(f"UNTIL={rule['until'].replace('-', '')}")
    return ";".join(out)


def test_made_series_are_read_as_a_second_reading_reads_them():
    rng, made = random.Random(8), []
    for _ in range(1500):
        first = date(2027, 1, 20) + timedelta(days=rng.randint(-3000, 900))
        made.append((first, by_day._made_rule(rng, first)))
    got = _js("""const all = []; for (const text of given) { const got = await read(text); all.push(got.broken
        ? got : got.events.length ? [got.events[0].last || null, days(got.events[0].when[0])] : got); } out(all);""",
              [_file(f"DTSTART;VALUE=DATE:{first:%Y%m%d}\nRRULE:{_in_a_file(rule)}") for first, rule in made])
    today, seen = date(2027, 1, 20), {"whole": 0, "shortened": 0, "over": 0, "far": 0}
    for (first, rule), answer in zip(made, got, strict=True):
        # Every day one by one, from the first on; those of the month only where the month has that day.
        days, n, day, beyond = [], 0, first, 2060 if rule["every"] == "year" else 2047
        end = date.fromisoformat(rule["until"]) if "until" in rule else date(2060, 1, 1)
        while day <= end and n < rule.get("count", 10 ** 6) and day.year < beyond:
            if by_day._means(rule, first, day) and ("on" not in rule or day.day == rule["on"]):
                n += 1
                if day >= today:
                    days.append(day.isoformat())
            day += timedelta(days=1)
        if isinstance(answer, dict):
            assert "broken" not in answer, (first, rule, answer)
            why = answer["out"][0]["why"] if answer["out"] else "over"
            seen[why] += 1
            assert not days if why == "over" else not days or days[0] > "2036-12", (first, rule, answer)
            continue
        last, read = answer
        assert read == days[:len(read)], (first, rule)
        if len(read) == len(days):
            assert last is None, (first, rule, days)
            seen["whole"] += 1
        else:
            # Shortened only where a series can hold no more, and it says until when.
            assert last == read[-1], (first, rule)
            spare = len([d for d in days if d <= read[-1]])
            assert spare == len(read) and (len(read) > 200 or days[len(read)] > "2036-12"), (first, rule)
            seen["shortened"] += 1
    assert seen["whole"] > 300 and seen["shortened"] > 40 and seen["over"] > 100, seen


# ---- a stranger's file ----

@pytest.mark.parametrize("text, why", [
    ("", "other"), ("hello", "other"), ("<html>BEGIN:VCALENDAR</html>", "other"), ("PK\x03\x04", "other"),
    ("BEGIN:VCALENDAR\nEND:VCALENDAR", "none"), ("BEGIN:VCARD\nFN:Bob\nEND:VCARD", "other"),
    ("BEGIN:VCALENDAR\nBEGIN:VTODO\nSUMMARY:x\nEND:VTODO\nEND:VCALENDAR", "none"),
    # An event is one of the calendar's own, not one inside something else.
    ("BEGIN:VCALENDAR\nBEGIN:X-OLD\nBEGIN:VEVENT\nDTSTART:20270301T090000Z\nEND:VEVENT\nEND:X-OLD\nEND:VCALENDAR",
     "none"),
])
def test_what_is_no_calendar_file_is_refused_with_a_sentence(text, why):
    got = _js("out(await read(given));", text)
    assert got["why"] == why and got["says"].endswith(".")


def test_a_file_is_at_most_1_mb_and_2000_events():
    one = "BEGIN:VEVENT\nDTSTART:20270301T090000Z\nEND:VEVENT\n"
    got = _js("""const [one] = given; const all = (n) => `BEGIN:VCALENDAR\\n${one.repeat(n)}END:VCALENDAR`;
        const big = (n) => all(1).replace('DTSTART', `DESCRIPTION:${'\\u03b1'.repeat(n)}\\nDTSTART`);
        const most = (1024 * 1024 - all(1).length - 'DESCRIPTION:\\n'.length) / 2;
        out([(await read(all(2000))).events.length, (await read(all(2001))).why,
            (await read(big(Math.floor(most)))).events.length,
            (await read(big(Math.ceil(most + 0.5)))).why]);""", [one])
    assert got == [2000, "many", 1, "size"]
    # What is over counts too: a file is read as far as it may go, not as far as something is wanted of it.
    assert _js("out(await read(given));", _file(*["DTSTART:20200301T090000Z"] * 2001))["why"] == "many"
    # Dates added to one event count as events.
    dates = ",".join(f"{date(2027, 3, 1) + timedelta(days=d):%Y%m%d}T090000Z" for d in range(2100))
    assert _js("out(await read(given));", _file(f"DTSTART:20270301T090000Z\nRDATE:{dates}"))["why"] == "many"


def test_a_series_with_more_dates_left_out_than_it_may_name_is_left_out():
    days = [f"{date(2027, 3, 2) + timedelta(days=d):%Y%m%d}" for d in range(5001)]
    for n, out in ((5000, []), (5001, ["repeat"])):
        got = _read("DTSTART;VALUE=DATE:20270301\nRRULE:FREQ=DAILY;COUNT=5\n"
                    f"EXDATE;VALUE=DATE:{','.join(days[:n])}")
        assert [one["why"] for one in got["out"]] == out


def test_the_first_of_two_titles_counts_and_a_mark_before_the_file_is_none_of_it():
    text = "\ufeff" + _file("SUMMARY:One\nSUMMARY:Two\nDTSTART:20270301T090000Z\nDTSTART:20270302T090000Z")
    [one] = _js("out(await read(given));", text)["events"]
    assert (one["title"], one["when"][0]["day"]) == ("One", "2027-03-01")


def test_words_that_are_too_long_are_shortened_and_said():
    got = _read(f"SUMMARY:{'t' * 400}\nLOCATION:{'p' * 900}\nDESCRIPTION:{'\\n\N{GRINNING FACE}' * 9000}\n"
                "DTSTART:20270301T090000Z", "DTSTART:20270302T090000Z\nSUMMARY: \\n ")
    one, other = got["events"]
    assert one["cut"] is True and one["title"].endswith("t \u2026") and len(one["title"]) == 300
    assert len(one["place"]) == 500
    size = sum(len(json.dumps(one[k], ensure_ascii=False).encode()) for k in ("title", "place", "text"))
    assert 11000 < size <= 12000 and one["text"].endswith("\N{GRINNING FACE} \u2026")
    assert other["title"] == "No title" and other["cut"] is False


def test_one_time_that_was_changed_is_one_event_also_where_it_names_the_rule_again():
    first = "UID:a\nDTSTART:20270301T090000Z\nRRULE:FREQ=WEEKLY;COUNT=3"
    got = _read(first, "UID:a\nRECURRENCE-ID:20270308T090000Z\nDTSTART:20270309T090000Z\nRRULE:FREQ=WEEKLY;COUNT=3")
    assert [(one["when"][0]["day"], "rule" in one["when"][0]) for one in got["events"]] == [
        ("2027-03-01", True), ("2027-03-09", False)]


def test_an_old_series_with_what_is_over_goes_as_far_as_a_series_may():
    """Ten years from its own first time, and not from today."""
    got = _read("DTSTART;VALUE=DATE:20200301\nRRULE:FREQ=YEARLY", past=True)
    [one] = got["events"]
    assert one["when"][0]["day"] == "2020-03-01" and one["last"] == "2029-03-01"


def test_one_field_that_is_too_long_is_enough_to_say_so():
    for long in (f"SUMMARY:{'t' * 301}", f"SUMMARY:One\nLOCATION:{'p' * 501}", f"SUMMARY:One\nDESCRIPTION:{'d' * 12001}"):
        assert [one["cut"] for one in _read(f"{long}\nDTSTART:20270301T090000Z")["events"]] == [True], long[:12]


def test_an_address_the_text_names_already_is_not_added_again():
    link = "https://example.org/meet"
    for text, whole in ((f"Come to {link} at nine", f"Come to {link} at nine"), ("Come", f"Come\n\n{link}")):
        [one] = _read(f"DESCRIPTION:{text}\nURL:{link}\nDTSTART:20270301T090000Z")["events"]
        assert one["text"] == whole


def test_its_words_stay_words_and_hold_nothing_unseen():
    got = _read("SUMMARY:<img src=x onerror=alert(1)>\\n\x00\x1b[31mred\x7f\nDESCRIPTION:a\x08b\tc\n"
                "URL:javascript:alert(1)\nLOCATION:=cmd|' /C calc'!A0\nDTSTART:20270301T090000Z")
    [one] = got["events"]
    assert one["title"] == "<img src=x onerror=alert(1)> [31mred" and one["text"] == "ab\tc"
    assert one["place"] == "=cmd|' /C calc'!A0"
    # Half a letter is none, and the event could not be saved with it.
    broken = _js("const { title } = (await read(given.replace('HALF', '\\ud83d'))).events[0];"
                 "out([title, title === 'x \\ufffd y']);", _file("SUMMARY:x HALF y\nDTSTART:20270301T090000Z"))
    assert broken == ["x \ufffd y", True]          # asked in the page's language: half a letter is lost on the way here


def test_a_file_that_is_cut_off_or_nested_wrongly():
    whole = _file("SUMMARY:One\nDTSTART:20270301T090000Z", "SUMMARY:Two\nDTSTART:20270302T090000Z")
    got = _js("out(await read(given));", whole[:whole.rindex("END:VEVENT")])
    assert [e["title"] for e in got["events"]] == ["One"]
    assert got["out"] == [{"title": "Two", "day": None, "why": "broken"}]
    got = _js("out(await read(given));", whole.replace("END:VEVENT\r\n", "", 1))
    assert ([e["title"] for e in got["events"]], got["out"][0]["title"]) == (["Two"], "One")
    deep = "BEGIN:VCALENDAR\n" + "BEGIN:X\n" * 120000
    assert _js("const since = performance.now(); const got = await read(given);"
               "out([got.why, performance.now() - since < 1000]);", deep) == ["other", True]


def test_changed_files_never_break_the_page_or_give_an_event_it_cannot_hold():
    rng = random.Random(27)
    good = _file(
        "UID:s\nSUMMARY:Series\n" + WEEKLY + ";COUNT=5\nEXDATE;TZID=Europe/Athens:20270308T090000",
        "UID:s\nSUMMARY:Later\nRECURRENCE-ID;TZID=Europe/Athens:20270315T090000\nDTSTART:20270316T120000Z",
        "SUMMARY:Month\nDTSTART;VALUE=DATE:20270131\nDURATION:P2D\nRRULE:FREQ=MONTHLY;BYMONTHDAY=-1;UNTIL=20300101",
        "SUMMARY:Dates\nDTSTART:20270301T090000Z\nRDATE:20270305T090000Z", zones=ZONE.format(name="Here", more=""))
    pieces = re.findall(r"[A-Z-]+|\d+|\W", good)
    files = []
    for _ in range(4000):
        parts = list(pieces)
        for _ in range(rng.randint(1, 6)):
            i = rng.randrange(len(parts))
            how = rng.randrange(5)
            if how == 0:
                del parts[i]
            elif how == 1:
                parts[i] = rng.choice(pieces)
            elif how == 2:
                parts.insert(i, rng.choice(pieces))
            elif how == 3:
                parts[i] = rng.choice(["", "0", "-1", "99999999", "00010101", "99991231", "20270332", "\x00", ":", ";",
                                       '"', "\r\n ", "T", "Z", "\u2028"])
            else:
                parts[i] = str(rng.randint(0, 10 ** rng.randint(1, 9)))
        files.append("".join(parts))
    got = _js("""const all = { why: 0, fine: 0 }; for (const text of given) { const got = await read(text);
        if (got.broken) throw new Error(`${got.broken}\\n${text}`);
        if (got.why) { all.why += 1; continue; }
        for (const { when: [when], title } of got.events) {
            const wrong = T.problem(when) || !T.times(when).length || !title;
            if (wrong) throw new Error(`${JSON.stringify(when)}\\n${text}`);
            all.fine += 1; } }
        out(all);""", files)
    assert got["fine"] > 10000


def test_a_heavy_file_leaves_the_page_room_to_do_something_else():
    """Series that began in 1973 and have thousands of times: much work in few lines. The page does
    something else in between, and never waits long for it."""
    got = _js("""let longest = 0; let last = performance.now(); let n = 0;
        const beat = setInterval(() => { const at = performance.now(); longest = Math.max(longest, at - last);
            last = at; n += 1; }, 1);
        let asked = 0;
        const text = `BEGIN:VCALENDAR\\n${given.repeat(1000)}END:VCALENDAR`;
        const since = performance.now(); const got = await read(text); clearInterval(beat);
        const cut = await read(text, { stopped: () => { asked += 1; return asked === 2; } });
        out({ took: performance.now() - since, longest, n, events: got.events.length, cut: [cut.why, asked] });""",
              "BEGIN:VEVENT\nDTSTART;VALUE=DATE:19730101\nRRULE:FREQ=WEEKLY;COUNT=2900\nEND:VEVENT\n")
    assert got["events"] == 1000 and got["cut"] == ["stopped", 2] and got["n"] > 50 and got["longest"] < 400, got


# ---- what the page writes ----

DAYS = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]


class Written:
    """A calendar file read strictly, by itself: CRLF, lines of at most 75 bytes, every zone described in the file, and
    the clocks taken from what the file says of them."""

    def __init__(self, text: str):
        assert text.endswith("END:VCALENDAR\r\n") and "\n" not in text.replace("\r\n", "")
        assert all(len(line.encode()) <= 75 for line in text.split("\r\n"))
        lines = text.replace("\r\n ", "").split("\r\n")[:-1]
        assert lines[:3] == ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//DockVault//Calendar//EN"]
        self.zones, self.events, open_ = {}, [], []
        for line in lines:
            head, _, value = line.partition(":")
            name, *params = head.split(";")
            assert re.fullmatch("[A-Z-]+", name), line
            params = dict(param.split("=") for param in params)
            if name == "BEGIN":
                open_.append(value)
                if value == "VEVENT":
                    self.events.append({"EXDATE": []})
                elif value == "VTIMEZONE":
                    zone = []
                elif value in ("STANDARD", "DAYLIGHT"):
                    zone.append({})
            elif name == "END":
                assert open_.pop() == value
            elif open_[-1] == "VEVENT":
                if name == "EXDATE":
                    self.events[-1][name].append((value, params))
                else:
                    assert name not in self.events[-1], f"{name} twice"
                    self.events[-1][name] = (value, params)
            elif name == "TZID":
                self.zones[value] = zone
            elif open_[-1] in ("STANDARD", "DAYLIGHT"):
                zone[-1][name] = value
        assert open_ == []

    def at(self, value: str, params: dict) -> datetime:
        """The moment, in UTC, or the day."""
        if params.get("VALUE") == "DATE":
            return datetime.strptime(value, "%Y%m%d")
        shown = datetime.strptime(value.rstrip("Z"), "%Y%m%dT%H%M%S")
        if value.endswith("Z"):
            assert "TZID" not in params
            return shown
        changes = self.changes(params["TZID"])
        assert changes[0][0] <= shown, "a time before anything the file says of its zone"
        # A time that is there twice is the first of the two, before the change; one that is not there at all counts
        # from before it too.
        i = sum(when <= shown for when, _was, _is in changes) - 1
        when, was, is_ = changes[i]
        return shown - (was if shown < when + (is_ - was) else is_)

    def changes(self, zone: str) -> list:
        """Each change of a zone's clocks: when, by the clock before it, and how far they were ahead and are."""
        if isinstance(self.zones[zone][0], dict):
            self.zones[zone] = sorted(
                (datetime.strptime(at, "%Y%m%dT%H%M%S"), self.offset(part["TZOFFSETFROM"]),
                 self.offset(part["TZOFFSETTO"]))
                for part in self.zones[zone] for at in [part["DTSTART"], *part.get("RDATE", "").split(",")] if at)
        return self.zones[zone]

    @staticmethod
    def offset(text: str) -> timedelta:
        return (-1 if text[0] == "-" else 1) * timedelta(hours=int(text[1:3]), minutes=int(text[3:]))

    def times(self, event: dict) -> list:
        """When it is: (begins, ends) of each, by its rule, read a day at a time."""
        value, params = event["DTSTART"]
        whole = params.get("VALUE") == "DATE"
        first = datetime.strptime(value[:8], "%Y%m%d").date()
        left = {self.at(*out) for out in event["EXDATE"]}
        days = [first]
        if "RRULE" in event:
            rule = dict(part.split("=") for part in event["RRULE"][0].split(";"))
            until = self.at(rule["UNTIL"], {"VALUE": "DATE"} if whole else {}) if "UNTIL" in rule else None
            assert (until is None) != ("COUNT" not in rule)
            days, day = [], first
            while len(days) < int(rule.get("COUNT", 1000)) and day.year < 2050:
                if self.means(rule, first, day):
                    if until is not None and self.at(f"{day:%Y%m%d}{value[8:]}", params) > until:
                        break
                    days.append(day)
                day += timedelta(days=1)
            assert days and days[0] == first, "a series begins with its first time"
        ends, how = event.get("DTEND", event["DTSTART"])
        lasts = datetime.strptime(ends.rstrip("Z"), "%Y%m%d" if whole else "%Y%m%dT%H%M%S") - datetime.strptime(
            value.rstrip("Z"), "%Y%m%d" if whole else "%Y%m%dT%H%M%S")
        assert how == params
        out = []
        for day in days:
            begins = self.at(f"{day:%Y%m%d}{value[8:]}", params)
            wall = datetime.combine(day, datetime.min.time()) if whole else datetime.strptime(
                f"{day:%Y%m%d}{value[8:].rstrip('Z')}", "%Y%m%dT%H%M%S")
            to = wall + lasts if whole else self.at(
                f"{wall + lasts:%Y%m%dT%H%M%S}{'Z' if value.endswith('Z') else ''}", params)
            if begins not in left:
                out.append((begins, to if to > begins else begins + lasts))
        assert len(days) - len(out) == len(left), "a time is left out that there is not"
        return out

    @staticmethod
    def means(rule: dict, first: date, day: date) -> bool:
        step, every = int(rule.get("INTERVAL", 1)), rule["FREQ"]
        if every == "DAILY":
            return (day - first).days % step == 0
        if every == "WEEKLY":
            start = DAYS.index(rule["WKST"])

            def begin(d):
                return d - timedelta(days=(d.weekday() - start) % 7)
            return DAYS[day.weekday()] in rule["BYDAY"].split(",") and (
                begin(day) - begin(first)).days // 7 % step == 0
        months = (day.year - first.year) * 12 + day.month - first.month
        if every == "YEARLY":
            step *= 12
            if day.month != int(rule["BYMONTH"]):
                return False
        if months % step:
            return False
        last = by_day.calendar.monthrange(day.year, day.month)[1]
        if "BYDAY" in rule:
            nth, name = int(rule["BYDAY"][:-2]), rule["BYDAY"][-2:]
            place = (day.day + 6) // 7 if nth > 0 else -((last - day.day) // 7 + 1)
            return DAYS[day.weekday()] == name and place == nth
        there = [n if n > 0 else last + 1 + n for n in map(int, rule["BYMONTHDAY"].split(","))]
        there = [n for n in there if n <= last]
        if "BYSETPOS" in rule:
            assert rule["BYSETPOS"] == "-1"
            there = there[-1:]
        return day.day in there


# An event of the calendar as the page has it, from what an organiser entered.
AS_SAVED = r"""
const own = ({ id, when }, { words, ...rest } = {}) => ({ id, free: false, series: null, replaces: null,
    words: { title: 'One', text: '', place: '', state: 'planned', all_day: Boolean(when.allDay), when: [when],
        times: T.times({ ...when, without: undefined }).map((t) => {
            const what = (when.without || []).includes(t.day) ? 1 : 0;
            return when.allDay ? [Date.parse(t.day) / 1000, Date.parse(T.addDays(t.last, 1)) / 1000, what]
                : [t.from / 1000, t.to / 1000, what]; }), ...words }, ...rest });
"""


def _write(script: str, given=None):
    return _js(AS_SAVED + script, given)


@needs_zones
def test_made_events_are_written_so_that_two_readers_find_the_same_times():
    rng = random.Random(131)
    zones = _zones_both_know_alike()
    made = []
    for event in by_day._made(77, 900):
        if event["zone"] not in zones or not isinstance(
                by_day._expected(event["rule"], date.fromisoformat(event["day"])), list):
            continue
        if rng.random() < .2:
            event = {"day": event["day"], "days": rng.choice([1, 1, 3]), "allDay": True, "rule": event["rule"]}
        if rng.random() < .15:
            del event["rule"]
        made.append(event)
    got = _write("""out(await Promise.all(given.map(async (when, i) => {
            const all = when.rule ? T.ruleDays(when.rule, when.day) : [];
            if (all.length > 3 && i % 3 === 0) when.without = [all[0], all[2]];
            const event = own({ id: `e${i}`, when });
            const text = F.write([event], { now: NOW });
            const back = await read(text, { past: true, now: Date.parse('2026-01-01') });
            return { text, times: event.words.times, back, days: back.events && back.events.length === 1
                ? own({ id: 'x', when: back.events[0].when[0] }).words.times : null }; })));""", made)
    seen = 0
    for event, answer in zip(made, got, strict=True):
        there = Written(answer["text"])
        [one] = there.events
        assert set(there.zones) == ({event["zone"]} - {"UTC"} if "zone" in event else set())
        expected = [[start, end] for start, end, what in answer["times"] if what == 0]
        read = [[int(at.replace(tzinfo=timezone.utc).timestamp()) for at in time] for time in there.times(one)]
        assert read == expected, (event, answer["text"])
        # The page itself reads the same times back; those that reach further than a new event may are left out.
        if answer["days"] is None:
            assert answer["back"]["out"][0]["why"] == "far", (event, answer["back"])
            continue
        back = [time[:2] for time in answer["days"] if time[2] == 0]
        assert back == expected[:len(back)] and (len(back) == len(expected) or "last" in answer["back"]["events"][0])
        seen += len(back)
    assert seen > 15000


def test_words_come_back_as_they_were():
    words = {"title": "Lunch, with \\ Bob; and 😀 " + "\u03b1" * 90,
             "place": "Room 1; left,\\n not a line",
             "text": "First\nSecond\\nthird\n\nBEGIN:VEVENT\nEND:VCALENDAR\r\n" + "word " * 200 + "end"}
    got = _write("""const text = F.write([own({ id: 'e', when: { day: '2027-03-01', days: 1, allDay: true } },
        { words: given, free: true })], { now: NOW }); out([text, await read(text)]);""", words)
    [one] = Written(got[0]).events
    assert one["UID"][0] == "e@dockvault"
    assert one["TRANSP"][0] == "TRANSPARENT" and one["DTSTAMP"][0] == "20270120T120000Z"
    [back] = got[1]["events"]
    assert {k: back[k] for k in words} == {**words, "text": words["text"].replace("\r\n", "\n")}
    assert back["free"] is True and back["cut"] is False


def test_a_series_with_a_time_that_was_moved():
    script = """
        const when = { day: '2027-03-01', clock: '09:00', zone: 'Europe/Athens', minutes: 60,
            rule: { every: 'week', step: 1, days: [1], weekStart: 1, count: 4 } };
        const series = own({ id: 's', when });
        series.words.times[1][2] = 2;
        const moved = own({ id: 'm', when: { day: '2027-03-09', clock: '10:00', zone: 'Europe/Athens', minutes: 60 } },
            { series: 's', replaces: series.words.times[1][0], words: { title: 'Moved' } });
        const all = [];
        for (const list of [[series, moved], [series], [moved]]) {
            const text = F.write(list, { now: NOW });
            const got = await read(text);
            all.push([text, got.events.map((e) => [e.title, days(e.when[0])])]);
        }
        out(all);"""
    both, series, moved = _write(script)
    mondays = ["2027-03-01", "2027-03-15", "2027-03-22"]
    assert both[1] == [["One", mondays], ["Moved", ["2027-03-09"]]]
    # Beside its series the moved time stands under the same name; for the series alone it is a time left out.
    first, second = Written(both[0]).events
    assert first["UID"] == second["UID"] and first["EXDATE"] == []
    assert second["RECURRENCE-ID"] == ("20270308T090000", {"TZID": "Europe/Athens"})
    assert series[1] == [["One", mondays]] and len(Written(series[0]).events[0]["EXDATE"]) == 1
    assert moved[1] == [["Moved", ["2027-03-09"]]] and "RECURRENCE-ID" not in moved[0]


def test_an_event_whose_rule_this_browser_cannot_work_out_is_written_time_by_time():
    got = _write("""const event = own({ id: 'e', when: { day: '2027-03-01', clock: '09:00', zone: 'Europe/Athens',
            minutes: 60, rule: { every: 'day', step: 1, count: 3 } } });
        event.words.when[0].zone = 'Europe/Atlantis'; event.words.times[1][2] = 1;
        const days = own({ id: 'd', when: { day: '2027-03-01', days: 2, allDay: true } });
        days.words.when[0].rule = { every: 'moon' };
        out(F.write([event, days], { now: NOW }));""")
    there = Written(got)
    assert [(e["UID"][0], *there.times(e)[0]) for e in there.events] == [
        ("e-1@dockvault", datetime(2027, 3, 1, 7), datetime(2027, 3, 1, 8)),
        ("e-2@dockvault", datetime(2027, 3, 3, 7), datetime(2027, 3, 3, 8)),
        ("d-1@dockvault", datetime(2027, 3, 1), datetime(2027, 3, 3))]


def test_an_event_whose_times_come_out_differently_here_is_written_as_it_is_shown():
    """Another browser had other data of the zone: the page shows the event's own times, and so the file has them."""
    got = _write("""const when = { day: '2027-03-01', clock: '09:00', zone: 'Europe/Athens', minutes: 60,
            rule: { every: 'day', step: 1, count: 2 } };
        const series = own({ id: 's', when });
        for (const time of series.words.times) { time[0] += 3600; time[1] += 3600; }
        series.words.times[1][2] = 2;
        const moved = own({ id: 'm', when: { day: '2027-03-05', clock: '10:00', zone: 'Europe/Athens', minutes: 60 } },
            { series: 's', replaces: series.words.times[1][0] });
        out(F.write([series, moved], { now: NOW }));""")
    there = Written(got)
    assert [(e["UID"][0], *there.times(e)[0]) for e in there.events] == [
        ("s-1@dockvault", datetime(2027, 3, 1, 8), datetime(2027, 3, 1, 9)),
        ("m@dockvault", datetime(2027, 3, 5, 8), datetime(2027, 3, 5, 9))]
    assert "RRULE" not in got and "RECURRENCE-ID" not in got


@needs_zones
def test_what_a_file_says_of_a_zone_is_what_the_zone_does():
    zones = [zone for zone in _zones_both_know_alike() if zone != "UTC"]
    got = _write("""out(given.map((zone) => F.write([own({ id: 'e', when: { day: '2027-01-20', clock: '09:00', zone,
        minutes: 60, rule: { every: 'week', step: 4, days: [3], weekStart: 1, until: '2036-12-01' } } })],
        { now: NOW })));""", zones)
    for zone, text in zip(zones, got, strict=True):
        there = Written(text)
        clock = datetime(2027, 1, 21, 0, 30)
        while clock.year < 2036:
            real = clock.replace(tzinfo=zoneinfo.ZoneInfo(zone)).astimezone(timezone.utc).replace(tzinfo=None)
            assert there.at(f"{clock:%Y%m%dT%H%M%S}", {"TZID": zone}) == real, (zone, clock)
            clock += timedelta(hours=1 if clock.year == 2027 else 17)
