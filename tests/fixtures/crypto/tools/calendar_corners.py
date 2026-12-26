"""What gen_calendar.py adds to its own cases: places where a reader or a writer can go wrong and pass every other case.

Each was found by putting a mistake into a reader on purpose and looking for a case that notices. The answers were
given by three readers written apart from each other: the page's, tests/calendar_reference.py and one in another
language that saw the document alone.
"""
from __future__ import annotations

import base64
import json

import calendar_reference as ref

HASH = "0" * 96
ID = "%08x-0000-4000-8000-000000000000"
WHO = [f"{n:08x}-0000-4000-8000-{n:012x}" for n in range(1, 4)]
ENTRY = {"day": "2027-05-03", "clock": "10:00", "minutes": 45, "zone": "UTC"}
DAY = {"day": "2027-05-03", "days": 1, "allDay": True}
MONDAY = 1_809_338_400
EVENT = {
    "title": "t", "text": "", "place": "", "icon": "", "when": [ENTRY], "times": [[MONDAY, MONDAY + 2700, 0]],
    "months": None, "all_day": False, "people_visible": False, "may_propose": False, "state": "planned",
    "vote_ends": None, "people": None, "series": None, "replaces": None, "asked": 1, "along": None, "beside": []}
NOTE = {"answer": "yes", "time": 0, "revision": 1, "to": [0, 0], "text": "", "proposes": None}
OWN = {"kinds": [{"id": "a", "name": "A", "colour": "red"}], "of": {}}
LIST = {"revision": 1, "text": HASH, "people": [[WHO[0], "1" * 96]]}
TWO_DAYS = [[0, 86400, 0], [86400, 172800, 0]]
TWO = [[0, 0, 0], [1, 1, 0]]
MOST = ref.LARGEST_NUMBER


def _event(**fields) -> dict:
    return {**EVENT, **fields}


def _ruled(rule, **fields) -> dict:
    return _event(when=[{**ENTRY, "rule": rule, **fields}])


def _spelt(words) -> str:
    return json.dumps(words, ensure_ascii=False, separators=(",", ":"))


def _long(words, sign: str, n: int, end: str = "") -> list:
    """The parts of ``words`` with ``sign`` n times, and ``end``, in the place of the one control character there."""
    before, after = _spelt(words).split("\\u0001")
    return [before, [_spelt(sign)[1:-1], n], end + after]


def good(add) -> None:
    """``add(name, kind, words or their parts, reader_only=...)``."""
    twenty = [["b" * 19 + chr(97 + n), HASH] for n in range(21)]
    daily = {"every": "day", "step": 1}
    for name, words in (
            ("a delete character as it is", _event(title="\x7f")),
            ("two times that overlap", _ruled({**daily, "count": 2}) | {"times": [[0, 100, 0], [50, 60, 0]]}),
            ("an id of another version", _event(people_visible=True, people=["00000001-0000-7000-c000-000000000001"])),
            ("answers that count from a very late revision", _event(asked=MOST)),
            ("answers from one revision of its series alone went along", _event(
                series=WHO[1], replaces=MONDAY, along=[4, 4])),
            ("answers to very late revisions of its series went along", _event(
                series=WHO[1], replaces=MONDAY, along=[1, MOST])),
            ("20 things beside it, the longest word", _event(beside=twenty[:20])),
            ("a vote whose entry leaves a day out", _event(state="vote", when=[{**ENTRY, "without": ["2027-05-04"]}])),
            ("only the months told, and a time left out", _event(months=[197001, 197001], times=[[0, 0, 1]])),
            ("only the months told, of a cancelled event", _event(state="cancelled", months=[197001, 197001])),
            ("a planned event none of whose times takes place", _event(times=[[0, 0, 1], [1, 1, 2]])),
            ("a cancelled event of two entries, one repeats", _event(state="cancelled", when=[
                ENTRY, {**ENTRY, "rule": {**daily, "count": 2}}])),
            ("an event of a series, whose time is none of its own", _event(series=WHO[1], replaces=5, along=[1, 1])),
            ("a vote that ends after its first time", _event(state="vote", times=[[0, 0, 0]], vote_ends=86400)),
            ("a rule for the largest number of times", _ruled({"every": "day", "step": MOST, "count": MOST})),
            ("minutes without an end", _event(when=[{**ENTRY, "minutes": MOST}])),
            ("a month's series that goes on", _ruled({"every": "month", "step": 1, "on": 1, "until": "2028-05-03",
                                                      "goesOn": True})),
            ("a year's series that goes on", _ruled({"every": "year", "step": 1, "month": 5, "on": 3,
                                                     "until": "2030-05-03", "goesOn": True})),
            ("a day's series that goes on", _ruled({**daily, "until": "2027-06-03", "goesOn": True})),
            ("a week that does not say when it starts", _ruled({"every": "week", "step": 2, "days": [1, 7],
                                                                "count": 2})),
            ("until a day before the first", _ruled({**daily, "until": "0000-00-00"}))):
        add(name, "event", words)
    add("21 things beside it", "event", _event(beside=twenty), reader_only=True)
    for name, words in (("what was answered to ends as it begins", {**NOTE, "to": [5, 5], "time": 5}),
                        ("an answer to one time, and another one was seen", {**NOTE, "to": [5, 5], "time": 6}),
                        ("a yes with a suggestion", {**NOTE, "proposes": [1, 2]}),
                        ("a note to one time that lasts more than a year", {
                            **NOTE, "time": 5, "to": [5, 5 + 400 * 86400]}),
                        ("a note to a time that ends at the last moment", {
                            **NOTE, "time": ref.LAST_SECOND - 1, "to": [ref.LAST_SECOND - 1, ref.LAST_SECOND]}),
                        ("a suggestion of the very time that was answered to", {
                            **NOTE, "time": 5, "to": [5, 9], "proposes": [5, 9]}),
                        ("a note to the latest revision a number can say", {**NOTE, "revision": MOST})):
        add(name, "note", words)
    add("somebody without a key", "list", {**LIST, "people": [[WHO[0], None]]})
    add("a list of a very late revision", "list", {**LIST, "revision": MOST})

    # What a writer may take, in bytes and in letters, and one more.
    words = _event(title="\u0001")
    add("12,000 bytes of words", "event", _long(words, '"', 5997))
    add("12,001 bytes of words", "event", _long(words, '"', 5997, "a"), reader_only=True)
    add("12,000 bytes of Greek", "event", _long(words, "\u03b1", 5997))
    add("12,002 bytes of Greek", "event", _long(words, "\u03b1", 5998), reader_only=True)
    words = {**NOTE, "text": "\u0001"}
    add("3,600 bytes of a note", "note", _long(words, "a", 3598))
    add("3,601 bytes of a note", "note", _long(words, "a", 3599), reader_only=True)

    def own(name, **fields):
        return {**OWN, "kinds": [{**OWN["kinds"][0], "name": name, **fields}]}
    kinds = [{"id": "a" + chr(97 + n % 26) + chr(97 + n // 26), "name": "", "colour": "red"} for n in range(31)]
    add("a kind of 40 letters outside the first plane", "own", _long(own("\u0001"), "\U0001f600", 40))
    add("a kind of 41 letters", "own", own("a" * 41), reader_only=True)
    add("a colour of 21 letters", "own", own("a", colour="a" * 21), reader_only=True)
    add("30 kinds", "own", {**OWN, "kinds": kinds[:30]})
    add("31 kinds", "own", {**OWN, "kinds": kinds}, reader_only=True)
    for most, name, kind, words, one in (
            (10_000, "{} events in an own calendar", "own", {**OWN, "of": {"\u0001": ""}}, f'"{ID}":"a"'),
            (200, "{} people in a list", "list", {**LIST, "people": ["\u0001"]}, f'["{ID}","{HASH}"]'),
            (200, "{} people in the text of an event", "event", _event(people_visible=True, people=["\u0001"]),
             f'"{ID}"')):
        before, after = _spelt(words).split('"\\u0001":""' if kind == "own" else '"\\u0001"')
        for count in (most, most + 1):
            add(name.format(f"{count:,}"), kind, [before + one.replace("%08x", f"{1:08x}"), ["," + one, 2, count],
                                                  after], reader_only=count > most)


def bad(add) -> None:
    """``add(name, kind, words or their spelling, answer, ...)``."""
    later, damaged = "unsupported", "damaged"
    spelt = _spelt(EVENT)

    def changed(old, new):
        assert spelt.count(old) == 1, old
        return spelt.replace(old, new)

    add("a later layout of a size there is not", "event", EVENT, later, size=3000, first=b"DVC2" + bytes(28))
    add("a later layout, with bytes where the zeros are", "event", EVENT, later, first=b"DVCA" + bytes(range(28)))
    add("a byte right after the name", "event", EVENT, damaged, first=b"DVC1\x01" + bytes(27))
    add("saved at 2^64 - 1", "event", EVENT, damaged, saved_at=2 ** 64 - 1)
    for length in (2 ** 31, 2 ** 32 - 1, 2 ** 32 - 45):
        add(f"a length of {length}", "event", "", damaged, length=length)

    # How it is spelled.
    for name, title in (("an escape in capitals", "\\u001F"), ("an escaped slash", "\\/"),
                        ("a delete character as an escape", "\\u007f"), ("a control character as it is", "\x01"),
                        ("a new line in a text as it is", "\n"), ("a step back in its longer escape", "\\u0008"),
                        ("the mark of a new line as an escape", "\\u2028")):
        add(name, "event", changed('"t"', f'"{title}"'), damaged)
    add("a name twice in an entry", "event", changed('"minutes":45', '"minutes":45,"minutes":45'), damaged)
    add("a number with a nought before it", "event", changed('"minutes":45', '"minutes":045'), damaged)

    # A text without `along`, which no page has stored.
    without = {name: value for name, value in EVENT.items() if name != "along"}
    for name, words in (
            ("no `along`", without), ("no `along`, in an event of a series", {
                **without, "series": WHO[1], "replaces": 5}),
            ("no `along`, and a later word", {**without, "state": "tentative"}),
            ("`along` after `beside`", {**without, "along": None}),
            ("another field in the place of `along`", {
                "since" if name == "along" else name: value for name, value in EVENT.items()})):
        add(name, "event", words, damaged)

    # A field more: its name, and what stands in it.
    half = spelt[:-1] + ',"a\\ud800":1}'
    for name, words, answer in (
            ("a later field whose name begins with a line", {**EVENT, "_a": 1}, damaged),
            ("a later field with a capital", {**EVENT, "Zoom": 1}, later),
            ("half a pair in a later name", half, damaged),
            ("a letter of another script begins a later name", {**EVENT, "\u03b1": 1}, damaged),
            ("a letter of another script inside a later name", {**EVENT, "a\u03b1": 1}, later),
            ("a fraction in a later field", {**EVENT, "later": 1.5}, damaged),
            ("2^53 in a later field", {**EVENT, "later": 2 ** 53}, damaged),
            ("the largest number below nothing, in a later field", {**EVENT, "later": -MOST}, later),
            ("an empty name in a later field", {**EVENT, "later": {"": 1}}, damaged),
            ("two later fields", {**EVENT, "later": 1, "more": None}, later),
            ("nine within each other, the last an object", spelt[:-1] + ',"later":' + "[" * 7 + "{}" + "]" * 7 + "}",
             damaged),
            ("eight within each other, all of them objects",
             spelt[:-1] + ',"later":' + '{"a":' * 6 + "{}" + "}" * 6 + "}", later)):
        add(name, "event", words, answer)
    add("ids as names in a later field of an own calendar", "own", {**OWN, "more": {WHO[0]: "a"}}, damaged)
    add("ids as names one deeper", "own", {**OWN, "of": {WHO[0]: {WHO[1]: "a"}}}, damaged)

    # A later word, and what is damaged beside it.
    hall = {**ENTRY, "hall": "x"}
    held = _event(state="tentative")
    for name, words, answer in (
            ("a later name in the second entry", _event(state="vote", when=[ENTRY, hall], times=TWO), later),
            ("a later name in the second entry, the first damaged", _event(when=[5, hall]), later),
            ("a later name in an entry of whole days", _event(all_day=True, when=[{**DAY, "hall": "x"}],
                                                              times=TWO_DAYS[:1]), later),
            ("a later word, and a field less", {k: v for k, v in held.items() if k != "beside"}, damaged),
            ("a later word, and the fields in another order", dict(sorted(held.items())), damaged)):
        add(name, "event", words, answer)

    # What a rule may be, and what fits together.
    monthly = {"every": "month", "step": 1, "nth": 1, "weekday": 1, "count": 1}
    weekly = {"every": "week", "step": 1, "days": [1], "count": 1}
    for name, words in (
            ("how often is no text", _ruled({"every": 5, "step": 1, "count": 1})),
            ("how often is not said", _ruled({"step": 1, "count": 1})),
            ("a month in a rule by the week", _ruled({"every": "week", "step": 1, "days": [1], "month": 5,
                                                      "count": 1})),
            ("the month of a year in a rule by the month", _ruled({"every": "month", "step": 1, "month": 5, "on": 1,
                                                                   "count": 1})),
            ("day 0 of a week", _ruled({**weekly, "days": [0]})),
            ("a week's rule with a last day and a number", _ruled({"every": "week", "step": 1, "days": [1],
                                                                   "until": "2027-06-01", "count": 3})),
            ("a day's rule with a last day and a number", _ruled({"every": "day", "step": 1, "until": "2027-06-01",
                                                                  "count": 3})),
            ("a week that starts on day 8", _ruled({"every": "week", "step": 1, "days": [1], "weekStart": 8,
                                                    "count": 1})),
            ("weekday 0", _ruled({**monthly, "weekday": 0})),
            ("month 0 of a year", _ruled({"every": "year", "step": 1, "month": 0, "on": 1, "count": 1})),
            ("Monday number 0", _ruled({**monthly, "nth": 0})),
            ("the last Monday but one", _ruled({**monthly, "nth": -2})),
            ("a clock at minute 60", _event(when=[{**ENTRY, "clock": "10:60"}])),
            ("a rule after the days left out", _event(when=[{**ENTRY, "without": ["2027-05-04"], "rule": {
                "every": "day", "step": 1, "count": 2}}])),
            ("an entry of hours among whole days", _event(state="vote", all_day=True, when=[DAY, ENTRY],
                                                          times=TWO_DAYS)),
            ("whole days, the second not", _event(all_day=True, times=[TWO_DAYS[0], [90000, 172800, 0]], when=[
                {**DAY, "rule": {"every": "day", "step": 1, "count": 2}}])),
            ("a vote with one entry too few", _event(state="vote", times=TWO)),
            ("a vote whose time has an event of its own", _event(state="vote", times=[[0, 0, 2]])),
            ("a dash in a word beside it", _event(beside=[["a-b", HASH]])),
            ("a digit in a word beside it", _event(beside=[["call2", HASH]]))):
        add(name, "event", words, damaged)
    add("a kind whose names stand in another order", "own", {**OWN, "kinds": [
        {"name": "A", "id": "a", "colour": "red"}]}, damaged)
    add("events of a kind where there are no kinds", "own", {"kinds": [], "of": {WHO[0]: "a"}}, damaged)
    add("one person twice in the list", "list", {**LIST, "people": LIST["people"] * 2}, damaged)
    add("a text's hash one digit short, in a list", "list", {**LIST, "text": HASH[:-1]}, damaged)


LATE = {**ENTRY, "day": "2199-12-30"}
# What an entry means, as gen_calendar.py's own: start in UTC, minutes, what it is; None where a page finds no times.
PLANS = [
    ("the 30th of every month", {**ENTRY, "day": "2027-01-30", "rule": {
        "every": "month", "step": 1, "on": 30, "count": 4}},
     [("2027-01-30T10:00", 45, 0), ("2027-02-28T10:00", 45, 0), ("2027-03-30T10:00", 45, 0),
      ("2027-04-30T10:00", 45, 0)]),
    ("the second Tuesday of every fifth month", {**ENTRY, "day": "2027-05-01", "rule": {
        "every": "month", "step": 5, "nth": 2, "weekday": 2, "count": 4}},
     [("2027-05-11T10:00", 45, 0), ("2027-10-12T10:00", 45, 0), ("2028-03-14T10:00", 45, 0),
      ("2028-08-08T10:00", 45, 0)]),
    ("the first of every 14th month", {**ENTRY, "day": "2027-05-01", "rule": {
        "every": "month", "step": 14, "on": 1, "count": 3}},
     [("2027-05-01T10:00", 45, 0), ("2028-07-01T10:00", 45, 0), ("2029-09-01T10:00", 45, 0)]),
    ("a year's rule for another month than the first day's", {**ENTRY, "day": "2027-05-01", "rule": {
        "every": "year", "step": 1, "month": 2, "nth": 4, "weekday": 7, "count": 2}},
     [("2028-02-27T10:00", 45, 0), ("2029-02-25T10:00", 45, 0)]),
    ("every third day", {**ENTRY, "rule": {"every": "day", "step": 3, "count": 3}},
     [("2027-05-03T10:00", 45, 0), ("2027-05-06T10:00", 45, 0), ("2027-05-09T10:00", 45, 0)]),
    ("29 February in years that have none", {**ENTRY, "day": "2099-02-28", "rule": {
        "every": "year", "step": 1, "month": 2, "on": 29, "count": 3}},
     [("2099-02-28T10:00", 45, 0), ("2100-02-28T10:00", 45, 0), ("2101-02-28T10:00", 45, 0)]),
    ("a start that comes twice, and an end that comes once",
     {"day": "2027-11-07", "clock": "01:30", "minutes": 45, "zone": "America/New_York"},
     [("2027-11-07T05:30", 105, 0)]),
    ("a start in the hour before, and an end that comes twice",
     {"day": "2027-11-07", "clock": "00:45", "minutes": 60, "zone": "America/New_York"},
     [("2027-11-07T04:45", 60, 0)]),
    ("the clocks change by half an hour",
     {"day": "2027-10-03", "clock": "02:10", "minutes": 10, "zone": "Australia/Lord_Howe"},
     [("2027-10-02T15:40", 10, 0)]),
    ("the clocks change at midnight",
     {"day": "2027-09-05", "clock": "00:30", "minutes": 60, "zone": "America/Santiago"},
     [("2027-09-05T04:30", 60, 0)]),
    ("the clocks change at a quarter to",
     {"day": "2027-04-04", "clock": "02:50", "minutes": 60, "zone": "Pacific/Chatham"},
     [("2027-04-03T13:05", 120, 0)]),
    ("every day up to the last day there is", {**LATE, "rule": {"every": "day", "step": 1, "until": "2199-12-31"}},
     [("2199-12-30T10:00", 45, 0), ("2199-12-31T10:00", 45, 0)]),
    *((name, {**LATE, "rule": {"every": "day", "step": 1, **end}}, None) for name, end in (
        ("every day until the day after the last there is", {"until": "2200-01-01"}),
        ("every day until five days after the last there is", {"until": "2200-01-05"}),
        ("three times, the third on the day after the last there is", {"count": 3}),
        ("five times, three of them after the last day there is", {"count": 5}))),
]


# --------------------------------------------------------------------------- the wraps

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef


def _small_x() -> tuple:
    """The point of the curve with the smallest x from 1 on."""
    def right(x):
        return (x ** 3 - 3 * x + B) % P
    x = next(x for x in range(1, 999) if pow(right(x), (P - 1) // 2, P) == 1)
    return x, pow(right(x), (P + 1) // 4, P)


def _point(x: int, y: int) -> bytes:
    return b"\4" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


def wraps(kind: str, wrap: str, key: bytes, sealed: bytes, *, own: bytes, sender: bytes, bound: bytes) -> list:
    """(name, wrap, answer) of wraps that begin as ``wrap`` does, for the holder of the private key ``own``. Those that
    are ``made`` are sealed for just that spelling of the one-time point, by somebody who has that private key."""
    raw = base64.b64decode(wrap)
    point = raw[8:105]

    def begins(head: str, rest: bytes = raw[8:]) -> str:
        return base64.b64encode(bytes.fromhex(head) + rest).decode()

    def made(spelled: bytes, same: bytes) -> str:
        z, s = ref._agree(own, same), ref._agree(own, sender)
        _info, wrap_key = ref._derived(kind, bound, spelled, ref.public_point(own), sender, sealed, z, s)
        body = ref.AESGCM(wrap_key).encrypt(bytes(12), key, raw[:8] + bound)
        return base64.b64encode(raw[:8] + spelled + bytes(12) + body).decode()

    later, damaged = "unsupported", "damaged"
    x, y = _small_x()
    out = [(f"version {n}", begins(f"44565a32{n:02x}0a0281"), later) for n in (6, 127, 128, 255)]
    out += [
        ("version 5 of another purpose and suite", begins("44565a3205200299"), later),
        ("version 5, eight bytes and no more", begins("44565a32050a0282", b""), later),
        ("version 5, and what follows is no base64", begins("44565a32050a0281")[:12] + "!" * 20, later),
        ("version 5, eleven letters and nothing more", begins("44565a32050a0282", b"")[:11], later),
        ("a later suite, eleven letters and nothing more", begins("44565a32040a0282", b"")[:11], later),
        ("today's, eleven letters and nothing more", wrap[:11], damaged),
        ("a later suite, and what follows is no base64", begins("44565a32040a0282")[:12] + "!" * 20, later),
        ("another purpose, its own suite", begins("44565a32040b0281"), damaged),
        ("another purpose, a later suite", begins("44565a3204200299"), damaged)]
    out += [(f"the suite 0x{suite} of {what}", begins(f"44565a32040a{suite}"), damaged) for suite, what in (
        ("0261", "notes"), ("0262", "notes, hybrid"), ("0203", "vaults"), ("0204", "vaults, hybrid"),
        ("0302", "a content format"), ("0102", "a kind of key"))]
    out += [
        ("another family", begins("44565a31040a0281"), damaged),
        ("another family, version 5", begins("44565a33050a0281"), damaged),
        ("nothing", "", damaged), ("ten letters", wrap[:10], damaged), ("eleven letters", wrap[:11] + "=", damaged),
        ("a new line at the end", wrap + "\n", damaged), ("a new line within", wrap[:76] + "\n" + wrap[76:], damaged),
        ("a blank before", " " + wrap, damaged),
        ("in the letters of web addresses", wrap.replace("+", "-").replace("/", "_"), damaged),
        ("a sign of the end that is not needed", wrap + "====", damaged),
        ("a point that says which half it is in, made so", made(bytes([6 + (point[-1] & 1)]) + point[1:], point),
         damaged),
        ("a point spelled 05, made so", made(b"\5" + point[1:], point), damaged),
        ("a point spelled 02", begins(raw[:8].hex(), b"\2" + raw[9:]), damaged),
        ("a point with a small x, made so", made(_point(x, y), _point(x, y)), "opens"),
        ("the same point with x past the prime, made so", made(_point(x + P, y), _point(x, y)), damaged),
        ("a point that is not on the curve", begins(raw[:8].hex(), point[:-1] + bytes([point[-1] ^ 1]) + raw[105:]),
         damaged),
        ("a point of noughts", begins(raw[:8].hex(), b"\4" + bytes(96) + raw[105:]), damaged)]
    return out


def texts(sealed: bytes) -> list:
    """(name, text, answer) of texts that begin otherwise than ``sealed``."""
    later, damaged = "unsupported", "damaged"
    return [
        *((f"version {n} of the content format", sealed[:4] + bytes([n]) + sealed[5:], later) for n in (128, 255)),
        ("version 3 of the content format, five bytes", sealed[:4] + b"\3", later),
        ("version 3 of another purpose, in chunks of another size",
         sealed[:4] + bytes.fromhex("0307000000400000") + sealed[12:], later),
        ("four bytes", sealed[:4], damaged), ("purpose 5", sealed[:5] + b"\5" + sealed[6:], damaged),
        ("in chunks of 4 MiB", sealed[:8] + bytes.fromhex("00400000") + sealed[12:], damaged),
        ("55 bytes", sealed[:55], damaged)]


# (name, what ``calendar_reference.grown_text`` is told, answer) of texts of two chunks.
CHUNK = 1_048_576 + 28
GROWN = [
    ("a block of two chunks", {}, "unsupported"),
    ("the next layout in two chunks", {"first": (b"DVC2" + bytes(28)).hex()}, "unsupported"),
    ("two chunks, a bit of the first is another", {"flip": 5000}, "damaged"),
    ("two chunks, a bit of the last is another", {"flip": 28 + CHUNK + 28 + 4095}, "damaged"),
    ("two chunks, the last one is not there", {"chunks": [0]}, "damaged"),
    ("two chunks, the second before the first", {"chunks": [1, 0]}, "damaged"),
    ("a full chunk, and an empty one after it", {"empty": True}, "damaged")]
