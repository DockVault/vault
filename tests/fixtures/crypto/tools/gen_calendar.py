"""Make the calendar-v1 vectors with the test-only reference ``tests/calendar_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_calendar.py [--out DIR]

``docs/design/vault-calendar-encryption-v1.md`` defines the texts. Everything is made here from fixed values and
names, so a second run gives the same bytes.

Regenerate only for a change that is meant to change the vectors, and change the document first.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone

import fixture_io as io                 # first: it makes the references in tests/ importable
import calendar_corners as corners
import calendar_reference as ref
import hybrid_wrap_v3_reference as v3

FIXTURE = "calendar-v1"
VECTORS, REFUSALS, WRAPS = "calendar-v1.json", "calendar-v1-refusals.json", "calendar-v1-wraps.json"
SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
FORMAT = "calendar texts encrypted in the browser v1"
SPEC = "docs/design/vault-calendar-encryption-v1.md"

ABOUT = {
    VECTORS: [
        "Blocks of the calendar's four texts, and one sealed text of each. A block is `first` (the text's four",
        "bytes and 28 zeros), `copies` (1 byte), `saved_at` (u64), the length of the words in bytes (u32), the",
        "words in UTF-8, and zeros up to `size`; integers are big-endian. `words` is read in parts: a string as it",
        "stands, a pair [string, n] n times, and [string, first, last] once for every number from first to last,",
        "which stands in it as eight hex digits where it says %08x. `sha256` is of the whole block. A reader opens",
        "every one; a writer that is given the words makes the same block, but for those marked reader_only, which no",
        "writer makes. `plans`: what an entry of `when` means, and its times. They were written by hand. One that is",
        "`refused` has none: a day it names or needs is after the last there is.",
    ],
    REFUSALS: [
        "Blocks no page writes, in the layout of calendar-v1.json, and what a reader calls each: unsupported or",
        "damaged. Two parts are more: `length` where the block says another one than its words have, and `after`,",
        "bytes after the words. `words_hex` stands for `words` that are no text. `sealed`: changes to the sealed",
        "text of that kind in calendar-v1.json, or to what it is asked for with, and the answer. `grown`: its block",
        "with zeros after it up to 1,052,672 bytes, sealed under its key in two chunks. What more it says is done to",
        "it: `first`, the block's first 32 bytes are these; `flip`, the lowest bit of the byte at this place of the",
        "sealed text is another; `chunks`, which of the two stand in it, and in which order; `empty`, the block ends",
        "with the first chunk, and one without a byte comes after it as the last.",
    ],
    WRAPS: [
        "Wraps of version 4 of the DVZ2 family for the calendar's keys, and what each is worked out from. The keys",
        "of the two people are P-384 private scalars derived from their names. sealed_text is the text of that",
        "name in calendar-v1.json. A refusal names what is asked for differently, and what a reader calls it.",
        "`also`: other wraps that open with the key of their case; nobody knows their one-time private key.",
        "`copies`: the server's own copy of a text's key, under the deployment key named there.",
    ],
}


def _uuid(n: int) -> str:
    return f"{n:08x}-0000-4000-8000-{n:012x}"


ADA, BOB, CYD, EVENT, SERIES = (_uuid(n) for n in (0x0A, 0x0B, 0x0C, 0x11, 0x12))
SAVED = 1_800_000_000_000
START = 1_803_884_400                   # 2027-03-01 07:00 UTC
WEEK = 604_800
WEEKLY = {"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
          "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 3}}
LUNCH = {
    "title": "Lunch \u2028 \U0001f35c \u007f\t\"\\", "text": "line\nline", "place": "", "icon": "lunch",
    "when": [WEEKLY],
    "times": [[START, START + 3600, 0], [START + WEEK, START + WEEK + 3600, 1],
              [START + 2 * WEEK, START + 2 * WEEK + 3600, 2]],
    "months": None, "all_day": False, "people_visible": True, "may_propose": True, "state": "planned",
    "vote_ends": None, "people": [ADA, BOB], "series": None, "replaces": None, "asked": 2, "along": None,
    "beside": []}
ONE = {**LUNCH, "when": [{k: v for k, v in WEEKLY.items() if k != "rule"}], "times": LUNCH["times"][:1]}
NOTE = {"answer": "maybe", "time": START, "revision": 3, "to": None, "text": "I am late",
        "proposes": [START, START + 60]}
OWN = {"kinds": [{"id": "a", "name": "Home", "colour": "teal"}, {"id": "b", "name": "", "colour": "red"}],
       "of": {EVENT: "a", SERIES: "b"}}
HASH_OF = {text: hashlib.sha384(text.encode()).hexdigest() for text in ("a text", "another text")}
PEOPLE = {"ada": ADA, "bob": BOB}
SCALARS = {name: v3.named_p384_scalar(f"calendar {name}") for name in PEOPLE}
POINTS = {name: ref.public_point(scalar) for name, scalar in SCALARS.items()}
SEALED = {"event": (ADA, EVENT, 3), "note": (BOB, EVENT, 5), "own": (ADA, ADA, 7), "list": (ADA, EVENT, 4)}


def _spelt(words) -> str:
    return json.dumps(words, ensure_ascii=False, separators=(",", ":"))


def _bytes(name: str, length: int) -> bytes:
    return hashlib.shake_256(b"calendar-v1 " + name.encode()).digest(length)


def _seal(kind: str, words) -> tuple:
    """The sealed text of ``words``, with its entry in the vectors, and its key."""
    vault, thing, number = SEALED[kind]
    copies = 1 if kind in ("event", "note") else 0
    block = ref.make_block(kind, _spelt(words).encode(), copies=copies, saved_at=SAVED)
    key, blob_id, nonce = (_bytes(f"{kind} {what}", n) for what, n in (("key", 32), ("blob id", 16), ("nonce", 12)))
    text = ref.seal_text(key, block, vault, thing, number, blob_id=blob_id, nonce=nonce)
    assert ref.open_text(key, text, vault, thing, number) == block and len(text) == len(block) + 56
    return text, key, {
        "name": kind, "kind": kind, "copies": copies, "saved_at": SAVED, "words": [_spelt(words)], "vault_id": vault,
        "object_id": thing, "epoch": number, "key": key.hex(), "blob_id": blob_id.hex(), "nonce": nonce.hex(),
        "sealed": io.hexval(text), "sha384": io.hexval(hashlib.sha384(text).digest())}


# The note answers this event, and the list stands beside it.
NOTE["to"] = LUNCH["times"][0][:2]
ALL_OF_IT = [LUNCH["times"][0][0], max(end for _, end, _ in LUNCH["times"])]
LIST = {"revision": 3, "text": hashlib.sha384(_seal("event", LUNCH)[0]).hexdigest(),
        "people": [[PEOPLE[name], hashlib.sha384(point).hexdigest()] for name, point in POINTS.items()]}
WORDS = {"event": LUNCH, "note": NOTE, "own": OWN, "list": LIST}
DAYS = [[1_803_859_200, 1_804_032_000, 0]]             # 1 and 2 March 2027
TOLD = {**LUNCH, "all_day": True, "when": [{"day": "2027-03-01", "days": 2, "allDay": True}], "times": DAYS,
        "months": [202703, 202703]}
MONTH = {"day": "2027-03-31", "clock": "23:59", "minutes": 0, "zone": "UTC"}


def _joined(parts) -> bytes:
    def part(p):
        if isinstance(p, str):
            return p
        if len(p) == 2:
            return p[0] * p[1]
        return "".join(p[0].replace("%08x", f"{n:08x}") for n in range(p[1], p[2] + 1))
    return "".join(map(part, parts)).encode("utf-8")


def _filled(kind: str, field: str, total: int) -> list:
    """The words of ``kind`` with so many ``x`` in ``field`` that the block's words end at byte ``total``."""
    before, after = _spelt({**WORDS[kind], field: "\u0001"}).split("\\u0001") if kind != "own" else _spelt(
        {**OWN, "kinds": [{**OWN["kinds"][0], "name": "\u0001"}, OWN["kinds"][1]]}).split("\\u0001")
    room = total - ref.WORDS_AT - len((before + after).encode("utf-8"))
    return [before, ["x", room], after]


def _entry(name, kind, parts, *, copies=0, saved_at=SAVED, size=None, length=None, after=b"", first=None, **more):
    raw = parts if isinstance(parts, bytes) else _joined(parts)
    block = ref.make_block(kind, raw, copies=copies, saved_at=saved_at, size=size, length=length, after=after,
                           first=first)
    words = {"words_hex": io.hexval(parts)} if isinstance(parts, bytes) else {"words": parts}
    return {"name": name, "kind": kind, "copies": copies, "saved_at": saved_at, "size": len(block), **words,
            **({"length": length} if length is not None else {}), **({"after": after.hex()} if after else {}),
            **({"first": first.hex()} if first else {}), **more, "sha256": hashlib.sha256(block).hexdigest()}, block


# More than a writer takes.
NOT_WRITTEN = {"401 times", "11 times in a vote", "201 people in an event", "a kind with a long id and no colour"}


def _read_as_well() -> list:
    """Texts that another reader could take for damaged ones."""
    entry = ONE["when"][0]
    everything = "".join(map(chr, range(32))) + "\x7f\x80\u2028\ufeff\uffff"
    return [
        ("a vote without an end", {**ONE, "state": "vote"}),
        ("a cancelled event that was a vote: two entries", {**ONE, "state": "cancelled", "when": [entry, entry]}),
        ("a vote that ends at the first moment", {**ONE, "state": "vote", "vote_ends": 0}),
        ("a time that ends as it begins", {**ONE, "times": [[START, START, 0]], "when": [{**entry, "minutes": 0}]}),
        ("401 times", {**ONE, "times": [[i * 3600, i * 3600 + 60, 0] for i in range(401)]}),
        ("11 times in a vote", {**ONE, "state": "vote", "when": [entry] * 11,
                                "times": [[i * 3600, i * 3600 + 60, 0] for i in range(11)]}),
        ("201 people in an event", {**ONE, "people": [_uuid(n) for n in range(1, 202)]}),
        ("a rule for 401 times", {**ONE, "when": [{**entry, "rule": {"every": "day", "step": 100, "count": 401}}]}),
        ("32 whole days", {**TOLD, "months": None, "when": [{**TOLD["when"][0], "days": 32}]}),
        ("a day left out where nothing repeats", {**ONE, "when": [{**entry, "without": ["2027-03-01"]}]}),
        ("every control character, and the marks of a text's order", {**ONE, "text": everything}),
        ("a title that turns its letters around", {**ONE, "title": "\u202egnirts\u2066"}),
        ("an accent in its other spelling", {**ONE, "title": "e\u0301"}),
        ("months that are not those of its times", {**ONE, "months": [203001, 203002]}),
        ("an event of a series that repeats and has one moved", {**LUNCH, "series": SERIES, "replaces": 0,
                                                                        "along": [1, 1]}),
        ("only one person, who did not make it", {**ONE, "people": [BOB]}),
        ("a note to a very late revision", {**NOTE, "revision": 2 ** 31}),
        ("a suggestion that ends as it begins", {**NOTE, "proposes": [5, 5]}),
        ("a note to the first moment there is", {**NOTE, "time": 0}),
        ("a kind with a long id and no colour", {"kinds": [{"id": "Work 1", "name": "", "colour": ""}], "of": {}}),
    ]


def _plans() -> list:
    """What an entry of ``when`` means: section 3.1, "What an entry means". Each time as it was worked out by hand: its
    start in UTC, how many minutes it lasts, and what it is."""
    athens, york = "Europe/Athens", "America/New_York"

    def hours(day, clock, minutes, zone, **more):
        return [{"day": day, "clock": clock, "minutes": minutes, "zone": zone, **more}]

    def days(day, count, **more):
        return [{"day": day, "days": count, "allDay": True, **more}]
    out = []
    for name, when, times in (
            ("a week that crosses the change to summer time", hours("2027-03-22", "09:00", 60, athens, rule={
                "every": "week", "step": 1, "days": [1], "count": 2}),
             [("2027-03-22T07:00", 60, 0), ("2027-03-29T06:00", 60, 0)]),
            ("an hour that never comes moves on, and so does its end", hours("2027-03-14", "02:30", 30, york),
             [("2027-03-14T07:30", 30, 0)]),
            ("an hour that never comes, and an end after it that does", hours("2027-03-14", "02:30", 120, york),
             [("2027-03-14T07:30", 60, 0)]),
            ("an hour that comes twice is the first", hours("2027-11-07", "01:30", 15, york),
             [("2027-11-07T05:30", 15, 0)]),
            ("minutes are counted on the wall: a night of 23 hours", hours("2027-03-27", "22:00", 480, athens),
             [("2027-03-27T20:00", 420, 0)]),
            ("minutes are counted on the wall: a night of 25 hours", hours("2027-10-30", "22:00", 480, athens),
             [("2027-10-30T19:00", 540, 0)]),
            ("a day left out counts", hours("2027-05-03", "10:00", 45, "UTC", rule={
                "every": "day", "step": 1, "count": 3}, without=["2027-05-04"]),
             [("2027-05-03T10:00", 45, 0), ("2027-05-04T10:00", 45, 1), ("2027-05-05T10:00", 45, 0)]),
            ("every second week, and a week begins on Monday", hours("2027-05-05", "10:00", 45, "UTC", rule={
                "every": "week", "step": 2, "days": [3, 7], "count": 4}),
             [("2027-05-05T10:00", 45, 0), ("2027-05-09T10:00", 45, 0), ("2027-05-19T10:00", 45, 0),
              ("2027-05-23T10:00", 45, 0)]),
            ("every second week, and a week begins on Sunday", hours("2027-05-05", "10:00", 45, "UTC", rule={
                "every": "week", "step": 2, "days": [3, 7], "weekStart": 7, "count": 4}),
             [("2027-05-05T10:00", 45, 0), ("2027-05-16T10:00", 45, 0), ("2027-05-19T10:00", 45, 0),
              ("2027-05-30T10:00", 45, 0)]),
            ("a first day that the rule does not mean", hours("2027-05-03", "10:00", 45, "UTC", rule={
                "every": "week", "step": 1, "days": [5], "until": "2027-05-14"}),
             [("2027-05-07T10:00", 45, 0), ("2027-05-14T10:00", 45, 0)]),
            ("the 31st of shorter months", days("2027-01-31", 1, rule={
                "every": "month", "step": 1, "on": 31, "count": 4}),
             [("2027-01-31T00:00", 1440, 0), ("2027-02-28T00:00", 1440, 0), ("2027-03-31T00:00", 1440, 0),
              ("2027-04-30T00:00", 1440, 0)]),
            ("29 February, and two whole days", days("2028-02-29", 2, rule={
                "every": "year", "step": 2, "month": 2, "on": 29, "until": "2032-03-01"}, without=["2030-02-28"]),
             [("2028-02-29T00:00", 2880, 0), ("2030-02-28T00:00", 2880, 1), ("2032-02-29T00:00", 2880, 0)]),
            ("the last Friday of a month", hours("2027-07-01", "17:00", 60, "UTC", rule={
                "every": "month", "step": 1, "nth": -1, "weekday": 5, "count": 2}),
             [("2027-07-30T17:00", 60, 0), ("2027-08-27T17:00", 60, 0)]),
            *((name, [entry], times) for name, entry, times in corners.PLANS)):
        if times is None:
            out.append({"name": name, "when": when, "refused": True})
            continue
        spelt = []
        for start, minutes, what in times:
            at = int(datetime.fromisoformat(start).replace(tzinfo=timezone.utc).timestamp())
            spelt.append([at, at + minutes * 60, what])
        assert ref.is_entry(when[0]), name
        out.append({"name": name, "when": when, "times": spelt})
    return out


def _good() -> list:
    out = []

    def add(name, kind, words, **more):
        parts = words if isinstance(words, list) else [_spelt(words)]
        entry, block = _entry(name, kind, parts, **more)
        ref.read_block(kind, block)
        out.append(entry)

    add("a weekly event, one time left out and one with an event of its own", "event", LUNCH, copies=1)
    of_a_series = {**ONE, "series": SERIES, "replaces": START + 2 * WEEK}
    add("the event of one time of a series, and answers to the series went along", "event", {
        **of_a_series, "along": [2, 5]})
    add("the event of one time of a series, and no answer went along", "event", of_a_series)
    # What a later save makes of the event, and of its time, leaves the pair as it was.
    went = {**of_a_series, "along": [1, 3]}
    add("answers went along, and the event is cancelled", "event", {**went, "state": "cancelled"})
    add("answers went along, and people vote on another time since", "event", {
        **went, "asked": 2, "state": "vote", "vote_ends": START,
        "when": [ONE["when"][0], {**ONE["when"][0], "day": "2027-03-02"}],
        "times": [[START, START + 3600, 0], [START + 86400, START + 90000, 0]]})
    add("answers went along, and the server is told the month alone since", "event", {
        **went, "asked": 2, "months": [202703, 202703]})
    add("one time of a series that ends later than it does there, and no answer went along", "event", {
        **of_a_series, "replaces": START, "when": [{**ONE["when"][0], "minutes": 90}],
        "times": [[START, START + 5400, 0]]})
    add("answers to the last revision there can be went along", "event", {**went, "along": [2 ** 53 - 1] * 2})
    add("answers to revision 9 and to revision 10 went along", "event", {**went, "along": [9, 10]})
    add("no icon", "event", {**ONE, "icon": ""})
    add("an icon of a later page, as long as one can be", "event", {**ONE, "icon": "a-very-long-one-more"})
    add("a vote", "event", {**ONE, "state": "vote", "vote_ends": START - 86400,
                            "when": [ONE["when"][0], {**ONE["when"][0], "day": "2027-03-02"}],
                            "times": [[START, START + 3600, 0], [START + 86400, START + 90000, 0]]})
    add("a cancelled event whose people are hidden", "event", {**ONE, "state": "cancelled", "people_visible": False,
                                                               "people": None, "may_propose": False})
    add("whole days, and only the months told", "event", TOLD)
    add("the first and the last month there is", "event", {**TOLD, "months": [190001, 219912]})
    add("ten brackets, a quote and a backslash in a title", "event", {**LUNCH, "title": "[[{{[[{{[[\"\\"})
    add("days in an entry that a page cannot work with", "event", {
        **ONE, "when": [{**ONE["when"][0], "day": "2027-02-30", "zone": "", "without": ["2027-99-99"]}]})
    add("the days of a week in another order, one of them twice", "event", {
        **LUNCH, "when": [{**WEEKLY, "rule": {**WEEKLY["rule"], "days": [5, 1, 5]}}]})
    for name, rule in (("every day until a day", {"every": "day", "step": 2, "until": "2027-04-01"}),
                       ("a month by its date", {"every": "month", "step": 1, "on": 31, "count": 3}),
                       ("a month by its last Friday", {"every": "month", "step": 1, "nth": -1, "weekday": 5,
                                                       "count": 3}),
                       ("a year by its date", {"every": "year", "step": 1, "month": 3, "on": 31,
                                               "until": "2030-01-01"}),
                       ("a year by its weekday", {"every": "year", "step": 1, "month": 3, "nth": 4, "weekday": 1,
                                                  "count": 2})):
        add(f"a rule: {name}", "event", {**ONE, "when": [{**MONTH, "rule": rule, "without": ["2027-04-30"]}]})
    add("a series that goes on, with the times planned so far", "event", {**LUNCH, "when": [{
        **WEEKLY, "rule": {**{k: v for k, v in WEEKLY["rule"].items() if k != "count"}, "until": "2027-03-15",
                           "goesOn": True}}]})
    add("the first moment, the last and the largest number", "event", {
        **ONE, "times": [[0, ref.LAST_SECOND, 0]], "when": [{**ONE["when"][0], "minutes": 2 ** 53 - 1}]}, saved_at=0)
    add("the last day there is", "event", {
        **TOLD, "months": None, "when": [{"day": "2199-12-31", "days": 1, "allDay": True}],
        "times": [[ref.LAST_SECOND - 86400, ref.LAST_SECOND, 0]]})
    add("two things beside it that a later page brought", "event", {
        **ONE, "beside": [["a", HASH_OF["a text"]], ["call", HASH_OF["another text"]]]})
    add("the last moment", "note", NOTE, copies=1, saved_at=ref.LAST_MOMENT)
    add("an answer to all of an event, without words", "note", {
        **NOTE, "answer": "yes", "time": -1, "revision": 1, "to": ALL_OF_IT, "text": "", "proposes": None})
    add("a person's own calendar", "own", OWN)
    add("an own calendar with nothing in it", "own", {"kinds": [], "of": {}})
    add("an organiser's list", "list", LIST)
    for size in (512, 1024, 2048, 4096):
        add(f"a note that fills {size} bytes to the last", "note", _filled("note", "text", size),
            reader_only=size == 4096)
        if size < 4096:
            add(f"a note one byte over {size}", "note", _filled("note", "text", size + 1))
    add("an event one byte over 4096", "event", _filled("event", "text", 4097))
    add("an event that fills 12288 bytes to the last", "event", _filled("event", "text", 12288))
    add("the largest event there is, full to the last byte", "event", _filled("event", "text", 40960), reader_only=True)
    add("the largest own calendar there is, full to the last byte", "own", _filled("own", "kinds", 524288),
        reader_only=True)
    add("a note in a larger block than it needs", "note", NOTE, size=2048, reader_only=True)
    many = [[_uuid(n), LIST["people"][0][1]] for n in range(1, 251)]
    add("a list of 250 people", "list", {**LIST, "people": many}, reader_only=True)
    for name, fields in _read_as_well():
        kind = "own" if "of" in fields else "note" if "answer" in fields else "event"
        add(name, kind, fields, reader_only=name in NOT_WRITTEN)
    corners.good(add)
    lists = [_spelt({**LIST, "people": [[_uuid(n), LIST["text"] if n < 292 else None] for n in range(1, most)]})
             for most in range(280, 330)]
    add("the largest list there is", "list", [[one for one in lists if len(one) <= 40960 - ref.WORDS_AT][-1]],
        reader_only=True)
    return out


def _bad() -> list:
    out = []

    def add(name, kind, parts, answer, **more):
        parts = parts if isinstance(parts, (list, bytes)) else [parts if isinstance(parts, str) else _spelt(parts)]
        entry, block = _entry(name, kind, parts, **{"copies": 1 if kind in ("event", "note") else 0, **more})
        try:
            ref.read_block(kind, block)
        except ref.Unsupported:
            said = "unsupported"
        except ref.Damaged:
            said = "damaged"
        else:
            said = "opened"
        assert said == answer, (name, said)
        out.append({**entry, "answer": answer})

    lunch = _spelt(LUNCH)

    def changed(old, new):
        assert lunch.count(old) >= 1, old
        return lunch.replace(old, new, 1)

    # The layout.
    fixed = b"DVC1" + bytes(28)
    add("a later layout", "event", LUNCH, "unsupported", first=b"DVC2" + bytes(28))
    add("a later layout that is damaged as well", "event", LUNCH, "unsupported", first=b"DVC0" + b"\1" * 28,
        after=b"x")
    add("a note as an event", "event", LUNCH, "damaged", first=b"DVA1" + bytes(28))
    add("a byte among the 28 zeros", "event", LUNCH, "damaged", first=fixed[:31] + b"\1")
    add("a size there is not", "event", LUNCH, "damaged", size=3072)
    add("larger than a writer may take", "event", LUNCH, "unsupported", size=45056)
    add("a note larger than a writer may take", "note", NOTE, "unsupported", size=8192)
    add("an own calendar larger than a writer may take", "own", OWN, "unsupported", size=528384)
    add("a list larger than a writer may take", "list", LIST, "unsupported", size=45056)
    add("copies it does not know", "event", LUNCH, "unsupported", copies=2)
    add("copies it does not know, and a time out of bounds", "event", LUNCH, "unsupported", copies=2,
        saved_at=ref.LAST_MOMENT + 1)
    add("an own calendar with a copy", "own", OWN, "unsupported", copies=1)
    add("a list with a copy", "list", LIST, "unsupported", copies=1)
    add("saved after the end of time", "event", LUNCH, "damaged", saved_at=ref.LAST_MOMENT + 1)
    add("saved at 2^63", "event", LUNCH, "damaged", saved_at=2 ** 63)
    add("a length one past the end", "event", _filled("event", "text", 2048), "damaged", length=2048 - 44)
    add("a length one short", "event", LUNCH, "damaged", length=len(lunch.encode()) - 1)
    add("a byte after the words", "event", LUNCH, "damaged", after=b"\0x")

    # The spelling.
    add("no words", "event", "", "damaged")
    add("a byte order mark", "event", "\ufeff" + lunch, "damaged")
    add("bytes that are no text", "event", lunch.encode().replace(b"line", b"\xff\xfe", 1), "damaged")
    add("a space", "event", changed('":[', '": ['), "damaged")
    add("a line at the end", "event", lunch + "\n", "damaged")
    add("one name twice", "event", lunch[:-1] + ',"replaces":null}', "damaged")
    add("a letter in another spelling", "event", changed("line", "\\u006cine"), "damaged")
    add("half a surrogate pair", "event", changed("line", "\\ud83c"), "damaged")
    add("a fraction", "event", changed("60,", "60.5,"), "damaged")
    add("a whole number with a point", "event", changed("60,", "60.0,"), "damaged")
    add("an exponent", "event", changed("60,", "6e1,"), "damaged")
    add("minus nothing", "event", changed("60,", "-0,"), "damaged")
    add("2^53", "event", changed("60,", "9007199254740992,"), "damaged")
    add("NaN", "event", changed("60,", "NaN,"), "damaged")
    add("a name that is a number", "event", changed('{"day"', '{"1":2,"day"'), "damaged")
    add("a name that is a number, after the others", "event", changed('"count":3}', '"count":3,"1":2}'), "damaged")
    add("one field more whose name is a number", "event", lunch[:-1] + ',"1":2}', "damaged")
    add("ids as names elsewhere than in an own calendar", "event", lunch[:-1] + f',"of":{{"{EVENT}":"a"}}}}', "damaged")
    # A name in `of` is looked at before the fields are: a field more makes no later version of it.
    for name in ("abc", "x" + EVENT[1:], EVENT[:-1] + "A"):
        for more in ({}, {"call": None}):
            add(f"an event's id that is {name}" + (", and one field more" if more else ""), "own",
                {**OWN, "of": {name: "a"}, **more}, "damaged")
    nine = "[" * 8 + "]" * 8
    add("nine lists within each other, in one field more", "event", lunch[:-1] + f',"call":{nine}}}', "damaged")
    add("lists without end", "event", [changed('"when":[', '"when":[').split('"when":[')[0] + '"when":[', ["[", 15000],
                                       ["]", 15000], "]}"], "damaged")
    add("a list and no object", "event", "[]", "damaged")

    # The fields.
    add("eight lists within each other, in one field more", "event", lunch[:-1] + f',"call":{nine[1:-1]}}}',
        "unsupported")
    add("one field more", "event", {**LUNCH, "call": None}, "unsupported")
    add("one field more, first, and the others damaged", "event", {"call": 1, **LUNCH, "title": 5}, "unsupported")
    add("one field less", "event", {k: v for k, v in LUNCH.items() if k != "place"}, "damaged")
    add("one field for another", "event", {k if k != "place" else "where": v for k, v in LUNCH.items()}, "damaged")
    add("another order", "event", dict(reversed(LUNCH.items())), "damaged")

    def event(name, answer, /, start=LUNCH, **fields):
        add(name, "event", {**copy.deepcopy(start), **fields}, answer)

    entry, rule = WEEKLY, WEEKLY["rule"]
    event("a word for the state it does not know", "unsupported", state="held")
    event("a name in when it does not know", "unsupported", when=[{**entry, "room": 1}])
    event("a name in a rule it does not know", "unsupported", when=[{**entry, "rule": {**rule, "but": ["2027-08"]}}])
    ends = {**{k: v for k, v in rule.items() if k != "count"}, "until": "2027-03-15"}
    for value, answer in ((False, "unsupported"), ("2028-03-15", "unsupported"), (1, "unsupported")):
        event(f"a series that goes on as {value!r}", answer, when=[{**entry, "rule": {**ends, "goesOn": value}}])
    event("a series that goes on, and no day so far", "damaged", when=[{**entry, "rule": {**rule, "goesOn": True}}])
    event("a series that goes on, before the day so far", "damaged", when=[{**entry, "rule": {
        **{k: v for k, v in ends.items() if k != "until"}, "goesOn": True, "until": "2027-03-15"}}])
    event("a rule it does not know", "unsupported", when=[{**entry, "rule": {**rule, "every": "quarter"}}])
    event("a state that is no text", "damaged", state=1)
    event("a title that is a number", "damaged", title=5)
    for name, icon in (("with a capital", "Lunch"), ("with a digit", "lunch-2"), ("of 21 letters", "x" * 21),
                       ("that is null", None), ("with a new line after it", "lunch\n"), ("that is a list", ["lunch"])):
        event(f"an icon {name}", "damaged", icon=icon)
    event("nothing in when", "damaged", when=[])
    event("an empty entry in when", "damaged", when=[{}])
    event("an entry that is no object", "damaged", when=[5])
    event("an entry in another order", "damaged", when=[dict(reversed(entry.items()))])
    event("a clock there is not", "damaged", when=[{**entry, "clock": "24:00"}])
    event("an entry of whole days in an event of hours", "damaged", when=[{"day": "2027-03-01", "days": 1,
                                                                          "allDay": True}])
    event("a rule without an end", "damaged", when=[{**entry, "rule": {k: v for k, v in rule.items() if k != "count"}}])
    event("a rule with two ends", "damaged", when=[{**entry, "rule": {**rule, "until": "2027-04-01"}}])
    for name, fields in (("a week without days", {"days": []}), ("an eighth day of the week", {"days": [8]}),
                         ("a week that starts on day 0", {"weekStart": 0}), ("a rule for no times", {"count": 0}),
                         ("every 0 weeks", {"step": 0}), ("a rule whose word is a list", {"every": ["week"]})):
        event(name, "damaged", when=[{**entry, "rule": {**rule, **fields}}])
    for name, its in (("an eighth weekday", {"every": "month", "step": 1, "nth": 1, "weekday": 8, "count": 2}),
                      ("the 32nd of a month", {"every": "month", "step": 1, "on": 32, "count": 2}),
                      ("the 13th month of a year", {"every": "year", "step": 1, "month": 13, "on": 1, "count": 2})):
        event(name, "damaged", when=[{**entry, "rule": its}])
    event("a clock with one digit", "damaged", when=[{**entry, "clock": "9:00"}])
    event("minutes below nothing", "damaged", when=[{**entry, "minutes": -1}])
    event("nothing in the days left out", "damaged", when=[{**entry, "without": []}])
    event("two names in one, in an entry", "unsupported", when=[
        {"day,clock": "2027-03-01", "minutes": 60, "zone": "Europe/Athens"}])
    event("a fifth Monday", "damaged", when=[{**entry, "rule": {"every": "month", "step": 1, "nth": 5, "weekday": 1,
                                                                "count": 2}}])
    event("two entries in a planned event", "damaged", when=[entry, entry])
    times = LUNCH["times"]
    event("no times", "damaged", times=[])
    event("two times that begin together", "damaged", times=[times[0], times[0]])
    event("times in another order", "damaged", times=times[::-1])
    event("a time that ends before it begins", "damaged", times=[[START, START - 1, 0]])
    event("a time before 1970", "damaged", times=[[-1, START, 0]])
    event("a fourth thing a time can be", "damaged", times=[[START, START, 3]])
    event("a time left out that says true", "damaged", times=[[START, START, True]])
    event("a time without its third value", "damaged", times=[[START, START]])
    whole = {**TOLD, "months": None}
    (first, last, _takes_place), = DAYS
    event("whole days that begin at 05:00", "damaged", start=whole, times=[[first + 18000, last, 0]])
    event("whole days that end at 05:00", "damaged", start=whole, times=[[first, last + 18000, 0]])
    event("whole days that end as they begin", "damaged", start=whole, times=[[first, first, 0]])
    event("local midnights where only the months are told", "damaged", start=TOLD,
          times=[[first - 7200, last - 7200, 0]])
    event("none of the whole days", "damaged", start=TOLD, when=[{**TOLD["when"][0], "days": 0}])
    event("a thirteenth month", "damaged", start=TOLD, months=[202701, 202713])
    event("a month 0", "damaged", start=TOLD, months=[202700, 202703])
    event("a month before 1900", "damaged", start=TOLD, months=[189912, 202703])
    event("a month after 2199", "damaged", start=TOLD, months=[202703, 220001])
    event("months in another order", "damaged", start=TOLD, months=[202704, 202703])
    event("one month", "damaged", start=TOLD, months=[202703])
    event("an own event where only the months are told", "damaged", months=[202703, 202703])
    event("a one for a yes", "damaged", all_day=1)
    event("an end of a vote where there is none", "damaged", vote_ends=START)
    vote = {**ONE, "state": "vote"}
    event("a vote that ends before 1970", "damaged", start=vote, vote_ends=-1)
    event("a vote with one entry too many", "damaged", start=vote, when=[ONE["when"][0]] * 2)
    event("a vote whose time is left out", "damaged", start=vote, times=[[START, START, 1]])
    event("a vote that repeats", "damaged", start=vote, when=[entry])
    event("a vote that tells only its months", "damaged", start=vote, months=[202703, 202703])
    event("people who are hidden, in the text", "damaged", people_visible=False)
    event("people who are shown, not in the text", "damaged", people=None)
    event("nobody", "damaged", people=[])
    event("people in another order", "damaged", people=[BOB, ADA])
    event("one person twice", "damaged", people=[ADA, ADA])
    event("an id in capitals", "damaged", people=[ADA.replace("a", "A"), BOB])
    event("an id and a letter", "damaged", people=[ADA + "a", BOB])
    event("a series without its time", "damaged", series=SERIES)
    event("a time without its series", "damaged", replaces=START)
    event("a series whose time is before 1970", "damaged", series=SERIES, replaces=-1)
    past = ref.LAST_SECOND + 1
    event("a time that ends after 2199", "damaged", times=[[START, past, 0]])
    event("a time no date has", "damaged", times=[[START, 2 ** 53 - 1, 0]])
    event("a vote that ends after 2199", "damaged", start=vote, vote_ends=past)
    event("a series whose time is after 2199", "damaged", series=SERIES, replaces=past)
    event("answers that count from revision 0", "damaged", asked=0)
    event("answers that count from null", "damaged", asked=None)
    of_a_series = {**ONE, "series": SERIES, "replaces": START}
    for name, along in (("the second before the first", [2, 1]), ("from revision 0", [0, 1]), ("one number", 1),
                        ("one number in a list", [1]), ("three numbers", [1, 2, 3]), ("two words", ["1", "2"]),
                        ("nothing in the list", []), ("no second one", [1, None]), ("no first one", [None, 3]),
                        ("from revision 10 to 9", [10, 9]), ("a no for none", False), ("a word", "all"),
                        ("an object", {"first": 1, "last": 3})):
        event(f"answers that went along: {name}", "damaged", start=of_a_series, along=along)
    event("answers that went along, and no series", "damaged", along=[1, 2])
    event("answers that went along: nothing in the list, and no series", "damaged", along=[])
    one = HASH_OF["a text"]
    for name, beside in (("nothing said of what is beside it", None), ("one word twice", [["call", one]] * 2),
                         ("two words in another order", [["files", one], ["call", one]]),
                         ("a word with a capital", [["Call", one]]), ("no word", [["", one]]),
                         ("a word of 21 letters", [["x" * 21, one]]),
                         ("a word with a new line after it", [["call\n", one]]),
                         ("a hash one digit short", [["call", one[:-1]]]), ("a word alone", [["call"]]),
                         ("a third value", [["call", one, 1]])):
        event(f"beside it: {name}", "damaged", beside=beside)

    # What one reader could take and another one not.
    def ruled(name, answer, its):
        event(name, answer, when=[{**entry, "rule": its}])
    for name, fields in (("a day with a new line after it", {"day": "2027-03-01\n"}),
                         ("a clock with a new line after it", {"clock": "09:00\n"}),
                         ("a day in Arabic digits",
                          {"day": "\u0662\u0660\u0662\u0667-\u0660\u0663-\u0660\u0661"}),
                         ("a clock in Arabic digits", {"clock": "1\u0661:3\u0660"}),
                         ("a word for a day", {"day": "today"}),
                         ("a word for a day left out", {"without": ["tomorrow"]}),
                         ("a zone that is a number", {"zone": 0}),
                         ("a zone that is null", {"zone": None})):
        event(name, "damaged", when=[{**entry, **fields}])
    event("a name of a rule in an entry", "unsupported", when=[{**entry, "step": 1}])
    ruled("a name of an entry in a rule", "unsupported", {"every": "day", "step": 1, "zone": "UTC", "count": 2})
    ruled("goesOn as null, where the rule is wrong as well", "unsupported", {
        "every": "month", "step": 0, "until": "2027-04-01", "goesOn": None})
    for name, its in (("goesOn after count", {"every": "day", "step": 1, "count": 2, "goesOn": True}),
                      ("a word for the last day", {"every": "day", "step": 1, "until": "soon"}),
                      ("a year without its month", {"every": "year", "step": 1, "on": 1, "count": 1}),
                      ("the 0th of a month", {"every": "month", "step": 1, "on": 0, "count": 1}),
                      ("a month by its date and by its weekday", {"every": "month", "step": 1, "on": 1, "nth": 1,
                                                                  "weekday": 1, "count": 1}),
                      ("days of a week in a rule by the month", {"every": "month", "step": 1, "days": [1], "on": 1,
                                                                 "count": 1}),
                      ("a step of 2^53", {"every": "day", "step": 2 ** 53, "count": 1})):
        ruled(name, "damaged", its)
    event("a state it does not know, and a title that is a number", "unsupported", state="held", title=1)
    event("a cancelled event with the end of a vote", "damaged", start=ONE, state="cancelled", vote_ends=5)
    event("whole days that say false", "damaged", start=TOLD, when=[{**TOLD["when"][0], "allDay": False}])
    event("a text that is null", "damaged", text=None)
    event("a place that is a list", "damaged", place=[])
    event("an id with a new line after it", "damaged", people=[ADA, BOB + "\n"])
    add("a name twice within a later field", "event", lunch[:-1] + ',"later":{"a":1,"a":2}}', "damaged")
    add("larger than a writer may take, and a byte among the 28 zeros", "event", LUNCH, "damaged", size=45056,
        first=fixed[:31] + b"\1")

    def note(name, answer, /, **fields):
        add(name, "note", {**NOTE, **fields}, answer)

    note("a note whose words are null", "damaged", text=None)

    note("an answer it does not know", "unsupported", answer="follow")
    note("an answer that is no text", "damaged", answer=None)
    note("a time before -1", "damaged", time=-2)
    note("a revision of 0", "damaged", revision=0)
    note("a proposal that ends before it begins", "damaged", proposes=[START, START - 1])

    note("a proposal before 1970", "damaged", proposes=[-1, START])
    note("a proposal after 2199", "damaged", proposes=[START, ref.LAST_SECOND + 1])
    note("an answer to a time after 2199", "damaged", time=ref.LAST_SECOND + 1)
    note("no time that was answered to", "damaged", to=None)
    note("a time that was answered to and ends before it begins", "damaged", to=[START, START - 1])
    note("a time that was answered to and ends after 2199", "damaged", to=[START, ref.LAST_SECOND + 1])
    note("a time that was answered to and has a third value", "damaged", to=[START, START, 0])

    def own(name, **fields):
        add(name, "own", {**OWN, **fields}, "damaged")

    own("two kinds with one id", kinds=[OWN["kinds"][0], {**OWN["kinds"][1], "id": "a"}], of={EVENT: "a"})
    own("a kind whose first two names are one", kinds=[{"id,name": "a", "colour": "red"}], of={})
    own("a kind whose names are one", kinds=[{"id,name,colour": "a"}], of={})
    own("a kind there is not", of={EVENT: "c"})
    own("a kind with a field more", kinds=[{**OWN["kinds"][0], "icon": "x"}, OWN["kinds"][1]])
    own("an event that is no id", of={"x": "a"})
    own("an event that is no id, and one field more", of={"x": "a"}, reminders=None)
    own("an event that is a number, and one field more", of={"1": "a"}, reminders=None)
    own("events in another order", of={SERIES: "b", EVENT: "a"})
    own("a kind whose name is a number", kinds=[{**OWN["kinds"][0], "name": 1}, OWN["kinds"][1]])
    own("events in a list", kinds=[], of=[])

    def listed(name, **fields):
        add(name, "list", {**LIST, **fields}, "damaged")

    listed("a list of nobody", people=[])
    listed("a list in another order", people=LIST["people"][::-1])
    listed("a key's hash one digit short", people=[[ADA, LIST["text"][:-1]]])
    listed("a text's hash in capitals", text=LIST["text"].upper())
    listed("a list of revision 0", revision=0)
    listed("a text's hash with a new line after it", text=LIST["text"] + "\n")
    listed("a key's hash with a new line after it", people=[[ADA, LIST["text"] + "\n"]])
    listed("a key's hash in capitals", people=[[ADA, LIST["text"].upper()]])
    corners.bad(add)
    return out


# --------------------------------------------------------------------------- sealed

def _sealed() -> tuple:
    entries, texts = [], {}
    for kind in SEALED:
        text, key, entry = _seal(kind, WORDS[kind])
        texts[kind] = (key, text)
        entries.append(entry)
    return entries, texts


def _bad_sealed(texts) -> list:
    """Sealed texts that do not open: section 4, "The order"."""
    key, text = texts["note"]
    vault, thing, number = SEALED["note"]
    block = ref.open_text(key, text, vault, thing, number)

    def chunks(size):
        return ref.vectors.encode_zk_content_v2({"inputs": {
            "dek_hex": key.hex(), "blob_id_hex": text[12:28].hex(), "chunk_size": size, "vault_id": vault,
            "object_id": thing, "dek_epoch": number, "plaintext_b64": ref.vectors.b64e(block),
            "nonces_hex": [text[28:40].hex()]}})

    def byte(at, value):
        return text[:at] + bytes([value]) + text[at + 1:]
    out = []
    for name, answer, other in (
            ("in chunks of 4,096 bytes", "damaged", {"sealed": chunks(4096)}),
            ("in chunks of 8 MiB", "damaged", {"sealed": chunks(2 ** 23)}),
            ("a later version of the content format", "unsupported", {"sealed": byte(4, 3)}),
            ("an earlier version of the content format", "damaged", {"sealed": byte(4, 1)}),
            ("another purpose", "damaged", {"sealed": byte(5, 8)}),
            ("a reserved byte that is not zero", "damaged", {"sealed": byte(6, 1)}),
            ("a byte short", "damaged", {"sealed": text[:-1]}), ("a byte more", "damaged", {"sealed": text + b"\0"}),
            ("the last bit", "damaged", {"sealed": text[:-1] + bytes([text[-1] ^ 1])}),
            *((name, answer, {"sealed": other}) for name, other, answer in corners.texts(text)),
            ("somebody else's", "damaged", {"vault_id": ADA}), ("to another event", "damaged", {"object_id": SERIES}),
            ("of another number", "damaged", {"epoch": number + 1})):
        now = {"sealed": text, "vault_id": vault, "object_id": thing, "epoch": number, **other}
        try:
            ref.open_text(key, now["sealed"], now["vault_id"], now["object_id"], now["epoch"])
        except ref.Unsupported:
            said = "unsupported"
        except ref.Damaged:
            said = "damaged"
        else:
            said = "opened"
        assert said == answer, (name, said)
        out.append({"name": f"a sealed text: {name}", "of": "note", **{
            what: io.hexval(value) if what == "sealed" else value for what, value in other.items()}, "answer": answer})
    # Where it opens, its block is larger than a writer may take.
    key, text = texts["event"]
    how = {"blob_id": _bytes("a block of two chunks", 16).hex(),
           "nonces": [_bytes(f"chunk {n}", 12).hex() for n in (1, 2)]}
    block = ref.open_text(key, text, *SEALED["event"])
    for name, more, answer in corners.GROWN:
        grown = ref.grown_text(key, block, *SEALED["event"], **how, **more)
        try:
            ref.read_block("event", ref.open_text(key, grown, *SEALED["event"]))
        except ref.Unsupported:
            said = "unsupported"
        except ref.Damaged:
            said = "damaged"
        else:
            said = "opened"
        assert said == answer, (name, said)
        out.append({"name": f"a sealed text: {name}", "of": "event", "grown": {
            **how, **more, "sha384": io.hexval(hashlib.sha384(grown).digest())}, "answer": answer})
    return out


DEPLOYMENT = "calendar-v1 a deployment key that no vault has"


def _copies(texts) -> list:
    """The server's own copy of the keys of an event and of a note. The note's stands under the id of the answer's own
    row with the server."""
    out = []
    for name, kind, text, item in (("of an event's key", "event", "event", EVENT),
                                   ("of a note's key", "answer", "note", _uuid(0x21))):
        (key, sealed), number = texts[text], SEALED[text][2]
        nonce = _bytes(f"copy {name}", 12)
        copied = ref.seal_copy(DEPLOYMENT.encode(), key, sealed, kind=kind, item=item, number=number, nonce=nonce)
        assert ref.open_copy(DEPLOYMENT.encode(), copied, sealed, kind=kind, item=item, number=number) == key
        out.append({"name": f"a copy {name}", "kind": kind, "sealed_text": text, "item_id": item, "revision": number,
                    "deployment_key": DEPLOYMENT, "nonce": nonce.hex(), "copy": copied})
    return out


def _wraps(texts) -> dict:
    scalars, points = SCALARS, POINTS
    cases, refusals, also = [], [], []
    for name, kind, text, subject, sender, recipient in (
            ("the organiser's own of an event", "wrap-event", "event", EVENT, "ada", "ada"),
            ("an invited person's of an event", "wrap-event", "event", EVENT, "ada", "bob"),
            ("the organiser's of a note", "wrap-answer", "note", EVENT, "bob", "ada"),
            ("the writer's own of a note", "wrap-answer", "note", EVENT, "bob", "bob"),
            ("a person's of their own calendar", "wrap-book", "own", ADA, "ada", "ada"),
            ("the organiser's of their list", "wrap-roster", "list", EVENT, "ada", "ada")):
        key, sealed = texts[text]
        number, one_time, nonce = SEALED[text][2], v3.named_p384_scalar(f"calendar one-time, {name}"), _bytes(name, 12)
        made = ref.seal_wrap(kind, key, sealed, subject=subject, recipient_id=PEOPLE[recipient], number=number,
                             sender=scalars[sender], recipient=points[recipient], one_time=one_time, nonce=nonce)
        wrap = ref.vectors.b64e(made.pop("wrap"))
        asked = {"kind": kind, "sealed_text": text, "subject_id": subject, "recipient_id": PEOPLE[recipient],
                 "revision": number, "recipient": recipient, "sender": sender}

        def opened(**other):
            now = {**asked, **other}
            return ref.open_wrap(now["kind"], now.get("wrap", wrap), texts[now["sealed_text"]][1],
                                 subject=now["subject_id"], recipient_id=now["recipient_id"], number=now["revision"],
                                 own=scalars[now["recipient"]], sender=points[now["sender"]])

        assert opened() == key
        cases.append({"name": name, **asked, "key": key.hex(), "one_time_scalar": io.hexval(one_time),
                      "nonce": nonce.hex(), **{k: io.hexval(v) for k, v in made.items()}, "wrap": wrap})
        raw = bytearray(ref.base64.b64decode(wrap))
        other_text = next(t for t in texts if t != text)

        def begins(*head, tail=bytes(raw[8:])):
            return {"wrap": ref.vectors.b64e(b"DVZ2" + bytes(head) + tail)}
        another = next(one for one in ref.WRAPS.values() if one.name != ref.WRAPS[kind].name)
        others = {
            "a later version": begins(5, *raw[5:8]), "a later version, longer": begins(5, *raw[5:8], tail=bytes(1713)),
            "an earlier version": begins(3, *raw[5:8]),
            "a suite of a later page": begins(4, *raw[5:7], raw[7] + 1),
            "a suite of a later page, longer": begins(4, *raw[5:7], raw[7] + 1, tail=bytes(1713)),
            "the suite of another kind": begins(4, raw[5], *another.suite.to_bytes(2, "big")),
            "a byte more": begins(*raw[4:8], tail=bytes(raw[8:]) + b"\0"),
            "a note's purpose and suite": begins(4, 0x08, 0x02, 0x61),
            "another text": {"sealed_text": other_text}, "another revision": {"revision": number + 1},
            "another subject": {"subject_id": SERIES}, "from somebody else": {
                "sender": "bob" if sender == "ada" else "ada"},
            "for somebody else": {"recipient_id": CYD},
            "the last bit": {"wrap": ref.vectors.b64e(bytes(raw[:-1]) + bytes([raw[-1] ^ 1]))}}
        if kind == "wrap-answer":
            others["the other one of the two"] = {"recipient": sender if recipient != sender else "ada",
                                                  "recipient_id": PEOPLE[sender if recipient != sender else "ada"]}
        for what, other in others.items():
            try:
                opened(**other)
            except ref.Unsupported:
                said = "unsupported"
            except ref.Damaged:
                said = "damaged"
            else:
                raise AssertionError((name, what))
            assert said == ("unsupported" if what.startswith(("a later", "a suite of a later")) else "damaged"), what
            refusals.append({"name": f"{name}: {what}", "case": name, **other, "answer": said})
        if (kind, recipient) != ("wrap-event", "bob"):
            continue
        for what, other, answer in corners.wraps(
                kind, wrap, key, sealed, own=scalars[recipient], sender=points[sender],
                bound=ref.context(subject, PEOPLE[recipient], number)):
            try:
                assert opened(wrap=other) == key
                said = "opens"
            except ref.Unsupported:
                said = "unsupported"
            except ref.Damaged:
                said = "damaged"
            assert said == answer, (what, said)
            one = {"name": f"{name}: {what}", "case": name, "wrap": other}
            if said == "opens":
                also.append(one)
            else:
                refusals.append({**one, "answer": said})
    return {"keys": {name: {"id": PEOPLE[name], "private_scalar": io.hexval(scalars[name]),
                            "public_point": io.hexval(points[name]),
                            "sha384": hashlib.sha384(points[name]).hexdigest()} for name in PEOPLE},
            "suites": {kind: {"purpose": f"0x{w.purpose:02x}", "suite": f"0x{w.suite:04x}", "name": w.name,
                              "label": w.label.decode(), "header": ref.header(kind).hex()} for kind, w in
                       ref.WRAPS.items()},
            "cases": cases, "also": also, "refusals": refusals, "copies": _copies(texts)}


def documents() -> dict:
    sealed, texts = _sealed()
    bodies = {VECTORS: {"cases": _good(), "plans": _plans(), "sealed": sealed},
              REFUSALS: {"cases": _bad(), "sealed": _bad_sealed(texts)}, WRAPS: _wraps(texts)}
    return {name: {"schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": SPEC,
                   "fixture_id": FIXTURE, "description": ABOUT[name], **body} for name, body in bodies.items()}


def generate(target):
    docs = documents()
    for name, doc in docs.items():
        io.dump(target / name, doc)
    io.dump(target / "manifest.json", {
        "schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": NOTICE, "format": FORMAT,
        "vectors": [{"path": name, "sha256": hashlib.sha256((target / name).read_bytes()).hexdigest()}
                    for name in docs]})
    return docs


if __name__ == "__main__":
    made = generate(io.out_dir(FIXTURE))
    print({name: {k: len(v) for k, v in doc.items() if k in ("cases", "sealed", "refusals")}
           for name, doc in made.items()})
