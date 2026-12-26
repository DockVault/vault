"""The calendar's encrypted texts (docs/design/vault-calendar-encryption-v1.md): what the page writes
(static/js/calendar_text.js, run by Node) and what the server makes of it (app/core/calendar_format.py), each held to
the other. Every edge of the format is in tests/test_calendar_vectors.py; here is what else the two do. The sealing
between them is the content format's own reference (tests/crypto_reference_vectors.py)."""
import base64
import json
import shutil
import struct
import subprocess
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import crypto_reference_vectors as reference  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402

pytestmark = pytest.mark.unit

SCRIPT = Path(__file__).resolve().parents[1] / "static" / "js" / "calendar_text.js"
KEY = bytes(range(32))
ADA, BOB, EVENT, SERIES = (str(uuid.UUID(int=n << 100 | 7)) for n in (1, 2, 3, 4))
SAVED = 1_800_000_000_000
START = 1_803_884_400
WORDS = {
    "title": "Lunch \u2028 \U0001F35C \u007f\t\"\\", "text": "line\nline", "place": "", "icon": "lunch",
    "when": [{"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
              "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 2}}],
    "times": [[START, START + 3600, 0], [START + 604800, START + 608400, 2]], "months": None, "all_day": False,
    "people_visible": True, "may_propose": True, "state": "planned", "vote_ends": None, "people": [ADA, BOB],
    "series": None, "replaces": None, "asked": 2, "along": None, "beside": []}
NOTE = {"answer": "maybe", "time": START, "revision": 3, "to": [START, START + 3600], "text": "I am late",
        "proposes": [START, START + 60]}
OWN = {"kinds": [{"id": "a", "name": "Home", "colour": "teal"}], "of": {EVENT: "a"}}
BESIDE = {"organiser": uuid.UUID(ADA), "id": uuid.UUID(EVENT), "revision": 3, "readers": "server",
          "people": {uuid.UUID(BOB), uuid.UUID(ADA)}, "months": None, "all_day": False, "state": "planned",
          "times": [(datetime(2027, 3, 1, 7), datetime(2027, 3, 1, 8), 0),
                    (datetime(2027, 3, 8, 7), datetime(2027, 3, 8, 8), 2)], "vote_ends": None,
          "people_visible": True, "series": None, "replaces": None, "asked": 2}
BESIDE_NOTE = {"event": uuid.UUID(EVENT), "person": uuid.UUID(BOB), "number": 5, "revision": 3, "answer": "maybe",
               "time": START, "readers": "server", "suggests": True}


def _node(calls):
    """What the page's script gives for each call: ("block", kind, words, copies, saved at) or ("read", kind, base64).
    """
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = "globalThis.window = globalThis;\n" + SCRIPT.read_text(encoding="utf-8") + r"""
const out = JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([what, kind, value, copies, savedAt]) => {
    try {
        if (what === 'itself') Object.setPrototypeOf(value.when[0], { toJSON: () => ({ ...value.when[0], days: 2 }) });
        if (what === 'block' || what === 'itself') {
            return Buffer.from(CalendarText.block(kind, value, { copies, savedAt })).toString('base64');
        }
        const got = CalendarText.read(kind, new Uint8Array(Buffer.from(value, 'base64')));
        return [got.words, got.copies, got.savedAt];
    } catch (e) {
        return e.code || String(e);
    }
});
console.log(JSON.stringify(out));
"""
    done = subprocess.run([node, "-e", script], input=json.dumps(calls), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _block(words, magic=b"DVC1", copies=1, saved_at=SAVED, size=None, after=b"", length=None):
    """A block written beside the page's script, so the two are compared."""
    raw = words if isinstance(words, bytes) else json.dumps(words, ensure_ascii=False, separators=(",", ":")).encode()
    head = magic.ljust(32, b"\0") + struct.pack(">BQI", copies, saved_at, len(raw) if length is None else length)
    least = len(head) + len(raw)
    size = size or next((s for s in (512, 1024, 2048) if s >= least), -(-least // 4096) * 4096)
    return (head + raw + after).ljust(size, b"\0")


def _seal(block, *, key=KEY, vault=ADA, thing=EVENT, epoch=3, chunk=cf.CHUNK):
    return reference.encode_zk_content_v2({"inputs": {
        "dek_hex": key.hex(), "blob_id_hex": "5b" * 16, "chunk_size": chunk, "vault_id": vault, "object_id": thing,
        "dek_epoch": epoch, "plaintext_b64": base64.b64encode(block).decode(), "nonces_hex": ["a0" * 12]}})


def _refused(block, beside=BESIDE, look=cf.open_event, **seal):
    try:
        look(KEY, _seal(block, **seal), beside)
    except cf.DoesNotFit as why:
        return str(why)
    return None


# --------------------------------------------------------------------------- the two agree

def test_the_page_and_the_server_agree_on_every_byte():
    shuffled = dict(reversed(WORDS.items()))
    cases = [("event", WORDS, 1, _block(WORDS)), ("event", shuffled, 0, _block(WORDS, copies=0)),
             ("note", NOTE, 1, _block(NOTE, b"DVA1")), ("own", OWN, 0, _block(OWN, b"DVB1", copies=0))]
    got = _node([("block", kind, words, copies, SAVED) for kind, words, copies, _raw in cases]
                + [("read", kind, base64.b64encode(raw).decode()) for kind, _words, _copies, raw in cases])
    for (_kind, words, copies, raw), made, read in zip(cases, got, got[len(cases):]):
        assert base64.b64decode(made) == raw and read == [words, copies, SAVED]
    assert _refused(_block(WORDS)) is None
    assert _refused(_block(NOTE, b"DVA1"), BESIDE_NOTE, cf.open_note, vault=BOB, epoch=5) is None


def test_a_series_a_vote_and_an_event_that_tells_only_its_months():
    day = {"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens"}
    vote = {**WORDS, "when": [day, {**day, "day": "2027-03-08"}], "state": "vote", "vote_ends": START - 60,
            "times": [[*time[:2], 0] for time in WORDS["times"]], "series": SERIES, "replaces": START + 5,
            "along": [1, 3], "people_visible": False, "people": None}
    beside = {**BESIDE, "state": "vote", "vote_ends": datetime(2027, 3, 1, 6, 59), "series": uuid.UUID(SERIES),
              "times": [(*time[:2], 0) for time in BESIDE["times"]], "replaces": datetime(2027, 3, 1, 7, 0, 5),
              "people_visible": False}
    # The server is told no times: the text says them, and the server has nothing to compare them with.
    far = {**WORDS, "times": [WORDS["times"][0]], "months": [202703, 202704]}
    made = _node([("block", "event", words, 1, SAVED) for words in (vote, far)])
    assert _refused(base64.b64decode(made[0]), beside) is None
    assert _refused(base64.b64decode(made[0]), {**beside, "vote_ends": None}) == "vote_ends"
    assert _refused(base64.b64decode(made[0]), {**beside, "vote_ends": datetime(2027, 3, 1, 6)}) == "vote_ends"
    assert _refused(base64.b64decode(made[1]), {**BESIDE, "times": [], "months": (202703, 202704)}) is None
    assert _refused(_block({**vote, "along": None}), beside) is None, "no answer went along"
    # The page does not write this one, and the server does not take it from another one.
    assert _refused(_block({**WORDS, "along": [1, 3]}), BESIDE) == "along"
    assert _refused(base64.b64decode(made[1]), {**BESIDE, "times": [], "months": (202703, 202705)}) == "months"


def test_what_spells_itself_as_something_else_is_not_written():
    days = {**WORDS, "all_day": True, "when": [{"day": "2027-03-01", "days": 1, "allDay": True}],
            "times": [[1_803_859_200, 1_803_945_600, 0]]}
    assert _node([(what, "event", days, 0, SAVED) for what in ("block", "itself")])[1:] == ["INVALID_INPUT"]
    assert _node([("block", "event", days, 0, SAVED)]) != ["INVALID_INPUT"]


# --------------------------------------------------------------------------- the server's look from inside

@pytest.mark.parametrize("told", [True, False])
def test_whole_days_are_days_also_where_the_server_is_told_only_the_months(told):
    first, last = 1_803_859_200, 1_804_032_000                                      # 1 and 2 March 2027
    months = None if told else (202703, 202703)

    def look(*times):
        words = {**WORDS, "all_day": True, "times": [list(time) for time in times], "months": months and list(months),
                 "when": [{"day": "2027-03-01", "days": 2, "allDay": True}]}
        beside = {**BESIDE, "all_day": True, "months": months, "times": [
            (datetime(1970, 1, 1) + timedelta(seconds=a), datetime(1970, 1, 1) + timedelta(seconds=b), what)
            for a, b, what in times] if told else []}
        return _refused(_block(words), beside)
    assert look((first, last, 0)) is None and look((first, last, 0), (last, last + 86400, 1)) is None
    for wrong in ((first - 7200, last - 7200, 0), (first, last + 1, 0), (first + 1, last, 0), (first, first, 0)):
        assert look(wrong) == look((first - 86400, first, 0), wrong) == "times", wrong


@pytest.mark.parametrize("times", [None, 5, [], [5], [["a", "b", 0]], [[0, 86400]], [[True, 86400, 0]], {"a": 1}])
def test_whole_days_in_another_shape_are_no_crash(times):
    words = {**WORDS, "all_day": True, "months": [202703, 202703], "times": times}
    assert _refused(_block(words), {**BESIDE, "all_day": True, "months": (202703, 202703), "times": []}) == "times"


def test_only_the_key_of_this_text_in_this_place_opens_it():
    block = _block(WORDS)
    for seal in ({"key": bytes(32)}, {"vault": BOB}, {"thing": SERIES}, {"epoch": 4}):
        assert _refused(block, **seal) == "key"
    whole = _seal(block)
    for at in (12, 30, 60, len(whole) - 1):
        with pytest.raises(cf.DoesNotFit):
            cf.open_event(KEY, whole[:at] + bytes([whole[at] ^ 1]) + whole[at + 1:], BESIDE)
    note = _block(NOTE, b"DVA1")
    for seal in ({"vault": ADA, "epoch": 5}, {"vault": BOB, "epoch": 6}, {"vault": BOB, "epoch": 5, "thing": SERIES}):
        assert _refused(note, BESIDE_NOTE, cf.open_note, **seal) == "key"


@pytest.mark.parametrize("name, value", [
    ("times", BESIDE["times"][:1]), ("times", [BESIDE["times"][1], BESIDE["times"][0]]),
    ("times", [BESIDE["times"][0], (*BESIDE["times"][1][:2], 1)]), ("months", (202703, 202703)),
    ("vote_ends", datetime(2027, 3, 1)), ("all_day", True), ("people_visible", False), ("state", "vote"),
    ("state", "cancelled"), ("people", {uuid.UUID(ADA)}), ("series", uuid.UUID(SERIES)),
    ("replaces", datetime(1970, 1, 1)), ("asked", 1), ("asked", 3)])
def test_an_event_that_says_something_else_than_what_was_sent_beside_it_is_refused(name, value):
    assert _refused(_block(WORDS), {**BESIDE, name: value}) == name


@pytest.mark.parametrize("name, value, said", [("answer", "yes", "answer"), ("time", -1, "time"),
                                               ("revision", 2, "revision"), ("suggests", False, "proposes")])
def test_a_note_that_says_something_else_than_the_answer_is_refused(name, value, said):
    assert _refused(_block(NOTE, b"DVA1"), {**BESIDE_NOTE, name: value}, cf.open_note, vault=BOB, epoch=5) == said


def test_whoever_is_invited_does_not_read_in_the_text_who_else_is_where_that_is_hidden():
    hidden = {**BESIDE, "people_visible": False}
    assert _refused(_block({**WORDS, "people_visible": False, "people": None}), hidden) is None
    assert _refused(_block({**WORDS, "people_visible": False}), hidden) == "people"
    assert _refused(_block({**WORDS, "people": None})) == "people"
    wrong = ({"people_visible": False}, {"people": None})
    assert _node([("block", "event", {**WORDS, **one}, 0, SAVED) for one in wrong]) == ["INVALID_INPUT"] * 2
    assert _node([("read", "event", base64.b64encode(_block({**WORDS, **one})).decode()) for one in wrong]) == [
        "CONTENT_INVALID"] * 2


def test_everybody_in_the_list_whatever_order_they_were_sent_in():
    people = {uuid.UUID(int=n << 100 | 7) for n in range(1, 60)}
    words = {**WORDS, "people": sorted(map(str, people))}
    assert _refused(_block(words), {**BESIDE, "people": people}) is None


def test_a_no_is_not_a_nothing():
    assert _refused(_block({**WORDS, "all_day": 0})) == "all_day"
    assert _refused(_block({**WORDS, "times": [[*WORDS["times"][0][:2], False], WORDS["times"][1]]})) == "times"


def test_a_text_that_says_nobody_has_a_copy_is_never_given_one():
    assert _refused(_block(WORDS, copies=0)) == "copies" and _refused(_block(WORDS, copies=2)) == "copies"


def test_lists_within_lists_without_end_are_damaged_and_no_crash():
    """Nobody but the event's own organiser can send one. In a thread with a small stack, as a small image has them."""
    raw = json.dumps(WORDS, ensure_ascii=False, separators=(",", ":")).encode()
    deep = _block(raw.replace(b'"when":[', b'"when":[' + b"[" * 19000 + b"]" * 19000 + b",", 1))
    assert _node([("read", "event", base64.b64encode(deep).decode())]) == ["CONTENT_INVALID"]
    before, said = threading.stack_size(256 * 1024), []
    try:
        one = threading.Thread(target=lambda: said.append(_refused(deep)))
        one.start()
        one.join()
    finally:
        threading.stack_size(before)
    assert said == ["words"]


@pytest.mark.parametrize("change", [
    {"title": 5}, {"title": "\ud800"}, {"when": []}, {"times": [[START, START + 1]]}, {"times": [[START, 1.5, 1]]},
    {"times": [[START, START, True]]}, {"times": [[START, START, 0, 0]]}, {"when": [{**WORDS["when"][0], "x": 1}]},
    {"months": [1]}, {"all_day": 1}, {"state": "held"}, {"vote_ends": START}, {"people": []}, {"people": [BOB, ADA]},
    {"people": [ADA, ADA]}, {"people": [ADA.replace("0", "A")]}, {"series": "x"}, {"replaces": "1"}, {"call": None},
    {"icon": "Lunch"}, {"icon": "x" * 21},
    {"icon": None}, {"icon": "lunch\n"}, {"text": "x" * 40960}, {"text": "x" * 12000}, {"place": "\u0001" * 2000}])
def test_the_page_writes_nothing_the_format_does_not_have(change):
    assert _node([("block", "event", {**WORDS, **change}, 0, SAVED)]) == ["INVALID_INPUT"]


def test_the_page_says_who_has_a_copy_and_when_it_was_saved_or_writes_nothing():
    asked = [("block", "event", WORDS, copies, at) for copies, at in (
        (None, SAVED), (2, SAVED), (0, -1), (0, 1.5), (0, cf.MOST_SAVED_AT + 1))]
    assert _node([*asked, ("block", "own", OWN, 1, SAVED)]) == ["INVALID_INPUT"] * 6


# --------------------------------------------------------------------------- the server's look from outside

def test_a_sealed_text_is_known_by_its_first_bytes_and_its_size():
    for kind, most in cf.MOST.items():
        for size in (512, 1024, 2048, 4096, most):
            cf.check_text(kind, _seal(bytes(size)))
        for size in (0, 511, 1536, 3072, 6144, most + 4096):
            with pytest.raises(cf.ShapeError):
                cf.check_text(kind, _seal(bytes(size)))
    good = _seal(bytes(512))
    for wrong in (good[:4] + b"\3" + good[5:], good[:5] + b"\1" + good[6:], good[:6] + b"\1" + good[7:],
                  _seal(bytes(512), chunk=4096), good[1:], b""):
        with pytest.raises(cf.ShapeError):
            cf.check_text(cf.EVENT, wrong)


def test_all_that_is_allowed_fits_and_no_more_is_written():
    days = [f"{2027 + n // 336}-{n // 28 % 12 + 1:02}-{n % 28 + 1:02}" for n in range(400)]
    ids = sorted(str(uuid.UUID(int=n << 90)) for n in range(1, 10002))
    event = {**WORDS, "title": "\u0001" * 1000, "text": "\u03b1" * 2990, "place": "x" * 14, "icon": "i" * 20,
             "when": [{**WORDS["when"][0], "without": days[:399]}], "people": ids[:200],
             "times": [[START + n * 86400, START + n * 86400 + 3600, 1] for n in range(400)]}
    note = {**NOTE, "text": "\u0001" * 599 + "abcd"}
    names = [chr(97 + n // 26) + chr(97 + n % 26) for n in range(31)]
    own = {"kinds": [{"id": name * 2, "name": "\U0001f35c" * 40, "colour": "c" * 20} for name in names[:30]],
           "of": {id_: "abab" for id_ in ids[:10000]}}
    listed = {"revision": 2 ** 31 - 1, "text": "a" * 96, "people": [[id_, "f" * 96] for id_ in ids[:200]]}
    fits = [("event", event), ("note", note), ("own", own), ("list", listed)]
    kinds = {"event": cf.EVENT, "note": cf.NOTE, "own": cf.BOOK, "list": cf.LIST}
    for (kind, _words), made in zip(fits, _node([("block", *one, 0, SAVED) for one in fits])):
        assert len(base64.b64decode(made)) <= cf.MOST[kinds[kind]], kind
    vote = {**WORDS, "state": "vote", "when": [{k: v for k, v in WORDS["when"][0].items() if k != "rule"}] * 11,
            "times": [[START + n, START + n, 0] for n in range(11)]}
    more = [("event", {**event, "place": event["place"] + "x"}), ("event", {**event, "people": ids[:201]}),
            ("event", {**event, "times": [*event["times"], [START * 2, START * 2, 0]]}), ("event", vote),
            ("note", {**note, "text": note["text"] + "x"}),
            ("own", {**own, "of": {id_: "abab" for id_ in ids}}),
            ("own", {**own, "kinds": [*own["kinds"], {"id": "b", "name": "", "colour": "c"}]}),
            *(("own", {"kinds": [{"id": "a", "name": "", "colour": "red", **one}], "of": {}}) for one in (
                {"id": "abcde"}, {"id": ""}, {"id": "A"}, {"name": "x" * 41}, {"colour": ""}, {"colour": "c" * 21},
                {"colour": "#fff"})),
            ("list", {**listed, "people": [[id_, None] for id_ in ids[:201]]})]
    assert _node([("block", *one, 0, SAVED) for one in more]) == ["INVALID_INPUT"] * len(more)
    vote["when"], vote["times"] = vote["when"][:10], vote["times"][:10]
    assert len(base64.b64decode(_node([("block", "event", vote, 0, SAVED)])[0])) == 2048


def test_the_page_reads_back_what_it_wrote_before_it_hands_it_over():
    """What is written can be another thing than what was looked at: an object may say itself how it is spelled."""
    script = """globalThis.window = globalThis;
""" + SCRIPT.read_text(encoding="utf-8") + """
const words = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const other = Object.assign([...words.times], { toJSON: () => [] });
const hole = [words.times[0], , words.times[1]];
const said = [];
for (const one of [words, { ...words, times: other }, { ...words, times: hole }]) {
    try {
        said.push(CalendarText.block('event', one, { copies: 0, savedAt: 1 }).length);
    } catch (e) {
        said.push(e.code);
    }
}
console.log(JSON.stringify(said));"""
    done = subprocess.run([shutil.which("node"), "-e", script], input=json.dumps(WORDS), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert json.loads(done.stdout) == [1024, "INVALID_INPUT", "INVALID_INPUT"], done.stderr
