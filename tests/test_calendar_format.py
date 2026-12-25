"""The calendar's encrypted texts (docs/design/vault-calendar-encryption-v1.md): what the page writes
(static/js/calendar_text.js, run by Node) and what the server makes of it (app/core/calendar_format.py), each held to
the other. The sealing between them is the content format's own reference (tests/crypto_reference_vectors.py)."""
import base64
import json
import shutil
import struct
import subprocess
import threading
import uuid
from datetime import datetime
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
    "title": "Lunch \u2028 \U0001F35C \u007f\t\"\\", "text": "line\nline", "place": "",
    "when": [{"day": "2027-03-01", "clock": "09:00", "minutes": 60, "zone": "Europe/Athens",
              "rule": {"every": "week", "step": 1, "days": [1], "weekStart": 1, "count": 2}}],
    "times": [[START, START + 3600, False], [START + 604800, START + 608400, True]], "months": None, "all_day": False,
    "people_visible": True, "may_propose": True, "state": "planned", "people": [ADA, BOB], "series": None,
    "replaces": None}
NOTE = {"answer": "maybe", "time": -1, "revision": 3, "text": "I am late", "proposes": [START, START + 60]}
OWN = {"kinds": [{"id": "a", "name": "Home", "colour": "teal"}], "of": {EVENT: "a"}}
BESIDE = {"organiser": uuid.UUID(ADA), "id": uuid.UUID(EVENT), "revision": 3, "readers": "server",
          "people": {uuid.UUID(BOB), uuid.UUID(ADA)}, "months": None, "all_day": False, "state": "planned",
          "times": [(datetime(2027, 3, 1, 7), datetime(2027, 3, 1, 8), False),
                    (datetime(2027, 3, 8, 7), datetime(2027, 3, 8, 8), True)],
          "people_visible": True, "series": None, "replaces": None}
BESIDE_NOTE = {"event": uuid.UUID(EVENT), "person": uuid.UUID(BOB), "number": 5, "revision": 3, "answer": "maybe",
               "time_number": -1, "readers": "server"}


def _node(calls):
    """What the page's script gives for each call: ("block", kind, words, copies, saved at) or ("read", kind, base64).
    """
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = "globalThis.window = globalThis;\n" + SCRIPT.read_text(encoding="utf-8") + r"""
const out = JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([what, kind, value, copies, savedAt]) => {
    try {
        if (what === 'block') {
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
    words = {**WORDS, "times": [], "months": [202703, 202704], "state": "vote", "all_day": True, "series": SERIES,
             "replaces": 7, "people_visible": False, "people": None}
    beside = {**BESIDE, "times": [], "months": (202703, 202704), "state": "vote", "all_day": True,
              "series": uuid.UUID(SERIES), "replaces": 7, "people_visible": False}
    (made,) = _node([("block", "event", words, 1, SAVED)])
    assert _refused(base64.b64decode(made), beside) is None


# --------------------------------------------------------------------------- the server's look from inside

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
    ("times", [BESIDE["times"][0], (*BESIDE["times"][1][:2], False)]), ("months", (202703, 202703)),
    ("all_day", True), ("people_visible", False), ("state", "vote"), ("people", {uuid.UUID(ADA)}),
    ("series", uuid.UUID(SERIES)), ("replaces", 0)])
def test_an_event_that_says_something_else_than_what_was_sent_beside_it_is_refused(name, value):
    assert _refused(_block(WORDS), {**BESIDE, name: value}) == name


@pytest.mark.parametrize("name, value, said", [("answer", "yes", "answer"), ("time_number", 0, "time"),
                                               ("revision", 2, "revision")])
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


def test_a_one_is_not_a_yes():
    times = [[*time[:2], int(time[2])] for time in WORDS["times"]]
    assert _refused(_block({**WORDS, "times": times})) == "times"


def test_a_text_that_says_nobody_has_a_copy_is_never_given_one():
    assert _refused(_block(WORDS, copies=0)) == "copies" and _refused(_block(WORDS, copies=2)) == "copies"


# What no page writes: (the block, what the server says, what the page says of it).
def _damaged():
    raw = json.dumps(WORDS, ensure_ascii=False, separators=(",", ":")).encode()
    good = _block(WORDS)
    more = {**WORDS, "call": None}
    full = _block({**WORDS, "title": WORDS["title"] + "x" * (len(good) - 45 - len(raw))}, length=len(good) - 40)
    assert len(full) == len(good)
    return {
        "another feature's": (_block(WORDS, b"DVA1"), "block", "CONTENT_INVALID"),
        "a later layout": (_block(WORDS, b"DVC2"), "block", "CONTENT_UNSUPPORTED"),
        "a byte among the fixed ones": (good[:20] + b"\1" + good[21:], "block", "CONTENT_INVALID"),
        "an unknown word about copies": (_block(WORDS, copies=2), "copies", "CONTENT_UNSUPPORTED"),
        "saved after the end of time": (_block(WORDS, saved_at=cf.MOST_SAVED_AT + 1), "block", "CONTENT_INVALID"),
        "a length past the end": (_block(WORDS, length=5000), "block", "CONTENT_INVALID"),
        "a length past the end of a full one": (full, "block", "CONTENT_INVALID"),
        "something after the words": (_block(WORDS, after=b"x"), "block", "CONTENT_INVALID"),
        "a size there is not": (_block(WORDS, size=1536), "block", "CONTENT_INVALID"),
        "larger than an event may be": (_block(WORDS, size=45056), "block", "CONTENT_INVALID"),
        "a space": (_block(raw.replace(b":[", b": [", 1)), "words", "CONTENT_INVALID"),
        "one name twice": (_block(raw[:-1] + b',"replaces":null}'), "words", "CONTENT_INVALID"),
        "another order": (_block(dict(reversed(WORDS.items()))), "words", "CONTENT_INVALID"),
        "another spelling of a letter": (_block(raw.replace(b"line", b"\\u006cine", 1)), "words", "CONTENT_INVALID"),
        "half a pair": (_block(raw.replace(b"line", b"\\ud83c", 1)), "words", "CONTENT_INVALID"),
        "bytes that are no text": (_block(raw.replace(b"line", b"\xff\xfe", 1)), "words", "CONTENT_INVALID"),
        "a fraction": (_block(raw.replace(b"60,", b"60.5,", 1)), "words", "CONTENT_INVALID"),
        "a whole fraction": (_block(raw.replace(b"60,", b"60.0,", 1)), "words", "CONTENT_INVALID"),
        "no number": (_block(raw.replace(b"60,", b"NaN,", 1)), "words", "CONTENT_INVALID"),
        "a number too large": (_block(raw.replace(b"60,", b"9007199254740992,", 1)), "words", "CONTENT_INVALID"),
        "minus nothing": (_block(raw.replace(b"60,", b"-0,", 1)), "words", "CONTENT_INVALID"),
        "no object": (_block(b"[]"), "words", "CONTENT_INVALID"),
        "the names alone": (_block(json.dumps(list(WORDS), separators=(",", ":")).encode()), "words",
                            "CONTENT_INVALID"),
        "nothing": (_block(b""), "words", "CONTENT_INVALID"),
        "one field less": (_block({k: v for k, v in WORDS.items() if k != "place"}), "words", "CONTENT_INVALID"),
        "one field for another": (_block({k if k != "place" else "where": v for k, v in WORDS.items()}), "words",
                                  "CONTENT_INVALID"),
        "two fields for one": (_block({**{k: v for k, v in WORDS.items() if k != "place"}, "where": "", "call": None}),
                               "words", "CONTENT_INVALID"),
        "one field more": (_block(more), "words", "CONTENT_UNSUPPORTED"),
    }


def test_what_no_page_writes_is_refused_by_both():
    cases = _damaged()
    page = _node([("read", "event", base64.b64encode(block).decode()) for block, _server, _page in cases.values()])
    for (name, (block, server, said)), got in zip(cases.items(), page):
        assert (_refused(block), got) == (server, said), name
    wrong = [("note", b"DVA1", {**NOTE, "answer": "perhaps"}, 0, "CONTENT_INVALID"),
             ("own", b"DVB1", OWN, 1, "CONTENT_UNSUPPORTED"), ("own", b"DVB1", {**OWN, "of": {"x": "a"}}, 0,
                                                               "CONTENT_INVALID")]
    got = _node([("read", kind, base64.b64encode(_block(words, magic, copies)).decode())
                 for kind, magic, words, copies, _said in wrong])
    assert got == [said for *_rest, said in wrong]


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
    {"title": 5}, {"title": "\ud800"}, {"when": []}, {"times": [[START, START + 1]]}, {"times": [[START, 1.5, True]]},
    {"times": [[START, START, 1]]}, {"times": [[START, START, True, 0]]},
    {"months": [1]}, {"all_day": 1}, {"state": "cancelled"}, {"people": []}, {"people": [BOB, ADA]},
    {"people": [ADA, ADA]}, {"people": [ADA.replace("0", "A")]}, {"series": "x"}, {"replaces": "1"}, {"call": None},
    {"text": "x" * 40960}])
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


def test_the_largest_event_fits():
    """200 people, 400 times, and still as much text again."""
    words = {**WORDS, "people": sorted(str(uuid.UUID(int=n << 90)) for n in range(1, 201)),
             "times": [[START + n * 86400, START + n * 86400 + 3600, False] for n in range(400)],
             "title": "t" * 200, "text": "\u03b1" * 4000}
    (made,) = _node([("block", "event", words, 0, SAVED)])
    assert len(base64.b64decode(made)) <= cf.MOST[cf.EVENT]
