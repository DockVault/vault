"""The frame worker of a call: what it seals, what it opens, and all that it refuses.

``static/js/call_frames.worker.js`` runs here on Node's own cryptography and streams (``tests/js/call_frames.js``),
with a clock the test moves. ``tests/call_frames_reference.py`` is a second implementation; it is held to RFC 9605's
vectors first, and then the two are held to each other, both ways.

A frame that must not be played is judged by what comes out of the worker, never by what it says about it, and each
of those tests also sends a good frame, so that a worker that lets nothing through fails here too.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import call_frames_reference as ref
import crypto_reference_vectors as vectors
from _js_source import strip_comments

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "static" / "js" / "call_frames.worker.js"
HARNESS = ROOT / "tests" / "js" / "call_frames.js"
FIXTURE = ROOT / "tests" / "fixtures" / "crypto" / "sframe-rfc9605"

CALL = "3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4d"
ADA, BEN, CAM, DAN = (ref.key_name(n) for n in ("ada", "ben", "cam", "dan"))
SECRET, SECOND, THIRD = (hashlib.sha256(n.encode()).digest() for n in ("one", "two", "three"))
LIST = hashlib.sha384(b"list").digest()
SOUND = [bytes([n]) * (30 + n) for n in range(1, 9)]
WHOLE = ref.WHOLE_PICTURE + b"whole picture"
LATER = ref.LATER_PICTURE + b"later picture"


# ---- Driving the worker ---------------------------------------------------------------------------------------------

def run(*steps, broken=None):
    """What each step gave."""
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, str(HARNESS)], input=json.dumps({"break": broken, "steps": steps}),
                          capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)["results"]


def tell(op, **message):
    return {"do": "tell", "message": {"op": op, **message}}


def hexed(value: bytes) -> dict:
    return {"hex": value.hex()}


def direct(secret=SECRET, line="ben", me=ADA, peer=BEN):
    return tell("secret", kind="direct", line=line, secret=hexed(secret), me=me, peer=peer)


def server(number, secret, names=(ADA, BEN, CAM), line="room", me=ADA, call=CALL, list_hash=LIST):
    return tell("secret", kind="server", line=line, secret=hexed(secret), me=me, call=call, number=number,
                list=hexed(list_hash), names=list(names))


def sends(stream="mic", source="microphone", line="ben", **more):
    media = "audio" if stream.startswith("mic") else "video"
    return tell("stream", stream=stream, side="send", media=media, line=line, source=source, **more)


def hears(stream="in", media="audio", line="ben", frm=BEN):
    return tell("stream", stream=stream, side="receive", media=media, line=line, **{"from": frm})


def attach(stream):
    return {"do": "attach", "stream": stream}


def frames(stream, *data):
    return {"do": "frames", "stream": stream, "data": [d.hex() for d in data]}


def wait(ms):
    return {"do": "wait", "ms": ms}


def out(result):
    """The frames that came out of a "frames" step, None for each that did not."""
    return [None if item is None else bytes.fromhex(item) for item in result]


SET = {"ok": True, "result": "set"}
SAME = {"ok": True, "result": "same"}
OK = {"ok": True}


def refused(why):
    return {"ok": False, "why": why}


def from_ben(secret=SECRET):
    """Ben's sending side, towards Ada."""
    return ref.Sender(ref.direct_base(secret, BEN, ADA))


def in_room(sender, number, secret, call=CALL, list_hash=LIST):
    return ref.Sender(ref.server_base(secret, call, number, list_hash, sender), number)


# ---- RFC 9605 -------------------------------------------------------------------------------------------------------

@functools.cache
def _rfc() -> dict:
    return vectors.load_unreleased_vector(FIXTURE / "sframe-rfc9605.json")


def _rfc_frame() -> dict:
    return {name: value if isinstance(value, int) else bytes.fromhex("".join(value))
            for name, value in _rfc()["sframe"].items()}


def test_the_published_vectors_are_the_pinned_ones():
    manifest = json.loads((FIXTURE / "manifest.json").read_text(encoding="utf-8"))
    assert [v["path"] for v in manifest["vectors"]] == ["sframe-rfc9605.json"]
    assert vectors.sha256_file(FIXTURE / "sframe-rfc9605.json") == manifest["vectors"][0]["sha256"]
    assert len(_rfc()["headers"]) == 289


def test_the_second_implementation_gives_the_rfcs_own_bytes():
    for key_number, counter, encoded in _rfc()["headers"]:
        data = bytes.fromhex(encoded)
        assert ref.header(int(key_number), int(counter)) == data
        assert ref.read_header(data) == (int(key_number), int(counter), len(data))
    v = _rfc_frame()
    assert ref.sframe_key(v["base_key"], v["kid"]) == (v["sframe_key"], v["sframe_salt"])
    assert ref.nonce(v["sframe_salt"], v["ctr"]) == v["nonce"]
    assert ref.sframe_seal(v["base_key"], v["kid"], v["ctr"], v["metadata"], v["pt"]) == v["ct"]
    assert ref.sframe_open(v["base_key"], v["metadata"], v["ct"]) == v["pt"]


def test_the_worker_writes_and_reads_the_rfcs_headers():
    """Every one, but those with a number a JavaScript number cannot hold: these the worker never writes, and refuses
    to read rather than to round."""
    rows = _rfc()["headers"]
    [got] = run({"do": "headers", "read": [r[2] for r in rows], "write": [r[:2] for r in rows]})
    exact = 0
    for (key_number, counter, encoded), read, written in zip(rows, got["read"], got["write"], strict=True):
        if max(int(key_number), int(counter)) < 2 ** 53:
            exact += 1
            assert read == [key_number, counter, len(encoded) // 2]
            assert written == encoded
        else:
            assert read is None and written is None, encoded
    assert exact == 196


def test_the_worker_reads_no_header_that_is_not_written_the_short_way():
    good = [ref.header(300, 9), ref.header(3, 7), ref.header(8, 8)]
    bad = [b"", bytes([0x80]), bytes([0x08]), bytes([0x90, 1]), bytes([0x80, 7]), bytes([0x08, 7]),
           bytes([0x90, 0, 9]), bytes([0x09, 0, 9]), bytes([0x88, 9])]
    [got] = run({"do": "headers", "read": [h.hex() for h in good + bad], "write": []})
    assert got["read"] == [["300", "9", 4], ["3", "7", 1], ["8", "8", 3]] + [None] * len(bad)


def test_the_worker_seals_and_opens_the_rfcs_frame():
    v = _rfc_frame()
    step = {"do": "sframe", "base": v["base_key"].hex(), "number": v["kid"], "counter": v["ctr"],
            "plain": v["pt"].hex(), "metadata": v["metadata"].hex(), "sealed": v["ct"].hex()}
    changed = dict(step, sealed=(v["ct"][:-1] + bytes([v["ct"][-1] ^ 1])).hex())
    [good, bad] = run(step, changed)
    assert good == {"salt": v["sframe_salt"].hex(), "sealed": v["ct"].hex(), "opened": v["pt"].hex()}
    assert bad["opened"] is None


@pytest.mark.parametrize("counter", [7, 8, 2 ** 32 - 1, 2 ** 32, 2 ** 32 + 5, 2 ** 40, 2 ** 48 + 3])
def test_the_nonce_holds_the_whole_counter(counter):
    """Also where a counter no longer fits in 32 bits: cut there, two frames would share one nonce."""
    base, metadata, plain = bytes(range(48)), b"\1", b"some sound"
    sealed = ref.sframe_seal(base, 9, counter, metadata, plain)
    [got] = run({"do": "sframe", "base": base.hex(), "number": 9, "counter": counter, "plain": plain.hex(),
                 "metadata": metadata.hex(), "sealed": sealed.hex()})
    assert got["sealed"] == sealed.hex() and got["opened"] == plain.hex()


def test_a_frame_key_seals_or_opens_and_never_both():
    """RFC 9605, section 4.4.1."""
    results = run(server(5, SECRET), hears(line="room"), attach("in"),
                  frames("in", in_room(BEN, 5, SECRET).seal(0, 0, SOUND[0])), {"do": "uses", "line": "room"})
    assert out(results[3]) == [SOUND[0]]
    assert results[4] == {"sealing": [["encrypt"]] * 3, "opening": [["decrypt"]]}


def test_a_frame_key_cannot_be_read_back():
    [exported] = run({"do": "readable", "base": "00" * 32, "number": 1})
    assert exported is False


# ---- The two implementations against each other ---------------------------------------------------------------------

def test_the_second_implementation_opens_what_the_worker_seals():
    speaker = ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    many = [bytes([n]) * (n + 1) for n in range(20)]
    results = run(direct(), sends("mic"), attach("mic"), frames("mic", *many),
                  sends("cam", "camera"), attach("cam"), frames("cam", WHOLE, LATER, LATER),
                  sends("cam", "screen"), frames("cam", WHOLE))
    assert results[0] == SET
    sound = out(results[3])
    for counter, (plain, sealed) in enumerate(zip(many, sound, strict=True)):
        assert plain not in sealed or len(plain) < 3
        assert speaker.open(False, sealed) == (ref.MICROPHONE, counter, plain)
        assert speaker.seal(ref.MICROPHONE, counter, plain) == sealed, "the same bytes, not only ones that open"
    pictures = out(results[6])
    assert [speaker.open(True, p) for p in pictures] == [
        (ref.CAMERA, 0, WHOLE), (ref.CAMERA, 1, LATER), (ref.CAMERA, 2, LATER)]
    assert pictures[0][:10] == WHOLE[:10] and pictures[0][10:].find(b"whole") < 0
    assert pictures[1][:1] == LATER[:1] and pictures[1][1:].find(b"later") < 0
    assert speaker.open(True, out(results[8])[0]) == (ref.SCREEN, 0, WHOLE), "a source has a counter of its own"


def test_the_worker_opens_what_the_second_implementation_seals():
    ben = from_ben()
    sound = [ben.seal(ref.MICROPHONE, c, SOUND[0] + bytes([i])) for i, c in enumerate([0, 7, 8, 255, 256, 70000])]
    pictures = [ben.seal(ref.CAMERA, 0, WHOLE), ben.seal(ref.CAMERA, 1, LATER)]
    results = run(direct(), hears(), attach("in"), frames("in", *sound),
                  hears("see", "video"), attach("see"), frames("see", *pictures), {"do": "said"})
    assert out(results[3]) == [SOUND[0] + bytes([i]) for i in range(6)]
    assert out(results[6]) == [WHOLE, LATER]
    assert results[7] == [{"op": "opened", "stream": "in", "source": "microphone"},
                          {"op": "opened", "stream": "see", "source": "camera"}]


@pytest.mark.parametrize("number", [1, 2, 63, 64, 5000, 2 ** 31 - 1])
def test_both_ways_through_a_media_server(number):
    ada, cam = in_room(ADA, number, SECRET), in_room(CAM, number, SECRET)
    results = run(server(number, SECRET), sends("mic", line="room"), attach("mic"), frames("mic", *SOUND[:2]),
                  sends("cam", "screen", line="room"), attach("cam"), frames("cam", WHOLE),
                  hears(line="room", frm=CAM), attach("in"), frames("in", cam.seal(ref.MICROPHONE, 0, SOUND[3])))
    assert [ada.open(False, f) for f in out(results[3])] == [(0, 0, SOUND[0]), (0, 1, SOUND[1])]
    assert ada.open(True, out(results[6])[0]) == (ref.SCREEN, 0, WHOLE)
    assert out(results[9]) == [SOUND[3]]


# ---- Sending: no key, no frame --------------------------------------------------------------------------------------

def test_nothing_leaves_before_the_page_said_what_it_is_and_gave_a_key():
    results = run(attach("mic"), frames("mic", SOUND[0]),                       # not declared
                  sends("mic", None), frames("mic", SOUND[1]),                  # no source
                  sends("mic"), frames("mic", SOUND[2]),                        # no key
                  direct(), frames("mic", SOUND[3]),                            # now
                  sends("mic", None), frames("mic", SOUND[4]),
                  tell("stream", stream="mic", side="send", media="audio", line=None, source="microphone"),
                  frames("mic", SOUND[5]),
                  tell("alive"))
    for at in (1, 3, 5, 9, 11):
        assert out(results[at]) == [None], at
    [sealed] = out(results[7])
    assert ref.Sender(ref.direct_base(SECRET, ADA, BEN)).open(False, sealed) == (0, 0, SOUND[3])
    counts = results[12]["streams"]["mic"]
    assert counts["sealed"] == 1 and counts["dropped"] == {"no source": 2, "no key": 2}


def test_each_picture_is_counted_as_it_comes_and_not_when_its_turn_is():
    """A browser counts a picture as sent when it was made. The page compares that with ``came``: with a count of what
    is sealed, a device that seals slowly looks as if something had gone past the worker. Mutation: one stage, as for
    sound, has one of four."""
    pictures = [WHOLE, LATER, LATER + b"1", LATER + b"2"]
    results = run(direct(), sends("cam", "camera"), attach("cam"), sends("mic"), attach("mic"),
                  {"do": "begin", "stream": "cam", "data": pictures[0].hex()},
                  {"do": "hand", "stream": "cam", "data": [p.hex() for p in pictures[1:]]}, tell("alive"),
                  {"do": "finish"}, {"do": "went", "stream": "cam"}, frames("mic", *SOUND[:2]), tell("alive"))
    slow, then = results[7]["streams"]["cam"], results[11]["streams"]["cam"]
    assert (slow["came"], slow["sealed"], slow["dropped"]) == (4, 0, {})
    assert (then["came"], then["sealed"], then["dropped"]) == (4, 4, {})
    sender = ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    assert [sender.open(True, bytes.fromhex(p)) for p in results[9]] == [
        (ref.CAMERA, n, p) for n, p in enumerate(pictures)]
    # A picture that is dropped had come as well. Of sound the bytes are compared, which the browser counts afterwards.
    assert results[11]["streams"]["mic"]["came"] == 0
    results = run(sends("cam", "camera"), attach("cam"), frames("cam", WHOLE, LATER), tell("alive"))
    assert results[3]["streams"]["cam"]["came"] == 2 and results[3]["streams"]["cam"]["dropped"] == {"no key": 2}


def test_an_error_while_sealing_drops_the_frame():
    results = run(direct(), sends("mic"), attach("mic"), frames("mic", *SOUND[:3]), tell("alive"),
                  broken="encrypt throws")
    assert out(results[3]) == [None] * 3
    assert results[4]["streams"]["mic"]["dropped"] == {"failed": 3}


def test_an_empty_frame_is_not_sealed():
    results = run(direct(), sends("mic"), attach("mic"), sends("cam", "camera"), attach("cam"),
                  frames("mic", b"", SOUND[0]), frames("cam", b"", WHOLE))
    assert [item is None for item in results[5] + results[6]] == [True, False, True, False]


def test_a_forgotten_line_sends_and_opens_nothing_more():
    ben = from_ben()
    results = run(direct(), sends("mic"), attach("mic"), hears(), attach("in"),
                  frames("mic", SOUND[0]), frames("in", ben.seal(0, 0, SOUND[0])),
                  tell("forget", line="ben"),
                  frames("mic", SOUND[1]), frames("in", ben.seal(0, 1, SOUND[1])), {"do": "held", "line": "ben"})
    assert None not in out(results[5]) and out(results[6]) == [SOUND[0]]
    assert out(results[8]) == [None] and out(results[9]) == [None]
    assert results[10] is None


def test_a_frame_whose_line_ended_while_it_was_worked_on_goes_nowhere():
    ben = from_ben()
    begin_in = {"do": "begin", "stream": "in", "data": ben.seal(0, 0, SOUND[0]).hex()}
    begin_mic = {"do": "begin", "stream": "mic", "data": SOUND[0].hex()}
    start = (direct(), sends("mic"), attach("mic"), hears(), attach("in"))
    over, finish = tell("forget", line="ben"), {"do": "finish"}
    assert run(*start, begin_mic, over, finish)[-1] is None
    assert run(*start, begin_in, over, finish)[-1] is None
    assert run(*start, begin_in, hears(frm=ADA), finish)[-1] is None, "nor one of a stream that became another's"
    assert run(*start, begin_mic, finish)[-1] is not None and run(*start, begin_in, finish)[-1] is not None


def test_at_the_end_of_a_call_every_key_goes_and_nothing_passes_any_more():
    """The page ends the worker a moment after it has said so. In that moment nothing is sealed, opened or taken."""
    ben = from_ben()
    results = run(direct(), server(5, SECOND), sends("mic"), attach("mic"), hears(), attach("in"),
                  frames("mic", SOUND[0]), frames("in", ben.seal(0, 0, SOUND[0])),
                  tell("end"), {"do": "held", "line": "ben"}, {"do": "held", "line": "room"},
                  frames("mic", SOUND[1]), frames("in", ben.seal(0, 1, SOUND[1])),
                  direct(THIRD, "again"), sends("mic", line="again"), tell("alive"), {"do": "held", "line": "again"},
                  frames("mic", SOUND[2]))
    assert None not in out(results[6]) and out(results[7]) == [SOUND[0]]
    assert results[8:11] == [OK, None, None]
    assert out(results[11]) == [None] and out(results[12]) == [None]
    assert results[13:17] == [refused("over"), refused("over"), refused("over"), None]
    assert out(results[17]) == [None]


def test_what_was_being_worked_on_as_a_call_ended_goes_nowhere():
    ben = from_ben()
    start = (direct(), sends("mic"), attach("mic"), hears(), attach("in"))
    for stream, data in (("mic", SOUND[0]), ("in", ben.seal(0, 0, SOUND[0]))):
        begun = {"do": "begin", "stream": stream, "data": data.hex()}
        assert run(*start, begun, tell("end"), {"do": "finish"}, {"do": "went", "stream": stream})[-2:] == [None, []]


def test_a_secret_that_was_being_taken_as_a_call_ended_is_not_kept():
    """The end does not wait behind it: the keys that come out of it afterwards are dropped."""
    begun, held = {**direct(), "do": "begin-secret"}, {"do": "held", "line": "ben"}
    assert run(begun, tell("end"), {"do": "finish"}, held)[1:] == [OK, refused("over"), None]
    assert run(begun, {"do": "finish"}, held)[1:] == [SET, [0]]


def test_the_camera_is_asked_for_nothing_once_the_call_has_ended():
    steps = (direct(), sends("cam", "camera"), attach("cam"))
    asked = {"do": "asked", "stream": "cam"}
    assert run(*steps, frames("cam", LATER), asked)[-1] == 1
    assert run(*steps, tell("end"), frames("cam", LATER), asked)[-1] == 0


@pytest.mark.parametrize("first", [
    pytest.param("00000001674200", id="H.264"),
    pytest.param("82498342001df00d", id="VP9"),
    pytest.param("83498342001df00d", id="VP9 that forgives losses"),
    pytest.param("12000a0a0000000b", id="AV1"),
])
def test_a_picture_of_another_codec_never_leaves(first):
    """Its first bytes would leave in the clear as if they were VP8's."""
    other = bytes.fromhex(first)
    results = run(direct(), sends("cam", "camera"), attach("cam"),
                  frames("cam", other + b"x" * 40, other[:-1] + b"y" * 40, LATER),
                  frames("cam", WHOLE, LATER),
                  frames("cam", bytes.fromhex("000000016742") + b"z" * 40, LATER), tell("alive"))
    assert out(results[3]) == [None] * 3
    assert None not in out(results[4])
    assert out(results[5]) == [None] * 2, "a codec changed on the way is stopped as well"
    assert results[6]["streams"]["cam"]["dropped"] == {"format": 5}


def test_a_whole_picture_shorter_than_its_clear_bytes_never_leaves():
    results = run(direct(), sends("cam", "camera"), attach("cam"), frames("cam", WHOLE[:9], WHOLE[:10]))
    assert [item is None for item in results[3]] == [True, False]


# ---- Sending: the size of a frame of sound does not follow the words ------------------------------------------------

def sealed_sizes(lengths, even=True) -> list:
    """What the sealed frames of these lengths measure without header and tag, with their sound compared."""
    sound = [bytes([1 + i % 250]) * n for i, n in enumerate(lengths)]
    [*_, sealed] = run(direct(), sends(even=even), attach("mic"), frames("mic", *sound))
    ada = ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    sealed = out(sealed)
    assert [ada.open(False, item)[2] for item in sealed] == sound
    return [len(item) - ref.read_header(item)[2] - 16 for item in sealed]


def test_speech_and_silence_have_one_size():
    """Lengths as Firefox makes them: 3 bytes while nobody speaks, 40 to 160 otherwise."""
    talk = [3] * 20 + [81, 96, 160, 123, 44, 70, 3, 3, 88, 170, 1] * 12 + [3] * 150
    assert set(sealed_sizes(talk)) == {2 + 170}


def test_a_longer_frame_gets_the_next_size():
    assert sealed_sizes([170, 171, 340, 341, 680, 681, 1360, 1361, 2720, 2721, 3, 65535]) == [
        2 + size for size in (170, 340, 340, 680, 680, 1360, 1360, 2720, 2720, 4080, 170, 49 * 1360)]


def test_sound_longer_than_its_length_can_say_is_not_sent():
    results = run(direct(), sends("mic"), attach("mic"), frames("mic", b"s" * 65536, SOUND[0]), tell("alive"))
    assert [item is None for item in results[3]] == [True, False]
    assert results[4]["streams"]["mic"]["dropped"] == {"length": 1}


def test_nothing_is_added_where_the_browser_makes_every_frame_the_same_size():
    assert sealed_sizes([80] * 103) == [172] * 100 + [82] * 3


@pytest.mark.parametrize("other", [79, 81, 3, 160])
def test_one_frame_of_another_size_and_all_are_filled_for_good(other):
    sizes = sealed_sizes([80] * 102 + [other] + [80] * 120)
    assert sizes == [172] * 100 + [82] * 2 + [172] * 121, "that frame itself already has the usual size"


def test_that_a_stream_had_two_sizes_is_not_forgotten_when_the_page_speaks_of_it_again():
    sound = [bytes([1]) * n for n in [80] * 101 + [79]]
    results = run(direct(), sends(even=True), attach("mic"), frames("mic", *sound), sends(even=True),
                  frames("mic", *[bytes([1]) * 80] * 102))
    sizes = [[len(item) - ref.read_header(item)[2] - 16 for item in out(results[at])] for at in (3, 5)]
    assert sizes == [[172] * 100 + [82] + [172], [172] * 102]


TALK = [81, 96, 160, 123, 44, 70, 88]


@pytest.mark.parametrize("said", [False, True])
def test_the_first_word_after_a_long_silence_does_not_show_in_firefox(said):
    """Its frames follow the sound: 3 bytes each while somebody listens or is muted. Also when the page is wrong
    about the browser."""
    assert set(sealed_sizes([3] * 150 + TALK + [3] * 10 + TALK, even=said)) == {172}


def test_the_first_word_after_a_long_silence_does_not_show_in_chromium():
    """With cbr=1 silence and speech both have 80 bytes; the one change comes at the 101st frame, whatever is said."""
    assert sealed_sizes([80] * 300) == [172] * 100 + [82] * 200


def test_a_steady_hum_is_filled_where_the_browser_did_not_promise_one_size():
    """An even sound can give many frames of one size by chance."""
    assert set(sealed_sizes([81] * 300 + TALK, even=False)) == {172}


def test_very_short_frames_are_not_taken_for_frames_of_one_size():
    assert set(sealed_sizes([39] * 130)) == {172}
    assert sealed_sizes([40] * 101)[-1] == 42, "from 40 bytes on it counts"


def test_a_stream_that_carries_a_picture_has_no_length_inside():
    [*_, sealed] = run(direct(), sends("cam", "camera"), attach("cam"), frames("cam", WHOLE))
    [item] = out(sealed)
    assert len(item) == len(WHOLE) + ref.read_header(item[10:])[2] + 16


def test_a_stream_carries_only_the_sources_of_its_kind():
    answers = run(direct(), sends("mic", "camera"), sends("cam", "microphone"), sends("mic", "loudspeaker"),
                  sends("mic", "microphone"), sends("cam", "screen"))
    assert answers[1:4] == [refused("malformed")] * 3
    assert answers[4:] == [OK, OK]


# ---- Receiving: what does not open is not played --------------------------------------------------------------------

def _changed(data: bytes, at: int) -> bytes:
    return data[:at] + bytes([data[at] ^ 0x40]) + data[at + 1:]


def _bad_sound() -> dict:
    ben = from_ben()
    good = ben.seal(0, 100, SOUND[0])
    return {
        "a frame as it is": SOUND[0],
        "an empty frame": b"",
        "a server's silent frame": bytes.fromhex("f8fffe"),
        "one byte": b"\x00",
        "a header alone": ref.header(0, 101),
        "cut short by one byte": good[:-1],
        "one byte longer": good + b"\0",
        "without its tag": good[:-16],
        "the camera's key on a line of sound": ben.seal(ref.CAMERA, 101, SOUND[0], clear=0),
        "the screen's key on a line of sound": ben.seal(ref.SCREEN, 101, SOUND[0], clear=0),
        "a source nobody has": ben.seal(3, 101, SOUND[0], clear=0),
        "another number": ref.Sender(ben.base, 1).seal(0, 101, SOUND[0]),
        "another version of the format": ref.Sender(ben.base, 0, version=2).seal(0, 101, SOUND[0]),
        "bytes said to be readable": good[:3] + b"\0" + good[3:],
        "another secret": from_ben(SECOND).seal(0, 101, SOUND[0]),
        "what I sent, sent back to me": ref.Sender(ref.direct_base(SECRET, ADA, BEN)).seal(0, 101, SOUND[0]),
        "sealed by somebody else": ref.Sender(ref.direct_base(SECRET, CAM, ADA)).seal(0, 101, SOUND[0]),
        "sealed for somebody else": ref.Sender(ref.direct_base(SECRET, BEN, CAM)).seal(0, 101, SOUND[0]),
        **{f"byte {at} changed": _changed(good, at) for at in range(len(good))},
    }


def test_every_kind_of_bad_sound_is_opened_0_times():
    bad = _bad_sound()
    ben = from_ben()
    results = run(direct(), hears(), attach("in"), frames("in", *bad.values()),
                  frames("in", ben.seal(0, 100, SOUND[0]), ben.seal(0, 101, SOUND[1])))
    played = [name for name, item in zip(bad, out(results[3]), strict=True) if item is not None]
    assert played == []
    assert out(results[4]) == [SOUND[0], SOUND[1]], "and none of them used up a counter"


@pytest.mark.parametrize("plain, name", [
    (b"\0\0" + b"\0" * 170, "no sound at all"),
    (b"\0\xab" + b"s" * 170, "a length one longer than what is there"),
    (b"\xff\xff" + b"s" * 170, "a length far too long"),
    (b"\0\x20" + b"s" * 32 + b"\0" * 137 + b"\1", "filling whose last byte is not zero"),
    (b"\0\x20" + b"s" * 32 + b"\1" + b"\0" * 137, "filling whose first byte is not zero"),
    (b"\0", "half a length"),
    (b"", "nothing"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_sound_whose_length_does_not_fit_is_not_played(plain, name):
    """Only somebody with the key can make one, so it is no attack from outside; but there is one way to write a
    frame, and nothing travels beside the sound."""
    ben = from_ben()
    results = run(direct(), hears(), attach("in"),
                  frames("in", ben.seal_as_it_is(0, 0, plain), ben.seal(0, 1, SOUND[0])), tell("alive"))
    assert out(results[3]) == [None, SOUND[0]], name
    counts = results[4]["streams"]["in"]["dropped"]
    assert counts == {"length": 1}


def test_sound_filled_up_in_another_way_opens():
    """How far to fill up is the sender's choice, so a later version can choose anew."""
    ben = from_ben()
    sizes = [len(SOUND[0]), len(SOUND[0]) + 1, 512, 3000]
    results = run(direct(), hears(), attach("in"),
                  frames("in", *[ben.seal(0, i, SOUND[0], size=size) for i, size in enumerate(sizes)]))
    assert out(results[3]) == [SOUND[0]] * 4


def test_every_kind_of_bad_picture_is_opened_0_times():
    ben = from_ben()
    whole, later = ben.seal(ref.CAMERA, 10, WHOLE), ben.seal(ref.CAMERA, 11, LATER)
    bad = {
        "a picture as it is": WHOLE,
        "a later picture as it is": LATER,
        "sound": ben.seal(ref.MICROPHONE, 0, WHOLE, clear=10),
        "a source nobody has": ben.seal(3, 0, WHOLE, clear=10),
        "nothing in the clear": ben.seal(ref.CAMERA, 12, WHOLE, clear=0),
        "one more byte in the clear": ben.seal(ref.CAMERA, 12, WHOLE, clear=11),
        **{f"byte {at} of a whole picture changed": _changed(whole, at) for at in range(len(whole))},
        **{f"byte {at} of a later picture changed": _changed(later, at) for at in range(len(later))},
        "a later picture that says it is whole": bytes([later[0] ^ 1]) + later[1:],
        "a whole picture that says it is a later one": bytes([whole[0] ^ 1]) + whole[1:],
    }
    results = run(direct(), hears("see", "video"), attach("see"), frames("see", *bad.values()),
                  frames("see", whole, later))
    played = [name for name, item in zip(bad, out(results[3]), strict=True) if item is not None]
    assert played == []
    assert out(results[4]) == [WHOLE, LATER]


def test_a_receiver_nobody_named_plays_nothing():
    ben = from_ben()
    results = run(direct(), attach("in"), frames("in", ben.seal(0, 0, SOUND[0])),
                  tell("stream", stream="in", side="receive", media="audio", line=None), {"do": "said"},
                  frames("in", ben.seal(0, 1, SOUND[1])),
                  hears(), frames("in", ben.seal(0, 2, SOUND[2])), {"do": "said"})
    assert out(results[2]) == [None] and out(results[5]) == [None]
    assert results[4] == []
    assert out(results[7]) == [SOUND[2]]
    assert results[8] == [{"op": "opened", "stream": "in", "source": "microphone"}]


def test_a_stream_shown_under_another_name_does_not_open():
    """Through a media server everybody holds the secret, and the server says whose stream each is."""
    ben, dan = in_room(BEN, 5, SECRET), in_room(DAN, 5, SECRET)
    results = run(server(5, SECRET), hears("as-cam", line="room", frm=CAM), attach("as-cam"),
                  hears("as-ben", line="room", frm=BEN), attach("as-ben"),
                  frames("as-cam", ben.seal(0, 0, SOUND[0])), frames("as-ben", ben.seal(0, 0, SOUND[0])),
                  hears("as-dan", line="room", frm=DAN), attach("as-dan"), frames("as-dan", dan.seal(0, 0, SOUND[0])),
                  hears("as-me", line="room", frm=ADA), attach("as-me"),
                  frames("as-me", in_room(ADA, 5, SECRET).seal(0, 0, SOUND[0])))
    assert out(results[5]) == [None]
    assert out(results[6]) == [SOUND[0]]
    assert out(results[9]) == [None], "somebody who is not on the list is not heard"
    assert out(results[12]) == [None], "nor am I"


@pytest.mark.parametrize("other", [
    {"call": "3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4e"}, {"list_hash": hashlib.sha384(b"other").digest()},
])
def test_another_call_or_another_list_of_people_gives_other_keys(other):
    results = run(server(5, SECRET), hears(line="room"), attach("in"),
                  frames("in", in_room(BEN, 5, SECRET, **other).seal(0, 0, SOUND[0])),
                  frames("in", in_room(BEN, 5, SECRET).seal(0, 0, SOUND[0])))
    assert out(results[3]) == [None] and out(results[4]) == [SOUND[0]]


def test_a_stream_that_becomes_another_persons_starts_anew():
    ben, cam = in_room(BEN, 5, SECRET), in_room(CAM, 5, SECRET)
    results = run(server(5, SECRET), hears("see", "video", line="room"), attach("see"),
                  frames("see", ben.seal(ref.CAMERA, 0, WHOLE)), {"do": "said"},
                  hears("see", "video", line="room", frm=CAM),
                  frames("see", cam.seal(ref.CAMERA, 1, LATER)), {"do": "said"},
                  frames("see", cam.seal(ref.CAMERA, 2, WHOLE)), {"do": "said"},
                  frames("see", ben.seal(ref.CAMERA, 1, WHOLE)))
    opened = [{"op": "opened", "stream": "see", "source": "camera"}]
    assert (out(results[3]), results[4]) == ([WHOLE], opened)
    assert (out(results[6]), results[7]) == ([None], []), "a picture that builds on one nobody here has seen"
    assert (out(results[8]), results[9]) == ([WHOLE], opened)
    assert out(results[10]) == [None]


def test_a_stream_that_moves_to_another_line_starts_anew():
    """The same person on a new connection: what opened there says nothing about this one."""
    before, after = from_ben(), from_ben(SECOND)
    results = run(direct(), direct(SECOND, line="ben again"), hears("see", "video"), attach("see"),
                  frames("see", before.seal(ref.CAMERA, 0, WHOLE)), {"do": "said"},
                  hears("see", "video", line="ben again"),
                  frames("see", after.seal(ref.CAMERA, 0, LATER)), {"do": "said"},
                  frames("see", after.seal(ref.CAMERA, 1, WHOLE)), {"do": "said"})
    opened = [{"op": "opened", "stream": "see", "source": "camera"}]
    assert (out(results[4]), results[5]) == ([WHOLE], opened)
    assert (out(results[7]), results[8]) == ([None], [])
    assert (out(results[9]), results[10]) == ([WHOLE], opened)


def test_a_camera_and_a_screen_are_told_apart_by_the_seal():
    ben = from_ben()
    results = run(direct(), hears("see", "video"), attach("see"),
                  frames("see", ben.seal(ref.CAMERA, 0, WHOLE), ben.seal(ref.SCREEN, 0, WHOLE),
                         ben.seal(ref.SCREEN, 1, LATER), ben.seal(ref.CAMERA, 1, WHOLE)),
                  {"do": "said"})
    assert None not in out(results[3])
    assert [m["source"] for m in results[4]] == ["camera", "screen", "camera"]


# ---- Repeats --------------------------------------------------------------------------------------------------------

def test_a_repeat_is_played_once_and_a_frame_too_old_never():
    ben = from_ben()
    order = [0, 1, 0, 1, 5, 3, 3, 5, 4, 2000, 1937, 1936, 1935, 1999, 1999, 2000, 4, 2064, 2000, 2001, 5000, 4937, 4936]
    fresh = [0, 1, 5, 3, 4, 2000, 1937, 1999, 2064, 2001, 5000, 4937]
    results = run(direct(), hears(), attach("in"), frames("in", *(ben.seal(0, c, SOUND[0]) for c in order)),
                  tell("alive"))
    played = [c for c, item in zip(order, out(results[3]), strict=True) if item is not None]
    assert played == fresh
    dropped = results[4]["streams"]["in"]["dropped"]
    assert sum(dropped.values()) == len(order) - len(fresh) and set(dropped) == {"repeat", "old"}


def test_the_memory_is_short_for_sound_and_longer_for_pictures():
    """A media server cannot read a frame, but it can hold it back and play somebody's words in another order. This is
    how far apart it can do that: 64 frames of 20 ms. Pictures that were asked for again come later than sound."""
    ben = from_ben()
    sound = [ben.seal(0, c, SOUND[0]) for c in (1000, 937, 936)]
    results = run(direct(), hears(), attach("in"), frames("in", *sound),
                  hears("see", "video"), attach("see"),
                  frames("see", *[ben.seal(source, c, WHOLE) for source in (ref.CAMERA, ref.SCREEN)
                                  for c in (1000, 873, 872)]), tell("alive"))
    assert [item is None for item in results[3]] == [False, False, True]
    assert [item is None for item in results[6]] == [False, False, True] * 2
    counts = results[7]["streams"]
    assert counts["in"]["dropped"] == {"old": 1} and counts["see"]["dropped"] == {"old": 2}


@pytest.mark.parametrize("source, window", [(ref.MICROPHONE, 64), (ref.CAMERA, 128)])
def test_each_counter_of_a_long_shuffled_run_opens_once(source, window):
    """Against a plain set of what was seen, across many turns of the memory."""
    import random
    draw = random.Random(20261222)
    order, base = [], 0
    for _ in range(700):
        base += draw.choice([0, 1, 1, 2, 9, window - 8])
        order.append(max(0, base - draw.choice([0, 0, 1, 5, window // 3, window - 2, window - 1, window, window + 1,
                                                window * 2])))
    seen, highest, expected = set(), -1, []
    for c in order:
        fresh = c not in seen and highest - c < window
        expected.append(fresh)
        if fresh:
            seen.add(c)
            highest = max(highest, c)
    assert 100 < sum(expected) < 650
    ben = from_ben()
    sound = source == ref.MICROPHONE
    results = run(direct(), hears(media="audio" if sound else "video"), attach("in"),
                  frames("in", *(ben.seal(source, c, b"s" if sound else WHOLE) for c in order)))
    assert [item is not None for item in results[3]] == expected


def test_one_frame_in_two_streams_at_the_same_moment_is_played_once():
    ben = in_room(BEN, 5, SECRET)
    results = run(server(5, SECRET), hears("a", line="room"), attach("a"), hears("b", line="room"), attach("b"),
                  {"do": "at-once", "streams": ["a", "b"], "data": ben.seal(0, 0, SOUND[0]).hex()},
                  {"do": "at-once", "streams": ["a", "b"], "data": ben.seal(0, 1, SOUND[1]).hex()})
    for at in (5, 6):
        assert sorted(item is None for item in results[at]) == [False, True]


# ---- Secrets: a counter never starts again under a key --------------------------------------------------------------

def test_the_secret_in_use_given_again_changes_nothing():
    ben, speaker = from_ben(), ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    results = run(direct(), sends("mic"), attach("mic"), frames("mic", *SOUND[:2]),
                  hears(), attach("in"), frames("in", ben.seal(0, 0, SOUND[0])),
                  direct(), frames("mic", SOUND[2]), frames("in", ben.seal(0, 0, SOUND[0]), ben.seal(0, 1, SOUND[1])))
    assert results[7] == SAME
    assert [speaker.open(False, f)[1] for f in out(results[3]) + out(results[8])] == [0, 1, 2]
    assert out(results[9]) == [None, SOUND[1]], "nor are the counters heard forgotten"


def test_a_secret_used_before_is_refused():
    room = run(server(1, SECRET), server(2, SECOND), server(3, SECRET), server(1, SECRET), server(2, SECOND),
               server(2, SECOND, list_hash=hashlib.sha384(b"other").digest()),
               direct(SECOND), direct(THIRD, "ben"), direct(THIRD, "cam", peer=CAM),
               tell("forget", line="ben"), direct(THIRD, "ben"), tell("forget", line="room"), server(9, SECOND),
               server(9, hashlib.sha256(b"four").digest()))
    assert room[:2] == [SET, SET]
    assert room[2:4] == [refused("used")] * 2
    assert room[4] == SAME
    assert room[5:7] == [refused("used")] * 2
    assert room[7] == SET
    assert room[8] == refused("used"), "not on another line either"
    assert room[10] == refused("used") and room[12] == refused("used"), "nor once its line is over"
    assert room[13] == SET


def test_one_secret_for_a_number_and_numbers_only_go_up():
    results = run(server(5, SECRET), server(5, SECOND), server(4, SECOND), server(6, THIRD),
                  {"do": "held", "line": "room"}, direct(line="d"),
                  direct(hashlib.sha256(b"four").digest(), line="d2"),
                  direct(hashlib.sha256(b"five").digest(), line="d2"))
    assert results[:5] == [SET, refused("number"), refused("number"), SET, [5, 6]]
    assert results[5] == refused("used")
    assert results[6:] == [SET, refused("number")], "a new connection is a new line"


def test_messages_about_keys_run_one_after_another():
    """Making keys takes a moment. A second secret, or the end of the line, must not overtake the first."""
    def together(*steps):
        return {"do": "together", "messages": [step["message"] for step in steps]}
    held = {"do": "held", "line": "room"}
    assert run(together(server(5, SECRET), server(5, SECOND)), held) == [[SET, refused("number")], [5]]
    assert run(together(server(5, SECRET), tell("forget", line="room")), held) == [[SET, OK], None]
    paused = [{"op": "paused", "line": "room"}]
    assert run(together(tell("left", line="room", number=6), server(5, SECRET)), held, {"do": "said"}) == [
        [OK, SET], [5], paused]
    # Told right behind the first secret: this tab is talking then, so it has its ten seconds, and they end.
    results = run(together(server(5, SECRET), tell("left", line="room", number=6)), wait(9999), {"do": "said"},
                  wait(2), {"do": "said"})
    assert (results[0], results[2], results[4]) == ([SET, OK], [], paused)


def test_a_key_whose_counter_is_used_up_seals_nothing_more():
    results = run(direct(), sends("mic"), attach("mic"), {"do": "count-on", "line": "ben", "to": 2 ** 40},
                  frames("mic", *SOUND[:2]), tell("alive"))
    speaker = ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    last, none = out(results[4])
    assert speaker.open(False, last) == (0, 2 ** 40, SOUND[0]) and none is None
    assert results[5]["streams"]["mic"]["dropped"] == {"no key": 1}


def test_a_line_belongs_to_the_people_it_began_with():
    results = run(direct(), direct(SECOND, peer=CAM), direct(SECOND, me=CAM), server(1, SECOND, line="ben"),
                  direct(SECOND, "x", peer=ADA))
    assert results == [SET] + [refused("another line")] * 3 + [refused("malformed")]


@pytest.mark.parametrize("wrong", [
    {"secret": hexed(b"x" * 31)}, {"secret": hexed(b"")}, {"secret": "text"}, {"secret": None}, {"number": 0},
    {"number": -1}, {"number": 1.5}, {"number": "2"}, {"number": 2 ** 31}, {"call": "x"}, {"call": CALL.upper()},
    {"list": hexed(b"x" * 47)}, {"list": None}, {"names": [BEN, CAM]}, {"names": [ADA, BEN, BEN]},
    {"names": [ADA, BEN[:-1]]}, {"names": None}, {"me": "ada"}, {"line": ""}, {"line": 7}, {"kind": "other"},
])
def test_a_malformed_secret_is_refused_and_changes_nothing(wrong):
    good = server(2, SECOND)
    bad = {"do": "tell", "message": {**good["message"], **wrong}}
    results = run(server(1, SECRET), bad, {"do": "held", "line": "room"}, good)
    assert results == [SET, refused("malformed"), [1], SET]


def test_the_bytes_of_a_secret_are_overwritten_once_the_keys_are_made():
    after = run(direct(), {"do": "secret-after"}, direct(), {"do": "secret-after"},
                server(0, SECOND), {"do": "secret-after"})
    assert after[0] == SET and after[4] == refused("malformed")
    assert after[1] == after[3] == after[5] == "00" * 32


def test_the_bytes_of_a_secret_that_comes_as_the_call_ends_are_overwritten_too():
    """One that waits behind another as the call ends is taken no more, and does not stay behind either."""
    late, after = direct(SECOND, "again"), {"do": "secret-after"}
    assert run(direct(), tell("end"), late, after)[1:] == [OK, refused("over"), "00" * 32]
    at_once = {"do": "together", "messages": [step["message"] for step in (direct(), tell("end"), late)]}
    got = run(at_once, after, {"do": "held", "line": "again"})
    assert got == [[refused("over"), OK, refused("over")], "00" * 32, None]


def test_a_counter_whose_frame_failed_to_seal_is_not_given_again():
    """What a platform did with the bytes before it failed is not known, so the counter is spent."""
    results = run(direct(), sends("mic"), attach("mic"), frames("mic", *SOUND[:3]), broken="encrypt fails once")
    first, *others = out(results[3])
    assert first is None
    speaker = ref.Sender(ref.direct_base(SECRET, ADA, BEN))
    assert [speaker.open(False, f)[1] for f in others] == [1, 2]


# ---- A call through a media server: changing secrets ----------------------------------------------------------------

def numbers(result) -> list:
    """The number of the secret each frame that came out was sealed under, None for each that did not."""
    return [item and ref.read_header(item)[0] // 4 for item in out(result)]


@pytest.mark.parametrize("names, moment", [((ADA, BEN), 300), ((ADA, BEN, CAM, DAN), 1000), ((ADA, BEN, DAN), 300)],
                         ids=["a leave", "a join", "both"])
def test_a_sender_moves_to_a_new_secret_after_a_moment(names, moment):
    """Sooner when somebody left. When somebody came nothing is urgent, and whoever has no new secret yet still hears
    the others."""
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), frames("mic", SOUND[0]),
                  server(2, SECOND, names=names), frames("mic", SOUND[0]), wait(moment - 1),
                  frames("mic", SOUND[0]), wait(1), frames("mic", SOUND[0]))
    assert [numbers(results[at]) for at in (3, 5, 7, 9)] == [[1], [1], [1], [2]]


def test_a_leave_soon_after_a_join_does_not_wait_for_it():
    results = run(server(1, SECRET, names=(ADA, BEN)), sends("mic", line="room"), attach("mic"),
                  server(2, SECOND), wait(100), server(3, THIRD, names=(ADA, BEN)), wait(299),
                  frames("mic", SOUND[0]), wait(1), frames("mic", SOUND[0]))
    assert numbers(results[7]) == [1] and numbers(results[9]) == [3]


def test_a_join_soon_after_a_leave_does_not_hold_the_leave_back():
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), server(2, SECOND, names=(ADA, BEN)),
                  wait(100), server(3, THIRD, names=(ADA, BEN, DAN)), wait(200), frames("mic", SOUND[0]),
                  wait(799), frames("mic", SOUND[0]), wait(1), frames("mic", SOUND[0]))
    assert [numbers(results[at]) for at in (7, 9, 11)] == [[2], [2], [3]]


def held(number, line="room"):
    return tell("held", line=line, number=number)


def test_a_sender_moves_to_a_new_secret_at_once_when_everybody_has_it():
    """By the number: the word about another secret changes nothing."""
    everybody = (ADA, BEN, CAM, DAN)
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), server(2, SECOND, names=everybody),
                  held(1), held(3), wait(100), frames("mic", SOUND[0]), held(2), frames("mic", SOUND[0]))
    assert [results[at] for at in (4, 5, 8)] == [{"ok": True}] * 3
    assert numbers(results[7]) == [1] and numbers(results[9]) == [2]


def test_after_a_leave_the_word_that_everybody_has_it_changes_nothing():
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), server(2, SECOND, names=(ADA, BEN)),
                  held(2), wait(299), frames("mic", SOUND[0]), wait(1), frames("mic", SOUND[0]))
    assert numbers(results[6]) == [1] and numbers(results[8]) == [2]


def test_the_word_that_everybody_has_it_never_brings_an_older_secret_back():
    everybody = (ADA, BEN, CAM, DAN)
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), server(2, SECOND, names=everybody),
                  server(3, THIRD, names=everybody), held(3), frames("mic", SOUND[0]), held(2), held(1),
                  frames("mic", SOUND[0]))
    assert numbers(results[6]) == [3] and numbers(results[9]) == [3]


def test_the_word_that_everybody_has_it_is_for_a_call_through_a_media_server():
    refused = {"ok": False, "why": "malformed"}
    results = run(direct(), held(1, line="ben"), held(0), held("1"), held(1, line=7), held(1))
    assert results[1:5] == [refused] * 4 and results[5] == {"ok": True}, "a line not there yet has nothing to change"


def test_people_joining_all_the_time_do_not_hold_a_sender_back():
    for every, behind in ((1000, 1), (500, 2), (200, 3), (20, 3)):
        steps = [server(1, SECRET), sends("mic", line="room"), attach("mic")]
        for number in range(2, 42):
            steps += [wait(every), server(number, hashlib.sha256(b"n%d" % number).digest()), frames("mic", SOUND[0])]
        at = [ref.read_header(out(r)[0])[0] // 4 for r in run(*steps)[5::3]]
        # The newest secret that is a second old, or the oldest of the four still held.
        assert at[5:] == [number - behind for number in range(7, 42)], every


def test_after_a_leave_the_older_secret_is_gone_in_two_seconds():
    """Whoever left knows it, and could speak as anybody with a server's help."""
    ben_old, ben_new = in_room(BEN, 1, SECRET), in_room(BEN, 2, SECOND)
    results = run(server(1, SECRET), hears(line="room"), attach("in"), frames("in", ben_old.seal(0, 0, SOUND[0])),
                  server(2, SECOND, names=(ADA, BEN)), wait(1999), frames("in", ben_old.seal(0, 1, SOUND[1])),
                  wait(1), frames("in", ben_old.seal(0, 2, SOUND[2]), ben_new.seal(0, 0, SOUND[3])),
                  {"do": "held", "line": "room"})
    assert out(results[3]) == [SOUND[0]] and out(results[6]) == [SOUND[1]]
    assert out(results[8]) == [None, SOUND[3]]
    assert results[9] == [2]


def test_an_old_secret_ends_on_time_also_when_the_timers_are_late():
    old = in_room(BEN, 1, SECRET)
    results = run(server(1, SECRET), hears(line="room"), attach("in"), server(2, SECOND, names=(ADA, BEN)),
                  {"do": "wait", "ms": 2000, "timers": False}, frames("in", old.seal(0, 0, SOUND[0])))
    assert out(results[5]) == [None]


@pytest.mark.parametrize("ms, plays", [(1999, True), (2000, False)])
def test_an_old_secret_that_ends_while_a_frame_is_opened_plays_it_no_more(ms, plays):
    """Also when the timers are late: nobody but this frame looks at the clock then."""
    old = in_room(BEN, 1, SECRET).seal(0, 0, SOUND[0])
    results = run(server(1, SECRET), hears(line="room"), attach("in"), server(2, SECOND, names=(ADA, BEN)),
                  {"do": "begin", "stream": "in", "data": old.hex()}, {"do": "wait", "ms": ms, "timers": False},
                  {"do": "finish"})
    assert results[6] == (SOUND[0].hex() if plays else None)


def test_after_a_join_the_older_secret_stays_ten_seconds_and_never_more_than_four():
    ben = in_room(BEN, 1, SECRET)
    everybody = (ADA, BEN, CAM, DAN)
    results = run(server(1, SECRET), hears(line="room"), attach("in"), server(2, SECOND, names=everybody),
                  wait(9999), frames("in", ben.seal(0, 0, SOUND[0])), wait(1), frames("in", ben.seal(0, 1, SOUND[1])))
    assert out(results[5]) == [SOUND[0]] and out(results[7]) == [None]
    many = run(*(server(n, hashlib.sha256(b"m%d" % n).digest()) for n in range(1, 8)), {"do": "held", "line": "room"})
    assert many[-1] == [4, 5, 6, 7]


def test_a_leave_shortens_what_an_earlier_join_allowed_and_a_join_does_not_lengthen_it():
    everybody = (ADA, BEN, CAM, DAN)
    held = {"do": "held", "line": "room"}
    results = run(server(1, SECRET), server(2, SECOND, names=everybody), wait(1000),
                  server(3, THIRD, names=(ADA, BEN, DAN)), wait(1000),
                  server(4, hashlib.sha256(b"four").digest(), names=everybody), held, wait(999), held, wait(2), held)
    assert results[6] == [1, 2, 3, 4] and results[8] == [1, 2, 3, 4]
    assert results[10] == [3, 4]


def test_old_secrets_go_on_time_when_nobody_speaks():
    source = strip_comments(WORKER.read_text(encoding="utf-8"))
    assert "setTimeout(() => line.wipeOld(performance.now())" in source
    # "held" reads what is there and wipes nothing by itself.
    results = run(server(1, SECRET), server(2, SECOND, names=(ADA, BEN)), {"do": "held", "line": "room"},
                  wait(2001), {"do": "held", "line": "room"})
    assert results[2] == [1, 2] and results[4] == [2]


def test_without_a_new_secret_after_a_leave_sending_stops_after_ten_seconds():
    gone = tell("left", line="room", number=2)
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), gone, wait(6000), gone,
                  wait(3999), frames("mic", SOUND[0]), wait(1), frames("mic", SOUND[1]), {"do": "said"},
                  server(2, SECOND, names=(ADA, BEN)), {"do": "said"}, frames("mic", SOUND[2]))
    assert results[3] == OK
    assert None not in out(results[7])
    assert out(results[9]) == [None]
    assert results[10] == [{"op": "paused", "line": "room"}]
    assert results[12] == [{"op": "resumed", "line": "room"}]
    assert None not in out(results[13])


def left(number, line="room"):
    return tell("left", line=line, number=number)


PAUSED, RESUMED = {"op": "paused", "line": "room"}, {"op": "resumed", "line": "room"}


def test_a_newcomer_who_knows_of_a_leave_does_not_send_under_the_older_secret():
    """Whoever left holds it. The leave can be told before the first secret is here, since the two come by different
    ways. This tab has said nothing yet, so it loses nothing by waiting for the next secret."""
    ben = in_room(BEN, 5, SECRET)
    results = run(left(6), sends("mic", line="room"), attach("mic"), hears(line="room"), attach("in"),
                  server(5, SECRET), {"do": "said"}, frames("mic", SOUND[0]), frames("in", ben.seal(0, 0, SOUND[1])),
                  wait(600000), frames("mic", SOUND[0]), server(6, SECOND, names=(ADA, BEN)), {"do": "said"},
                  frames("mic", SOUND[2]))
    assert results[0] == OK and results[5] == SET
    assert results[6] == [PAUSED]
    assert out(results[7]) == [None], "it does not even start"
    assert out(results[8]) == [SOUND[1]], "but it hears those who still talk"
    assert out(results[10]) == [None]
    assert results[12][-1] == RESUMED and numbers(results[13]) == [6]


def test_a_leave_told_before_the_first_secret_counts_from_when_it_was_told():
    ben = in_room(BEN, 5, SECRET)
    results = run(left(6), wait(4000), server(5, SECRET), hears(line="room"), attach("in"), wait(5999),
                  frames("in", ben.seal(0, 0, SOUND[0])), wait(1), frames("in", ben.seal(0, 1, SOUND[1])))
    assert out(results[6]) == [SOUND[0]] and out(results[8]) == [None]
    late = run(left(6), wait(10000), server(5, SECRET), {"do": "held", "line": "room"}, server(6, SECRET))
    assert late[2:] == [refused("left"), None, SET], "a secret that comes when its time is over is not taken at all"


def test_a_leave_told_early_stays_known_when_the_keys_of_the_first_secret_cannot_be_made():
    """Else the next secret from before that leave is taken, long after its time."""
    steps = left(6), server(5, SECRET), wait(10000), server(5, SECOND), server(6, THIRD)
    assert run(*steps, broken="keys fail once") == [OK, refused("failed"), True, refused("left"), SET]
    assert run(left(6), server(5, SECRET), broken="keys fail once")[1] == refused("failed")
    assert run(left(6), server(5, SECRET), server(5, SECOND), broken="keys fail once")[2] == SET, "within its time"


def test_each_of_two_leaves_told_before_the_first_secret_counts():
    """The later word does not wipe out the earlier one, with its deadline, whichever has the higher number."""
    results = run(left(6), wait(9000), left(7), wait(1000), server(5, SECRET), server(6, SECRET))
    assert results[4:] == [refused("left"), SET]
    results = run(left(7), left(6), server(6, SECRET), sends("mic", line="room"), attach("mic"), {"do": "said"},
                  frames("mic", SOUND[0]))
    assert results[5] == [PAUSED] and out(results[6]) == [None]


def test_a_leave_told_before_the_first_secret_says_nothing_about_the_same_or_a_later_one():
    for number in (6, 7):
        results = run(left(6), server(number, SECRET), sends("mic", line="room"), attach("mic"), wait(20000),
                      frames("mic", SOUND[0]), {"do": "said"})
        assert numbers(results[5]) == [number] and results[6] == []


def test_a_leave_on_a_line_to_one_person_is_not_kept():
    """There it means nothing: nobody but the two ever held that secret."""
    results = run(left(2, "ben"), direct(), sends("mic"), attach("mic"), wait(20000), frames("mic", SOUND[0]),
                  left(2, "ben"))
    assert None not in out(results[5]) and results[6] == refused("malformed")


def test_a_forgotten_line_forgets_who_left():
    results = run(left(6), tell("forget", line="room"), server(5, SECRET), {"do": "said"})
    assert results[2] == SET and results[3] == []


@pytest.mark.parametrize("wrong", [{"number": 0}, {"number": "6"}, {"line": ""}, {"line": None}])
def test_a_malformed_leave_is_refused(wrong):
    assert run({"do": "tell", "message": {**left(6)["message"], **wrong}}) == [refused("malformed")]


def test_after_a_stop_nothing_is_ever_sealed_under_the_older_secret():
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), frames("mic", SOUND[0]), left(2),
                  wait(60000), frames("mic", SOUND[0]), server(2, SECOND, names=(ADA, BEN)), {"do": "said"},
                  frames("mic", SOUND[1], SOUND[2]), wait(1000), frames("mic", SOUND[3]))
    assert numbers(results[3]) == [1] and out(results[6]) == [None]
    assert results[8] == [PAUSED, RESUMED]
    assert numbers(results[9]) == [2, 2] and numbers(results[11]) == [2], "from the first frame on"


def test_who_is_silent_waits_for_the_newest_leave_told():
    """Stopped at 2; then somebody leaves with 3. The secret for 2 is held by that person."""
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), left(2), wait(10000), left(3),
                  server(2, SECOND, names=(ADA, BEN, CAM)), frames("mic", SOUND[0]), {"do": "said"},
                  server(3, THIRD, names=(ADA, BEN)), frames("mic", SOUND[0]), {"do": "said"})
    assert results[6] == SET and out(results[7]) == [None] and results[8] == [PAUSED]
    assert numbers(results[10]) == [3] and results[11] == [RESUMED]


def test_after_a_stop_what_the_one_who_left_seals_is_not_played():
    """Whoever left still holds the secret, and could speak as anybody of the call with a media server's help. The
    people of the call have stopped by then, so nothing honest is lost."""
    cam_as_ben = in_room(BEN, 1, SECRET)
    results = run(server(1, SECRET), hears(line="room"), attach("in"), frames("in", cam_as_ben.seal(0, 0, SOUND[0])),
                  left(2), wait(9999), frames("in", cam_as_ben.seal(0, 1, SOUND[1])),
                  {"do": "wait", "ms": 1, "timers": False}, frames("in", cam_as_ben.seal(0, 2, SOUND[2])),
                  wait(3600000), frames("in", cam_as_ben.seal(0, 3, SOUND[3])),
                  server(2, SECOND, names=(ADA, BEN)), frames("in", in_room(BEN, 2, SECOND).seal(0, 0, SOUND[4])))
    assert out(results[3]) == [SOUND[0]] and out(results[6]) == [SOUND[1]]
    assert out(results[8]) == [None] and out(results[10]) == [None]
    assert out(results[12]) == [SOUND[4]]


def test_the_stop_comes_on_time_also_when_nobody_speaks():
    results = run(server(1, SECRET), left(2), wait(9999), {"do": "said"}, {"do": "held", "line": "room"},
                  wait(2), {"do": "said"}, {"do": "held", "line": "room"})
    assert results[3:5] == [[], [1]]
    assert results[6:] == [[PAUSED], []]


def test_after_a_stop_a_lower_number_is_still_refused():
    results = run(server(5, SECRET), left(6), wait(60000), server(5, SECOND), server(4, THIRD), server(5, SECRET))
    assert results[3:] == [refused("number"), refused("number"), refused("used")]


def test_a_frame_with_a_number_this_tab_does_not_know_is_told_once_a_second():
    """The others have a secret this tab knows nothing of: it missed a change. Nobody has vouched for the number, for
    the frame cannot be opened, so it is only a reason to read the list."""
    ben = [in_room(BEN, n, SECOND) for n in range(5, 9)]
    newer = [{"op": "newer", "line": "room", "number": 7}]
    results = run(server(6, SECRET), hears(line="room"), attach("in"),
                  frames("in", ben[0].seal(0, 0, SOUND[0]), ben[1].seal(0, 0, SOUND[0])), {"do": "said"},
                  frames("in", ben[2].seal(0, 0, SOUND[0]), ben[2].seal(0, 1, SOUND[0])), {"do": "said"},
                  wait(999), frames("in", ben[2].seal(0, 2, SOUND[0])), {"do": "said"}, wait(1),
                  frames("in", ben[2].seal(0, 3, SOUND[0])), {"do": "said"}, server(7, SECOND), wait(5000),
                  frames("in", ben[2].seal(0, 4, SOUND[0])), {"do": "said"})
    assert results[4] == []
    assert out(results[5]) == [None, None] and results[6] == newer
    assert results[9] == [] and results[12] == newer
    assert out(results[15]) == [SOUND[0]] and [m["op"] for m in results[16]] == ["opened"]


def test_a_line_to_one_person_knows_no_newer_number():
    results = run(direct(), hears(), attach("in"),
                  frames("in", ref.Sender(ref.direct_base(SECRET, BEN, ADA), 9).seal(0, 0, SOUND[0])), {"do": "said"})
    assert out(results[3]) == [None] and results[4] == []


def test_a_secret_for_an_earlier_change_does_not_end_the_wait_for_a_later_one():
    results = run(server(1, SECRET), sends("mic", line="room"), attach("mic"), left(2), wait(5000), left(3),
                  server(2, SECOND, names=(ADA, BEN)), wait(9999), frames("mic", SOUND[0]), wait(1),
                  frames("mic", SOUND[1]), server(3, THIRD, names=(ADA, BEN)), left(3), wait(20000),
                  frames("mic", SOUND[2]))
    assert None not in out(results[8]) and out(results[10]) == [None] and None not in out(results[14])


# ---- Pictures that build on one another -----------------------------------------------------------------------------

def test_pictures_wait_for_one_that_stands_alone_and_ask_for_it_once_a_second():
    ben = from_ben()
    asked = {"do": "asked", "stream": "see"}
    later = [ben.seal(ref.CAMERA, n, LATER) for n in range(1, 6)]
    results = run(direct(), hears("see", "video"), attach("see"), frames("see", later[0], later[1]), asked,
                  wait(1000), frames("see", later[2]), asked,
                  frames("see", ben.seal(ref.CAMERA, 6, WHOLE), later[3]), wait(5000), frames("see", later[4]), asked)
    assert out(results[3]) == [None, None] and results[4] == 1
    assert out(results[6]) == [None] and results[7] == 2
    assert out(results[8]) == [WHOLE, LATER]
    assert out(results[10]) == [LATER] and results[11] == 2, "nothing was lost, so nothing is asked"


def test_a_sender_asks_its_own_camera_when_a_picture_did_not_leave():
    asked = {"do": "asked", "stream": "cam"}
    results = run(sends("cam", "camera"), attach("cam"), frames("cam", WHOLE, LATER), asked, direct(),
                  frames("cam", LATER, LATER), wait(1000), frames("cam", LATER), asked,
                  frames("cam", WHOLE), wait(1000), frames("cam", LATER, b"", LATER), asked)
    assert out(results[2]) == [None, None] and results[3] == 1
    assert None not in out(results[5]) and None not in out(results[7]) and results[8] == 2
    assert [item is None for item in results[11]] == [False, True, False]
    assert results[12] == 2, "all left since the last one that stands alone, so nothing is asked"
    # The camera is off for one picture, and the browser does not know that the others miss it.
    results = run(direct(), sends("cam", "camera"), attach("cam"), frames("cam", WHOLE), sends("cam", None),
                  frames("cam", LATER), sends("cam", "camera"), asked, frames("cam", LATER), asked)
    assert (results[7], results[9]) == (0, 1) and None not in out(results[8])


def test_a_sender_that_starts_in_the_middle_of_a_line_of_pictures_asks_for_a_whole_one():
    """After a worker that ended, the next one gets a camera that is already running."""
    asked = {"do": "asked", "stream": "cam"}
    results = run(direct(), sends("cam", "camera"), attach("cam"), frames("cam", LATER, LATER), asked,
                  frames("cam", WHOLE, LATER), asked)
    assert out(results[3]) == [None, None] and results[4] == 1
    assert None not in out(results[5]) and results[6] == 1


def test_the_counts_tell_the_bytes_that_were_sent():
    ben = from_ben()
    good, bad = ben.seal(0, 0, SOUND[0]), b"\x00short"
    results = run(direct(), sends("mic"), attach("mic"), hears(), attach("in"),
                  frames("mic", SOUND[0], b"", SOUND[1]), frames("in", good, bad, b""), tell("alive"))
    counts = results[7]["streams"]
    left = [item for item in out(results[5]) if item is not None]
    assert len(left) == 2 and counts["mic"]["bytes"] == sum(map(len, left)) > len(SOUND[0]) + len(SOUND[1])
    assert counts["in"]["bytes"] == len(good) + len(bad)
    assert counts["in"]["dropped"] == {"not sealed": 1, "empty": 1}, "a browser that measures the line sends empty ones"


def test_a_picture_lost_here_is_asked_for_and_the_others_go_on():
    ben = from_ben()
    asked = {"do": "asked", "stream": "see"}
    results = run(direct(), hears("see", "video"), attach("see"), frames("see", ben.seal(ref.CAMERA, 0, WHOLE)),
                  frames("see", LATER, ben.seal(ref.CAMERA, 1, LATER)), asked,
                  frames("see", ben.seal(ref.CAMERA, 1, LATER)), wait(1000),
                  frames("see", ben.seal(ref.CAMERA, 2, LATER)), asked,
                  frames("see", ben.seal(ref.CAMERA, 3, WHOLE)), wait(1000),
                  frames("see", ben.seal(ref.CAMERA, 4, LATER), ben.seal(ref.CAMERA, 4, LATER)), wait(1000),
                  frames("see", ben.seal(ref.CAMERA, 5, LATER)), asked)
    assert out(results[4]) == [None, LATER] and results[5] == 1
    assert results[9] == 2, "asked again, for the first request can be lost as well"
    assert out(results[12]) == [LATER, None]
    assert results[15] == 2, "a repeat is no loss"


# ---- Whether this browser can do it ---------------------------------------------------------------------------------

@pytest.mark.parametrize("broken, works", [
    (None, True), ("encrypt throws", False), ("encrypt lies", False), ("decrypt accepts", False),
    ("nothing else covered", False),
])
def test_the_worker_tries_itself_on_the_rfcs_frame(broken, works):
    [answer] = run(tell("try", format=1, messages=1), broken=broken)
    assert answer == {"ok": works, "format": 1, "messages": 1}


@pytest.mark.parametrize("versions", [{}, {"format": 2, "messages": 1}, {"format": 1, "messages": 2},
                                  {"format": "1", "messages": 1}])
def test_a_page_of_another_version_is_told_so(versions):
    """A page from before an update gets the new worker at its next call."""
    assert run(tell("try", **versions)) == [{**refused("version"), "format": 1, "messages": 1}]


def test_an_unknown_message_is_refused():
    assert run(tell("open the door")) == [refused("unknown")]


def test_the_worker_loads_nothing_and_sends_nothing_anywhere_but_to_its_page():
    source = strip_comments(WORKER.read_text(encoding="utf-8"))
    ways = (r"importScripts|\bimport\s*\(|\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|WebTransport|sendBeacon|"
            r"BroadcastChannel|indexedDB|\bcaches\b|console\.|\beval\s*\(|new\s+Function|new\s+Worker|navigator")
    assert not re.search(ways, source)
    assert re.search(ways, "fetch('/x')") and re.search(ways, "importScripts('x')")
    assert source.count("postMessage(") == 1


def test_no_frame_goes_on_that_was_not_sealed_or_opened():
    """One place hands a frame on, and only behind bytes made here."""
    source = strip_comments(WORKER.read_text(encoding="utf-8"))
    assert source.count("enqueue(") == 1
    before = source[:source.index("controller.enqueue(frame)")]
    assert before.rstrip().endswith("+= 1;")
    assert re.search(r"if \(made instanceof Uint8Array\) \{[^{}]*\Z", before)
    assert "frame.data = made.buffer;" in before
