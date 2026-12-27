"""What a page checks about a call before anything goes over it (static/js/call_crypto.js), run in Node: which session
texts are taken, how the other side's text is made to ask for sound in frames of one size, and when this page can make
encrypted calls at all. In real browsers: tests/test_ui_calls_encrypted.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

HARNESS = """
const fs = require('fs');
const vm = require('vm');
const { page, call, values } = JSON.parse(fs.readFileSync(0, 'utf8'));
const window = {};
const type = (...names) => { const T = class {}; names.forEach((n) => { T.prototype[n] = null; }); return T; };
if (page) {
    window.Worker = type();
    if (page.transform) window.RTCRtpScriptTransform = type();
    window.RTCRtpSender = page.sender ? type('transform') : type();
    window.RTCRtpReceiver = page.receiver ? type('transform') : type();
    window.RTCRtpTransceiver = type('setCodecPreferences');
    window.RTCCertificate = type('getFingerprints');
    window.RTCPeerConnection = Object.assign(type(), { generateCertificate() {} });
    if (page.primitives) window.CallPrimitives = {};
}
const context = vm.createContext({ window, navigator: { userAgent: (page && page.browser) || '' },
    ...(page && page.keys ? { CallKeys: {} } : {}) });
vm.runInContext(fs.readFileSync('static/js/call_crypto.js', 'utf8'), context);
const out = values.map((v) => window.CallCrypto[call](v));
process.stdout.write(JSON.stringify(out));
"""


def ask(call: str, *values, page=None):
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, "-e", HARNESS], input=json.dumps({"page": page, "call": call, "values": values}),
                          capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


TOP = ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0 1 2",
       "a=fingerprint:sha-256 " + ":".join(["AB"] * 32)]
SOUND = ["m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0", "a=mid:0", "a=sendrecv", "a=rtpmap:111 opus/48000/2",
         "a=fmtp:111 minptime=10;useinbandfec=1"]
PICTURE = ["m=video 9 UDP/TLS/RTP/SAVPF 96 97", "a=mid:1", "a=sendrecv", "a=rtpmap:96 VP8/90000",
           "a=rtpmap:97 rtx/90000", "a=fmtp:97 apt=96"]
DATA = ["m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "a=mid:2", "a=sctp-port:5000"]


def text(*parts, end="\r\n") -> str:
    return "".join(line + end for part in parts for line in part)


def test_the_text_of_a_call_is_taken_however_its_lines_end():
    assert ask("fits", text(TOP, SOUND, PICTURE, DATA), text(TOP, SOUND, PICTURE, DATA, end="\n")) == [True, True]


@pytest.mark.parametrize("parts", [
    (TOP, SOUND, PICTURE, DATA, SOUND),                                             # a second line of sound
    (TOP, SOUND, PICTURE, DATA, PICTURE),
    (TOP, SOUND, PICTURE, DATA, DATA),
    (TOP, SOUND, PICTURE),                                                          # one missing
    (TOP, SOUND, DATA),
    (TOP,),
    (TOP, PICTURE, SOUND, DATA),                                                    # another order
    (TOP, DATA, SOUND, PICTURE),
    (TOP, SOUND, PICTURE, DATA, ["m=text 9 UDP/TLS/RTP/SAVPF 98", "a=rtpmap:98 t140/1000"]),
    (TOP, SOUND, PICTURE, DATA, [" m=audio 9 UDP/TLS/RTP/SAVPF 111"]),              # hidden from a careless reader
    (TOP, SOUND, PICTURE, DATA, ["M=audio 9 UDP/TLS/RTP/SAVPF 111"]),
    (TOP, SOUND, PICTURE + ["a=simulcast:recv h;l", "a=rid:h recv", "a=rid:l recv"], DATA),
    (TOP, SOUND, PICTURE + ["a=rid:h recv"], DATA),
    # Codecs a call does not use, or a number that says no codec by name.
    (TOP, ["m=audio 9 UDP/TLS/RTP/SAVPF 111 0"] + SOUND[1:], PICTURE, DATA),
    (TOP, ["m=audio 9 UDP/TLS/RTP/SAVPF 0"] + SOUND[1:4], PICTURE, DATA),
    (TOP, SOUND + ["a=rtpmap:0 PCMU/8000"], PICTURE, DATA),
    (TOP, SOUND, [line.replace("VP8", "H264") for line in PICTURE], DATA),
    (TOP, SOUND, PICTURE + ["a=rtpmap:98 ulpfec/90000"], DATA),
])
def test_a_text_that_says_anything_else_is_not_taken(parts):
    assert ask("fits", text(*parts)) == [False]


def test_a_text_whose_lines_could_be_cut_in_two_ways_is_not_taken():
    good = text(TOP, SOUND, PICTURE, DATA)
    cuts = [good.replace("a=mid:2", f"a=mid:2{c}m=audio 9 UDP/TLS/RTP/SAVPF 111") for c in "\r\0\u2028\u2029"]
    assert ask("fits", *cuts, None, 7, "") == [False] * 7


def _sound_says(sdp: str) -> list:
    return [line for line in sdp.split("\r\n") if line.startswith("a=fmtp:111")]


def test_the_other_sides_text_asks_for_sound_in_frames_of_one_size():
    ways = [SOUND, SOUND[:-1], SOUND[:-1] + ["a=fmtp:111 usedtx=1;cbr=0; maxaveragebitrate=510000;stereo=1"]]
    texts = ask("evenSound", *(text(TOP, way, PICTURE, DATA) for way in ways))
    assert [_sound_says(one) for one in texts] == [
        ["a=fmtp:111 minptime=10;useinbandfec=1;cbr=1;maxaveragebitrate=32000"],
        ["a=fmtp:111 cbr=1;maxaveragebitrate=32000"],
        ["a=fmtp:111 stereo=1;cbr=1;maxaveragebitrate=32000"],
    ]
    # Everything else stands as it was, and what is made is still a call's text.
    first = text(TOP, SOUND, PICTURE, DATA).split("\r\n")
    assert [line for line in texts[0].split("\r\n") if "fmtp:111" not in line] == \
        [line for line in first if "fmtp:111" not in line]
    assert ask("fits", *texts) == [True] * 3


LOUD = ["a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level", "a=extmap:14 urn:ietf:params:rtp-hdrext:sdes:mid",
        "a=extmap:2/sendonly urn:ietf:params:rtp-hdrext:csrc-audio-level level=1", "A=EXTMAP:3 URN:x:SSRC-AUDIO-LEVEL",
        "a=extmap:4 urn:ietf:params:rtp-hdrext:encrypt urn:ietf:params:rtp-hdrext:ssrc-audio-level vad=on"]


@pytest.mark.parametrize("end", ["\r\n", "\n"])
def test_how_loud_a_person_speaks_is_taken_out_of_the_other_sides_text(end):
    loud = text(TOP + LOUD, SOUND + LOUD, PICTURE + LOUD, DATA, end=end)
    plain = text(TOP + LOUD[1:2], SOUND + LOUD[1:2], PICTURE + LOUD[1:2], DATA, end=end)
    got, same = ask("taken", loud, plain)
    # Every other line stays, and the sound is asked for in frames of one size as well.
    assert got == same and "audio-level" not in got.lower() and got.count("sdes:mid") == 3
    assert [same] == ask("evenSound", plain) and "cbr=1" in got
    assert ask("fits", got) == [True]


# As Firefox 153 writes the pictures of a call that takes VP8 only: the other codecs are out of its list, and still it
# says what it could do with them. Chromium takes no such text.
FIREFOX_PICTURE = [
    "m=video 0 UDP/TLS/RTP/SAVPF 120 124", "c=IN IP4 0.0.0.0", "a=bundle-only", "a=sendrecv",
    "a=extmap:3 urn:ietf:params:rtp-hdrext:sdes:mid", "a=fmtp:120 max-fs=12288;max-fr=60", "a=fmtp:124 apt=120",
    "a=mid:1", *(f"a=rtcp-fb:{number} {can}" for number in (120, 121, 99, 123, 122)
                 for can in ("nack", "nack pli", "ccm fir", "goog-remb", "transport-cc")),
    "a=rtcp-mux", "a=rtcp-rsize", "a=rtpmap:120 VP8/90000", "a=rtpmap:124 rtx/90000", "a=setup:actpass"]


@pytest.mark.parametrize("end", ["\r\n", "\n"])
def test_lines_about_codecs_that_the_text_does_not_list_are_taken_out(end):
    sent = text(TOP, SOUND, FIREFOX_PICTURE + ["a=rtcp-fb:* nack"], DATA + ["a=fmtp:5000 x=1"], end=end)
    strays = [line for line in sent.split(end) if re.match("a=rtcp-fb:(121|99|123|122) ", line)]
    assert len(strays) == 20 and ask("fits", sent) == [True]
    got = ask("taken", sent)[0]
    # Those lines and no others; and a number listed for the sound is not one listed for the pictures.
    assert got == ask("evenSound", "".join(line + end for line in sent.split(end)[:-1] if line not in strays))[0]
    other = ask("taken", text(TOP, SOUND, PICTURE + ["a=rtcp-fb:111 nack", "a=fmtp:111 a=1"], DATA, end=end))[0]
    assert "rtcp-fb:111" not in other and "fmtp:111 a=1" not in other and "fmtp:111 minptime" in other


def test_whether_a_connection_says_even_sound_is_read_from_the_browser():
    even, other = (ask("evenSound", text(TOP, SOUND, PICTURE, DATA))[0], text(TOP, SOUND, PICTURE, DATA))
    assert ask("saysEven", {"currentRemoteDescription": {"sdp": even}}, {"remoteDescription": {"sdp": even}},
               {"currentRemoteDescription": {"sdp": other}}, {"currentRemoteDescription": None}) == \
        [True, True, False, False]
    assert ask("saysEven", {"remoteDescription": {"sdp": even.replace("cbr=1", "cbr=10")}}) == [False]


ALL = {"primitives": True, "keys": True, "transform": True, "sender": True, "receiver": True, "browser": "Chrome/141.0"}


NO_FILE, UNSUPPORTED = "a file is missing", "This browser can't make encrypted calls"


@pytest.mark.parametrize("without, why", [
    ({}, None), ({"primitives": False}, NO_FILE), ({"primitives": False, "transform": False}, NO_FILE),
    ({"keys": False}, NO_FILE),
    ({"transform": False}, UNSUPPORTED), ({"sender": False}, UNSUPPORTED), ({"receiver": False}, UNSUPPORTED),
    ({"browser": "Mozilla/5.0 Gecko/20100101 Firefox/141.0"}, UNSUPPORTED),
    ({"browser": "Mozilla/5.0 Gecko/20100101 Firefox/142.0"}, None),
])
def test_a_page_that_cannot_encrypt_a_call_makes_none_and_says_why(without, why):
    [said] = ask("lacks", None, page={**ALL, **without})
    assert said is None if why is None else why in said


# Whether a call can be made here, tried: the worker answers as it is told to, and the cryptography has checked itself
# or not. What is said to the person, and whether the worker was let go.
TRIED = """
const fs = require('fs');
const vm = require('vm');
const { worker, failed } = JSON.parse(fs.readFileSync(0, 'utf8'));
const type = (...names) => { const T = class {}; names.forEach((n) => { T.prototype[n] = null; }); return T; };
let gone = 0;
const window = { RTCRtpScriptTransform: type(), RTCRtpSender: type('transform'), RTCRtpReceiver: type('transform'),
    RTCRtpTransceiver: type('setCodecPreferences'), RTCCertificate: type('getFingerprints'),
    RTCPeerConnection: Object.assign(type(), { generateCertificate() {} }),
    CallPrimitives: { ready: async () => { if (failed) throw failed; } } };
class Worker {
    postMessage({ id }) { setImmediate(() => this.onmessage({ data: { op: 'answer', id, ...worker } })); }
    terminate() { gone += 1; }
}
window.Worker = Worker;
const context = vm.createContext({ window, Worker, navigator: {}, CallKeys: {}, performance, setTimeout, clearTimeout,
    setInterval, clearInterval, safeMessageForCode: (code, flow) => `${code} for a ${flow}` });
vm.runInContext(fs.readFileSync('static/js/call_crypto.js', 'utf8'), context);
window.CallCrypto.whyNot().then((said) => process.stdout.write(JSON.stringify([said, gone])));
"""


@pytest.mark.parametrize("worker, failed, said", [
    ({}, None, None),
    ({}, {"isCryptoError": True, "code": "CRYPTO_UNAVAILABLE"}, "CRYPTO_UNAVAILABLE for a call"),
    ({}, {"isCryptoError": True, "code": "CRYPTO_NOT_LOADED"}, "CRYPTO_NOT_LOADED for a call"),
    ({}, {"name": "TypeError"}, "a file is missing"),
    ({"ok": False}, None, "a file is missing"),
    ({"format": 2}, None, "Reload it, then call."),
], ids=["good", "wrong check", "not loaded", "broken", "worker says no", "worker of another release"])
def test_a_check_of_the_cryptography_that_failed_means_no_call(worker, failed, said):
    node = shutil.which("node")
    assert node, "these tests need Node"
    told = {"worker": {"ok": True, "format": 1, "messages": 1, **worker}, "failed": failed}
    done = subprocess.run([node, "-e", TRIED], input=json.dumps(told), capture_output=True, text=True,
                          encoding="utf-8", cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    got, gone = json.loads(done.stdout)
    assert gone == 1 and (got is None if said is None else said in got), (got, gone)


# The watch over a call, beat by beat, with what the browser says it sent and what the worker says it sealed at each
# look.
BEAT = """
const fs = require('fs');
const vm = require('vm');
const looks = JSON.parse(fs.readFileSync(0, 'utf8'));
const window = {};
const context = vm.createContext(
    { window, navigator: {}, performance, clearTimeout, setTimeout: (go) => setImmediate(go) });
vm.runInContext(fs.readFileSync('static/js/call_crypto.js', 'utf8'), context);
const { Seal } = window.CallCrypto;
const seal = Object.create(Seal.prototype);
const pc = { getStats: async () => {
    const [sent] = looks[0];
    if (!sent) throw new Error('no numbers');
    return new Map([['a', { type: 'outbound-rtp', kind: 'audio', bytesSent: sent.bytes }],
        ['v', { type: 'outbound-rtp', kind: 'video', framesSent: sent.pictures }]]);
} };
const said = [];
Object.assign(seal, { on: { trouble: (why) => said.push(why) }, links: new Set(), over: false, missed: 0 });
const link = seal.link(pc);
seal.frames = { tell: async () => {
    const [, sealed] = looks.length > 1 ? looks.shift() : looks[0];
    return sealed && { ok: true, streams: {
        [link.stream('audio', 'send')]: { bytes: sealed.bytes, sealed: 1, dropped: {} },
        [link.stream('video', 'send')]: { bytes: 0, sealed: sealed.pictures, dropped: { late: sealed.dropped || 0 } },
    } };
} };
(async () => {
    // As many beats as there is something to look at; then what was said, and after how many looks.
    const all = looks.length;
    do await seal.beat(); while (looks.length > 1 && !said.length);
    process.stdout.write(JSON.stringify([said, link.over, all - looks.length]));
})();
"""


def _beat(*looks):
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, "-e", BEAT], input=json.dumps(looks), capture_output=True, text=True,
                          encoding="utf-8", cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    said, over, _beat.looks = json.loads(done.stdout)
    return [said, over]


def _at(sent, sealed):
    """What the browser sent and what the worker sealed, each as bytes of sound and pictures."""
    return [dict(zip(("bytes", "pictures"), sent)), dict(zip(("bytes", "pictures", "dropped"), sealed))]


def test_a_picture_on_its_way_to_the_worker_is_no_alarm():
    fine = [[], False]
    assert _beat(_at((900, 7), (900, 7))) == fine
    assert _beat(_at((900, 7), (950, 6)), _at((950, 8), (990, 7)), _at((990, 9), (990, 9))) == fine
    # One the worker dropped was counted by the browser, and never left.
    assert _beat(_at((900, 7), (900, 6, 1))) == fine


def test_one_picture_or_a_little_sound_past_the_worker_is_an_alarm():
    alarm = [["alarm"], True]
    assert _beat(*[_at((900 + n, 8 + n), (900 + n, 7 + n)) for n in range(12)]) == alarm
    assert _beat(*[_at((901 + n, 7), (900 + n, 7)) for n in range(12)]) == alarm


def _sound(seconds, past_every=None, from_second=0):
    """A call's sound looked at ten times a second, 50 frames of 190 bytes each, up to two of them on their way from the
    worker to the browser's count; and one in ``past_every`` that the worker never had."""
    out = []
    for n in range(seconds * 10):
        frames = n * 5
        past = max(0, frames - from_second * 50) // past_every if past_every else 0
        out.append(_at((190 * (frames - n % 3), 0), (190 * (frames - past), 0)))
    return out


def test_the_counts_are_held_against_each_other_for_as_long_as_the_call_lasts():
    assert _beat(*_sound(120)) == [[], False]
    # A minute in which all fits, then nothing goes through the worker any more.
    assert _beat(*_sound(60), *[_at((190 * (3000 + 5 * n), 0), (190 * 3000, 0)) for n in range(40)]) == \
        [["alarm"], True]
    assert 600 < _beat.looks < 620


def test_one_frame_in_a_hundred_past_the_worker_is_found_also_late_in_a_call():
    assert _beat(*_sound(60, past_every=100)) == [["alarm"], True]
    assert _beat.looks < 10 * 10
    assert _beat(*_sound(120, past_every=100, from_second=60)) == [["alarm"], True]
    assert 60 * 10 < _beat.looks < 70 * 10


def test_a_browser_that_does_not_say_what_it_sent_ends_the_call_in_the_end():
    fits, silent = _at((900, 0), (900, 0)), _at((900, 0), (900, 0))
    silent[0] = None
    # Three times in a row is nothing yet, and one answer in between begins the count anew.
    assert _beat(*[silent] * 3, fits, *[silent] * 3, fits, fits) == [[], False]
    assert _beat(fits, *[silent] * 4, fits, fits) == [["worker"], True]


# One connection with a browser that does what it is told, and a worker that leaves some messages without an answer. The
# steps are run one after the other; what went on the senders, what the worker was told of each stream and what was said
# of the call comes back.
LINK = """
const fs = require('fs');
const vm = require('vm');
const { steps, silent, after } = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = { on: [], told: [], said: [], stands: [] };
const window = {};
const context = vm.createContext({
    window, navigator: {}, performance, clearTimeout, setTimeout: (go) => setImmediate(go),
    RTCRtpScriptTransform: class {}, RTCRtpReceiver: { getCapabilities: () => ({ codecs: [] }) },
});
vm.runInContext(fs.readFileSync('static/js/call_crypto.js', 'utf8'), context);
const { Seal } = window.CallCrypto;
const line = (kind) => ({
    receiver: { track: { kind } }, setCodecPreferences() {},
    sender: { track: null, async replaceTrack(track) { out.on.push([kind, track]); } },
});
const lines = [line('audio'), line('video')];
const pc = { getTransceivers: () => lines, getStats: async () => new Map(), currentRemoteDescription: null };
const seal = Object.create(Seal.prototype);
Object.assign(seal, { on: { trouble: (why) => out.said.push(why) }, links: new Set(), over: false, missed: 0,
    tab: { name: 'me' } });
let count = 0;
seal.frames = { worker: {}, tell: async (m) => {
    if (m.op === 'alive') return { ok: true, streams: {} };
    if (m.op !== 'stream' || m.side !== 'send') return { ok: true };
    count += 1;
    const answers = !silent.includes(count) && (after === null || count <= after);
    out.told.push([m.media, m.source, m.even, answers]);
    return answers ? { ok: true } : null;
} };
(async () => {
    const link = seal.link(pc);
    const doing = {
        carry: () => link.carry(), flow: () => link.flow(), beat: () => seal.beat(),
        unlock: () => link.unlock(new Uint8Array(32), 'them'), put: (...what) => link.put(...what),
        even: (sdp) => { pc.currentRemoteDescription = { sdp }; },
        // The second wish comes while the first is still being carried out.
        twice: async (one, two) => {
            const real = lines[1].sender.replaceTrack;
            lines[1].sender.replaceTrack = async (track) => {
                lines[1].sender.replaceTrack = real;
                link.put(...two);
                return real(track);
            };
            await link.put(...one);
        },
    };
    for (const [what, ...more] of steps) {
        await doing[what](...more);
        await link.turns;
        out.stands.push(link.stands('audio') && link.stands('video'));
    }
    process.stdout.write(JSON.stringify(out));
})();
"""
READY = [["carry"], ["unlock"], ["put", "audio", "mic", "microphone"], ["put", "video", "cam", "camera"], ["flow"]]


def _link(*steps, silent=(), after=None):
    """``silent``: which of the messages about what is sent get no answer; ``after``: none after so many."""
    node = shutil.which("node")
    assert node, "these tests need Node"
    given = {"steps": READY + list(steps), "silent": list(silent), "after": after}
    done = subprocess.run([node, "-e", LINK], input=json.dumps(given), capture_output=True, text=True,
                          encoding="utf-8", cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _last(out, media):
    return [one for one in out["told"] if one[0] == media and one[3]][-1][1:3]


def test_an_answer_of_the_worker_that_does_not_come_is_asked_for_again():
    out = _link(["beat"])
    assert out["told"][2:] == [["audio", "microphone", False, True], ["video", "camera", False, True]]
    assert out["on"] == [["audio", "mic"], ["video", "cam"]] and out["stands"][-2:] == [True, True]

    # Of the microphone: its track is on, and the next beat tells the worker again.
    out = _link(["beat"], ["beat"], silent=[3])
    assert out["stands"][-3:] == [False, True, True] and _last(out, "audio") == ["microphone", False]
    assert out["on"].count(["audio", "mic"]) == 1 and out["said"] == []

    # Between a camera and a screen: the screen goes on only once the worker has let go of the camera.
    out = _link(["put", "video", "screen", "screen"], ["beat"], silent=[5])
    assert out["told"][4:] == [["video", None, False, False], ["video", None, False, True],
                               ["video", "screen", False, True]]
    assert out["on"][-1] == ["video", "screen"] and out["on"].count(["video", "screen"]) == 1
    assert out["stands"][-2:] == [False, True] and out["said"] == []


def test_a_picture_that_is_to_end_comes_off_whether_or_not_the_worker_answers():
    out = _link(["put", "video", None, None], silent=[5])
    assert out["on"][-1] == ["video", None] and out["stands"][-1] is False


def test_the_worker_is_told_again_when_the_sound_became_even():
    even = ask("taken", text(TOP, SOUND, PICTURE, DATA))[0]
    out = _link(["even", even], ["flow"], ["beat"], silent=[5])
    assert out["told"][4:] == [["audio", "microphone", True, False], ["audio", "microphone", True, True]]
    assert out["stands"][-3:] == [False, False, True]


def test_a_track_is_never_named_as_what_the_page_wants_next():
    out = _link(["twice", ["video", "cam 2", "camera"], ["video", "screen", "screen"]])
    # The camera's track went on while the page came to want the screen: until that one is on, nothing is said of it.
    assert out["on"][-2:] == [["video", "cam 2"], ["video", "screen"]]
    assert [one[1] for one in out["told"][4:]] == [None, "screen"] and out["stands"][-1]


def test_what_never_gets_on_its_way_ends_the_call_and_says_so():
    beats = [["beat"]] * 3
    assert _link(*beats, after=2)["said"] == []
    assert _link(*beats, ["beat"], after=2)["said"] == ["worker"]


def test_a_worker_that_takes_no_stream_ends_the_call_before_anything_is_on():
    out = _link(after=0)
    assert out["said"] == ["worker"] and {track for _, track in out["on"]} == {None}


# A call that ends: with its keys made, twice over, and while they are being made. ``left``: how often the keys were
# dropped. Dropping them may fail (a provider that broke), which is nobody's error to see.
END = """
const fs = require('fs');
const vm = require('vm');
const out = { left: [], stopped: 0, loose: 0 };
process.on('unhandledRejection', () => { out.loose += 1; });
const window = { CallPrimitives: {} };
const tab = (name, fails) => ({ name, leave: async () => { out.left.push(name); if (fails) throw new Error('broken'); } });
let making = null;
const context = vm.createContext({ window, navigator: {}, performance, setTimeout, clearTimeout, clearInterval,
    CallKeys: { join: () => new Promise((done) => { making = done; }) } });
vm.runInContext(fs.readFileSync('static/js/call_crypto.js', 'utf8'), context);
const made = () => Object.assign(Object.create(window.CallCrypto.Seal.prototype), { on: {}, links: new Set(), over: false,
    tab: null, timer: null, frames: { stop: () => { out.stopped += 1; } } });
(async () => {
    const whole = made();
    const joined = whole.join('a call');
    making(tab('whole'));
    out.joined = (await joined).name;
    whole.end();
    whole.end();
    const early = made();
    const coming = early.join('another');
    early.end();
    making(tab('early', true));
    out.given = await coming;
    await new Promise((done) => { setTimeout(done, 20); });
    process.stdout.write(JSON.stringify(out));
})();
"""


def test_a_call_that_ends_drops_its_keys_once_also_while_they_are_being_made():
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, "-e", END], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60,
                          check=False)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"joined": "whole", "given": None, "left": ["whole", "early"], "stopped": 2,
                                       "loose": 0}


def test_there_is_no_other_kind_of_call_than_an_encrypted_one():
    """The page is given the cryptography by one file of its own, loaded before those that make calls; none of these
    knows a call without it, and the vault takes no page that says nothing of it."""
    script = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "static").rglob("*.js")}
    assert [name for name, text in script.items() if re.search(r"'CallPrimitives'|CallPrimitives\s*=[^=]", text)] == \
        ["call_primitives.js"]
    page = (ROOT / "static/index.html").read_text(encoding="utf-8")
    loaded = [page.index(f"/static/js/{name}.js") for name in
              ("crypto_providers", "ecc_crypto", "call_primitives", "call_crypto", "calls", "group_calls")]
    assert loaded == sorted(loaded)
    for name in ("call_crypto.js", "calls.js", "group_calls.js", "group_call_crypto.js"):
        assert not re.search(r"['\"]plain['\"]|\bmode\(\)", script[name]), name
    from app.core import call_keys
    assert call_keys.REQUIRED is True
