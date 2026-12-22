"""What a page checks about a call before anything goes over it (static/js/call_crypto.js), run in Node: which session
texts are taken, how the other side's text is made to ask for sound in frames of one size, and when this page can make
encrypted calls at all. In real browsers: tests/test_ui_calls_encrypted.py.
"""
import json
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
const context = vm.createContext({ window, navigator: { userAgent: (page && page.browser) || '' } });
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


def test_whether_a_connection_says_even_sound_is_read_from_the_browser():
    even, other = (ask("evenSound", text(TOP, SOUND, PICTURE, DATA))[0], text(TOP, SOUND, PICTURE, DATA))
    assert ask("saysEven", {"currentRemoteDescription": {"sdp": even}}, {"remoteDescription": {"sdp": even}},
               {"currentRemoteDescription": {"sdp": other}}, {"currentRemoteDescription": None}) == \
        [True, True, False, False]
    assert ask("saysEven", {"remoteDescription": {"sdp": even.replace("cbr=1", "cbr=10")}}) == [False]


ALL = {"primitives": True, "transform": True, "sender": True, "receiver": True, "browser": "Chrome/141.0"}


@pytest.mark.parametrize("without, mode", [
    ({}, "sealed"), ({"primitives": False}, "plain"), ({"primitives": False, "transform": False}, "plain"),
    ({"transform": False}, "cannot"), ({"sender": False}, "cannot"), ({"receiver": False}, "cannot"),
    ({"browser": "Mozilla/5.0 Gecko/20100101 Firefox/141.0"}, "cannot"),
    ({"browser": "Mozilla/5.0 Gecko/20100101 Firefox/142.0"}, "sealed"),
])
def test_which_kind_of_call_a_page_makes(without, mode):
    assert ask("mode", None, page={**ALL, **without}) == [mode]


# One beat of the watch over a call, with what the browser says it sent and what the worker says it sealed at each look.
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
seal.beat().then(() => process.stdout.write(JSON.stringify([said, link.over])));
"""


def _beat(*looks):
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, "-e", BEAT], input=json.dumps(looks), capture_output=True, text=True,
                          encoding="utf-8", cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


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
