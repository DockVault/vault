"""What two browsers in a call really send, looked at from outside their pages, for tests/test_ui_calls_private.py.

- ``Sources`` writes the sound and the picture each person's fake microphone and camera give: a melody of two notes of
  their own, and a board of 16 coloured fields of their own. Whoever has a readable copy finds them again.
- ``open_browser`` starts a browser of its own for each person, which writes down each packet as it leaves and as it
  comes, below every page: before the browser's own encryption of the connection, after it was taken off. ``packets``
  reads them back.
- ``Bench`` is a page that is not the app's: it decodes frames with the browser's own decoders and says how much of a
  melody or a board is in them.
"""
import base64
import json
import os
import re
import struct
import time
import wave
from array import array
from dataclasses import dataclass
from math import pi, sin
from pathlib import Path

from _call_page import primitives_script
from conftest import BASE_URL

RATE = 48000
BLOCK = 1024
# Notes that fall on whole numbers of waves in a block, so that a note is found in one place.
NOTES = {"ada": (15, 36), "bob": (22, 52)}
FIELDS = {
    "ada": [(200, 60, 180), (60, 200, 90), (150, 128, 128), (90, 90, 220), (220, 128, 60), (40, 150, 150),
            (180, 200, 128), (110, 60, 60), (70, 128, 200), (230, 110, 140), (130, 180, 60), (50, 100, 100),
            (160, 90, 200), (100, 220, 128), (210, 160, 90), (80, 70, 170)],
    "bob": [(60, 180, 70), (210, 90, 200), (80, 60, 128), (170, 200, 60), (50, 128, 210), (190, 70, 90),
            (100, 90, 190), (220, 190, 110), (140, 60, 220), (70, 210, 160), (200, 120, 70), (120, 160, 200),
            (45, 80, 60), (180, 60, 150), (90, 180, 210), (230, 128, 128)],
}
WIDTH, HEIGHT = 640, 360


class Sources:
    def __init__(self, folder: Path):
        self.folder = folder
        for who in NOTES:
            self._sound(who)
            self._picture(who)

    def sound(self, who: str) -> Path:
        return self.folder / f"{who}.wav"

    def picture(self, who: str) -> Path:
        return self.folder / f"{who}.y4m"

    def _sound(self, who: str):
        """Each note for 0.3 s, then 0.1 s of quiet: a note that never stops is taken for noise and filtered out."""
        long, quiet = int(RATE * 0.3), int(RATE * 0.1)
        out = array("h")
        for turn in range(24):
            step = 2 * pi * NOTES[who][turn % 2] / BLOCK
            out.extend(int(12000 * sin(step * n)) for n in range(long))
            out.extend([0] * quiet)
        with wave.open(str(self.sound(who)), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(RATE)
            w.writeframes(out.tobytes())

    def _picture(self, who: str):
        planes = []
        for plane, (w, h) in enumerate(((WIDTH, HEIGHT), (WIDTH // 2, HEIGHT // 2), (WIDTH // 2, HEIGHT // 2))):
            rows = [b"".join(bytes([FIELDS[who][4 * row + col][plane]]) * (w // 4) for col in range(4)) * (h // 4)
                    for row in range(4)]
            planes.append(b"".join(rows))
        with self.picture(who).open("wb") as f:
            f.write(f"YUV4MPEG2 W{WIDTH} H{HEIGHT} F15:1 Ip A1:1 C420jpeg\n".encode())
            for at in range(15):
                # A small dark block that moves along the top edge: a picture that stands still is hardly sent.
                light = bytearray(planes[0])
                for row in range(8):
                    start = row * WIDTH + at * 40
                    light[start:start + 32] = bytes(32)
                f.write(b"FRAME\n" + bytes(light) + planes[1] + planes[2])


FIREFOX = {"media.navigator.streams.fake": True, "media.navigator.permission.disabled": True,
           "media.autoplay.default": 0, "media.autoplay.blocking_policy": 0,
           "media.peerconnection.ice.loopback": True, "media.peerconnection.ice.obfuscate_host_addresses": False}


def open_browser(playwright, engine: str, who: str, sources: Sources, folder: Path):
    """(the browser, the file its packets are written to)."""
    log = folder / f"{engine}-{who}.log"
    if engine == "firefox":
        note = NOTES[who][0] * RATE // BLOCK
        browser = playwright.firefox.launch(
            firefox_user_prefs={**FIREFOX, "media.navigator.audio.fake_frequency": note},
            env={**os.environ, "MOZ_LOG": "RtpLogger:5,timestamp", "MOZ_LOG_FILE": str(log),
                 "MOZ_DISABLE_CONTENT_SANDBOX": "1"})
        return browser, log
    # Only the one source file that writes packets down: with more of them the browser takes seconds to say what it
    # sent, and the page rightly ends a call whose numbers it cannot read.
    browser = playwright.chromium.launch(args=[
        "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
        f"--use-file-for-fake-audio-capture={sources.sound(who)}",
        f"--use-file-for-fake-video-capture={sources.picture(who)}",
        "--autoplay-policy=no-user-gesture-required",
        "--force-fieldtrials=WebRTC-Debugging-RtpDump/Enabled/",
        "--enable-logging", "--v=0", "--vmodule=srtp_session=4", "--disable-gpu"],
        env={**os.environ, "CHROME_LOG_FILE": str(log)})
    return browser, log


# ---- What each page is given ----------------------------------------------------------------------------------------

# How much of a sound is the two notes: 1 for the notes alone, near 0 for noise, speech or anything else.
SHARE = """
    const BLOCK = 1024;
    const WINDOW = Float32Array.from({ length: BLOCK }, (_, n) => 0.5 - 0.5 * Math.cos(2 * Math.PI * n / BLOCK));
    // [the energy at the notes, all the energy] of one block of sound at 48,000 samples a second.
    function atNotes(samples, notes) {
        let all = 0;
        const x = new Float32Array(BLOCK);
        for (let n = 0; n < BLOCK; n += 1) { x[n] = samples[n] * WINDOW[n]; all += x[n] * x[n]; }
        let at = 0;
        for (const note of notes) for (const bin of [note - 1, note, note + 1]) {
            const twice = 2 * Math.cos(2 * Math.PI * bin / BLOCK);
            let [one, two] = [0, 0];
            for (let n = 0; n < BLOCK; n += 1) { const now = x[n] + twice * one - two; two = one; one = now; }
            at += one * one + two * two - twice * one * two;
        }
        return [2 * at / BLOCK, all];
    }
"""

# An ear at the loudspeaker: when the notes were heard, block after block, on whatever sound the call plays now.
# And an eye on the sign, with the time of each change. Both hold on to what stands on the page, not to the app's state.
EAR_AND_EYE = """(({ notes }) => {
    if (window.top !== window) return;
    """ + SHARE + """
    window.__heard = []; window.__loud = []; window.__sign = [];
    let ear = null, track = null, from = null;
    const note = (when, samples) => {
        const [at, all] = atNotes(samples, notes);
        if (all < 0.01) return;
        window.__loud.push(when);
        if (at / all > 0.5) window.__heard.push(when);
    };
    const live = () => {
        const player = document.getElementById('call-remote-audio');
        return (player && player.srcObject && player.srcObject.getAudioTracks().find((t) => t.readyState === 'live'))
            || null;
    };
    // Without a sound card Firefox starts no audio context: there the ear is one short recording after another.
    const record = async () => {
        const off = new OfflineAudioContext(1, 48000, 48000);
        for (;;) {
            const now = live();
            if (!now) { await new Promise((r) => setTimeout(r, 10)); continue; }
            const tape = new MediaRecorder(new MediaStream([now]));
            const done = new Promise((r) => { tape.ondataavailable = (e) => r(e.data); });
            const from = Date.now();
            tape.start();
            await new Promise((r) => setTimeout(r, 300));
            if (tape.state !== 'inactive') tape.stop();
            const said = await off.decodeAudioData(await (await done).arrayBuffer()).catch(() => null);
            const samples = said ? said.getChannelData(0) : [];
            for (let n = 0; n + BLOCK <= samples.length; n += BLOCK) {
                note(from + n / 48, samples.subarray(n, n + BLOCK));
            }
        }
    };
    if (navigator.userAgent.includes('Firefox')) record();
    else setInterval(() => {
        const now = live();
        if (now === track) return;
        track = now;
        if (from) { from.disconnect(); from = null; }
        if (!track) return;
        if (!ear) {
            ear = new AudioContext({ sampleRate: 48000 });
            ear.tap = ear.createScriptProcessor(BLOCK, 1, 1);
            ear.tap.onaudioprocess = (e) => note(Date.now(), e.inputBuffer.getChannelData(0));
            ear.tap.connect(ear.destination);
        }
        from = ear.createMediaStreamSource(new MediaStream([track]));
        from.connect(ear.tap);
    }, 10);
    const look = () => {
        const sign = document.getElementById('call-sign');
        const is = sign && !sign.closest('[hidden]') ? sign.dataset.state : null;
        const last = window.__sign[window.__sign.length - 1];
        if (!last ? is : last[1] !== is) window.__sign.push([Date.now(), is]);
    };
    new MutationObserver(look).observe(document, { subtree: true, childList: true, attributes: true });
})"""

# A camera and a screen of the test's own, for a browser whose fake camera cannot be given a picture.
MADE_UP = """(({ fields, screen }) => {
    if (window.top !== window || !navigator.mediaDevices) return;
    const board = (colours) => {
        const c = Object.assign(document.createElement('canvas'), { width: 640, height: 360 });
        const g = c.getContext('2d');
        let at = 0;
        const draw = () => {
            colours.forEach(([r, gr, b], i) => {
                g.fillStyle = `rgb(${r},${gr},${b})`; g.fillRect((i % 4) * 160, Math.floor(i / 4) * 90, 160, 90);
            });
            g.fillStyle = '#000'; g.fillRect((at = (at + 40) % 600), 0, 32, 8);
        };
        draw(); setInterval(draw, 66);
        return c.captureStream(15).getVideoTracks()[0];
    };
    const real = MediaDevices.prototype.getUserMedia;
    MediaDevices.prototype.getUserMedia = async function (ask) {
        const sound = ask.audio ? (await real.call(this, { audio: ask.audio })).getAudioTracks() : [];
        return new MediaStream([...sound, ...(ask.video ? [board(fields)] : [])]);
    };
    window.__screenOf = () => board(screen);
})"""

SCREEN = """(() => {
    if (window.top !== window || !window.MediaDevices) return;
    MediaDevices.prototype.getDisplayMedia = async () => new MediaStream([window.__screenOf()]);
})();"""

# The board as the camera's file is shown: red, green and blue of each field.
LOOK = """([node, fields]) => {
    if (!node || !node.videoWidth) return null;
    const c = Object.assign(document.createElement('canvas'), { width: 64, height: 36 });
    const g = c.getContext('2d');
    g.drawImage(node, 0, 0, 64, 36);
    const seen = fields.flatMap((_, i) => Array.from(
        g.getImageData((i % 4) * 16 + 8, Math.floor(i / 4) * 9 + 5, 1, 1).data.slice(0, 3)));
    return seen;
}"""


def _rgb(field) -> tuple:
    y, u, v = field
    y, u, v = 1.164 * (y - 16), u - 128, v - 128
    return tuple(min(255, max(0, round(c))) for c in (y + 1.596 * v, y - 0.392 * u - 0.813 * v, y + 2.017 * u))


COLOURS = {who: [_rgb(f) for f in fields] for who, fields in FIELDS.items()}
COLOURS["screen"] = [COLOURS["ada"][(7 * i + 3) % 16][::-1] for i in range(16)]


def alike(seen, who: str) -> float:
    """How much of the board is in what was seen: 1 for the board itself, near 0 for any other picture."""
    if not seen:
        return 0.0
    want = [c for field in COLOURS[who] for c in field]
    n = len(want)
    ma, mb = sum(seen) / n, sum(want) / n
    over = sum((a - ma) * (b - mb) for a, b in zip(seen, want))
    under = (sum((a - ma) ** 2 for a in seen) * sum((b - mb) ** 2 for b in want)) ** 0.5
    return over / under if under else 0.0


def seen_by(page, who: str) -> float:
    """How much of ``who``'s board the page shows as the other side's picture."""
    return alike(page.evaluate(f"(f) => ({LOOK})([document.getElementById('call-remote-video'), f])",
                               COLOURS[who]), who)


# ---- The packets ----------------------------------------------------------------------------------------------------

_CHROMIUM = re.compile(rb"^([IO]) \d+:\d+:(\d+\.\d+) 0000 ([0-9a-f ]+)# RTP_DUMP", re.M)
_FIREFOX = re.compile(rb"^(\S+ \d+:\d+:\d+\.\d+) UTC [^\n]*? RTP_PACKET\|>> ([IO]) \S+  0+ ([0-9a-f ]+)\r?\n", re.M)


@dataclass
class Packet:
    at: float           # seconds since 1970
    out: bool
    type: int           # which codec, by the number the session text gave it
    number: int
    time: int
    source: int
    last: bool
    payload: bytes
    beside: dict        # what stands in the header, which nothing of a call seals: {its number: the bytes}


def _packet(at: float, out: bool, raw: bytes):
    if len(raw) < 12 or raw[0] >> 6 != 2:
        return None
    end = len(raw) - (raw[-1] if raw[0] & 0x20 else 0)
    if 64 <= raw[1] & 127 < 96:
        return None         # the connection's own reports (RFC 5761, section 4): times and counts, no sound
    start, beside = 12 + 4 * (raw[0] & 15), {}
    if raw[0] & 0x10:
        form, long = struct.unpack(">HH", raw[start:start + 4])
        start += 4 + 4 * long
        beside = _beside(form, raw[start - 4 * long:start])
    number, time, source = struct.unpack(">HII", raw[2:12])
    return Packet(at, out, raw[1] & 127, number, time, source, bool(raw[1] & 128), raw[start:max(start, end)], beside)


def _beside(form: int, raw: bytes) -> dict:
    """RFC 8285: a number and a length in one byte (4.2) or in two (4.3), then the value."""
    out, at = {}, 0
    while at < len(raw):
        if raw[at] == 0:
            at += 1
            continue
        if form == 0xBEDE:
            number, long, at = raw[at] >> 4, (raw[at] & 15) + 1, at + 1
            if number == 15:
                break
        else:
            number, long, at = raw[at], raw[at + 1], at + 2
        out[number] = raw[at:at + long]
        at += long
    return out


def packets(log: Path, since: float) -> list:
    """Every packet of sound and pictures the browser wrote down since then, in order. Packets that only measure the
    line, and carry nothing, are among them with an empty payload."""
    from datetime import datetime, timezone
    out = []
    for one in sorted(log.parent.glob(log.name + "*")):
        data = one.read_bytes()
        minute = since - since % 60
        for m in _CHROMIUM.finditer(data):
            # The seconds of the clock only: packets come in order, so the minute is the one that fits.
            at = minute + float(m[2])
            while at < (out[-1].at if out else since) - 5:
                minute, at = minute + 60, at + 60
            one = _packet(at, m[1] == b"O", bytes.fromhex(m[3].decode()))
            if one:
                out.append(one)
        for m in _FIREFOX.finditer(data):
            at = datetime.strptime(m[1].decode(), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
            out.append(_packet(at, m[2] == b"O", bytes.fromhex(m[3].decode())))
    return [p for p in out if p and p.at >= since]


def codecs(*texts) -> dict:
    """{number: 'opus' | 'vp8' | ...} and for a line that sends again {number: ('rtx', the number it is for)}."""
    out = {}
    for text in texts:
        for number, name in re.findall(r"^a=rtpmap:(\d+) ([^/\s]+)/", text, re.M):
            out[int(number)] = name.lower()
        for number, other in re.findall(r"^a=fmtp:(\d+) apt=(\d+)", text, re.M):
            out[int(number)] = ("rtx", int(other))
    return out


def beside_names(*texts) -> dict:
    """{number: what the session texts call it} of the values in the header."""
    return {int(n): uri for text in texts for n, uri in re.findall(r"^a=extmap:(\d+)(?:/\w+)? (\S+)", text, re.M)}


def sounds(all_of_them: list, names: dict, out: bool) -> list:
    """[(when, the frame)]: a packet of sound carries one frame."""
    return [(p.at, p.payload) for p in all_of_them
            if p.out == out and p.payload and names.get(p.type) == "opus"]


def pictures(all_of_them: list, names: dict, out: bool) -> list:
    """[(when, the frame)] of every picture that is whole, put together from its packets (RFC 7741)."""
    parts = {}
    for p in all_of_them:
        name, payload, number = names.get(p.type), p.payload, p.number
        if p.out != out or not payload:
            continue
        if isinstance(name, tuple) and names.get(name[1]) == "vp8":        # sent again: its old number comes first
            number, payload = struct.unpack(">H", payload[:2])[0], payload[2:]
        elif name == "red" and names.get(payload[0]) == "vp8":              # RFC 2198, one part: a byte in front
            payload = payload[1:]
        elif name != "vp8":
            continue
        if payload:
            parts.setdefault(p.time, {}).setdefault(number, (p.at, p.last, payload))
    frames = []
    for moment, by_number in parts.items():
        numbers = sorted(by_number, key=lambda n: (n - min(by_number)) & 0x7FFF if max(by_number) - min(by_number)
                         < 0x8000 else (n + 0x8000) & 0xFFFF)
        first, last = by_number[numbers[0]], by_number[numbers[-1]]
        whole = first[2][0] & 0x17 == 0x10 and last[1] and len(numbers) == ((numbers[-1] - numbers[0]) & 0xFFFF) + 1
        if whole:
            frames.append((first[0], b"".join(_without_descriptor(by_number[n][2]) for n in numbers)))
    return sorted(frames)


def _without_descriptor(payload: bytes) -> bytes:
    at = 1
    if payload[0] & 0x80:
        more = payload[1]
        at = 2
        if more & 0x80:
            at += 2 if payload[at] & 0x80 else 1
        at += bool(more & 0x40) + bool(more & 0x30)
    return payload[at:]


def seals(frames: list, picture=False) -> list:
    """[(the key's number, how many frames went before it)] as the header of each sealed frame says (RFC 9605, section
    4.3). A picture has the few bytes in front that the connection itself reads: ten of a whole one, one of others."""
    from call_frames_reference import read_header
    return [read_header(f[(1 if f[0] & 1 else 10) if picture else 0:])[:2] for f in frames]


def strangers(all_of_them: list, names: dict) -> list:
    """Packets that left and are neither sound nor a picture nor empty: nothing of the kind has a place in a call."""
    known = {n for n, name in names.items() if name in ("opus", "vp8") or isinstance(name, tuple)}
    return [p for p in all_of_them if p.out and p.payload and p.type not in known]


# ---- The decoders ---------------------------------------------------------------------------------------------------

BENCH = """
    """ + SHARE + """
    const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

    // Each frame as if it could be read: how many the decoder took, and in how much of what it made, block by
    // block, the notes are most of the sound. (By blocks: one loud crack of nonsense must not outweigh all the rest.)
    window.sound = async (frames, notes) => {
        let taken = 0, at = 0, all = 0, rest = new Float32Array(0);
        const heard = (data) => {
            const now = new Float32Array(data.numberOfFrames);
            data.copyTo(now, { planeIndex: 0, format: 'f32-planar' });
            data.close();
            taken += 1;
            const joined = new Float32Array(rest.length + now.length);
            joined.set(rest); joined.set(now, rest.length);
            let from = 0;
            for (; from + BLOCK <= joined.length; from += BLOCK) {
                const one = atNotes(joined.subarray(from, from + BLOCK), notes);
                if (one[1] < 0.01) continue;
                all += 1;
                if (one[0] / one[1] > 0.5) at += 1;
            }
            rest = joined.slice(from);
        };
        let decoder = null;
        for (const [i, text] of frames.entries()) {
            if (!decoder || decoder.state !== 'configured') {
                decoder = new AudioDecoder({ output: heard, error: () => {} });
                decoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1 });
            }
            try {
                decoder.decode(new EncodedAudioChunk({ type: 'key', timestamp: i * 20000, data: bytes(text) }));
                await decoder.flush();
            } catch (_) { decoder = null; }
        }
        return { taken, share: all ? at / all : 0 };
    };

    // The same for pictures: how many were made, and the best-looking one, as LOOK reads it.
    window.pictures = async (frames, fields) => {
        const look = """ + LOOK + """;
        const seen = [];
        const made = (frame) => {
            const c = Object.assign(document.createElement('canvas'),
                { width: frame.displayWidth, height: frame.displayHeight });
            c.getContext('2d').drawImage(frame, 0, 0);
            c.videoWidth = frame.displayWidth;
            frame.close();
            seen.push(look([c, fields]));
        };
        let decoder = null;
        for (const [i, text] of frames.entries()) {
            const data = bytes(text);
            const whole = !(data[0] & 1);
            if (!decoder || decoder.state !== 'configured') {
                if (!whole) continue;
                decoder = new VideoDecoder({ output: made, error: () => {} });
                decoder.configure({ codec: 'vp8' });
            }
            try {
                decoder.decode(new EncodedVideoChunk({ type: whole ? 'key' : 'delta', timestamp: i * 66000, data }));
                await decoder.flush();
            } catch (_) { decoder = null; }
        }
        return seen;
    };
"""


class Bench:
    """Decoders in a page of its own, in a browser of its own."""

    def __init__(self, playwright):
        self.browser = playwright.chromium.launch()
        self.page = blank(self.browser.new_context())
        self.page.evaluate(f"() => {{ {BENCH} }}")

    @staticmethod
    def _texts(frames):
        return [base64.b64encode(f).decode() for f in frames]

    def sound(self, frames: list, who: str) -> dict:
        return self.page.evaluate("([f, n]) => window.sound(f, n)", [self._texts(frames[:400]), NOTES[who]])

    def picture(self, frames: list, who: str) -> dict:
        """How many pictures came out, and how much of the board is in the one that looks most like it."""
        seen = self.page.evaluate("([f, c]) => window.pictures(f, c)", [self._texts(frames[:60]), COLOURS[who]])
        return {"made": len(seen), "best": max([alike(one, who) for one in seen], default=0.0)}

    def close(self):
        self.browser.close()


def blank(context):
    """A page of nobody's, at an address the browser trusts as it does the vault's."""
    page = context.new_page()
    page.route("**/nobody", lambda route: route.fulfill(body="<!doctype html><title>nobody</title>",
                                                        content_type="text/html"))
    page.goto(BASE_URL + "/nobody")
    return page


# ---- Two people, each in a browser of their own ---------------------------------------------------------------------

class Vault:
    """The vault as one page hears it: ``change`` gets each call event on its way to the page and answers the events
    the page is told instead (the same one, another, two, none). ``tell`` says one of its own."""

    def __init__(self, context):
        self.change = lambda event: [event]
        self.page_side = None
        self.told = []
        context.route_web_socket(re.compile(r"/ws/monitor$"), self._opened)

    def _opened(self, socket):
        vault = socket.connect_to_server()
        self.page_side = socket
        socket.on_message(vault.send)
        vault.on_message(self._heard)

    def _heard(self, message):
        try:
            event = json.loads(message).get("event")
        except (ValueError, AttributeError):
            event = None
        if not isinstance(event, dict) or event.get("type") != "call":
            self.page_side.send(message)
            return
        for one in self.change(event):
            self.tell(one)

    def tell(self, event: dict):
        self.told.append((time.time(), event))
        self.page_side.send(json.dumps({"event": event}))


class Person:
    def __init__(self, who, page, vault, log, said):
        self.who, self.page, self.vault, self.log, self.said = who, page, vault, log, said

    def heard(self) -> list:
        """When the other side's notes were at the loudspeaker, in seconds since 1970."""
        return [t / 1000 for t in self.page.evaluate("() => window.__heard")]

    def signs(self) -> list:
        return [(t / 1000, is_) for t, is_ in self.page.evaluate("() => window.__sign")]

    def texts(self) -> list:
        """Every session text this page sent."""
        return [m["data"]["sdp"] for _, path, m in self.said if path == "signal" and "sdp" in m.get("data", {})]


OTHER = {"ada": "bob", "bob": "ada"}


class People:
    """Opens the pages and keeps what is needed to look at them. ``engine``: the browser of both, or 'ada's to bob's'.
    ``since``: from when on packets count."""

    def __init__(self, playwright, engine, sources, folder, users, conversation):
        self.playwright, self.sources, self.folder = playwright, sources, folder
        self.engine = dict(zip(("ada", "bob"), (engine.split(" to ") * 2)[:2]))
        self.users, self.conversation = users, conversation
        self.browsers, self.logs, self.errors = {}, {}, []
        self.since = time.time()

    def browser(self, who):
        if who not in self.browsers:
            self.browsers[who], self.logs[who] = open_browser(self.playwright, self.engine[who], who,
                                                              self.sources, self.folder)
        return self.browsers[who]

    def open(self, who, *, primitives=True, init=(), worker=None, prepare=None, **more) -> Person:
        browser = self.browser(who)
        allowed = {} if self.engine[who] == "firefox" else {"permissions": ["microphone", "camera"]}
        context = browser.new_context(base_url=BASE_URL, **allowed, **more)
        vault = Vault(context)
        if primitives:
            context.add_init_script(primitives_script())
        context.add_init_script(f"{EAR_AND_EYE}({json.dumps({'notes': NOTES[OTHER[who]]})});")
        if self.engine[who] == "firefox":
            context.add_init_script(f"{MADE_UP}({json.dumps(self._made_up(who))});")
        else:
            # Only the screen: the microphone and the camera are the browser's, fed from the files.
            context.add_init_script(
                "(() => { const kept = window.MediaDevices && MediaDevices.prototype.getUserMedia;\n"
                f"{MADE_UP}({json.dumps(self._made_up(who))});\n"
                "if (kept) MediaDevices.prototype.getUserMedia = kept; })();")
        context.add_init_script(SCREEN)
        for script in init:
            context.add_init_script(script)
        if worker is not None:
            context.route("**/call_frames.worker.js", lambda route: route.fulfill(
                body=worker, content_type="text/javascript", headers={"Content-Security-Policy": "default-src 'none'"}))
        if prepare:
            prepare(context)
        page, said = context.new_page(), []
        page.on("request", lambda r: self._sent(said, r))
        page.on("console", lambda m: self.errors.append(f"{who}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: self.errors.append(f"{who}: {e}"))
        user = self.users[who]
        page.goto("/")
        page.fill("#username", user["_username"])
        page.fill("#password", user["_password"])
        page.click("#login-form button[type=submit]")
        page.wait_for_selector("#dashboard-screen", state="visible", timeout=60000)
        page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=90000)
        page.wait_for_timeout(1000)
        return Person(who, page, vault, self.logs[who], said)

    @staticmethod
    def _made_up(who):
        return {"fields": COLOURS[who], "screen": COLOURS["screen"]}

    @staticmethod
    def _sent(said, request):
        at = re.search(r"/calls/[^/]+/(\S+)$|/(calls)$", request.url)
        if at and request.method == "POST":
            try:
                said.append((time.time(), at[1] or "start", request.post_data_json or {}))
            except Exception:  # noqa: BLE001 -- not JSON: not one of these
                pass

    def call(self, a: Person, b: Person, kind="audio", key="accept") -> tuple:
        """Rung and answered: (when the caller pressed, when the other one did)."""
        rung = time.time()
        a.page.evaluate("([id, kind]) => { window.Calls.start(id, kind); }", [self.conversation, kind])
        button = b.page.locator(f".call-incoming [data-key={key}]")
        button.wait_for(state="visible", timeout=30000)
        taken = time.time()
        button.click()
        return rung, taken

    def packets(self, person: Person, *others) -> tuple:
        """(the packets of this browser, what their numbers mean)."""
        texts = [t for one in (person, *others) for t in one.texts()]
        return packets(person.log, self.since), codecs(*texts)

    def close(self):
        for browser in self.browsers.values():
            try:
                browser.close()
            except Exception:  # noqa: BLE001 -- gone already
                pass


def until(page, test, seconds=30.0, what=""):
    """Waits for ``test()``, with the pages alive meanwhile."""
    end = time.monotonic() + seconds
    while True:
        got = test()
        if got:
            return got
        assert time.monotonic() < end, what or "it did not come to that"
        page.wait_for_timeout(100)


def hears(*people, seconds=30.0, since=None):
    """Each of them hears the other's notes, from ``since`` on."""
    since = time.time() if since is None else since
    for one in people:
        until(one.page, lambda one=one: [t for t in one.heard() if t > since], seconds,
              f"{one.who} does not hear the other side")


# ---- Somebody in the middle -----------------------------------------------------------------------------------------

# Written from RFC 9605 and the description of the frames, for sound only. Each frame of one side is opened with what
# is shared with that side, kept, and sealed again for the other one.
MIDDLE_WORKER = """
const keys = {}, sound = { ada: [], bob: [] }, count = { ada: 0, bob: 0 };
const nonce = (salt, n) => {
    const out = salt.slice(); let left = n;
    for (let i = 11; left; i -= 1) { out[i] ^= left & 255; left = Math.floor(left / 256); }
    return out;
};
const joined = (...parts) => {
    const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0)); let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
};
const how = (salt, n, head) => ({ name: 'AES-GCM', iv: nonce(salt, n), additionalData: joined(head, [1]) });
async function open({ inKey, inSalt }, data) {
    if (data[0] >> 4) throw new Error('not the microphone');
    let n = data[0] & 7, long = 1;
    if (data[0] & 8) { long += n + 1; n = data.slice(1, long).reduce((sum, b) => sum * 256 + b, 0); }
    const plain = new Uint8Array(await crypto.subtle.decrypt(how(inSalt, n, data.slice(0, long)), inKey,
        data.slice(long)));
    return plain.slice(2, 2 + plain[0] * 256 + plain[1]);
}
async function seal({ outKey, outSalt }, frame, n) {
    const number = []; for (let left = n; left; left = Math.floor(left / 256)) number.unshift(left & 255);
    const head = n < 8 ? Uint8Array.of(n) : Uint8Array.from([8 | (number.length - 1), ...number]);
    const plain = new Uint8Array(2 + 170);
    plain.set([frame.length >> 8, frame.length & 255]); plain.set(frame, 2);
    return joined(head, new Uint8Array(await crypto.subtle.encrypt(how(outSalt, n, head), outKey, plain)));
}
onmessage = async ({ data }) => {
    const key = (raw, use) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [use]);
    keys[data.name] = { inKey: await key(data.inKey, 'decrypt'), inSalt: data.inSalt,
        outKey: await key(data.outKey, 'encrypt'), outSalt: data.outSalt };
};
onrtctransform = ({ transformer }) => {
    const { name, way } = transformer.options;
    transformer.readable.pipeThrough(new TransformStream({ async transform(frame, controller) {
        if (way === 'in') {
            const raw = new Uint8Array(frame.data).slice();
            let plain = null;
            try { plain = keys[name] && await open(keys[name], raw); } catch (_) { /* not for the one in the middle */ }
            postMessage({ name, raw, plain });
            if (plain && sound[name].length < 20) sound[name].push(plain);
            return;
        }
        const next = keys[name] && sound[name === 'ada' ? 'bob' : 'ada'].shift();
        if (!next || next.length > 170) return;
        const sealed = await seal(keys[name], next, count[name]++);
        frame.data = sealed.buffer;
        controller.enqueue(frame);
    } })).pipeTo(transformer.writable).catch(() => {});
};
"""

MIDDLE_PAGE = """
    const worker = new Worker(URL.createObjectURL(new Blob([%s])));
    const text = (b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));
    const bytes = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
    const ends = {};
    window.kept = { ada: { raw: [], plain: [] }, bob: { raw: [], plain: [] } };
    worker.onmessage = ({ data }) => {
        kept[data.name].raw.push(text(data.raw));
        if (data.plain) kept[data.name].plain.push(text(data.plain));
    };
    const ear = new AudioContext(), hum = ear.createOscillator(), out = ear.createMediaStreamDestination();
    hum.connect(out); hum.start();
    window.begin = async (name) => {
        const certificate = await RTCPeerConnection.generateCertificate({ name: 'ECDSA', namedCurve: 'P-256' });
        const pc = new RTCPeerConnection({ certificates: [certificate], bundlePolicy: 'max-bundle' });
        const signs = pc.createDataChannel('state', { negotiated: true, id: 0 });
        ends[name] = { pc, signs };
        // The signs for mute and camera go in the browsers' own channel: they are passed on, as somebody in the middle
        // could.
        signs.onmessage = (e) => {
            const other = ends[name === 'ada' ? 'bob' : 'ada'];
            if (other && other.signs.readyState === 'open') other.signs.send(e.data);
        };
        const print = certificate.getFingerprints().find((f) => f.algorithm === 'sha-256').value;
        return 'sha-256 ' + print.toUpperCase();
    };
    const carry = (name) => {
        const { pc } = ends[name];
        for (const t of pc.getTransceivers()) {
            const { kind } = t.receiver.track;
            const can = RTCRtpReceiver.getCapabilities(kind).codecs;
            t.setCodecPreferences(can.filter((c) => ['opus', 'vp8', 'rtx'].includes(
                c.mimeType.split('/')[1].toLowerCase())));
            t.direction = 'sendrecv';
            if (kind !== 'audio' || t.sender.track) continue;
            t.sender.transform = new RTCRtpScriptTransform(worker, { name, way: 'out' });
            t.receiver.transform = new RTCRtpScriptTransform(worker, { name, way: 'in' });
            t.sender.replaceTrack(out.stream.getAudioTracks()[0].clone());
        }
    };
    const whole = async (pc) => {
        for (let n = 0; n < 40 && pc.iceGatheringState !== 'complete'; n += 1) {
            await new Promise((r) => setTimeout(r, 50));
        }
        return pc.localDescription.sdp;
    };
    // Firefox goes on about the numbers of codecs that were taken out, and Chromium refuses such a text.
    const tidy = (sdp) => {
        const listed = Array.from(sdp.matchAll(/^a=rtpmap:([0-9]+) /gm), (m) => m[1]);
        return sdp.split('\\r\\n').filter((l) => {
            const about = l.match(/^a=rtcp-fb:([0-9]+) /);
            return !about || listed.includes(about[1]);
        }).join('\\r\\n');
    };
    window.answerTo = async (name, sdp) => {
        const { pc } = ends[name];
        await pc.setRemoteDescription({ type: 'offer', sdp: tidy(sdp) });
        carry(name);
        await pc.setLocalDescription(await pc.createAnswer());
        return whole(pc);
    };
    window.offerTo = async (name, again) => {
        const { pc } = ends[name];
        if (!again) { pc.addTransceiver('audio'); pc.addTransceiver('video'); carry(name); }
        await pc.setLocalDescription(await pc.createOffer({ iceRestart: !!again }));
        return whole(pc);
    };
    window.answeredBy = (name, sdp) => ends[name].pc.setRemoteDescription({ type: 'answer', sdp: tidy(sdp) });
    window.reach = (name, candidate) => ends[name].pc.addIceCandidate(candidate).catch(() => {});
    window.unlock = (name, ...four) => {
        const [inKey, inSalt, outKey, outSalt] = four.map(bytes);
        worker.postMessage({ name, inKey, inSalt, outKey, outSalt });
    };
"""


class Middle:
    """A vault that is in the middle of a call: it gives each side a key of its own, ends both connections in a browser
    of its own, opens what each says and seals it again for the other. In the check it plays the part of the one it
    hides (``honest``: it passes on what the other page really said)."""

    def __init__(self, playwright, a: Person, b: Person, people: dict, passes_on=False):
        import call_keys_reference as keys
        self.keys, self.a, self.b, self.ids, self.passes_on = keys, a, b, people, passes_on
        self.browser = playwright.chromium.launch(args=["--autoplay-policy=no-user-gesture-required"])
        self.page = blank(self.browser.new_context())
        self.page.evaluate("() => {" + MIDDLE_PAGE % json.dumps(MIDDLE_WORKER) + "}")
        self.inbox, self.tabs, self.print, self.theirs, self.said = [], {}, {}, {}, {}
        self.rounds, self.busy = {}, False
        a.vault.change = lambda event: self._on_the_way("ada", event)
        b.vault.change = lambda event: self._on_the_way("bob", event)

    def _on_the_way(self, to, event):
        """An event for ``to``. What the other page set up is kept back and dealt with in work()."""
        kind, other = event.get("call_event"), OTHER[to]
        about = event.get("about_keys") or {}
        if kind == "answered" and about.get("key"):
            self._begin(event["call_id"])
            self.theirs["bob"] = about["key"]
            about["key"] = self.tabs["ada"].public_key
        elif kind == "signal":
            self.inbox.append((other, event))
            return []
        elif kind == "check" and about.get("kind") == "round":
            self.rounds[to] = {"event": event, "round": about["round"], "people": about["people"], "values": {}}
        elif kind == "check" and about.get("kind") in ("promise", "value") and not self.passes_on:
            self.inbox.append((other, event))
            return []
        return [event]

    def _begin(self, call):
        for name in ("ada", "bob"):
            tab = self.keys.Tab.new(call)
            tab.certificate = lambda kind, name=name: self.print[name]
            self.tabs[name] = tab

    def work(self):
        """Everything that waits. Called while the test waits for something."""
        if self.busy or not self.inbox:
            return
        self.busy = True
        try:
            while self.inbox:
                by, event = self.inbox.pop(0)
                if event["call_event"] == "check":
                    self._check(by, event["about_keys"])
                else:
                    self._signal(by, event, event["signal"])
        finally:
            self.busy = False

    def _tell(self, to, event, signal=None, about=None):
        person = self.a if to == "ada" else self.b
        event = {k: v for k, v in event.items() if k not in ("signal", "about_keys")}
        event.update({"owner_user_id": str(self.ids[to]), "actor_id": str(self.ids[OTHER[to]]),
                      "device": self._device(OTHER[to]), "to_device": self._device(to)})
        event.update({"signal": signal} if signal else {"about_keys": about, "call_event": "check"})
        person.vault.tell(event)

    def _device(self, who):
        person = self.a if who == "ada" else self.b
        return next(m["device"] for _, path, m in person.said if path in ("start", "answer"))

    def _signal(self, by, event, data):
        kind = data["type"]
        if kind == "candidate":
            self.page.evaluate("([n, c]) => window.reach(n, c)", [by, data["candidate"]])
        elif kind == "offer":
            if by not in self.print:
                self._first_offer(event, data)
                return
            sdp = self.page.evaluate("([n, s]) => window.answerTo(n, s)", [by, data["sdp"]])
            self._tell(by, event, {"type": "answer", "sdp": sdp, **self.said[by], "try": data.get("try")})
        elif kind == "answer":
            if "secret" not in self.said["bob"]:
                secret = self.tabs["bob"].answered({"number": data["gen"], "half": data["half"], "sdp": data["sdp"]})
                self.said["bob"]["secret"] = True
                self._unlock("bob", secret)
            self.page.evaluate("([n, s]) => window.answeredBy(n, s)", [by, data["sdp"]])
        elif kind == "restart":
            sdp = self.page.evaluate("(n) => window.offerTo(n, true)", by)
            said = {k: v for k, v in self.said[by].items() if k != "secret"}
            self._tell(by, event, {"type": "offer", "sdp": sdp, **said, "try": 1})

    def _first_offer(self, event, data):
        ada, bob = self.tabs["ada"], self.tabs["bob"]
        for name in ("ada", "bob"):
            self.print[name] = self.page.evaluate("(n) => window.begin(n)", name)
        self.theirs["ada"] = data["key"]
        secret, answer = ada.offered("direct", data["key"], {"number": data["gen"], "half": data["half"],
                                                             "sdp": data["sdp"]})
        self._unlock("ada", secret)
        sdp = self.page.evaluate("([n, s]) => window.answerTo(n, s)", ["ada", data["sdp"]])
        self.said["ada"] = {"gen": answer["number"], "half": answer["half"]}
        self._tell("ada", event, {"type": "answer", "sdp": sdp, **self.said["ada"]})
        offer = bob.offer("direct", self.theirs["bob"])
        sdp = self.page.evaluate("(n) => window.offerTo(n)", "bob")
        self.said["bob"] = {"gen": offer["number"], "key": bob.public_key, "half": offer["half"]}
        self._tell("bob", event, {"type": "offer", "sdp": sdp, **self.said["bob"]})

    def _name(self, who):
        return self.keys.url(self.keys.sha384(base64.b64decode(self.theirs[who])))

    def _unlock(self, who, secret):
        import call_frames_reference as sealed
        mine, theirs = self.tabs[who].name, self._name(who)
        four = [*sealed.sframe_key(sealed.direct_base(secret, theirs, mine), 0),
                *sealed.sframe_key(sealed.direct_base(secret, mine, theirs), 0)]
        self.page.evaluate("([n, k]) => window.unlock(n, ...k)", [who, [base64.b64encode(x).decode() for x in four]])

    def listed(self, who) -> bytes:
        """What the page of ``who`` believes of the two people: with the middle's key beside the other's name."""
        rows = [{"person": str(person), "shown": shown,
                 "name": self._name(who) if str(person) == str(self.ids[who]) else self.tabs[who].name}
                for person, shown in self.rounds[who]["people"]]
        return self.keys.people_hash(rows)

    def _check(self, who, data):
        now = self.rounds[who]
        if data["round"] != now["round"]:
            return
        name, call = self.tabs[who].name, self.tabs[who].call
        if data["kind"] == "promise":
            now["values"][name] = os.urandom(32)
            promise = self.keys.promise(call, now["round"], name, self.listed(who), now["values"][name])
            self._tell(who, now["event"], about={"kind": "promise", "round": now["round"], "promise": promise})
        else:
            now["values"][self._name(who)] = self.keys.unurl(data["value"])
            self._tell(who, now["event"], about={"kind": "value", "round": now["round"],
                                                 "value": self.keys.url(now["values"][name])})

    def expects(self, who) -> tuple:
        """The two numbers on the page of ``who`` as the second implementation works them out: (own, the other's)."""
        now, call = self.rounds[who], self.tabs[who].call
        return tuple(self.keys.code(call, now["round"], self.listed(who), now["values"], name)
                     for name in (self._name(who), self.tabs[who].name))

    def kept(self, who) -> tuple:
        """(what came from ``who`` as it came, the same opened)."""
        got = self.page.evaluate("(n) => window.kept[n]", who)
        return tuple([base64.b64decode(one) for one in got[k]] for k in ("raw", "plain"))

    def until(self, page, test, seconds=30.0, what=""):
        def both():
            self.work()
            return test()
        return until(page, both, seconds, what)

    def close(self):
        self.browser.close()


# ---- A cable that can be pulled -------------------------------------------------------------------------------------

class Cable:
    """The one way between the two browsers. Each address a browser says it can be reached at is replaced, before the
    other side hears it, by one of this relay, which passes on every packet unopened, in both directions, for as long
    as it is not ``pulled``. New addresses after a break go the same way."""

    def __init__(self, a: Person, b: Person):
        import threading
        self.doors, self.ways, self.pulled, self.over, self.passed = {}, {}, False, False, 0
        for person in (a, b):
            person.vault.change = self.change
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def change(self, event):
        signal = event.get("signal") or {}
        if signal.get("type") == "candidate":
            line = self._instead(signal["candidate"].get("candidate") or "")
            if line is None:
                return []
            signal["candidate"]["candidate"] = line
        elif "sdp" in signal:
            lines = []
            for line in signal["sdp"].split("\r\n"):
                if line.startswith("a=candidate:"):
                    line = self._instead(line[2:])
                    line = line and "a=" + line
                if line is not None:
                    lines.append(line)
            signal["sdp"] = "\r\n".join(lines)
        return [event]

    def _instead(self, line):
        """The same address with this relay's in its place; None for one that is not given on."""
        if not line:
            return line                 # no more of them
        words = line.split(" ")
        if words[2].lower() != "udp" or not re.fullmatch(r"[\d.]+", words[4]):
            return None
        there = (words[4], int(words[5]))
        if there not in self.doors:
            self.doors[there] = self._socket(there[0])
            self.ways[self.doors[there]] = (there, {})
        words[5] = str(self.doors[there].getsockname()[1])
        return " ".join(words)

    @staticmethod
    def _socket(address):
        import socket
        one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        one.bind((address, 0))
        return one

    def _run(self):
        import select
        back = {}                       # a socket of this relay's own -> (the door it belongs to, who came in there)
        while not self.over:
            ready, _, _ = select.select([*list(self.ways), *back], [], [], 0.1)
            for one in ready:
                try:
                    data, by = one.recvfrom(4096)
                    if self.pulled:
                        continue
                    if one in back:
                        door, who = back[one]
                        door.sendto(data, who)
                    else:
                        there, ways = self.ways[one]
                        if by not in ways:
                            ways[by] = self._socket(there[0])
                            back[ways[by]] = (one, by)
                        ways[by].sendto(data, there)
                    self.passed += 1
                except OSError:
                    continue
        for one in [*self.ways, *back]:
            one.close()

    def close(self):
        self.over = True
        self.thread.join(2)
