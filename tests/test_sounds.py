"""The sounds of the web app (static/js/sounds.js), run in Node with a stand-in for the browser's audio.

Every page script plays through one way in, Sounds.cue(name), so a sound is made, unlocked and stopped in one place.
What a call sounds like is written here note by note.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
globalThis.window = globalThis;
const listeners = {};
window.addEventListener = (type, run) => { (listeners[type] = listeners[type] || []).push(run); };
const press = () => listeners.pointerdown.forEach((run) => run());
// The clock of setInterval, moved by hand.
let now = 0;
const timers = new Map();
globalThis.setInterval = (run, ms) => { timers.set(timers.size + 1, { run, ms, next: now + ms }); return timers.size; };
globalThis.clearInterval = (id) => { timers.delete(id); };
const pass = (ms) => {
    now += ms;
    timers.forEach((t) => { while (t.next <= now) { audio.currentTime = t.next / 1000; t.next += t.ms; t.run(); } });
};
// The browser's audio: what each oscillator was told, and the gain it goes through.
const notes = [];
let audio = null;
let made = 0;
class Param {
    constructor(log) { this.log = log; }
    setValueAtTime(v, t) { this.log.push(['set', v, t]); }
    exponentialRampToValueAtTime(v, t) { this.log.push(['to', v, t]); }
}
globalThis.AudioContext = class {
    constructor() {
        made += 1; audio = this;
        this.currentTime = 0; this.state = 'suspended'; this.destination = 'speaker';
    }
    resume() { this.woken = (this.woken || 0) + 1; return Promise.resolve(); }
    createOscillator() {
        const n = { frequency: {}, gain: null };
        notes.push(n);
        n.connect = (g) => { n.gain = g.log; n.out = g; return g; };
        n.start = (t) => { n.from = t; };
        n.stop = (t) => { n.until = t; };
        return n;
    }
    createGain() {
        const log = []; const g = { log, gain: new Param(log) };
        g.connect = (to) => { g.to = to; };
        return g;
    }
};
vm.runInThisContext(fs.readFileSync('static/js/sounds.js', 'utf8'), { filename: 'sounds.js' });
const S = window.Sounds;
const r = (v) => Math.round(v * 1e4) / 1e4;
const heard = () => notes.splice(0).map((n) => [n.type, n.frequency.value, r(n.from), r(n.until),
    n.gain.map(([k, v, t]) => [k, v, r(t)]), n.out.to]);
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(script: str):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + script, capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _note(freq, at, length, gain):
    """A note as the page asks the browser for it: a soft start of 20 ms, dying away over its length."""
    def t(v):
        return round(v, 4)
    return ["sine", freq, t(at), t(at + length + 0.05),
            [["set", 0.0001, t(at)], ["to", gain, t(at + 0.02)], ["to", 0.0001, t(at + length)]], "speaker"]


def _ring(at):
    starts = (0, 0.16, 0.32, 0.66, 0.82, 0.98)
    return [_note(f, at + 0.02 + s, 0.22, 0.07) for f, s in zip((659.3, 830.6, 987.8) * 2, starts)]


def _outgoing(at):
    return [_note(440, at + 0.02, 1.0, 0.035), _note(480, at + 0.02, 1.0, 0.03)]


def test_a_ring_is_three_rising_notes_twice_every_2_6_seconds_until_it_is_ended():
    got = _node("""
S.cue('ring'); const first = heard();
pass(2599); const early = heard();
pass(1); const again = heard();
S.quiet(); pass(60000);
out({ first, early, again, after: heard(), timers: timers.size });
""")
    assert got == {"first": _ring(0), "early": [], "again": _ring(2.6), "after": [], "timers": 0}


def test_the_outgoing_tone_is_a_soft_double_tone_every_4_seconds_and_takes_the_place_of_a_ring():
    got = _node("""
S.cue('ring'); heard();
S.cue('outgoing'); const first = heard();
pass(4000); const again = heard();
out({ first, again, timers: timers.size });
""")
    assert got == {"first": _outgoing(0), "again": _outgoing(4), "timers": 1}


def test_the_first_press_makes_the_audio_once_and_each_one_wakes_it():
    got = _node("""
const before = made;
press(); press(); listeners.keydown.forEach((run) => run());
out({ before, made, woken: audio.woken, same: S.context() === audio, heard: heard() });
""")
    assert got == {"before": 0, "made": 1, "woken": 3, "same": True, "heard": []}


def test_an_unknown_name_plays_nothing_and_ends_nothing():
    got = _node("""
S.cue('ring'); heard();
S.cue('no-such-sound'); S.cue('toString'); S.cue();
out({ heard: heard(), timers: timers.size });
""")
    assert got == {"heard": [], "timers": 1}


def test_a_browser_without_web_audio_plays_nothing_and_does_not_fail():
    got = _node("""
globalThis.AudioContext = undefined;
S.cue('ring'); press(); S.quiet();
out({ made, timers: timers.size });
""")
    assert got == {"made": 0, "timers": 0}


def test_only_the_sounds_script_makes_sound_and_it_is_loaded_before_the_calls():
    """A page script that made its own tones would not be ended or unlocked with the others."""
    own = [p.name for p in (ROOT / "static" / "js").glob("*.js")
           if re.search(r"\bcreateOscillator\(", p.read_text(encoding="utf-8")) and p.name != "sounds.js"]
    assert own == []
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert 0 < page.index("/static/js/sounds.js?v=") < page.index("/static/js/calls.js?v=")


def test_something_new_is_two_soft_notes_once_and_nothing_before_the_page_may_sound():
    got = _node("""
S.cue('message'); const before = heard();
audio.state = 'running'; pass(60000); const later = heard();
audio.currentTime = 0;
S.cue('message'); const once = heard();
S.cue('ring'); heard(); S.cue('message'); const over = heard().length;
out({ before, later, once, over, timers: timers.size });
""")
    two = [_note(587.3, 0.02, 0.14, 0.04), _note(880, 0.12, 0.16, 0.035)]
    assert got == {"before": [], "later": [], "once": two, "over": 2, "timers": 1}


def test_the_notices_that_come_with_the_sound_are_the_servers():
    """static/js/app.js names their kinds, and for two of them the one title that asks for an approval: each as the
    server writes it, so a kind renamed there is not silent here."""
    page = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    listed = page.split("const _NOTIF_SOUNDS = {", 1)[1].split("};", 1)[0]
    kinds = dict(re.findall(r"(\w+): (true|'[^']+')", listed))
    assert len(kinds) == 8
    server = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "app").rglob("*.py"))
    for kind, title in kinds.items():
        assert f'"{kind}"' in server, kind
        assert title == "true" or f'"{title[1:-1]}"' in server, title
