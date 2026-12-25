"""The sounds of the web app (static/js/sounds.js), run in Node with a stand-in for the browser's audio.

Every page script plays through one way in, Sounds.cue(name), so a sound is made, unlocked and stopped in one place.
What a call sounds like while it rings on the other side, and the ring that plays when no set of sounds can be loaded,
are written here note by note. The sets (static/js/call-sounds/) are scripts of the page like every other, each with its
hash.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import _page_files as pf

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
    constructor(log) { this.log = log; this.value = 1; }
    setValueAtTime(v, t) { this.log.push(['set', v, t]); }
    exponentialRampToValueAtTime(v, t) { this.log.push(['to', v, t]); }
    linearRampToValueAtTime(v, t) { this.log.push(['line', v, t]); }
    setTargetAtTime(v, t) { this.log.push(['near', v, t]); }
    setValueCurveAtTime(v, t) { this.log.push(['curve', v.length, t]); }
}
globalThis.AudioContext = class {
    constructor() {
        made += 1; audio = this;
        this.currentTime = 0; this.state = 'suspended'; this.destination = 'speaker';
    }
    resume() { this.woken = (this.woken || 0) + 1; return Promise.resolve(); }
    createOscillator() {
        const n = { frequency: new Param([]), gain: null };
        notes.push(n);
        n.connect = (g) => { n.gain = g.log; n.out = g; return g; };
        n.start = (t) => { n.from = t; };
        n.stop = (t) => { n.until = t; };
        return n;
    }
    createGain() {
        const log = []; const g = { log, gain: new Param(log) };
        g.connect = (to) => { g.to = to; return to; };
        g.disconnect = () => { g.to = null; };
        return g;
    }
};
// The sets, in the order the page has them (none where SETS is false: no file arrived).
const PAGE = fs.readFileSync('static/index.html', 'utf8');
globalThis.document = { getElementById: () => null, createElement: () => ({}) };
if (SETS) {
    (PAGE.match(/\/static\/js\/call-sounds\/[a-z]+\.js/g) || []).forEach((file) => {
        vm.runInThisContext(fs.readFileSync('.' + file, 'utf8'), { filename: file });
    });
}
const settle = async () => { for (let i = 0; i < 20; i += 1) await new Promise((go) => setImmediate(go)); };
vm.runInThisContext(fs.readFileSync('static/js/sounds.js', 'utf8'), { filename: 'sounds.js' });
const S = window.Sounds;
const r = (v) => Math.round(v * 1e4) / 1e4;
// How loud the last thing a note goes through before the speaker makes it; null for one that is not heard itself, but
// shapes another's tone.
const level = (g) => {
    while (g.to && g.to !== 'speaker') g = g.to;
    return g instanceof Param ? null : g.gain.value;
};
const heard = () => notes.splice(0).map((n) => [n.type, n.frequency.value, r(n.from), r(n.until),
    n.gain.map(([k, v, t]) => [k, v, r(t)]), level(n.out)]);
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(script: str, sets=True):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    whole = (f"const SETS = {json.dumps(sets)};" + PRELUDE
             + "(async () => {" + script + "})().catch((e) => { console.error(e); process.exit(1); });")
    r = subprocess.run([node, "-"], input=whole, capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _note(freq, at, length, gain):
    """A note as the page asks the browser for it: a soft start of 20 ms, dying away over its length."""
    def t(v):
        return round(v, 4)
    return ["sine", freq, t(at), t(at + length + 0.05),
            [["set", 0.0001, t(at)], ["to", gain, t(at + 0.02)], ["to", 0.0001, t(at + length)]], 1]


def _ring(at):
    starts = (0, 0.16, 0.32, 0.66, 0.82, 0.98)
    return [_note(f, at + 0.02 + s, 0.22, 0.07) for f, s in zip((659.3, 830.6, 987.8) * 2, starts)]


def _outgoing(at):
    return [_note(440, at + 0.02, 1.0, 0.035), _note(480, at + 0.02, 1.0, 0.03)]


def test_with_no_set_to_be_had_a_ring_is_three_rising_notes_twice_every_2_6_seconds_until_it_is_ended():
    got = _node("""
press(); audio.state = 'running';
S.cue('ring'); await settle(); const first = heard();
pass(1000); const early = heard();
pass(1600); const again = heard();                // set into the clock a little ahead of its time
S.quiet(); pass(60000);
S.cue('lost'); await settle();
out({ first, early, again, after: heard(), timers: timers.size, sets: S.sets() });
""", sets=False)
    assert got["first"] == _ring(0) and got["early"] == [] and got["again"] == _ring(2.6)
    assert got["after"] == [] and got["timers"] == 0
    assert got["sets"] == []


def test_the_outgoing_tone_is_a_soft_double_tone_every_4_seconds_and_takes_the_place_of_a_ring():
    got = _node("""
press(); audio.state = 'running';
S.cue('ring'); await settle(); heard();
S.cue('outgoing'); const first = heard();
pass(4000); const again = heard();
out({ first, again, timers: timers.size });
""")
    assert got == {"first": _outgoing(0), "again": _outgoing(4), "timers": 1}


def test_a_ring_asked_for_before_the_page_may_sound_starts_when_it_may_and_is_not_played_late_in_a_heap():
    got = _node("""
S.cue('ring'); await settle();
pass(9000); const held = heard();
S.cue('lost'); await settle(); const lost = heard().length;
audio.state = 'running'; pass(250); const starts = heard().map((n) => n[2]);
out({ held, lost, least: Math.min(...starts), most: Math.max(...starts) });
""")
    assert got["held"] == [] and got["lost"] == 0
    assert 9.2 < got["least"] and got["most"] < 9.25 + 3.1, "one playing, from now on"


SETS = {"motif": ("Motif", {"ring": (3.0, 66), "lost": (1.2, 36), "back": (1.0, 56)}),
        "chime": ("Chime", {"ring": (3.0, 102), "lost": (1.15, 30), "back": (1.0, 53)}),
        "bells": ("Bells", {"ring": (3.0, 147), "lost": (1.2, 81), "back": (1.0, 88)}),
        "piano": ("Piano", {"ring": (3.0, 124), "lost": (1.15, 63), "back": (1.0, 83)})}


@pytest.mark.parametrize("key", list(SETS))
def test_each_set_plays_its_ring_again_and_again_and_its_other_two_once(key):
    """Lengths and numbers of tones as the sounds were made and compared with their recordings."""
    got = _node("""
S.choose(%s);
press(); audio.state = 'running';
const of = {};
for (const name of ['ring', 'lost', 'back']) {
    const from = audio.currentTime;
    S.cue(name); await settle();
    const first = heard();
    if (name === 'ring') { pass(%d); of.again = heard().length; S.quiet(); }
    else { pass(20000); of.late = (of.late || 0) + heard().length; }
    of[name] = { tones: first.length, sines: first.every((n) => n[0] === 'sine'),
                 level: first.map((n) => n[5]).filter((l) => l !== null),
                 end: r(Math.max(...first.map((n) => n[3])) - from), length: window.CallSoundSets[%s].lengths[name] };
}
out({ of, timers: timers.size, sets: S.sets() });
""" % (json.dumps(key), 3000, json.dumps(key)))
    assert got["sets"] == [{"key": k, "name": v[0]} for k, v in SETS.items()]
    for name, (length, tones) in SETS[key][1].items():
        seen = got["of"][name]
        assert (seen["length"], seen["tones"], seen["sines"], set(seen["level"])) == (length, tones, True, {0.5}), name
        assert seen["end"] <= length + 0.2, (name, seen)
    assert got["of"]["again"] == SETS[key][1]["ring"][1] and got["of"]["late"] == 0 and got["timers"] == 0


def test_the_vaults_default_plays_until_the_person_picks_and_the_first_set_until_the_vault_says():
    got = _node("""
const now = [S.current()];
S.vaultDefault('bells'); now.push(S.current());
S.choose('piano'); now.push(S.current());
S.choose('vault'); now.push(S.current());
S.choose('no-such-set'); now.push(S.current());
S.vaultDefault('gone'); S.choose(undefined); now.push(S.current());
out(now);
""")
    assert got == ["motif", "bells", "piano", "bells", "bells", "motif"]


def test_a_call_that_rings_before_the_persons_choice_is_known_rings_on_with_it():
    """The page a call's notice opens rings before the account's preferences are there. The ring in use is not begun
    anew, and no other sound is begun. Mutations: the ring left as it was; begun at every choice; the tone of a call
    being placed taken for a ring: caught."""
    got = _node("""
press(); audio.state = 'running';
S.cue('ring'); await settle(); const motif = heard().length;
S.choose('motif'); S.choose('vault'); const same = heard().length;
S.choose('piano'); await settle(); const theirs = heard().length;
pass(3000); const on = heard().length; const timers1 = timers.size;
S.quiet(); S.choose('chime'); const over = heard().length;
S.cue('outgoing'); heard(); S.choose('bells'); const placed = heard().length;
out({ motif, same, theirs, on, timers1, over, placed, timers2: timers.size });
""")
    rings = {k: v[1]["ring"][1] for k, v in SETS.items()}
    assert got == {"motif": rings["motif"], "same": 0, "theirs": rings["piano"], "on": rings["piano"], "timers1": 1,
                   "over": 0, "placed": 0, "timers2": 1}


def test_ending_a_ring_silences_what_was_set_into_the_clock_already():
    got = _node("""
press(); audio.state = 'running';
S.cue('ring'); await settle();
audio.currentTime = 0.5;
const playing = notes.slice();
S.quiet();
let last = playing[1].out;
while (last.to !== 'speaker') last = last.to || playing[0].out;
out({ last: Math.max(...playing.map((n) => n.until)), end: last.log });
""")
    assert got["last"] <= 0.55
    assert got["end"][-1] == ["line", 0, 0.53]


def test_the_first_press_makes_the_audio_once_and_each_one_wakes_it():
    got = _node("""
const before = made;
press(); press(); listeners.keydown.forEach((run) => run());
out({ before, made, woken: audio.woken, same: S.context() === audio, heard: heard() });
""")
    assert got == {"before": 0, "made": 1, "woken": 3, "same": True, "heard": []}


def test_an_unknown_name_plays_nothing_and_ends_nothing():
    got = _node("""
press(); audio.state = 'running';
S.cue('ring'); await settle(); heard();
S.cue('no-such-sound'); S.cue('toString'); S.cue();
out({ heard: heard(), timers: timers.size });
""")
    assert got == {"heard": [], "timers": 1}


def test_a_browser_without_web_audio_plays_nothing_and_does_not_fail():
    got = _node("""
globalThis.AudioContext = undefined;
S.cue('ring'); S.cue('lost'); press(); await settle(); S.quiet();
out({ made, timers: timers.size });
""")
    assert got == {"made": 0, "timers": 0}


def test_only_the_sounds_script_makes_sound_and_it_is_loaded_before_the_calls():
    """A page script that made its own tones would not be ended or unlocked with the others."""
    own = [p.name for p in (ROOT / "static" / "js").glob("*.js")
           if re.search(r"\bcreateOscillator\(", p.read_text(encoding="utf-8")) and p.name != "sounds.js"]
    assert own == []
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    # The sets are scripts of the page, each with its hash: none is added later (tests/test_web_manifest.py).
    tags = re.findall(rf'<script src="/static/js/call-sounds/[a-z]+\.js{pf.QUERY}" integrity="sha384-', page)
    assert len(tags) == 4
    assert "<template" not in page[page.index("/static/js/call-sounds/"):pf.at(page, "/static/js/sounds.js")]
    assert 0 < pf.at(page, "/static/js/sounds.js") < pf.at(page, "/static/js/calls.js")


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
    assert len(kinds) == 10
    server = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "app").rglob("*.py"))
    for kind, title in kinds.items():
        assert f'"{kind}"' in server, kind
        assert title == "true" or f'"{title[1:-1]}"' in server, title


def test_a_sound_is_not_tried_out_over_a_call_of_either_kind_or_a_ring():
    got = _node("""
const src = fs.readFileSync('static/js/sounds.js', 'utf8');
const at = src.indexOf('    function busy() {');
vm.runInThisContext(src.slice(at, src.indexOf('\\n    }', at) + 6));
const pair = (going, ringing) => ({ inCall: () => going, _state: { incoming: new Set(ringing) } });
const group = (going) => ({ inCall: () => going });
out([[], [pair(false, []), group(false)], [pair(true, []), group(false)], [pair(false, ['c']), group(false)],
    [pair(false, []), group(true)], [undefined, group(true)]].map(([calls, groups]) => {
    Object.assign(window, { Calls: calls, GroupCalls: groups });
    return busy();
}));
""")
    assert got == [False, False, True, True, True, True]
