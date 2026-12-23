"""Whether a person is at the page, and which tab a call rings in (static/js/live.js).

The SHIPPED file is run under Node, once for each tab of a browser. The tabs share the browser's locks (Web Locks: a
stand-in that grants them as the standard says) and one clock the test moves. So:

  * a page left open on an empty desk is in front of nobody once nobody has used it for three minutes; a key, a press,
    dictated text or the pointer brings it back at once, and the rest of the page is told each time (dockvault:front),
    also after the computer slept; the page moving under a pointer that lies still is no use of it, nor is what a script
    does; a preview's frame that has the keys counts for five minutes; a call counts as use, a call that only rings
    does not, and one that rang here and that nobody answered says that nobody is there;
  * a call rings in one tab: the one in front, else one of those that can make a sound; when that tab goes, the next
    one rings on; none does while a tab is in a call between two people; all stop with the call;
  * a page that "Show me" of What's new only points at is at hand, and not in front of the person: nothing on it counts
    as read, while it sounds and keeps the person's other devices silent as before;
  * what was read goes from the page's lines and from the device's notices.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
const SOURCE = fs.readFileSync('static/js/live.js', 'utf8');
const MIN = 60 * 1000;

// ---- one clock for every tab
let clock = 1_800_000_000_000;
let timers = [];
let ids = 0;
const settled = async () => { for (let i = 0; i < 5; i += 1) await new Promise((r) => setImmediate(r)); };
async function pass(ms) {
    const end = clock + ms;
    for (;;) {
        await settled();
        const due = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!due) break;
        timers = timers.filter((t) => t !== due);
        clock = Math.max(clock, due.at);
        if (due.every) timers.push(Object.assign(due, { at: clock + due.every }));
        due.fn();
    }
    clock = end;
    await settled();
}
const later = (fn, ms, every) => {
    ids += 1;
    timers.push({ id: ids, at: clock + (ms || 0), fn, every });
    return ids;
};
const cancel = (id) => { timers = timers.filter((t) => t.id !== id); };

// ---- the browser's locks, shared by its tabs
const locks = { held: [], waiting: [] };
function grant() {
    for (const one of locks.waiting.slice()) {
        const same = locks.held.filter((h) => h.name === one.name);
        const before = locks.waiting.slice(0, locks.waiting.indexOf(one)).some((w) => w.name === one.name);
        const free = !before && (one.mode === 'shared' ? same.every((h) => h.mode === 'shared') : !same.length);
        if (!free) continue;
        locks.waiting.splice(locks.waiting.indexOf(one), 1);
        locks.held.push(one);
        Promise.resolve().then(() => one.fn(one)).then(one.done, one.fail).finally(() => release(one));
    }
}
function release(one) { locks.held = locks.held.filter((h) => h !== one); grant(); }
const lockManager = (tab) => ({
    request: (name, options, fn) => {
        if (typeof options === 'function') { fn = options; options = {}; }
        return new Promise((done, fail) => {
            const one = { name, mode: options.mode || 'exclusive', fn, done, fail, tab };
            const taken = locks.held.concat(locks.waiting).some((h) => h.name === name);
            if (options.ifAvailable && taken) { Promise.resolve(fn(null)).then(done, fail); return; }
            locks.waiting.push(one);
            grant();
        });
    },
    query: async () => ({ held: locks.held.map((h) => ({ name: h.name })), pending: [] }),
});

// ---- a tab: ``at``: shown and with the focus; ``sound``: the person has pressed something in it
function tab(name, { at = false, sound = true, withLocks = true } = {}) {
    const heard = { window: {}, document: {} };
    const listen = (where) => (type, fn) => { (heard[where][type] = heard[where][type] || []).push(fn); };
    const t = { name, at, shown: at, cues: [], said: [], read: [], heard,
        locks: withLocks ? lockManager(name) : undefined };
    const element = () => ({ hidden: false, textContent: '', title: '' });
    const ctx = {
        console, Promise, Math, JSON, Map, Set, Object, Array, Number, String, Error,
        Date: { now: () => clock },
        setTimeout: (fn, ms) => later(fn, ms), clearTimeout: cancel,
        setInterval: (fn, ms) => later(fn, ms, ms), clearInterval: cancel,
        MutationObserver: class { observe() {} },
        CustomEvent: class { constructor(type, o) { this.type = type; this.detail = o && o.detail; } },
        localStorage: { getItem: () => null, setItem: () => {} },
        navigator: { locks: t.locks, userActivation: { hasBeenActive: sound } },
        document: {
            title: 'Vault', getElementById: () => null, querySelector: () => null, querySelectorAll: () => [],
            createElement: element, hasFocus: () => t.at, addEventListener: listen('document'),
            get activeElement() { return t.frame ? { tagName: 'IFRAME' } : null; },
            get visibilityState() { return t.shown ? 'visible' : 'hidden'; },
        },
        addEventListener: listen('window'),
        dispatchEvent: (event) => {
            if (event.type === 'dockvault:front') t.said.push(ctx.Live.inFront());
            (heard.window[event.type] || []).forEach((fn) => fn(event));
        },
        Sounds: { context: () => ({ state: sound ? 'running' : 'suspended' }),
                  cue: (what) => { t.cues.push(what); t.ringing = what === 'ring' || t.ringing; },
                  quiet: () => { t.ringing = false; } },
        Push: { seen: (...what) => { t.read.push(what); }, on: () => false },
    };
    ctx.window = ctx;
    vm.createContext(ctx);
    new vm.Script(SOURCE, { filename: 'live.js' }).runInContext(ctx);
    t.Live = ctx.Live;
    // What a person does, unless the test says otherwise.
    t.on = (where, type, event) => {
        (heard[where][type] || []).forEach((fn) => fn(Object.assign({ isTrusted: true }, event)));
    };
    t.on('window', 'dockvault:signed-in');
    t.said.length = 0;
    // Closed or crashed: its locks go, and its timers.
    t.close = () => {
        t.ringing = false;
        locks.waiting = locks.waiting.filter((w) => w.tab !== name);
        locks.held.filter((h) => h.tab === name).forEach(release);
    };
    return t;
}
const out = (o) => { process.stdout.write(JSON.stringify(o)); process.exit(0); };
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {" + body + "})()"
                          ".catch((e) => { console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


# --------------------------------------------------------------------------- at the page, or an empty desk

def test_an_open_page_nobody_uses_for_three_minutes_is_in_front_of_nobody_until_it_is_used_again():
    out = _node("""
const t = tab('one', { at: true });
const r = { opened: t.Live.inFront() };
await pass(3 * MIN - 1000);
r.almost = t.Live.inFront();
await pass(2000);
r.empty_desk = [t.Live.inFront(), t.Live.there()];
r.told = t.said.slice();
for (const type of ['keydown', 'pointerdown', 'wheel', 'click', 'input']) {
    t.on('window', type);
    r[type] = t.Live.inFront();
    await pass(3 * MIN + 1000);
    r[type + '_over'] = t.Live.inFront();
}
r.said = t.said;
out(r);
""")
    assert out["opened"] is True and out["almost"] is True
    assert out["empty_desk"] == [False, False]
    assert out["told"] == [False], "the page is told when the three minutes are over, not when something asks"
    kinds = ("keydown", "pointerdown", "wheel", "click", "input")
    assert [out[k] for k in kinds] == [True] * 5
    assert [out[k + "_over"] for k in kinds] == [False] * 5
    assert out["said"] == [False] + [True, False] * 5


def test_each_use_starts_the_three_minutes_again():
    out = _node("""
const t = tab('one', { at: true });
const seen = [];
for (let i = 0; i < 10; i += 1) { await pass(2 * MIN); t.on('window', 'keydown'); seen.push(t.Live.inFront()); }
out({ seen, said: t.said });
""")
    assert out == {"seen": [True] * 10, "said": []}


def test_the_pointer_counts_only_when_it_moved_itself():
    """The page scrolls or changes under a pointer that lies still: the browser says it moved, over the same point of
    the screen."""
    out = _node("""
const t = tab('one', { at: true });
const move = (x, y) => t.on('window', 'pointermove', { screenX: x, screenY: y });
await pass(3 * MIN + 1000);
move(10, 10);                                  // where it is, which the page did not know before
const first = t.Live.inFront();
move(10, 10);
const still = t.Live.inFront();
move(11, 10);
out({ first, still, moved: t.Live.inFront() });
""")
    assert out == {"first": False, "still": False, "moved": True}


def test_a_clock_set_back_does_not_keep_a_page_in_front_for_as_long_as_it_was_set_back():
    out = _node("""
const t = tab('one', { at: true });
clock -= 3600 * 1000;
const back = t.Live.inFront();
t.on('window', 'keydown');
out({ back, used: t.Live.inFront() });
""")
    assert out == {"back": False, "used": True}


def test_a_page_that_goes_away_leaves_the_front_to_the_others():
    out = _node("""
const t = tab('one', { at: true });
await settled();
const held = () => locks.held.some((h) => h.name === 'dockvault.front');
const r = { before: held() };
t.on('window', 'pagehide');
await settled();
out(Object.assign(r, { after: held() }));
""")
    assert out == {"before": True, "after": False}


def test_what_a_script_does_or_a_focus_that_moves_is_no_use_of_the_page():
    """The page moves the focus by itself, for one when a message is drawn while a button of a message has it: an empty
    desk would count as used at each message."""
    out = _node("""
const t = tab('one', { at: true });
t.on('window', 'pointermove', { screenX: 1, screenY: 1 });
await pass(3 * MIN + 1000);
t.said.length = 0;
for (const type of ['keydown', 'pointerdown', 'wheel', 'click', 'input']) t.on('window', type, { isTrusted: false });
t.on('window', 'pointermove', { isTrusted: false, screenX: 9, screenY: 9 });
t.on('window', 'focusin');
t.on('document', 'focusin');
out({ there: t.Live.inFront(), said: t.said });
""")
    assert out == {"there": False, "said": []}


def test_the_first_use_after_the_computer_slept_is_said_too():
    """Asleep, the page's timers stand still and nothing says that the three minutes are over; the clock has jumped
    when it wakes. A conversation that was open is read again only if the page hears that somebody is there."""
    out = _node("""
const t = tab('one', { at: true });
await pass(MIN);
clock += 60 * MIN;                          // no timer runs
const slept = [t.Live.inFront(), t.said.length];
t.on('window', 'pointerdown');
const first = t.said.slice();
t.on('window', 'pointerdown');
out({ slept, first, again: t.said.length });
""")
    assert out == {"slept": [False, 0], "first": [True], "again": 1}


def test_the_first_use_of_a_page_behind_another_window_says_nothing():
    out = _node("""
const t = tab('one', { at: true });
t.at = false; t.on('window', 'blur');
await pass(10 * MIN);
t.said.length = 0;
t.on('window', 'wheel');                    // a window can be scrolled without having the keys
out({ there: t.Live.inFront(), said: t.said });
""")
    assert out == {"there": False, "said": []}


def test_a_preview_that_has_the_keys_counts_for_five_minutes_as_nothing_done_in_it_reaches_the_page():
    out = _node("""
const t = tab('one', { at: true });
const r = {};
t.on('window', 'pointerdown');
t.frame = true;
await pass(5 * MIN - 1000);
r.reads = t.Live.inFront();
await pass(2000);
r.over = [t.Live.inFront(), t.said.slice()];
t.on('window', 'pointermove', { screenX: 1, screenY: 1 });
t.on('window', 'pointermove', { screenX: 2, screenY: 1 });
r.pointer = t.Live.inFront();
t.frame = false;                            // the preview is closed
await pass(4 * MIN);
r.closed = t.Live.inFront();
out(r);
""")
    assert out == {"reads": True, "over": [False, [False]], "pointer": True, "closed": False}


def test_a_call_that_nobody_answered_says_that_nobody_is_there_until_the_page_is_used_again():
    out = _node("""
const t = tab('one', { at: true });
const r = {};
await pass(MIN);
t.Live.nobody();
r.missed = [t.Live.inFront(), t.Live.there(), t.said.slice()];
t.on('window', 'pointerdown');
r.used = [t.Live.inFront(), t.said.slice()];
await pass(2 * MIN);
r.later = t.Live.inFront();
await pass(MIN + 1000);
r.over = t.Live.inFront();
// In a call of one's own: whoever talks is there, though another call rang in vain.
t.Live.inCall('two', true, true);
t.Live.nobody();
r.talks = t.Live.there();
out(r);
""")
    assert out == {"missed": [False, False, [False]], "used": [True, [False, True]], "later": True, "over": False,
                   "talks": True}


def test_a_page_that_is_only_pointed_at_is_at_hand_and_not_in_front_of_the_person():
    out = _node("""
const t = tab('one', { at: true }), other = tab('two');
const now = () => [t.Live.inFront(), t.Live.there(), t.Live.pointing(),
                   locks.held.some((h) => h.name === 'dockvault.front' && h.tab === 'one')];
await settled();
const before = now();
t.Live.point(true); t.Live.point(true);
await settled();
const pointed = [now(), t.said.slice()];
t.Live.ring(true); other.Live.ring(true);
await pass(300);
const rings = [t.cues.slice(), other.cues.slice()];
t.Live.ring(false); other.Live.ring(false);
t.Live.point(false);
const after = [now(), t.said.slice()];
// Left alone for longer than the three minutes, and used again, while it is pointed at.
t.Live.point(true); t.said.length = 0;
await pass(4 * MIN);
const empty = now().slice(0, 3);
t.on('window', 'keydown');
const used = [now().slice(0, 3), t.said.slice()];
t.Live.reset();
const signedOut = t.Live.pointing();
out({ before, pointed, rings, after, empty, used, signedOut });
""")
    assert out["before"] == [True, True, False, True]
    assert out["pointed"] == [[False, True, True, True], [False]], "told once, and it still sounds for the other tabs"
    assert out["rings"] == [["ring"], []], "at once, as the tab at hand does"
    assert out["after"] == [[True, True, False, True], [False, True]], "what shows is read from then on"
    assert out["empty"] == [False, False, True]
    assert out["used"] == [[False, True, True], [False, False]]
    assert out["signedOut"] is False


def test_coming_back_to_the_tab_or_the_window_is_use():
    out = _node("""
const t = tab('one', { at: true });
await pass(10 * MIN);
const r = { empty: t.Live.inFront() };
t.at = false; t.shown = false; t.on('window', 'blur'); t.on('document', 'visibilitychange');
r.away = t.Live.inFront();
t.at = true; t.shown = true; t.on('document', 'visibilitychange'); t.on('window', 'focus');
r.back = t.Live.inFront();
out(r);
""")
    assert out == {"empty": False, "away": False, "back": True}


@pytest.mark.parametrize("where,event", [("window", "focus"), ("document", "visibilitychange")])
def test_each_of_the_two_ways_back_is_use_by_itself(where, event):
    out = _node("""
const t = tab('one', { at: true });
await pass(10 * MIN);
const empty = t.Live.inFront();
t.on('%s', '%s');
out({ empty, back: t.Live.inFront() });
""" % (where, event))
    assert out == {"empty": False, "back": True}


def test_a_call_counts_as_use_also_in_a_window_beside_the_one_worked_in_and_one_that_rings_does_not():
    out = _node("""
const t = tab('one', { at: true });
const r = {};
t.Live.inCall('two', true, false);
await pass(4 * MIN);
r.rings = [t.Live.inFront(), t.Live.there()];
t.Live.inCall('two', true, true);
await pass(60 * MIN);
r.talks = [t.Live.inFront(), t.Live.there()];
t.at = false; t.on('window', 'blur');
r.beside = [t.Live.inFront(), t.Live.there()];
t.shown = false; t.on('document', 'visibilitychange');
r.behind = [t.Live.inFront(), t.Live.there()];
t.shown = true; t.at = true; t.on('document', 'visibilitychange'); t.on('window', 'focus');
await pass(10 * MIN);
t.Live.inCall('two', false, false);
r.hung_up = [t.Live.inFront(), t.Live.there()];
await pass(4 * MIN);
r.later = [t.Live.inFront(), t.Live.there()];
out(r);
""")
    assert out == {"rings": [False, False], "talks": [True, True], "beside": [False, True],
                   "behind": [False, False], "hung_up": [True, True], "later": [False, False]}


def test_a_group_call_counts_as_use_and_one_that_ended_does_not():
    """What the group call's page says of itself (static/js/group_calls.js tellLive), heard by the page's front."""
    out = _node("""
const says = /    function tellLive\\(\\) \\{.*\\}\\n/.exec(fs.readFileSync('static/js/group_calls.js', 'utf8'))[0];
const t = tab('one', { at: true });
const G = { call: {} };
const tellLive = new Function('window', 'G', says + 'tellLive();').bind(null, { Live: t.Live }, G);
tellLive();
await pass(10 * MIN);
const r = { during: t.Live.there() };
G.call = null;
tellLive();
await pass(4 * MIN);
out(Object.assign(r, { after: t.Live.there() }));
""")
    assert out == {"during": True, "after": False}


# --------------------------------------------------------------------------- one ring in the browser

def test_a_call_rings_in_the_tab_in_front_alone_and_stops_with_the_call():
    out = _node("""
const tabs = [tab('back'), tab('front', { at: true }), tab('other')];
tabs.forEach((t) => t.Live.ring(true));
await pass(30 * 1000);
const during = tabs.map((t) => t.cues);
tabs.forEach((t) => t.Live.ring(false));
await pass(5000);
out({ during, after: tabs.map((t) => [t.cues, !!t.ringing]), held: locks.held.map((h) => h.name) });
""")
    assert out["during"] == [[], ["ring"], []]
    assert out["after"] == [[[], False], [["ring"], False], [[], False]]
    assert "dockvault.ring" not in out["held"]


def test_the_tab_in_front_rings_also_when_it_hears_of_the_call_a_moment_after_the_others():
    """Each tab hears of a call on a line of its own; the one in front, which draws, up to a third of a second later
    on a busy computer."""
    out = _node("""
const front = tab('front', { at: true }), back = tab('back');
back.Live.ring(true);
await pass(300);
front.Live.ring(true);
await pass(5000);
out([front.cues, back.cues]);
""")
    assert out == [["ring"], []]


def test_with_no_tab_in_front_one_of_them_rings_and_one_that_can_make_no_sound_leaves_it_to_another():
    out = _node("""
const tabs = [tab('silent', { sound: false }), tab('b'), tab('c')];
tabs.forEach((t) => t.Live.ring(true));
await pass(10 * 1000);
const silent = tab('alone', { sound: false });
out(tabs.map((t) => t.cues));
""")
    assert out[0] == [] and sorted(out[1:]) == [[], ["ring"]]


def test_the_next_tab_rings_on_when_the_ringing_one_is_closed_but_not_when_the_call_is_over():
    out = _node("""
const a = tab('a', { at: true }), b = tab('b');
const r = {};
[a, b].forEach((t) => t.Live.ring(true));
await pass(2000);
r.first = [a.cues.length, b.cues.length];
a.close();
await pass(2000);
r.closed = [!!a.ringing, b.cues.length, !!b.ringing];
b.Live.ring(false);
await pass(2000);
// Over: the tab that rang hears it first, the other a moment later. It never starts.
const c = tab('c', { at: true }), d = tab('d');
[c, d].forEach((t) => t.Live.ring(true));
await pass(2000);
c.Live.ring(false);
await pass(100);
d.Live.ring(false);
await pass(5000);
r.over = [c.cues.length, d.cues.length];
out(r);
""")
    assert out == {"first": [1, 0], "closed": [False, 1, True], "over": [1, 0]}


def test_no_tab_rings_while_one_is_in_a_call_between_two_people_and_a_group_call_holds_nothing_back():
    out = _node("""
const busy = tab('busy', { at: true }), other = tab('other');
const r = {};
busy.Live.inCall('two', true, true);
await pass(100);
other.Live.ring(true);
await pass(5000);
r.in_a_call = other.cues.length;
busy.Live.inCall('two', false, false);
await pass(1000);
r.hung_up = other.cues.length;
other.Live.ring(false);
busy.Live.inCall('group', true, true);
await pass(100);
[busy, other].forEach((t) => t.Live.ring(true));
await pass(1000);
r.in_a_group_call = [busy.cues.length, other.cues.length - r.hung_up];
out(r);
""")
    assert out == {"in_a_call": 0, "hung_up": 1, "in_a_group_call": [1, 0]}


def test_a_page_without_the_browsers_locks_still_rings():
    out = _node("""
const t = tab('plain', { at: true, withLocks: false });
t.Live.ring(true);
await pass(1000);
const rings = [t.cues, !!t.ringing];
t.Live.ring(false);
out({ rings, after: !!t.ringing });
""")
    assert out == {"rings": [["ring"], True], "after": False}


def test_a_tab_whose_browser_refuses_the_lock_rings_all_the_same():
    out = _node("""
const t = tab('one', { at: true });
const asked = [];
t.locks.request = (name) => { asked.push(name); return Promise.reject(new Error('refused')); };
t.Live.ring(true);
await pass(1000);
out({ asked: asked.includes('dockvault.ring'), cues: t.cues });
""")
    assert out == {"asked": True, "cues": ["ring"]}


def test_a_tab_in_which_no_call_rang_leaves_its_other_sounds_alone_when_the_ringing_is_over():
    """The tone of a call out goes on in the tab that makes it."""
    out = _node("""
const a = tab('a', { at: true }), b = tab('b');
[a, b].forEach((t) => t.Live.ring(true));
await pass(2000);
b.ringing = true;                              // its own tone, not the ring
[a, b].forEach((t) => t.Live.ring(false));
await pass(1000);
out({ a: !!a.ringing, b: !!b.ringing, rang: b.cues });
""")
    assert out == {"a": False, "b": True, "rang": []}


# --------------------------------------------------------------------------- read

def test_what_was_read_goes_from_the_devices_notices_too():
    out = _node("""
const t = tab('one', { at: true });
t.Live.seen('chat:1', 7, true);
t.Live.seen('bell');
out(t.read);
""")
    assert out == [["chat:1", 7, True], ["bell", None, None]], "with how far it was read, and by whom"
