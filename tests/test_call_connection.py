"""How a call notices that its connection is lost, and what it shows (static/js/call_connection.js), run in Node.

- Nothing arriving for two seconds is a lost connection, one second while the device or the app's socket says so too;
  after one second of silence the other side is asked, once, for a sign of life.
- A device going offline, coming back or changing networks is told at once; a new guess of the network's speed is not.
- The panel says the connection is lost, for how long, and is read out once, not every second.
The two kinds of calls act on it in real browsers in tests/test_ui_calls_reconnect.py.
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
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
globalThis.window = globalThis;
globalThis.document = document;
const heard = {};
window.addEventListener = (t, fn) => { (heard[t] = heard[t] || []).push(fn); };
window.removeEventListener = (t, fn) => { heard[t] = (heard[t] || []).filter((f) => f !== fn); };
const tell = (t, e) => (heard[t] || []).slice().forEach((fn) => fn(e || {}));
const link = { type: 'wifi', on: [], addEventListener(t, fn) { this.on.push(fn); },
               removeEventListener(t, fn) { this.on = this.on.filter((f) => f !== fn); } };
Object.defineProperty(globalThis, 'navigator', { value: { onLine: true, connection: link }, configurable: true });
vm.runInThisContext(fs.readFileSync('static/js/call_connection.js', 'utf8'), { filename: 'call_connection.js' });
const N = window.CallConnection;
const report = (...rows) => new Map(rows.map((r, i) => [i, r]));
const path = (n) => report({ type: 'transport', bytesReceived: n });
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(script):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    r = subprocess.run([node, "-"], input=PRELUDE + script, capture_output=True, text=True, encoding="utf-8",
                       cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_times_a_call_goes_by():
    """Lost within about two seconds, and given up before the vault ends a call whose side is silent (by how much:
    tests/test_call_reconnect_steps.py)."""
    from app.core import calls
    got = _node("""
out([N.POLL_MS, N.PROBE_MS, N.DOUBT_MS, N.STALL_MS, N.GIVE_UP_MS, N.UNANSWERED_MS, N.UNCONNECTED_MS]);""")
    poll, probe, doubt, stall, give_up, unanswered, unconnected = got
    assert stall + poll <= 2500 and doubt < stall and probe < stall
    assert unanswered < unconnected < give_up < calls.STALE_SECONDS * 1000


def test_silence_is_counted_from_the_last_thing_that_arrived_and_one_sign_of_life_is_asked_for():
    got = _node("""
let asked = 0;
const f = N.flow(() => { asked += 1; });
const seen = [];
const at = (now, bytes) => { f.note(path(bytes), now); seen.push([now, f.silent(now), asked]); };
at(10000, 100); at(10500, 200); at(11000, 200); at(11500, 200); at(12000, 200); at(12500, 200);
at(13000, 201); at(13500, 201); at(14000, 201);
// Connected, and lost before anything more arrived: just as silent, and nothing that came since.
let askedToo = 0;
const g = N.flow(() => { askedToo += 1; });
const unread = g.silent(5000);
g.note(path(700), 5000); g.note(path(700), 5500); g.note(path(700), 7000);
out({ seen, since: [f.cameSince(12999), f.cameSince(13000)],
      early: [unread, g.silent(7000), askedToo, g.cameSince(0)] });
""")
    assert got["seen"] == [[10000, 0, 0], [10500, 0, 0], [11000, 500, 0], [11500, 1000, 1], [12000, 1500, 1],
                           [12500, 2000, 1], [13000, 0, 1], [13500, 500, 1], [14000, 1000, 2]]
    assert got["early"] == [0, 2000, 1, False]
    assert got["since"] == [True, False]


def test_what_arrived_is_read_from_the_path_or_its_pairs_or_the_sound_itself():
    got = _node("""
const pair = (n) => ({ type: 'candidate-pair', bytesReceived: n });
const rtp = (n) => ({ type: 'inbound-rtp', bytesReceived: n });
const counted = [N.received(report({ type: 'transport', bytesReceived: 7 }, pair(5), rtp(3))),
                 N.received(report(pair(5), pair(2), rtp(3))), N.received(report({ type: 'transport' }, null)),
                 N.received(null)];
// A path the browser let go takes its count with it: fewer than before is not an arrival, more than that is one.
const f = N.flow(() => {});
f.note(report(pair(100), rtp(10)), 0); f.note(report(pair(200), rtp(20)), 1000);
f.note(report(pair(5), rtp(20)), 2000); const fewer = f.silent(2000);
f.note(report(pair(6), rtp(20)), 2500); const more = f.silent(2500);
// Only the sound's count goes up (a browser that counts nothing of the path).
f.note(report(pair(6), rtp(21)), 4000);
// A browser that counts nothing of what arrives says nothing about silence; once it counts, it is judged by that.
const quiet = report({ type: 'transport' }, { type: 'inbound-rtp', jitter: 0.01 });
let asked = 0;
const b = N.flow(() => { asked += 1; });
b.note(quiet, 0); b.note(quiet, 9000);
const blind = [b.silent(9000), b.cameSince(8999), asked];
b.note(path(5), 10000); b.note(path(5), 12000);
const sees = [b.silent(12000), b.cameSince(8999), asked];
out({ blind, sees, counted, fewer, more, sound: f.silent(4000) });
""")
    assert got["counted"] == [{"path": 7, "media": 3, "counted": True}, {"path": 7, "media": 3, "counted": True},
                              {"path": 0, "media": 0, "counted": False}, {"path": 0, "media": 0, "counted": False}]
    assert got["blind"] == [0, True, 0] and got["sees"] == [2000, False, 1]
    assert (got["fewer"], got["more"], got["sound"]) == (1000, 0, 0)


def test_the_device_and_the_socket_are_listened_to_until_the_call_is_over():
    got = _node("""
let now = 1000;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now }, configurable: true });
const told = [];
const stop = N.watch({ lost: () => told.push('lost'), back: () => told.push('back'), doubt: () => told.push('doubt'),
                       socket: () => told.push('socket') });
const step = (what) => { now += 1000; const n = told.length; what(); return told.slice(n); };
const change = (type) => { link.type = type; link.on.slice().forEach((fn) => fn()); };
const socket = (state) => tell('dockvault:socket', { detail: { state } });
const steps = {
    offline: step(() => tell('offline')), online: step(() => tell('online')),
    faster: step(() => change('wifi')), mobile: step(() => change('cellular')), none: step(() => change('none')),
    closed: step(() => socket('closed')), error: step(() => socket('error')), open: step(() => socket('open')),
    connecting: step(() => socket('connecting')),
    // A phone that leaves the house says both at once: back once, not twice.
    together: step(() => { tell('online'); now += 20; change('wifi'); change('cellular'); }),
};
stop();
steps.after = step(() => { tell('offline'); tell('online'); change('wifi'); socket('closed'); });
out(steps);
""")
    assert got == {"offline": ["lost"], "online": ["back"], "faster": [], "mobile": ["back"], "none": [],
                   "closed": ["doubt"], "error": ["doubt"], "open": ["socket"], "connecting": [],
                   "together": ["back"], "after": []}


def test_the_panel_counts_the_time_and_is_read_out_once_when_lost_and_once_when_back():
    got = _node("""
const p = N.lostPanel();
const said = document.body.children[0];
const words = [];
const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Object.getPrototypeOf(said)), 'textContent');
Object.defineProperty(said, 'textContent', { get() { return set.get.call(this); },
    set(v) { words.push(v); set.set.call(this, v); } });
const before = p.node.hidden;
const times = [0.2, 1.4, 59.9, 61, 600].map((s) => { p.show(s); return p.time(); });
const shown = [p.node.hidden, p.node.textContent];
p.hide(); p.hide();
const after = p.node.hidden;
const live = [said.getAttribute('role'), said.getAttribute('aria-live')];
const quiet = Array.from(p.node.querySelectorAll('[aria-hidden="true"]')).map((n) => n.className);
p.remove();
out({ before, times, shown, words, after, live, quiet, left: document.body.children.length });
""")
    assert got["before"] is True and got["after"] is True and got["left"] == 0
    assert got["times"] == ["0:00", "0:01", "0:59", "1:01", "10:00"]
    assert got["shown"] == [False, "Connection lost.Reconnecting...10:00"]
    assert got["words"] == ["Connection lost. Reconnecting...", "Connected again."]
    assert got["live"] == ["alert", "assertive"] and got["quiet"] == ["call-lost-spin", "call-lost-time"]
