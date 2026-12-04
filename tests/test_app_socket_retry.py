"""When the web app's live socket tries again, run as shipped.

The socket's section of ``static/js/app.js`` (from ``let appSocket = null;`` to the end of ``ensureAppSocket``) is
lifted verbatim and run under Node with a stand-in WebSocket, recorded timers, and a clock and a random number of the
test's own. A socket the server refused for too many connections (close code 4429) tries again after a minute and
nothing opens it sooner. Any other close tries again after a wait that grows: about one to two seconds first, twice
as long each time after, never more than about a minute, at a random point of each range; a socket that stayed open
half a minute starts again from the shortest. Navigation never cuts a wait short; signing out, or a direct connect,
clears it. The server's side is in tests/test_monitor_feed.py and tests/test_live_feed.py and, live,
tests/test_api_websocket.py.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _section() -> str:
    start = APP.index("let appSocket = null;")
    head = APP.index("function ensureAppSocket() {", start)
    return APP[start:APP.index("\n}\n", head) + 3]


HARNESS = r"""
const timers = [];
let nextTimer = 1;
global.setTimeout = (fn, ms) => { const t = { id: nextTimer++, fn, ms, live: true }; timers.push(t); return t.id; };
global.clearTimeout = (id) => { for (const t of timers) if (t.id === id) t.live = false; };
const sockets = [];
class FakeSocket {
    constructor(url) { this.url = url; this.readyState = FakeSocket.CONNECTING; this.sent = []; sockets.push(this); }
    send(data) { this.sent.push(data); }
    close() { this.readyState = FakeSocket.CLOSED; }
}
FakeSocket.CONNECTING = 0; FakeSocket.OPEN = 1; FakeSocket.CLOSING = 2; FakeSocket.CLOSED = 3;
global.WebSocket = FakeSocket;
global.CustomEvent = class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } };
global.window = { location: { protocol: 'http:', host: 'vault.test' }, dispatchEvent() { return true; } };
let clock = 1000000;
Date.now = () => clock;
let randomIs = null;                     // null: Node's own
const realRandom = Math.random;
Math.random = () => (randomIs === null ? realRandom() : randomIs);
let authToken = 'token';
let currentUser = null;
const isScopedTemp = false;
"""

SCENARIOS = r"""
const live = () => timers.filter(t => t.live).map(t => t.ms);
const current = () => sockets[sockets.length - 1];
function closeCurrent(event) {          // the server closes the current socket
    const ws = current();
    ws.readyState = FakeSocket.CLOSED;
    if (event === undefined) ws.onclose(); else ws.onclose(event);
}
function openCurrent() {                 // the current socket opens
    const ws = current();
    ws.readyState = FakeSocket.OPEN;
    ws.onopen();
}
function fire() {                        // the one pending timer runs
    const due = timers.filter(t => t.live);
    if (due.length !== 1) throw new Error('pending timers: ' + due.length);
    due[0].live = false;
    due[0].fn();
}
// Close after close with no open between, ``n`` times from a fresh start; the waits each close scheduled.
function waitsInARow(n, event) {
    closeAppSocket();
    connectAppSocket();
    const waits = [];
    for (let i = 0; i < n; i++) {
        closeCurrent(event);
        waits.push(...live());
        fire();
    }
    return waits;
}
const out = {};

randomIs = 0;
out.shortest = waitsInARow(8, { code: 1006 });
randomIs = 1;
out.longest = waitsInARow(8, { code: 1006 });
randomIs = 0.5;
out.middle = waitsInARow(3, { code: 1000 });
// Any close but a refusal backs off alike, a close with no event and a refused handshake (1008) included.
out.kinds = {};
for (const [name, event] of [['1000', { code: 1000 }], ['1006', { code: 1006 }], ['none', undefined],
                              ['1008', { code: 1008 }]]) {
    out.kinds[name] = waitsInARow(3, event);
}
// A constructor that throws schedules the same backed-off wait.
closeAppSocket();
const RealSocket = global.WebSocket;
global.WebSocket = function () { throw new Error('blocked'); };
connectAppSocket();
out.thrown = live();
global.WebSocket = RealSocket;

// Jitter: fifty first tries, each from a fresh start, with Node's own random numbers.
randomIs = null;
out.first_waits = [];
for (let i = 0; i < 50; i++) {
    closeAppSocket();
    connectAppSocket();
    closeCurrent({ code: 1006 });
    out.first_waits.push(...live());
}

// A socket that stays open half a minute starts again from the shortest wait; one that closes sooner does not.
randomIs = 1;
closeAppSocket();
connectAppSocket();
closeCurrent({ code: 1006 }); fire();    // 2 s
closeCurrent({ code: 1006 }); fire();    // 4 s
closeCurrent({ code: 1006 }); fire();    // 8 s
openCurrent();
clock += 29999;
closeCurrent({ code: 1006 });
out.after_a_short_open = live();         // 16 s: still growing
fire();
openCurrent();
clock += 30000;
closeCurrent({ code: 1006 });
out.after_a_steady_open = live();        // back to the first
fire();
// The token goes in the first message.
openCurrent();
out.auth_sent = Array.from(current().sent, s => JSON.parse(s).type);

// Navigation leaves every wait to its time.
closeCurrent({ code: 1006 });
let n = sockets.length;
ensureAppSocket(); ensureAppSocket();
out.ensure_during_a_wait = sockets.length - n;
fire();
out.after_the_wait = sockets.length - n;

// Refused: one try, a minute away; nothing opens it sooner; then one socket.
closeCurrent({ code: 4429 });
out.refused = live();
n = sockets.length;
ensureAppSocket(); ensureAppSocket();
out.ensure_during_the_minute = sockets.length - n;
fire();
out.after_the_minute = sockets.length - n;

// Signing out clears the wait; a wait whose time comes after signing out opens nothing.
closeCurrent({ code: 1006 });
closeAppSocket();
out.after_sign_out = live();
closeAppSocket();
connectAppSocket();
closeCurrent({ code: 1006 });
authToken = null;
n = sockets.length;
fire();
ensureAppSocket();
out.signed_out_opens = sockets.length - n;
authToken = 'token';

// Signing in again connects at once and clears the wait, and starts from the shortest.
randomIs = 1;
connectAppSocket();
closeCurrent({ code: 1006 }); fire();
closeCurrent({ code: 1006 });            // a wait is pending
connectAppSocket();                      // a direct connect
out.connect_clears = live();
closeAppSocket();                        // signing out
connectAppSocket();                      // signing in
closeCurrent({ code: 1006 });
out.after_signing_in_again = live();

// A socket that stayed open a long while closes and the server stays away: every try after it fails before it
// opens, and the waits grow again from the shortest (the socket that stayed open counts once, not at every close).
randomIs = 1;
closeAppSocket();
connectAppSocket();
openCurrent();
clock += 40000;
closeCurrent({ code: 1006 });
out.away_after_a_long_open = [];
for (let i = 0; i < 6; i++) {
    const [wait] = live();
    out.away_after_a_long_open.push(wait);
    clock += wait;
    fire();
    closeCurrent({ code: 1006 });        // the new socket never opened
}

process.stdout.write(JSON.stringify(out));
"""


def _run(section: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=HARNESS + section + SCENARIOS, capture_output=True, text=True,
                          encoding="utf-8", timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_wait_grows_from_one_or_two_seconds_to_at_most_a_minute():
    out = _run(_section())
    assert out["shortest"] == [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000], out
    assert out["longest"] == [2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000], out
    assert out["middle"] == [1500, 3000, 6000], out
    # Never a fixed wait: every kind of close but a refusal backs off the same way.
    assert out["kinds"] == {name: [1500, 3000, 6000] for name in ("1000", "1006", "none", "1008")}, out
    assert out["thrown"] == [1500], out


def test_the_wait_falls_at_a_random_point_of_its_range():
    out = _run(_section())
    first = out["first_waits"]
    assert len(first) == 50 and all(1000 <= w <= 2000 for w in first), first
    # Tabs that lost their sockets together do not all try again at the same moment.
    assert len(set(first)) >= 25, first


def test_a_socket_that_stayed_open_half_a_minute_starts_again_from_the_shortest_wait():
    out = _run(_section())
    assert out["after_a_short_open"] == [16000], out
    assert out["after_a_steady_open"] == [2000], out
    assert out["auth_sent"] == ["auth"], out


def test_after_a_long_open_the_tries_that_never_open_keep_growing():
    out = _run(_section())
    assert out["away_after_a_long_open"] == [2000, 4000, 8000, 16000, 32000, 60000], out


def test_navigation_never_cuts_a_wait_short():
    out = _run(_section())
    assert out["ensure_during_a_wait"] == 0 and out["after_the_wait"] == 1, out


def test_a_refused_socket_waits_a_minute_and_nothing_opens_it_sooner():
    out = _run(_section())
    assert out["refused"] == [60000], out
    assert out["ensure_during_the_minute"] == 0, out
    assert out["after_the_minute"] == 1, out


def test_signing_out_stops_the_tries_and_signing_in_starts_afresh():
    out = _run(_section())
    assert out["after_sign_out"] == [], out
    assert out["signed_out_opens"] == 0, out
    assert out["connect_clears"] == [], out
    assert out["after_signing_in_again"] == [2000], out


def test_the_lifted_section_is_the_whole_socket_section():
    section = _section()
    for name in ("function scheduleAppSocketReconnect(", "function connectAppSocket(", "function closeAppSocket(",
                 "function ensureAppSocket(", "function appSocketRetryDelay(",
                 "const APP_SOCKET_REFUSED_CLOSE = 4429;"):
        assert section.count(name) == 1, name
