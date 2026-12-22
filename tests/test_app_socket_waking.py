"""The web app's live socket after the page wakes, and after the session ended elsewhere, run as shipped.

The socket's section of ``static/js/app.js`` and what follows it up to what a catch-up fetches are lifted verbatim and
run under Node with a stand-in WebSocket, recorded timers, and a clock and a random number of the test's own.

A page wakes when its tab is shown again, the network is back or another one, the page comes back from the browser's
memory, or the computer slept. A line that is down then connects at once, whatever wait is running, and what was missed
is fetched at once. A line that looks open is asked: any frame within four seconds keeps it, none makes it anew. The
waits after a server that restarted stay random and a page nobody looks at waits a random moment more, so many pages
never come back at the same moment; a page the server turned away for its number of tabs keeps its minute.

A socket closed for its session (4401; a refused handshake, 1008) makes the page ask the server at once and sign out
on the answer alone.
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
    end = APP.index("// What a catch-up frame fetches again", start)
    named = APP.index("function sessionIdOf(marker) {")
    return APP[named:APP.index("\n}\n", named) + 3] + APP[start:end]


HARNESS = r"""
const timers = [];
let nextTimer = 1;
global.setTimeout = (fn, ms) => { const t = { id: nextTimer++, fn, ms, live: true }; timers.push(t); return t.id; };
global.clearTimeout = (id) => { for (const t of timers) if (t.id === id) t.live = false; };
const intervals = [];
global.setInterval = (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; };
const sockets = [];
class FakeSocket {
    constructor(url) { this.url = url; this.readyState = FakeSocket.CONNECTING; this.sent = []; sockets.push(this); }
    send(data) { this.sent.push(JSON.parse(data)); }
    close() { this.readyState = FakeSocket.CLOSED; }
}
FakeSocket.CONNECTING = 0; FakeSocket.OPEN = 1; FakeSocket.CLOSING = 2; FakeSocket.CLOSED = 3;
global.WebSocket = FakeSocket;
global.CustomEvent = class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } };
const heard = { document: {}, window: {}, connection: {} };
const listener = (where) => (type, fn) => { (heard[where][type] = heard[where][type] || []).push(fn); };
const say = (where, type, event) => (heard[where][type] || []).forEach((fn) => fn(event || { type }));
const asked = [];                        // the sessions the page asked the server about
global.document = { visibilityState: 'visible', addEventListener: listener('document') };
Object.defineProperty(global, 'navigator', { configurable: true, value: {
    connection: { addEventListener: listener('connection') } } });
global.window = { location: { protocol: 'http:', host: 'vault.test' }, dispatchEvent() { return true; },
                  addEventListener: listener('window'),
                  SessionWatch: { endedElsewhere(token) { asked.push(token); return Promise.resolve(true); } } };
let clock = 1000000;
Date.now = () => clock;
let randomIs = 0.5;
Math.random = () => randomIs;
let authToken = 'token';
let _pageEnded = false;
let currentUser = null;
const isScopedTemp = false;
let catchUps = 0;
function appSocketCatchUp() { catchUps += 1; }
"""

STEPS = r"""
const current = () => sockets[sockets.length - 1];
const waiting = () => timers.filter((t) => t.live);
const waits = () => waiting().map((t) => t.ms);
function fire(ms) {                      // the pending timer of this length runs
    const due = waiting().filter((t) => ms === undefined || t.ms === ms);
    if (due.length !== 1) throw new Error('pending timers: ' + JSON.stringify(waits()) + ', wanted ' + ms);
    due[0].live = false;
    due[0].fn();
}
function open(ws) {
    ws.readyState = FakeSocket.OPEN;
    ws.onopen();
    ws.onmessage({ data: JSON.stringify({ type: 'connected', message: 'Connected' }) });
}
function closed(ws, code) { ws.readyState = FakeSocket.CLOSED; ws.onclose({ code }); }
function steady() {                      // a fresh sign-in with its line open for a while
    closeAppSocket();
    connectAppSocket();
    open(current());
    clock += 60000;
}
function down(times) {                   // the server is gone: a few tries in a row failed, one wait is running
    steady();
    for (let i = 0; i < times; i++) { closed(current(), 1006); if (i < times - 1) { fire(); clock += 60000; } }
    clock += 5000;
}
const shown = () => { document.visibilityState = 'visible'; say('document', 'visibilitychange'); };
const hidden = () => { document.visibilityState = 'hidden'; say('document', 'visibilitychange'); };
const pings = (ws) => ws.sent.filter((f) => f.type === 'ping').length;
const out = (o) => console.log(JSON.stringify(o));
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=HARNESS + _section() + STEPS + body, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# Each way a page wakes. The page is on the screen in all of them.
WAKES = {
    "shown": "hidden(); clock += 5000; shown();",
    "online": "say('window', 'online');",
    "network": "say('connection', 'change');",
    "memory": "say('window', 'pageshow', { persisted: true });",
    "slept": "clock += 3600000; intervals.filter((i) => i.ms === APP_SOCKET_CLOCK_MS).forEach((i) => i.fn());",
}


@pytest.mark.parametrize("how", sorted(WAKES))
def test_a_page_that_wakes_connects_a_line_that_is_down_at_once_and_fetches_what_it_missed(how):
    out = _node(f"""
down(5);
const before = sockets.length, waited = waits();
{WAKES[how]}
const opened = sockets.length - before, left = waits();
open(current());
const fetch = waits();
fire();
out({{ waited, opened, left, fetch, catchUps }});
""")
    assert out["waited"] == [pytest.approx(24000)], "the page was not waiting a long time: the test shows nothing"
    assert out["opened"] == 1 and out["left"] == [], "the wait that was running must be over"
    assert out["fetch"] == [0] and out["catchUps"] == 1, "what was missed is fetched at once, not spread out"


@pytest.mark.parametrize("how", sorted(WAKES))
def test_a_line_that_looks_open_and_is_dead_is_made_anew_within_seconds(how):
    out = _node(f"""
steady();
const dead = current(), before = sockets.length;
{WAKES[how]}
{WAKES[how]}
const asks = pings(dead), waited = waits();
fire(APP_SOCKET_ANSWER_MS);
const opened = sockets.length - before;
open(current());
out({{ asks, waited, opened, fetch: waits(), state: dead.readyState }});
""")
    assert out["asks"] == 1 and out["waited"] == [4000], "asked once, however often the page wakes meanwhile"
    assert out["opened"] == 1 and out["state"] == 3
    assert out["fetch"] == [0]


def test_a_line_that_answers_stays_as_it_is():
    out = _node("""
const kept = [];
for (const frame of [{ type: 'pong' }, { event: { type: 'notification' } }, { type: 'activity' }]) {
    steady();
    const ws = current(), before = sockets.length;
    hidden(); shown();
    ws.onmessage({ data: JSON.stringify(frame) });
    kept.push([sockets.length - before, waits().length, pings(ws)]);
}
out({ kept });
""")
    assert out == {"kept": [[0, 0, 1]] * 3}


def test_a_try_that_hangs_is_begun_again_and_a_fresh_one_is_left():
    out = _node("""
steady();
closed(current(), 1006);
fire();
let before = sockets.length;
clock += 1000;
hidden(); shown();
const fresh = sockets.length - before;
clock += 60000;                          // the computer slept: this try hangs on a network that is gone
hidden(); shown();
const old = sockets.length - before;
// Taken by the browser and never by the server: not open for the page yet, so it is not asked but begun again.
current().readyState = FakeSocket.OPEN;
current().onopen();
clock += 60000;
hidden(); shown();
out({ fresh, old, untaken: sockets.length - before });
""")
    assert out == {"fresh": 0, "old": 1, "untaken": 2}


def test_wakes_in_a_row_do_not_hammer_the_server_and_a_failed_try_waits_the_shortest_time():
    out = _node("""
down(5);
const before = sockets.length;
let last = current();
for (let i = 0; i < 20; i++) {
    hidden(); shown();
    if (current() !== last) { last = current(); closed(last, 1006); }
    clock += 100;
}
out({ opened: sockets.length - before, waits: waits() });
""")
    assert out["opened"] == 1, "twenty wakes within two seconds open one line"
    assert out["waits"] == [3000], "the next try follows after two to four seconds, not after half a minute"


def test_a_page_nobody_looks_at_waits_a_random_moment_when_the_network_is_back():
    out = _node("""
const at = {};
for (const [name, where, type] of [['online', 'window', 'online'], ['network', 'connection', 'change']]) {
    down(5);
    hidden();
    const before = sockets.length;
    at[name] = [];
    for (const r of [0, 0.5, 1]) {
        randomIs = r;
        say(where, type);
        at[name].push(waits()[waits().length - 1]);
        timers[timers.length - 1].live = false;
    }
    randomIs = 0.5;
    at[name].push(sockets.length - before);
}
out(at);
""")
    assert out == {"online": [0, 2500, 5000, 0], "network": [0, 2500, 5000, 0]}


def test_a_restart_of_the_server_wakes_nobody():
    """Every page's line closes at the same moment and no page wakes: the random waits stand, and the clock check of
    a page that did not sleep says nothing, not even when a hidden page's timers come late."""
    out = _node("""
steady();
appSocketClockAt = clock;
closed(current(), 1012);
const before = sockets.length, waited = waits();
const tick = intervals.filter((i) => i.ms === APP_SOCKET_CLOCK_MS)[0].fn;
for (let i = 0; i < 6; i++) { clock += 10500; tick(); }
document.visibilityState = 'hidden';
for (let i = 0; i < 6; i++) { clock += 60000; tick(); }     // a hidden page's timers run about once a minute
out({ waited, opened: sockets.length - before, left: waits() });
""")
    assert out == {"waited": [1500], "opened": 0, "left": [1500]}


def test_the_minute_of_a_page_turned_away_is_kept_and_a_signed_out_page_wakes_nothing():
    out = _node("""
steady();
closed(current(), 4429);
let before = sockets.length;
clock += 30000;
hidden(); shown(); say('window', 'online');
const refused = [sockets.length - before, waits()];
closeAppSocket();
authToken = null;
before = sockets.length;
hidden(); shown(); say('window', 'online');
const signedOut = [sockets.length - before, waits()];
authToken = 'token';
_pageEnded = true;
down(3);
before = sockets.length;
say('window', 'pageshow', { persisted: true });
const ended = sockets.length - before;
_pageEnded = false;
say('window', 'pageshow', { persisted: false });
out({ refused, signedOut, ended, opened: sockets.length - before });
""")
    assert out == {"refused": [0, [60000]], "signedOut": [0, []], "ended": 0, "opened": 0}


def test_signing_out_ends_the_question_whether_the_line_lives():
    out = _node("""
steady();
hidden(); shown();
closeAppSocket();
out({ waits: waits() });
""")
    assert out == {"waits": []}


@pytest.mark.parametrize("code,asks", [(4401, 1), (1008, 1), (1000, 0), (1006, 0), (1013, 0), (4429, 0)])
def test_only_a_close_for_the_session_makes_the_page_ask_about_it(code, asks):
    out = _node(f"""
steady();
closed(current(), {code});
out({{ asked, retry: waits().length }});
""")
    assert out["asked"] == ["token"] * asks
    # The try to connect again stands beside it: the close says nothing the server has not confirmed.
    assert out["retry"] == 1


def test_a_replaced_line_closed_for_its_session_asks_nothing():
    out = _node("""
steady();
const old = current();
connectAppSocket();
closed(old, 4401);
out({ asked });
""")
    assert out == {"asked": []}
