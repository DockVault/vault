"""The web app's live socket after the page wakes, and after the session ended elsewhere, run as shipped.

The socket's section of ``static/js/app.js`` and what follows it up to what a catch-up fetches are lifted verbatim and
run under Node with a stand-in WebSocket, recorded timers, and a clock and a random number of the test's own.

A page wakes when its tab is shown again, the network is back or another one, the page comes back from the browser's
memory, or the computer slept. A line that is down then connects at once, whatever wait is running, and what was missed
is fetched at once. A line that looks open is asked: any frame in time keeps it, none begins another beside it. In time
is three times what the slowest of the last answers took, from five seconds to fifteen. The old line stays until the
server has taken the new one, and whichever speaks first is the page's: on a slow network an answer takes seconds and a
new line several times as long. A page that is shown asks every thirty seconds by itself. The waits after a server that
restarted stay random and a page nobody looks at waits a random moment more, so many pages never come back at the same
moment; a page the server turned away for its number of tabs keeps its minute. The pages that doubt a server standing
still for some seconds do hear it again together: those whose line speaks ask for nothing, the others within five
seconds of each other.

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
def test_a_line_that_looks_open_and_is_dead_is_made_anew(how):
    out = _node(f"""
steady();
const dead = current(), before = sockets.length;
{WAKES[how]}
{WAKES[how]}
const asks = pings(dead), waited = waits();
fire(APP_SOCKET_ANSWER_LEAST_MS);
const opened = sockets.length - before, meanwhile = dead.readyState;
open(current());
out({{ asks, waited, opened, meanwhile, fetch: waits(), state: dead.readyState }});
""")
    assert out["asks"] == 1 and out["waited"] == [5000], "asked once, however often the page wakes meanwhile"
    assert out["opened"] == 1 and out["state"] == 3
    assert out["meanwhile"] == 1, "the old line stays until the new one is taken"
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
out({ fresh, old, untaken: sockets.length - before, kept: sockets.slice(-2).map((ws) => ws.readyState) });
""")
    assert out == {"fresh": 0, "old": 1, "untaken": 2, "kept": [1, 0]}, "one the browser took stays beside the new one"


def test_on_a_slow_network_looking_at_the_page_never_throws_a_try_away():
    """Looked at every seven seconds, with a round trip of six: the handshake takes twelve, the server's answer six
    more. The try goes on to its end, and the page has its line."""
    out = _node("""
steady();
closed(current(), 1006);
fire();
const before = sockets.length;
const ws = current();
const look = () => { hidden(); shown(); };
clock += 7000; look();
clock += 5000;
ws.readyState = FakeSocket.OPEN;
ws.onopen();
clock += 2000; look();
clock += 7000; look();
clock += 7000; look();                   // twenty-eight seconds old, sixteen since its handshake
ws.onmessage({ data: JSON.stringify({ type: 'connected' }) });
out({ more: sockets.length - before, state: window.dockvaultSocketState, ws: ws.readyState });
""")
    assert out == {"more": 0, "state": "open", "ws": 1}


LATE = """
const told = [];
window.dispatchEvent = (e) => { if (e.type === 'dockvault:activity') told.push(e.detail.events[0]); return true; };
const say_ = (ws, n) => ws.onmessage({ data: JSON.stringify({ type: 'activity', events: [n] }) });
steady();
const old = current();
hidden(); shown();
fire(APP_SOCKET_ANSWER_LEAST_MS);
const next = current();
"""


def test_a_line_that_answers_late_is_kept_and_the_try_beside_it_dropped():
    """Nothing was missed on it, so nothing is fetched again either; and the page's line is open again."""
    out = _node(LATE + """
const doubted = window.dockvaultSocketState;
say_(old, 'late');
out({ doubted, two: next !== old, told, now: window.dockvaultSocketState, old: old.readyState,
      next: next.readyState, waits: waits() });
""")
    assert out == {"doubted": "connecting", "two": True, "told": ["late"], "now": "open", "old": 1, "next": 3,
                   "waits": []}


def test_a_line_that_answers_once_the_new_one_has_told_the_server_gives_way_to_it():
    """The server lets the old one go as it reads the new one's first message, so the new one is waited for. What the
    old one still says is heard, until the server has taken the new one: from then on only that one is."""
    out = _node(LATE + """
next.readyState = FakeSocket.OPEN;
next.onopen();
say_(old, 'before');
say_(next, 'too soon');                  // not taken yet: whatever it says is not for this page
const both = [old.readyState, next.readyState];
next.onmessage({ data: JSON.stringify({ type: 'connected' }) });
say_(old, 'twice');
say_(next, 'after');
out({ both, told, now: window.dockvaultSocketState, old: old.readyState, next: next.readyState, fetch: waits() });
""")
    assert out == {"both": [1, 1], "told": ["before", "after"], "now": "open", "old": 3, "next": 1, "fetch": [0]}


def test_the_question_ends_with_its_line_and_leaves_the_try_that_follows_alone():
    """Asked whether it lives, the line closes: its question would otherwise end seconds later on the try that
    follows, whose handshake may still be under way on a slow network."""
    out = _node("""
steady();
hidden(); shown();
const asked_ = waits();
closed(current(), 1006);
const left = waits();
fire(Math.max(...left));                 // the next try
const next = current(), before = sockets.length;
waiting().forEach((t) => { t.live = false; t.fn(); });
out({ asked: asked_, left: left.length, more: sockets.length - before, next: next.readyState });
""")
    assert out == {"asked": [5000], "left": 1, "more": 0, "next": 0}


def test_the_server_closing_the_old_line_leaves_the_new_one_on_its_way():
    out = _node(LATE + """
next.readyState = FakeSocket.OPEN;
next.onopen();
closed(old, 1000);
const between = [waits(), next.readyState, window.dockvaultSocketState];
next.onmessage({ data: JSON.stringify({ type: 'connected' }) });
out({ between, now: window.dockvaultSocketState, more: sockets.length - 1 - sockets.indexOf(next), fetch: waits() });
""")
    assert out == {"between": [[], 1, "connecting"], "now": "open", "more": 0, "fetch": [0]}


def test_a_try_that_fails_leaves_the_old_line_which_may_answer_yet():
    out = _node(LATE + """
closed(next, 1006);
const failed = [old.readyState, window.dockvaultSocketState, waits()];
fire();                                  // the next try, beside it again
const again = [old.readyState, current().readyState, current() !== next];
say_(old, 'late');
out({ failed, again, told, old: old.readyState, now: window.dockvaultSocketState, waits: waits() });
""")
    assert out == {"failed": [1, "closed", [3000]], "again": [1, 0, True], "told": ["late"], "old": 1, "now": "open",
                   "waits": []}


def test_there_are_never_more_than_two_and_each_names_the_ones_the_server_may_still_hold():
    out = _node(LATE + """
const named = (ws) => ws.sent.find((f) => f.type === 'auth');
const names = [named(old)];
const open_ = () => sockets.map((ws, i) => i).filter((i) => sockets[i].readyState < 2);
const most = [open_()];
let last = next;
for (let i = 0; i < 4; i++) {            // each is taken by the browser, and the server never says a word
    last.readyState = FakeSocket.OPEN;
    last.onopen();
    names.push(named(last));
    clock += 60000;
    hidden(); shown();
    last = current();
    most.push(open_());
}
open(last);
names.push(named(last));
const again = () => fire(Math.max(...waits()));          // the next try; what was missed is fetched sooner
closed(last, 1006);                      // taken, so the server let the others go; and cut off without a word
again();
open(current());
names.push(named(current()));
current().readyState = FakeSocket.CLOSED;
current().onclose({ code: 1012, wasClean: true });       // closed by the server, which holds it no more
again();
open(current());
names.push(named(current()));
closeAppSocket();
connectAppSocket();
open(current());
out({ most, replaces: names.map((n) => (n.replaces || []).map((id) => names.findIndex((m) => m.line === id))),
      lines: new Set(names.map((n) => n.line)).size, shape: names.every((n) => /^[0-9a-f]{32}$/.test(n.line)),
      afresh: named(current()).replaces });
""")
    assert out["most"] == [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5]], "the older one goes when another is needed"
    assert out["replaces"] == [[], [0], [0, 1], [0, 1, 2], [0, 1, 2, 3], [0, 1, 2, 3, 4], [5], []]
    assert out["lines"] == 8 and out["shape"] is True, "each socket has a name of its own"
    assert out["afresh"] == [], "whoever signs in next names nothing of the last person's"


def test_a_page_that_is_shown_asks_every_thirty_seconds_and_one_that_waits_or_is_hidden_does_not():
    """Nothing wakes a page that stays in front, so a line cut without a word would be found out by nobody."""
    out = _node("""
steady();
const ws = current();
const tick = () => intervals.filter((i) => i.ms === APP_SOCKET_ASK_MS).forEach((i) => i.fn());
const r = {};
tick();
r.shown = [pings(ws), waits()];
ws.onmessage({ data: JSON.stringify({ type: 'pong' }) });
document.visibilityState = 'hidden';
tick();
r.hidden = [pings(ws), waits()];
document.visibilityState = 'visible';
tick();
fire(APP_SOCKET_ANSWER_LEAST_MS);
r.cut = [sockets.length - 1 - sockets.indexOf(ws), current().readyState];
steady();
closed(current(), 1012);                 // the server restarts: the wait is left to its time
const n = sockets.length;
clock += 60000;
tick();
r.restarted = [sockets.length - n, waits()];
r.every = APP_SOCKET_ASK_MS;
out(r);
""")
    assert out == {"shown": [1, [5000]], "hidden": [1, []], "cut": [1, 0], "restarted": [0, [1500]], "every": 30000}


# Answers that take ``ms``: to a question, whose wait is given back, and to the first message of a new line.
MEASURED = """
const pong = (ws) => ws.onmessage({ data: JSON.stringify({ type: 'pong' }) });
const other = (ws) => ws.onmessage({ data: JSON.stringify({ type: 'activity' }) });
function question() { hidden(); shown(); return waits()[0]; }
function answered(ms) {
    const ws = current(), wait = question();
    clock += ms / 2;
    other(ws);                           // the line lives, and this is no answer to anything
    clock += ms / 2;
    pong(ws);
    return wait;
}
function another(ms, cut = current()) {  // cut off, and a new line taken
    closed(cut, 1006);
    fire(Math.max(...waits()));
    const ws = current();
    clock += 9000;                       // its handshake, which is no answer
    ws.readyState = FakeSocket.OPEN;
    ws.onopen();
    clock += ms;
    ws.onmessage({ data: JSON.stringify({ type: 'connected' }) });
    waiting().forEach((t) => { t.live = false; });       // what was missed: fetched
}
steady();
"""


def test_an_answer_is_waited_for_three_times_as_long_as_the_slowest_of_the_last_few():
    """Never less than five seconds and never more than fifteen."""
    took = [60, 2000, 3000, 2500, 4500, 8000, 50, 50, 50, 50, 50, 50]
    out = _node(MEASURED + f"out({took}.map(answered));")
    assert out == [5000, 5000, 6000, 9000, 9000, 13500] + 5 * [15000] + [5000]


def test_a_new_line_starts_from_what_the_last_ones_showed():
    """A phone on a bad network, cut off again and again: its own first answer counts, and those before it."""
    out = _node(MEASURED + """
const r = {};
another(4500);
r.its_own = answered(50);
another(100);
r.the_last_ones = answered(50);
for (let i = 0; i < 4; i++) another(100);
r.a_better_network = answered(50);
out(r);
""")
    assert out == {"its_own": 13500, "the_last_ones": 13500, "a_better_network": 5000}


def test_a_line_that_turns_slow_is_doubted_once_and_kept():
    """Its answer comes after the wait has run out: it is the page's line again, and the next wait knows."""
    out = _node(MEASURED + """
answered(50);
const old = current(), before = sockets.length;
question();
clock += 5000;
fire(APP_SOCKET_ANSWER_LEAST_MS);
const doubted = [sockets.length - before, window.dockvaultSocketState];
clock += 3000;
pong(old);
const back = [window.dockvaultSocketState, old.readyState, current().readyState, waits()];
const wait = answered(8000);
out({ doubted, back, wait, more: sockets.length - before - 1, state: window.dockvaultSocketState });
""")
    assert out == {"doubted": [1, "connecting"], "back": ["open", 1, 3, []], "wait": 15000, "more": 0, "state": "open"}


def test_a_question_that_ran_out_makes_the_next_wait_longer_until_one_is_answered():
    """The line says other things meanwhile, so it lives; how slow it is shows only once it answers."""
    out = _node(MEASURED + """
const ws = current();
const waited = [];
for (let i = 0; i < 4; i++) {
    waited.push(question());
    fire(waits()[0]);
    other(ws);
    clock += 3000;
}
const line = [ws.readyState, window.dockvaultSocketState];
pong(ws);                                // twelve seconds after the first question
another(50, ws);
for (let i = 0; i < 4; i++) answered(50);
out({ waited, line, after: question() });
""")
    assert out == {"waited": [5000, 10000, 15000, 15000], "line": [1, "open"], "after": 5000}


def test_answers_belong_to_the_questions_in_their_order():
    out = _node(MEASURED + """
const ws = current();
question();
other(ws);
clock += 2000;
question();                                 // asked again, before the first answer came
other(ws);
clock += 1000;
pong(ws);
const first = question();
for (const frame of ['null', '7', '{"type":"pong"}', '{"type":"pong"}', '{"type":"pong"}', '{"type":"pong"}']) {
    ws.onmessage({ data: frame });       // more answers than questions, and what is none: nothing to measure
}
clock += 60000;
pong(ws);
out({ first, then: question() });
""")
    assert out == {"first": 9000, "then": 9000}


def test_the_answer_a_new_line_gives_beside_the_old_one_counts():
    """Mutation: only the page's own line measured (openAppSocket): caught."""
    out = _node(MEASURED + """
question();
clock += 5000;
fire(APP_SOCKET_ANSWER_LEAST_MS);
const next = current();
next.readyState = FakeSocket.OPEN;
next.onopen();
clock += 4500;
next.onmessage({ data: JSON.stringify({ type: 'connected' }) });
waiting().forEach((t) => { t.live = false; });
out(question());
""")
    assert out == 13500


def test_a_doubted_line_is_asked_again_and_that_answer_is_its_own():
    """The second question is answered as well, long after the first: measured from when it was asked, and not taken
    for the answer to a question put since. Mutations: not asked again, and asked without a note of it
    (besideAppSocket): each caught."""
    out = _node(MEASURED + """
const ws = current();
question();
clock += 5000;
fire(APP_SOCKET_ANSWER_LEAST_MS);
const asks = pings(ws);
clock += 1000;
pong(ws);                                // six seconds after the first
clock += 1000;
question();
clock += 4000;
pong(ws);                                // six seconds after the second, and four after the third
clock += 2000;
pong(ws);
for (let i = 0; i < 4; i++) { question(); clock += 50; pong(ws); }      // the slowest of the last five is the third
out({ asks, then: question() });
""")
    assert out == {"asks": 2, "then": 15000}


def test_a_clock_set_back_while_an_answer_is_waited_for_measures_nothing():
    """Mutation: the time before the question counted as if it were after it: caught."""
    out = _node(MEASURED + """
question();
clock -= 3600000;
pong(current());
out(question());
""")
    assert out == 5000


# The page's line, as whoever asks again for what may have been missed is told of it (chat.js, rooms.js, calls.js,
# group_calls.js); and how long the catch-up waits. ``randomIs`` 1: the longest wait there is.
OPENED = """
const lines = [];
window.dispatchEvent = (e) => {
    if (e.type === 'dockvault:socket' && e.detail.state === 'open') lines.push([!!e.detail.kept, e.detail.spread || 0]);
    return true;
};
randomIs = 1;
const tick = () => intervals.filter((i) => i.ms === APP_SOCKET_ASK_MS).forEach((i) => i.fn());
"""


def test_a_line_that_was_only_late_has_nobody_ask_for_anything():
    """A server that stood still for some seconds: every page that asked it meanwhile doubted its line, and hears it
    again at the same moment. Mutation: said as any other line that opens (appSocketHeard): caught."""
    out = _node(OPENED + """
steady();
const old = current();
lines.length = 0;
tick();
fire(APP_SOCKET_ANSWER_LEAST_MS);
old.onmessage({ data: JSON.stringify({ type: 'pong' }) });
out({ lines, waits: waits() });
""")
    assert out == {"lines": [[True, 0]], "waits": []}


def test_a_page_that_found_out_by_itself_asks_within_some_seconds():
    """The new line was quicker than the old one: something may have been missed, on many pages at the same moment.
    Mutation: everything asked for at once (the tick of APP_SOCKET_ASK_MS, appSocketSignedIn): caught."""
    out = _node(OPENED + """
steady();
lines.length = 0;
tick();
fire(APP_SOCKET_ANSWER_LEAST_MS);
open(current());
out({ lines, waits: waits() });
""")
    assert out == {"lines": [[False, 5000]], "waits": [5000]}


def test_after_a_close_everybody_asks_within_some_seconds_and_a_person_who_comes_back_at_once():
    """Mutation: a restart's pages told to ask at once, and a person's to wait (appSocketSignedIn): each caught."""
    out = _node(OPENED + """
steady();                                // a sign-in: this page alone, and nothing was missed
const first = lines.splice(0);
closed(current(), 1012);
fire();
open(current());
const restarted = [lines.splice(0), waits()];
waiting().forEach((t) => { t.live = false; });
closed(current(), 1006);
clock += 5000;
hidden(); shown();
open(current());
const back = [lines.splice(0), waits()];
renewAppSocket();                        // a call on another network
open(current());
out({ first, restarted, back, renewed: lines });
""")
    assert out == {"first": [[False, 0]], "restarted": [[[False, 5000]], [30000]], "back": [[[False, 0]], [0]],
                   "renewed": [[False, 0]]}


def test_a_call_on_another_network_has_a_new_line_at_once_beside_the_old_one():
    out = _node("""
steady();
const old = current();
renewAppSocket();
const next = current();
const during = [next !== old, old.readyState, window.dockvaultSocketState];
open(next);
out({ during, after: [old.readyState, window.dockvaultSocketState], fetch: waits().length });
""")
    assert out == {"during": [True, 1, "connecting"], "after": [3, "open"], "fetch": 1}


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


def test_a_clock_set_back_does_not_keep_a_page_from_waking():
    out = _node("""
down(5);
const before = sockets.length;
clock -= 3600000;
hidden(); shown();
out({ opened: sockets.length - before });
""")
    assert out == {"opened": 1}


def test_a_page_that_wakes_catches_up_at_once_and_once_and_the_next_reconnects_are_spread_out():
    out = _node("""
steady();
closed(current(), 1012);
fire();
open(current());                               // back by itself: what it missed is fetched in a random moment
const spread = waits();
clock += 60000;
closed(current(), 1006);
clock += 5000;
hidden(); shown();
open(current());                               // woken: at once, and what waited goes
const woken = waits();
fire(0);
clock += 60000;
closed(current(), 1012);
fire();
open(current());
out({ spread, woken, next: waits(), catchUps });
""")
    assert len(out["spread"]) == 1 and out["spread"][0] > 1000, out
    assert out["woken"] == [0] and out["next"] == out["spread"], out
    assert out["catchUps"] == 1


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


def test_a_line_closed_by_the_persons_own_new_password_waits_for_what_the_vault_answered():
    """A new password ends the session, and the server closes the line before its answer reaches the page. The answer
    names the passkeys that go on signing in, which the sign-in screen has to say: the page looks for the end of its
    session once it is there, and at the latest three seconds on. Mutation: not waited for: caught."""
    out = _node("""
const settle = () => new Promise((done) => setImmediate(done));
let saving = true, answered;
window.AccountSaves = { has: (form) => form === 'password' && saving,
                        all: () => new Promise((done) => { answered = done; }) };
(async () => {
    steady();
    closed(current(), 4401);
    await settle();
    const before = asked.length;
    saving = false; answered();
    await settle();
    const after = asked.length;
    steady();
    saving = true;                       // and one whose answer never comes
    closed(current(), 4401);
    await settle();
    const lost = asked.length;
    waiting().filter((t) => t.ms === 3000).forEach((t) => { t.live = false; t.fn(); });
    await settle();
    out({ before, after, lost, late: asked.length });
})();
""")
    assert out == {"before": 0, "after": 1, "lost": 1, "late": 2}
