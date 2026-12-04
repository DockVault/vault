"""When the web app's live socket tries again, run as shipped.

The socket's section of ``static/js/app.js`` (from ``let appSocket = null;`` to the end of ``ensureAppSocket``) is
lifted verbatim and run under Node with a stand-in WebSocket, recorded timers, and a clock and a random number of the
test's own. A socket the server refused for too many connections (close code 4429) tries again after a minute and
nothing opens it sooner. Any other close tries again after a wait that grows: about one to two seconds first, twice
as long each time after, never more than about a minute, at a random point of each range; a socket that stayed open
half a minute starts again from the shortest. Navigation never cuts a wait short; signing out, or a direct connect,
clears it. The server's side is in tests/test_monitor_feed.py and tests/test_live_feed.py and, live,
tests/test_api_websocket.py.

A catch-up frame, which the server sends once its subscription stands again after it was down, makes the page fetch
again what lost frames would have refreshed: once, at a random moment within ten seconds, with the socket left as it
is; frames that come while it waits add nothing, and signing out cancels it. What it fetches (``appSocketCatchUp``,
just after the section) is run on its own with stand-ins for what it calls, and so is what the Activity page does with
it (``onCatchUp`` and ``catchUp`` of ``static/js/activity.js``): a page hidden or paused then reads on as soon as it
is shown or resumed.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
ACTIVITY = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")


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
let catchUps = 0;
function appSocketCatchUp() { catchUps += 1; }   // just after the section in app.js: what a catch-up fetches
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

// A catch-up frame: one fetch, at a random moment within ten seconds; frames that come while it waits add nothing;
// the socket is left as it is.
closeAppSocket();
connectAppSocket();
openCurrent();
n = sockets.length;
const catchUpFrame = () => current().onmessage({ data: JSON.stringify({ type: 'catch_up' }) });
randomIs = 0.25;
catchUpFrame();
out.catch_up_waits = live();
catchUpFrame(); catchUpFrame();
out.catch_up_waits_after_more = live();
fire();
out.catch_ups = catchUps;
out.catch_up_socket = [sockets.length - n, current().readyState];
out.catch_up_spread = [];
for (const r of [0, 1]) {
    randomIs = r;
    catchUpFrame();
    out.catch_up_spread.push(...live());
    fire();
}
out.catch_ups_after_spread = catchUps;

// Signing out cancels a fetch still waiting; one whose moment comes with no token fetches nothing.
catchUpFrame();
closeAppSocket();
out.catch_up_after_sign_out = live();
connectAppSocket();
openCurrent();
catchUpFrame();
authToken = null;
fire();
authToken = 'token';
out.catch_ups_at_the_end = catchUps;

process.stdout.write(JSON.stringify(out));
"""

CATCH_UP_HARNESS = r"""
const calls = [];
global.CustomEvent = class { constructor(type) { this.type = type; } };
global.window = { dispatchEvent(e) { calls.push(e.type); return true; } };
let notesOpen = false;
global.document = {
    getElementById(id) {
        return id === 'notes-section' ? { classList: { contains: (c) => c === 'active' && notesOpen } } : null;
    },
};
function refreshNotifUnread() { calls.push('bell'); }
function loadNotes() { calls.push('notes'); }
function refreshUsersAfterApprovalNotice() { calls.push('users'); }
let currentUser = null;
let isScopedTemp = false;
"""

CATCH_UP_SCENARIOS = r"""
const out = {};
appSocketCatchUp(); out.signed_out = calls.splice(0);
currentUser = { id: 'u1' };
appSocketCatchUp(); out.signed_in = calls.splice(0);
notesOpen = true;
appSocketCatchUp(); out.on_notes = calls.splice(0);
notesOpen = false; isScopedTemp = true;
appSocketCatchUp(); out.scoped = calls.splice(0);
process.stdout.write(JSON.stringify(out));
"""


def _catch_up_function() -> str:
    start = APP.index("function appSocketCatchUp() {")
    return APP[start:APP.index("\n}\n", start) + 3]


def _run(section: str, harness: str = HARNESS, scenarios: str = SCENARIOS):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=harness + section + scenarios, capture_output=True, text=True,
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
                 "const APP_SOCKET_REFUSED_CLOSE = 4429;", "function appSocketCatchUpSoon(",
                 "function handleSocketFrame("):
        assert section.count(name) == 1, name
    # What a catch-up fetches stands after it, so the run of the section uses the stand-in.
    assert "function appSocketCatchUp()" not in section


def test_a_catch_up_frame_fetches_again_once_at_a_random_moment_within_ten_seconds():
    out = _run(_section())
    assert out["catch_up_waits"] == [2500], out
    # Frames that come while it waits add nothing: still the one wait.
    assert out["catch_up_waits_after_more"] == [2500], out
    assert out["catch_ups"] == 1, out
    # The socket is left as it is: no new socket, and the one there still open.
    assert out["catch_up_socket"] == [0, 1], out
    # The moment falls anywhere from at once to ten seconds, so the tabs of one server do not ask together.
    assert out["catch_up_spread"] == [0, 10000], out
    assert out["catch_ups_after_spread"] == 3, out


def test_signing_out_cancels_a_catch_up_and_one_with_no_token_fetches_nothing():
    out = _run(_section())
    assert out["catch_up_after_sign_out"] == [], out
    assert out["catch_ups_at_the_end"] == 3, out


def test_a_catch_up_fetches_again_what_lost_notification_frames_would_have_refreshed():
    out = _run(_catch_up_function(), CATCH_UP_HARNESS, CATCH_UP_SCENARIOS)
    banners = ["dockvault:recording-levels", "dockvault:compliance-access", "dockvault:auditor-right"]
    # Signed out: nothing.
    assert out["signed_out"] == [], out
    # The bell, the Users page (it reads again only when open), the banners, and the Activity page's own read.
    assert out["signed_in"] == ["bell", "users"] + banners + ["dockvault:catch-up"], out
    assert out["on_notes"] == ["bell", "notes", "users"] + banners + ["dockvault:catch-up"], out
    # A temporary credential's session refreshes nothing, as with the notification frames it is never sent.
    assert out["scoped"] == [], out


def test_the_activity_page_reads_on_after_a_catch_up():
    activity = (ROOT / "static" / "js" / "activity.js").read_text(encoding="utf-8")
    assert "window.addEventListener('dockvault:catch-up', onCatchUp);" in activity
    handler = activity[activity.index("    function onCatchUp() {"):]
    handler = handler[:handler.index("\n    }\n")]
    assert "if (!S.active || S.blocked || !S.ready) return;" in handler
    for call in ("nowSoon();", "bandSoon();", "safetyPoll();"):
        assert call in handler, call


ACTIVITY_HARNESS = r"""
const calls = [];
const S = { active: true, blocked: false, ready: true, paused: false, readOnDue: false, kept: new Set(),
            keptOver: false, keptCount: null, burst: false, fetchQueue: new Set() };
global.document = { hidden: false };
function nowSoon() { calls.push('now'); }
function bandSoon() { calls.push('band'); }
// The page's read-on from its newest row, which reads nothing while the page is hidden or paused.
function safetyPoll() { calls.push(document.hidden || S.paused ? 'read skipped' : 'read on'); }
function scheduleFetch() { calls.push('fetch kept'); }
"""

ACTIVITY_SCENARIOS = r"""
const out = {};
onCatchUp(); out.shown = calls.splice(0);
document.hidden = true;
onCatchUp(); out.hidden = calls.splice(0);
document.hidden = false;
catchUp(); out.shown_again = calls.splice(0);       // what the page runs when it is shown, not paused
catchUp(); out.shown_once_more = calls.splice(0);
S.paused = true;
onCatchUp(); out.paused = calls.splice(0);
S.paused = false;
catchUp(); out.resumed = calls.splice(0);           // what the page runs when it is resumed
S.kept.add('a1');
catchUp(); out.kept_only = calls.splice(0);
S.active = false;
onCatchUp(); out.left = calls.splice(0);
process.stdout.write(JSON.stringify(out));
"""


def _activity_function(name: str) -> str:
    start = ACTIVITY.index(f"    function {name}() {{")
    return ACTIVITY[start:ACTIVITY.index("\n    }\n", start) + 7]


def test_a_hidden_or_paused_activity_page_reads_on_when_it_is_shown_or_resumed():
    out = _run(_activity_function("onCatchUp") + _activity_function("catchUp"), ACTIVITY_HARNESS, ACTIVITY_SCENARIOS)
    assert out["shown"] == ["now", "band", "read on"], out
    # Hidden: nothing read now, and no read-on spent on a hidden page.
    assert out["hidden"] == ["now", "band"], out
    # Shown, it reads on at once, not at its next poll, a minute later; once.
    assert out["shown_again"] == ["read on"], out
    assert out["shown_once_more"] == [], out
    assert out["paused"] == ["now", "band"], out
    assert out["resumed"] == ["read on"], out
    # With no catch-up meanwhile, only what was kept is fetched.
    assert out["kept_only"] == ["fetch kept"], out
    assert out["left"] == [], out
    # What runs catchUp: the page shown again (not paused), and the page resumed.
    shown = ACTIVITY[ACTIVITY.index("document.addEventListener('visibilitychange', () => {"):]
    assert "catchUp();" in shown[:shown.index("\n        });\n")]
    resumed = ACTIVITY[ACTIVITY.index("    function setPaused(on) {"):]
    assert "catchUp();" in resumed[:resumed.index("\n    }\n")].split("} else {", 1)[1]
