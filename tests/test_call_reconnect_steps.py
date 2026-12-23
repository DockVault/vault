"""What a call does step by step from a lost connection to its return, or its end: the pages' own code run in Node with
a clock moved by hand, so that a minute away takes no time.

- The vault hears from a page at once when its connection is back, and waits long enough before it ends a call that a
  page which comes back at the last moment is still in time.
- On a network that swallows everything without a word, requests hang. A lost call sends none until the app's socket,
  opened anew again and again, opens; then it sends at once.
- A call that does not come back ends, and lets the microphone go: a group call too, but not for another person's loss.
- An answer to an offer replaced since is not taken; the side that offers does so when asked.
- A connection that has itself ended (a browser ended its encryption) is replaced by a new one, at once and once,
  whichever side it ended on, and also when both say so together; new addresses are offered for every other loss.
- The small tab of a call leaves nothing running when the call ends, even under a finger.
The same in real browsers: tests/test_ui_calls_reconnect.py, tests/test_ui_call_dock.py.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# The clock, the network and the page around the code under test. `pass(ms)` moves the clock; while `net.up` is false a
# request hangs until it is given up, as on a network that is gone, and nothing arrives over a connection. A socket
# opened anew tries once a second, and opens at the first try that finds the network (never with net.sockets false).
PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
const text = (file) => fs.readFileSync('static/js/' + file, 'utf8');
const part = (src, from, to) => {
    const a = src.indexOf(from);
    const b = src.indexOf(to, a + 1);
    if (a < 0 || b < 0 || src.indexOf(from, a + 1) >= 0) throw new Error('not found once: ' + from);
    return src.slice(a, b);
};
const T0 = 1000000;
let now = T0;
let ids = 0;
const timers = new Map();
const put = (fn, ms, rep) => { ids += 1; timers.set(ids, { fn, at: now + ms, rep }); return ids; };
const clock = {
    performance: { now: () => now }, Date: { now: () => now }, AbortController,
    setTimeout: (fn, ms) => put(fn, ms, 0), setInterval: (fn, ms) => put(fn, ms, ms),
    clearTimeout: (i) => timers.delete(i), clearInterval: (i) => timers.delete(i),
};
const settle = async () => { for (let i = 0; i < 40; i += 1) await Promise.resolve(); };
const pass = async (ms) => {
    const end = now + ms;
    while (now < end) {
        now += 50;
        for (const [k, t] of Array.from(timers)) {
            if (t.at > now || !timers.has(k)) continue;
            if (t.rep) t.at += t.rep; else timers.delete(k);
            t.fn();
        }
        await settle();
    }
};
const log = [];
const say = (what) => log.push([(now - T0) / 1000, what]);
const said = (what, from) => log.filter((l) => l[1] === what && l[0] >= (from || 0)).map((l) => l[0]);
const net = { up: true, sockets: true, online: true, media: true, hanging: 0, status: 200 };
const heard = {};
const win = {
    addEventListener: (t, fn) => { (heard[t] = heard[t] || []).push(fn); }, removeEventListener() {},
    Sounds: { cue: (n) => say('cue ' + n), quiet() {} }, dockvaultSocketState: 'open', Chat: null,
};
const tell = (t, e) => (heard[t] || []).slice().forEach((fn) => fn(e || {}));
const link = { type: 'wifi', on: [], addEventListener(t, fn) { this.on.push(fn); }, removeEventListener() {} };
const nav = { get onLine() { return net.online; }, connection: link };
// The vault: each request answered at once, refused with net.status, or hung.
const sent = [];
const api = (path, options) => {
    const o = options || {};
    const body = o.body ? JSON.parse(o.body) : {};
    if (body.data) sent.push(body.data);
    const what = path.split('/').pop() + (body.data ? ' ' + body.data.type : '');
    say((net.up ? '' : 'hangs: ') + what);
    if (net.up) {
        if (net.status === 200) return Promise.resolve(net.answer ? net.answer() : {});
        return Promise.reject(Object.assign(new Error('refused'), { status: net.status }));
    }
    net.hanging += 1;
    return new Promise((_, no) => {
        if (o.signal) o.signal.addEventListener('abort', () => { net.hanging -= 1; no(new Error('AbortError')); });
    });
};
let trying = 0;
const renewAppSocket = () => {
    say('socket');
    win.dockvaultSocketState = 'connecting';
    trying += 1;
    const mine = trying;
    const one = () => {
        if (mine !== trying) return;
        if (!net.up || !net.sockets) { clock.setTimeout(one, 1000); return; }
        say('open');
        win.dockvaultSocketState = 'open';
        tell('dockvault:socket', { detail: { state: 'open' } });
    };
    clock.setTimeout(one, 100);
};
// The page's own code in a context of its own, where it finds these names and nothing else.
const run = (names, code) => vm.runInNewContext(`(function () {${code}\n})()`, names);
run(Object.assign({ window: win, navigator: nav, renewAppSocket }, clock), text('call_connection.js'));
const N = win.CallConnection;
let made = 0;
const makePc = () => {
    let bytes = 1;
    made += 1;
    const pc = {
        dtls: 'connected', closed: false, close() { pc.closed = true; pc.signalingState = 'closed'; },
        getTransceivers: () => [],
        getSenders: () => [{ transport: null }, { transport: { state: pc.dtls } }], createAnswer: async () => ({}),
        connectionState: 'connected', signalingState: 'stable', localDescription: { sdp: 'x' }, taken: [],
        getStats: async () => {
            if (net.up && net.media && !pc.mute) bytes += 100;
            return new Map([[1, { type: 'transport', bytesReceived: bytes }]]);
        },
        createOffer: async () => ({}), setLocalDescription: async () => { pc.signalingState = 'have-local-offer'; },
        setRemoteDescription: async (d) => { pc.taken.push(d.sdp); pc.signalingState = 'stable'; },
    };
    return pc;
};
// A call between two, connected: what static/js/calls.js does from its first connection on.
const pair = (role) => {
    const src = text('calls.js');
    const C = { call: null, config: { alive_seconds: ALIVE } };
    const over = (what) => (why) => {
        say(what + ' ' + why);
        C.call.timers.forEach(clock.clearTimeout);
        C.call = null;
    };
    const names = Object.assign({ C, DEVICE: 'd', window: win, api, renewAppSocket, render() {}, tick() {},
        quality() {}, noteVault() {}, answeredMeanwhile() {}, flushRemote() {}, addLines() {},
        makePeer(c) { c.pc = makePc(); c.dc = { close() {} }; },
        finish: over('finish'), hangUp: over('hangUp') }, clock);
    const code = part(src, '    function sendSignal(call, data) {', '    function sendState(call) {')
        + part(src, '    function pcEnded(pc) {', '    function onConnection(call) {')
        + part(src, '    // From the first time the call connects', '    // ---- placing a call')
        + part(src, '    async function onSignal(ev) {', '    function flushRemote(call) {')
        + part(src, '    async function sayHere(call) {', '    const LOST_FOR_GOOD');
    const f = run(names, code + '\nreturn { watchLink, keepAlive, onSignal, lose };');
    const call = { id: 'c', role, pc: makePc(), timers: [], state: 'connected', sendChain: Promise.resolve(), tries: 0,
        offeredAt: 0, asked: false, reconnecting: false, lostAt: 0, line: N.line(api),
        madeWith: 0, heard: 0, theirs: '', toldAt: -Infinity, pendingLocal: [], remote: { getTracks: () => [] },
        local: { getAudioTracks: () => [] }, dc: { readyState: 'open', send() {}, close() {} } };
    C.call = call;
    net.answer = () => ({ call: { state: 'active' } });
    f.keepAlive(call);
    f.watchLink(call);
    return { C, call, lose: () => f.lose(call), get: (signal) => f.onSignal({ call_id: 'c', to_device: 'd', signal }) };
};
// A group call with these people (each {offerer}) connected: what static/js/group_calls.js does about lost connections.
const group = (people, mine = 'me') => {
    const src = text('group_calls.js');
    const G = { call: null, config: { video: true } };
    const names = Object.assign({ G, crypto: globalThis.crypto, DEVICE: 'd', CONNECT_MS: 20000, MAX_RETRIES: 3,
        window: win, api, renewAppSocket,
        RELEASE_MS: 1200, attachLocal: async () => {}, sendsPicture: () => true, pictureLimits: () => ({}),
        outgoingPicture: () => null, sendState() {}, watchAnswered() {}, linked: () => true, connections: 100,
        RTCPeerConnection: function () { return Object.assign(makePc(), {
            connectionState: 'new', addTransceiver() {}, createDataChannel: () => ({ close() {} }) }); },
        MediaStream: function () { return { getTracks: () => [] }; },
        render() {}, showLost() {}, dock() {}, watchConnect() {}, stopPictures() {}, pictureRefused() {},
        pictureAllowed: () => true, freshConfig: async () => G.config, me: () => mine, toast: (w) => say('toast ' + w),
        leave: () => { say('leave'); G.call.timers.forEach(clock.clearTimeout); G.call = null; },
        alive: () => { call.line.ask('/x/alive', {}).catch(() => {}); } }, clock);
    const code = part(src, '    function send(call, peer, data) {', '    // An offer or answer refused (403). Video')
        + part(src, '    function addPeer(call, userId, device, offerer) {', '    function releasePeer(call, userId) {')
        + part(src, '    function closePeer(peer) {', '    function send(call, peer, data) {')
        + part(src, '    async function offer(call, peer) {', '    // The side that offers sees the connection through')
        + part(src, '    function retry(call, peer) {', '    // The side that answers: a pair not connected')
        + part(src, '    // The button on the tile of someone', '    async function onSignal(ev) {')
        + part(src, '    async function onSignal(ev) {', '    function onEnded(ev) {')
        + part(src, '    function watchLink(call) {', '    function showLost(call) {')
        + part(src, '    function nextWord(call) {', '    // Who shows a screen by the vault');
    const f = run(names, code + '\nreturn { watchLink, onSignal, nextWord };');
    const call = { id: 'c', people: new Map(), timers: [], line: N.line(api), lost: false, early: new Map(),
        released: new Map(), local: { getAudioTracks: () => [] } };
    people.forEach((p, i) => call.people.set('u' + i, { userId: 'u' + i, device: 'e' + i, gen: 1, remoteGen: null,
        offerer: p.offerer, chain: Promise.resolve(), tries: 0, retries: 0, connected: true, pc: makePc(), pending: [],
        dc: { readyState: 'open', send() {} } }));
    G.call = call;
    f.watchLink(call);
    return { G, call, nextWord: () => f.nextWord(call),
        // The other side's answer to this side's last offer to them, and the connection being up with it.
        up: (from, gen) => { const p = call.people.get('u' + from); p.pc.signalingState = 'stable';
            p.pc.connectionState = 'connected'; p.remoteGen = gen; p.connected = true; },
        get: (from, signal) => f.onSignal({ call_id: 'c', to_device: 'd', actor_id: 'u' + from,
        device: 'e' + from, signal }) };
};
const gone = (how) => {
    net.up = false;
    if (how === 'event') { net.online = false; tell('offline'); }
};
const back = (how) => {
    net.up = true;
    if (how === 'event') { net.online = true; tell('online'); }
};
const out = (o) => { console.log(JSON.stringify(o)); process.exit(0); };
"""


def _node(script):
    from app.core import calls
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed for this test in CI")
        pytest.skip("Node.js is not installed")
    text = f"const ALIVE = {calls.ALIVE_SECONDS};\n" + PRELUDE + "(async () => {" + script + "})();"
    r = subprocess.run([node, "-"], input=text, capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=60)
    assert r.returncode == 0 and r.stdout, r.stderr
    return json.loads(r.stdout)


# ---- the vault's side

def test_the_vault_waits_longer_than_a_page_tries_in_both_kinds_of_calls():
    """The page's last word can be ALIVE_SECONDS older than the loss, the page tries for GIVE_UP_MS, and its first word
    after that can be slow: a vault that waited no longer than that would end calls that have just come back."""
    from app.core import calls, group_calls
    give_up = _node("out(N.GIVE_UP_MS);") / 1000
    for kind in (calls, group_calls):
        assert kind.STALE_SECONDS >= give_up + kind.ALIVE_SECONDS + 10, kind.__name__


@pytest.mark.parametrize("how", ["event", "silent"])
@pytest.mark.parametrize("role", ["caller", "callee"])
def test_the_vault_hears_from_the_page_at_once_when_its_connection_is_back(role, how):
    """Just before the next word is due the network goes, for 44 s: the longest silence the vault can see."""
    from app.core import calls
    got = _node(f"""
const {{ C }} = pair('{role}');
await pass(60000 + 14000);
gone('{how}');
await pass(44000);
const at = (now - T0) / 1000;
back('{how}');
await pass(2000);
out({{ at, words: said('alive'), going: !!C.call, cues: log.filter((l) => l[1].startsWith('cue')).map((l) => l[1]) }});
""")
    first = min(t for t in got["words"] if t >= got["at"])
    last = max(t for t in got["words"] if t < got["at"])
    assert got["going"] and got["cues"] == ["cue lost", "cue back"]
    assert first - got["at"] <= 0.6, got
    assert first - last < calls.STALE_SECONDS - 10, got


# ---- a network that swallows everything

@pytest.mark.parametrize("kind", ["pair", "group"])
def test_in_a_silent_outage_a_call_sends_nothing_until_a_socket_opens_and_then_at_once(kind):
    """A request sent on a dead network waits ever longer between its own tries, holds one of the few connections a
    browser keeps to one server, and hands its wait on to the next one when it is given up."""
    make = "pair('caller')" if kind == "pair" else "group(Array.from({ length: 5 }, () => ({ offerer: true })))"
    got = _node(f"""
const {{ C, G, nextWord }} = {make};
await pass(16000);
gone('silent');
if (nextWord) nextWord();
await pass(40000);
const hung = log.filter((l) => l[1].startsWith('hangs')).length;
const sockets = said('socket').length;
const first = said('socket')[0] - said('cue lost')[0];
const at = (now - T0) / 1000;
net.up = true; net.media = false;
await pass(1500);
out({{ hung, sockets, first, opened: said('open', at), offers: said('signal offer', at), words: said('alive', at),
      going: !!(C || G).call }});
""")
    assert got["going"], got
    # A call between two offers as soon as the loss is noticed (only the sound may be gone); a group opens the socket
    # first, for one offer to each person would take every connection.
    assert (got["hung"], got["first"] <= 1) == ((1, False) if kind == "pair" else (0, True)), got
    assert got["sockets"] >= 5, got                      # not once: one opened on the dead network can hang for long
    assert got["opened"] and got["words"][:1] == got["opened"], got
    assert got["offers"] == got["opened"] * (1 if kind == "pair" else 5), got


def test_someone_not_heard_when_the_others_are_back_is_connected_anew_as_the_socket_opens():
    got = _node("""
const { call } = group([{ offerer: true }, { offerer: true }]);
await pass(16000);
gone('silent');
await pass(10000);
call.people.get('u1').pc.mute = true;
net.sockets = false;
net.up = true;
await pass(3000);
const lost = call.lost;
const before = said('signal offer').length;
net.sockets = true;
await pass(1500);
out({ lost, before, after: said('signal offer').length });
""")
    assert got == {"lost": False, "before": 0, "after": 1}


def test_an_open_socket_is_not_opened_again_and_again_when_only_the_other_side_is_gone():
    got = _node("""
const { C } = pair('caller');
await pass(16000);
net.media = false;
await pass(6000);
win.dockvaultSocketState = 'open';
await pass(30000);
out({ sockets: said('socket').length, offers: said('signal offer').length, going: !!C.call });
""")
    assert got["going"] and got["sockets"] <= 1 and got["offers"] >= 5, got


def test_a_request_hung_since_before_is_given_up_once_the_socket_is_open_and_a_refusal_counts_as_an_answer():
    got = _node("""
const line = N.line(api);
let failed = 0;
net.up = false;
line.ask('/x/alive', {}).catch(() => { failed += 1; });
const early = line.deaf(now);
await pass(3000);
const deaf = line.deaf(now);
line.lost();
line.fresh(now);
await pass(4000);
line.fresh(now);
const before = failed;
net.up = true;
await pass(1000);
line.fresh(now);
await settle();
const after = failed;
net.status = 409;
let status = 0;
await line.ask('/x/signal', {}).catch((e) => { status = e.status; });
out({ early, deaf, before, after, status, heard: line.deaf(now), hanging: net.hanging });
""")
    assert got == {"early": False, "deaf": True, "before": 0, "after": 1, "status": 409, "heard": False, "hanging": 0}


def test_the_first_answer_after_a_loss_opens_a_socket_that_is_still_closed_and_the_next_ones_do_not():
    got = _node("""
net.sockets = false;
const line = N.line(api);
line.lost();
line.fresh(now);
const tried = said('socket').length;
await pass(2000);
await line.ask('/x/alive', {});
const first = said('socket').length;
await pass(2000);
await line.ask('/x/alive', {});
const next = said('socket').length;
await pass(6000);
win.dockvaultSocketState = 'open';
line.fresh(now);
out([tried, first, next, said('socket').length]);
""")
    assert got == [1, 2, 2, 2]


# ---- a call between two

def test_the_vault_hears_from_a_page_back_online_before_the_other_side_does():
    """The connection between the two can take longer to come back than the way to the vault."""
    got = _node("""
const { C } = pair('caller');
await pass(16000);
gone('event');
await pass(30000);
net.media = false;
const at = (now - T0) / 1000;
back('event');
await settle();
out({ words: said('alive', at).length, going: !!C.call });
""")
    assert got == {"words": 1, "going": True}


def test_the_vault_hears_from_a_page_whose_sound_is_back_before_its_socket():
    got = _node("""
const { C } = pair('caller');
await pass(16000);
gone('silent');
await pass(20000);
net.sockets = false;
const at = (now - T0) / 1000;
net.up = true;
await pass(1200);
out({ words: said('alive', at).length, opened: said('open', at).length, going: !!C.call });
""")
    assert got == {"words": 1, "opened": 0, "going": True}


def test_back_online_and_on_another_network_at_once_is_one_offer_and_one_socket():
    got = _node("""
const { C } = pair('caller');
await pass(16000);
gone('event');
await pass(10000);
const at = (now - T0) / 1000;
link.type = 'cellular';
back('event');
link.on.forEach((fn) => fn());
await settle();
out({ offers: said('signal offer', at).length, sockets: said('socket', at).length, going: !!C.call });
""")
    assert got == {"offers": 1, "sockets": 1, "going": True}


@pytest.mark.parametrize("kind", ["pair", "group"])
@pytest.mark.parametrize("offers", [True, False])
def test_an_answer_that_came_while_the_socket_was_opened_anew_is_asked_for_again(kind, offers):
    """The sound can be back before the socket is, and the other side's answer went by meanwhile: without another try
    the two would stay on the old addresses, and the offer unanswered."""
    make = (f"pair('{'caller' if offers else 'callee'}')" if kind == "pair" else
            f"group([{{ offerer: {str(offers).lower()} }}])")
    got = _node(f"""
const {{ call }} = {make};
await pass(16000);
gone('event');
await pass(5000);
back('event');
await pass(2000);
const lost = !!(call.reconnecting || call.lost);
const at = (now - T0) / 1000;
win.dockvaultSocketState = 'open';
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});
await settle();
out({{ lost, sent: said('signal {'offer' if offers else 'restart'}', at).length }});
""")
    assert got == {"lost": False, "sent": 1}


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_socket_that_opens_again_disturbs_no_connection_that_is_whole(kind):
    make = "pair('caller')" if kind == "pair" else "group([{ offerer: true }, { offerer: false }])"
    got = _node(f"""
{make};
await pass(16000);
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});
await settle();
out(log.filter((l) => l[1].startsWith('signal')).length);
""")
    assert got == 0


def test_a_call_between_two_that_does_not_come_back_is_given_up():
    got = _node("""
const { C } = pair('caller');
await pass(16000);
gone('silent');
await pass(N.GIVE_UP_MS);
const early = !!C.call;
await pass(4000);
out({ early, going: !!C.call, ends: said('hangUp failed').length });
""")
    assert got == {"early": True, "going": False, "ends": 1}


def test_an_answer_to_an_offer_replaced_since_is_not_taken():
    got = _node("""
const { call, get } = pair('caller');
await pass(1000);
net.media = false;
await pass(7000);
const tries = call.tries;
await get({ type: 'answer', sdp: 'late', try: tries - 1 });
const late = call.pc.taken.slice();
await get({ type: 'answer', sdp: 'fits', try: tries });
out({ tries, late, taken: call.pc.taken });
""")
    assert got["tries"] >= 2 and got["late"] == [] and got["taken"] == ["fits"], got


# ---- a group call

def test_a_group_call_sends_again_at_once_from_both_sides_behind_a_hung_request():
    got = _node("""
const { G } = group([{ offerer: true }, { offerer: false }]);
await pass(5000);
gone('silent');
await pass(20000);
const at = (now - T0) / 1000;
net.up = true; net.media = false;
tell('online');
await settle();
out({ at, offers: said('signal offer', at), asks: said('signal restart', at), words: said('alive', at),
      going: !!G.call });
""")
    assert got["going"], got
    for what in ("offers", "asks", "words"):
        assert got[what] == [got["at"]], got


@pytest.mark.parametrize("offers", [True, False])
def test_a_group_call_whose_socket_opens_does_not_wait_behind_a_request_that_hangs(offers):
    got = _node(f"""
group([{{ offerer: {str(offers).lower()} }}]);
await pass(1000);
net.up = false;
tell('online');
await pass(2000);
const at = (now - T0) / 1000;
net.up = true;
win.dockvaultSocketState = 'open';
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});
await settle();
out({{ at, sent: said('signal {'offer' if offers else 'restart'}', at) }});
""")
    assert got["sent"] == [got["at"]], got


def test_a_request_of_a_group_call_holds_up_the_next_ones_for_four_seconds_at_most():
    got = _node("""
const { call } = group([{ offerer: false }]);
await pass(1000);
net.up = false;
tell('online');
await settle();
const peer = call.people.get('u0');
let done = 0;
peer.chain.then(() => { done = done || (now - T0) / 1000; });
await pass(5000);
out(done);
""")
    assert 4.5 <= got <= 5.2, got


@pytest.mark.parametrize("people", [1, 2])
@pytest.mark.parametrize("how", ["event", "silent"])
def test_a_group_call_whose_own_network_never_returns_ends(how, people):
    got = _node(f"""
const {{ G }} = group(Array.from({{ length: {people} }}, () => ({{ offerer: true }})));
await pass(16000);
gone('{how}');
await pass(N.GIVE_UP_MS - 1000);
const early = !!G.call;
await pass(8000);
out({{ early, going: !!G.call, leaves: said('leave').length,
       words: said('toast The call ended: the connection was lost.').length }});
""")
    assert got == {"early": True, "going": False, "leaves": 1, "words": 1}


def test_a_group_call_goes_on_for_the_one_whose_own_connection_is_back_when_the_only_other_person_is_gone():
    got = _node("""
const { G, call } = group([{ offerer: true }]);
await pass(16000);
gone('event');
await pass(10000);
net.media = false;
back('event');
let lost = 0;
for (let i = 0; i < 60; i += 1) { win.dockvaultSocketState = 'open'; await pass(1000); lost = !!(G.call && call.lost); }
out({ going: !!G.call, lost, leaves: said('leave').length });
""")
    assert got == {"going": True, "lost": False, "leaves": 0}


def test_the_side_that_offers_in_a_group_call_offers_when_asked():
    got = _node("""
const { get } = group([{ offerer: true }, { offerer: false }]);
await pass(2000);
await get(0, { type: 'restart' });
await get(1, { type: 'restart' });
await settle();
out({ offers: said('signal offer').length, asks: said('signal restart').length });
""")
    assert got == {"offers": 1, "asks": 0}


# ---- a connection that has itself ended

SDP = """const sdp = (print) => 'v=0\\r\\na=ice-ufrag:x\\r\\na=fingerprint:sha-256 ' + print + '\\r\\n';
const kinds = (from) => sent.slice(from || 0).filter((d) => d.type !== 'candidate')
    .map((d) => d.type + (d.try || '') + (d.ended === undefined ? '' : ' ended' + d.ended));
"""


def test_a_connection_that_ended_is_replaced_by_the_caller_at_once_and_once():
    """New addresses are offered first, as for any loss; then the browser says that the connection has ended."""
    got = _node(SDP + """
const { call } = pair('caller');
await pass(3000);
const first = call.pc;
net.media = false;
await pass(2600);
const before = [made, kinds()];
first.dtls = 'failed';
await pass(600);
const now1 = [made, kinds(), call.pc !== first, first.closed];
win.dockvaultSocketState = 'open';
await pass(12000);
out({ before, now1, made, offers: kinds().length });
""")
    assert got["before"] == [1, ["offer1"]], got
    assert got["now1"] == [2, ["offer1", "offer2"], True, True], got
    assert got["made"] == 2 and got["offers"] > 2, got              # offered again, the same new connection


def test_the_person_called_says_which_connection_ended_and_asks_for_addresses_only_while_it_has_not():
    got = _node(SDP + """
const { call, get } = pair('callee');
await get({ type: 'offer', sdp: sdp('AA'), try: 4 });
await pass(3000);
net.media = false;
await pass(2600);
const plain = kinds();
call.pc.dtls = 'failed';
await pass(600);
const ended = kinds(plain.length);
await pass(9000);
out({ plain, ended, later: kinds(plain.length + ended.length), made });
""")
    assert got["plain"] == ["answer4", "restart"] and got["ended"] == ["restart ended4"], got
    assert set(got["later"]) == {"restart ended4"} and 2 <= len(got["later"]) <= 4 and got["made"] == 1, got


@pytest.mark.parametrize("role, says", [("caller", ["offer1", "offer2"]), ("callee", ["answer4", "restart ended4"])])
def test_a_connection_that_ended_right_after_an_offer_is_told_of_without_another_look_at_it(role, says):
    got = _node(SDP + f"const role = {json.dumps(role)};" + """
const { call, get, lose } = pair(role);
await get(role === 'caller' ? { type: 'restart' } : { type: 'offer', sdp: sdp('AA'), try: 4 });
await settle();
call.pc.dtls = 'failed';
call.pc.getStats = () => new Promise(() => {});
lose();
await settle();
out({ said: kinds(), made });
""")
    assert got == {"said": says, "made": 2 if role == "caller" else 1}


def test_asked_for_a_new_connection_twice_the_caller_makes_one():
    """Both sides say at once that it ended, or a request is heard twice: they settle on one new connection."""
    got = _node(SDP + """
const { call, get } = pair('caller');
await pass(3000);
await get({ type: 'restart' });
await settle();
const plain = [made, kinds()];
await pass(2000);
call.pc.dtls = 'failed';
net.media = false;
await pass(2600);
const own = [made, kinds()];
await get({ type: 'restart', ended: 1 });
await pass(300);
await get({ type: 'restart', ended: 1 });
await settle();
const twice = [made, kinds()];
await pass(1500);
await get({ type: 'restart', ended: call.madeWith });
await settle();
const theNewOne = made;
await pass(1500);
await get({ type: 'restart' });
await settle();
out({ plain, own, twice, theNewOne, after: made });
""")
    assert got["plain"] == [1, ["offer1"]], got
    assert got["own"][0] == 2 and got["own"][1][1] == "offer2", got
    assert got["twice"][0] == 2 and len(got["twice"][1]) > len(got["own"][1]), got     # the new one is offered again
    assert got["theNewOne"] == got["after"] == 3, got       # that one ended too; then only addresses are asked for


def test_told_of_an_ended_connection_the_caller_replaces_it_at_once_also_just_after_an_offer():
    got = _node(SDP + """
const { call, get } = pair('caller');
await pass(3000);
await get({ type: 'restart' });
await pass(100);
await get({ type: 'restart', ended: 1 });
await settle();
out({ made, offers: kinds() });
""")
    assert got == {"made": 2, "offers": ["offer1", "offer2"]}


def test_a_late_reading_of_the_connection_replaced_since_does_not_ask_for_another():
    got = _node(SDP + """
const { call, get } = pair('callee');
await get({ type: 'offer', sdp: sdp('AA') });
await pass(3000);
const first = call.pc;
let read = null;
first.getStats = () => new Promise((r) => { read = r; });
net.media = false;
gone('event');
await pass(700);
back('event');
await get({ type: 'offer', sdp: sdp('BB'), try: 2 });
first.dtls = 'failed';
const from = sent.length;
read(new Map());
await settle();
out({ made, reading: !!read, said: kinds(from) });
""")
    assert got == {"made": 2, "reading": True, "said": []}


def test_an_offer_with_another_certificate_is_a_new_connection_and_an_older_offer_is_left():
    got = _node(SDP + """
const { call, get } = pair('callee');
await get({ type: 'offer', sdp: sdp('AA') });
await get({ type: 'offer', sdp: sdp('AA'), try: 1 });
const same = made;
const first = call.pc;
await get({ type: 'offer', sdp: sdp('BB'), try: 3 });
const other = [made, first.closed, call.pc.taken.length];
await get({ type: 'offer', sdp: sdp('AA'), try: 2 });
out({ same, other, late: made, answers: kinds() });
""")
    assert got == {"same": 1, "other": [2, True, 1], "late": 2, "answers": ["answer", "answer1", "answer3"]}


def test_addresses_offered_for_a_connection_that_ended_here_are_told_so_not_answered():
    """The caller's browser can go on taking it for connected. A page older than this one offers addresses again: it is
    answered as before, and told now and then."""
    got = _node(SDP + """
const { call, get } = pair('callee');
await get({ type: 'offer', sdp: sdp('AA') });
call.pc.dtls = 'failed';
await get({ type: 'offer', sdp: sdp('AA'), try: 1 });
await get({ type: 'offer', sdp: sdp('AA'), try: 2 });
await settle();
out(kinds());
""")
    assert got == ["answer", "restart ended1", "answer2"]


@pytest.mark.parametrize("state, offers", [("ringing", 1), ("connected", 0)])
def test_an_answer_said_twice_takes_a_call_up_once(state, offers):
    """The event that a call was answered can come after the page has learned it from the server: the call stands."""
    got = _node("""
        const src = text('calls.js');
        const C = { call: { id: 'c', role: 'caller', state: STATE, ready: Promise.resolve(), timers: [],
            pc: { localDescription: { sdp: 'x' } } } };
        const sent = [];
        const f = run(Object.assign({ C, DEVICE: 'd', window: win, noteVault() {}, render() {}, sendHeld() {},
            finish: (w) => say('finish ' + w), hangUp: (w) => say('hangUp ' + w),
            later: (c, fn, ms) => clock.setTimeout(fn, ms), sendSignal: async (c, d) => sent.push(d.type) }, clock),
            part(src, '    async function onAnswered(ev) {', "    // The socket's word that the call was answered")
            + part(src, '    function connectWithin(call) {', '    // ---- setup messages')
            + 'return onAnswered;');
        await f({ call_id: 'c', device: 'e' });
        if (STATE === 'ringing') { C.call.state = 'connected'; await f({ call_id: 'c', device: 'e' }); }
        await pass(30000);
        out({ sent, state: C.call.state, log });
    """.replace("STATE", json.dumps(state)))
    assert (got["sent"], got["state"], got["log"]) == (["offer"] * offers, "connected", [])


def test_a_connection_closed_while_it_was_read_does_not_stop_the_call_from_coming_back():
    got = _node(SDP + """
const { call } = pair('caller');
await pass(3000);
call.pc.getStats = () => new Promise(() => {});
await pass(1000);
call.pc.dtls = 'failed';
gone('event');
await pass(1000);
back('event');
await pass(3000);
out({ made, lost: call.reconnecting });
""")
    assert got == {"made": 2, "lost": False}


@pytest.mark.parametrize("offers", [True, False])
def test_in_a_group_call_the_side_a_connection_ended_on_starts_that_pair_over_and_no_other(offers):
    got = _node(SDP + f"""
const {{ call, up }} = group([{{ offerer: {str(offers).lower()} }}, {{ offerer: true }}]);
call.people.get('u0').remoteGen = 7;
await pass(3000);
const [first, other] = ['u0', 'u1'].map((id) => call.people.get(id).pc);
first.mute = true;
first.dtls = 'failed';
await pass(1000);
const from = sent.length;
const between = first.closed && call.people.get('u0').pc === first;
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});        // which asks everyone not heard anew
await pass(1500);
const mine = call.people.get('u0');
const seen = {{ between, made, closed: first.closed, sent: sent.slice(from).map((d) => [d.type, d.gen > 1]),
    over: mine.over, lost: call.lost }};
up(0, 8);
await pass(5000);
out({{ seen, made, other: call.people.get('u1').pc === other, quiet: mine.quiet }});
""")
    assert got == {"seen": {"between": True, "made": 3, "closed": True, "sent": [["offer", True]], "over": 7,
                            "lost": False}, "made": 3, "other": True, "quiet": False}


def test_a_pair_started_over_is_offered_again_to_someone_who_still_tries_the_one_before():
    """Their network was gone when the new offer went, so they never got it: their word for the old connection says so.
    It is not taken for an offer that crosses, whichever of the two has the larger id."""
    got = _node(SDP + """
const { call, get, up } = group([{ offerer: true }]);
call.people.get('u0').remoteGen = 7;
await pass(3000);
call.people.get('u0').pc.dtls = 'failed';
await pass(3000);
const mine = call.people.get('u0');
const from = sent.length;
await get(0, { type: 'offer', sdp: sdp('AA'), try: 1, gen: 7 });
await settle();
const offer = sent.slice(from).map((d) => d.type);
await pass(1500);
await get(0, { type: 'restart', gen: 7 });
await settle();
const both = sent.slice(from).map((d) => d.type);
await get(0, { type: 'answer', sdp: sdp('AA'), try: mine.tries, gen: 7 });
const from2 = sent.length;
up(0, 8);
await pass(1500);
await get(0, { type: 'offer', sdp: sdp('AA'), try: 2, gen: 7 });
await get(0, { type: 'restart', gen: 7 });
await settle();
out({ later: kinds(from2), offer, both, same: call.people.get('u0') === mine, taken: mine.pc.taken.length, made });
""")
    assert got["offer"] == ["offer"] and got["both"][:2] == ["offer", "offer"], got
    assert got["same"] and got["taken"] == 0 and got["made"] == 2, got
    assert got["later"] == [], got                       # once it is up, an old word of theirs starts nothing


@pytest.mark.parametrize("mine", ["smaller", "larger"])
def test_a_pair_the_other_side_started_over_is_taken_also_while_this_side_offers_new_addresses(mine):
    """This side's offer is for the connection they closed: whoever has the larger id, theirs stands."""
    got = _node(SDP + f"""
const {{ call, get, up }} = group([{{ offerer: true }}], '{'a' if mine == 'smaller' else 'z'}');
await pass(3000);
up(0, 7);
await pass(1000);
const first = call.people.get('u0').pc;
await get(0, {{ type: 'restart', gen: 7 }});
await settle();
const mineOut = first.signalingState;
get(0, {{ type: 'offer', sdp: sdp('BB'), gen: 9 }});
await pass(2500);
out({{ mineOut, closed: first.closed, gen: call.people.get('u0').remoteGen, last: sent[sent.length - 1].type }});
""")
    assert got == {"mineOut": "have-local-offer", "closed": True, "gen": 9, "last": "answer"}


def test_as_the_socket_opens_a_pair_that_is_down_is_tried_again_and_one_that_never_stood_is_left():
    got = _node("""
const { call } = group([{ offerer: false }, { offerer: false }]);
call.people.get('u1').connected = false;
await pass(3000);
const from = sent.length;
call.people.get('u0').connected = false;
tell('dockvault:socket', { detail: { state: 'open' } });
await settle();
out(sent.slice(from).map((d) => [d.type, d.gen]));
""")
    assert got == [["restart", 1]]


@pytest.mark.parametrize("offers", [True, False])
def test_one_person_nothing_comes_from_is_asked_again_until_an_answer_comes_and_then_left(offers):
    """The others are heard, so the call is not lost: an answer that went astray is still asked for again."""
    got = _node(SDP + f"""
const {{ call, get }} = group([{{ offerer: {str(offers).lower()} }}, {{ offerer: true }}]);
await pass(3000);
const from = sent.length;
const {{ pc }} = call.people.get('u0');
pc.mute = true;
await pass(10000);
const waiting = sent.slice(from).map((d) => d.type);
await get(0, {{ type: {'"answer"' if offers else '"offer"'}, sdp: sdp('BB'), gen: 1 }});
if (!{str(offers).lower()}) pc.signalingState = 'stable';
await settle();
const answered = sent.length;
await pass(10000);
out({{ waiting, after: sent.slice(answered).map((d) => d.type), lost: call.lost, sockets: said('socket').length }});
""")
    assert got == {"waiting": ["offer" if offers else "restart"] * 3, "after": [], "lost": False,
                   "sockets": 0}


def test_with_the_only_other_person_silent_and_no_answer_the_socket_is_opened_anew_once_and_asked_through_again():
    """It may only look open, on the network that went. Once for each silence, not again and again."""
    got = _node("""
const { call } = group([{ offerer: true }]);
await pass(16000);
const { pc } = call.people.get('u0');
const silence = async (ms) => {
    const [sockets, offers] = [said('socket').length, said('signal offer').length];
    pc.mute = true;
    await pass(ms);
    return [said('socket').length - sockets, said('signal offer').length - offers];
};
const short = await silence(4000);
const long = await silence(12000);
pc.mute = false;
pc.signalingState = 'stable';
await pass(4000);
const next = await silence(9000);
out({ short, long: [long[0], long[1] >= 3], next: [next[0], next[1] >= 2], lost: call.lost });
""")
    assert got == {"short": [0, 1], "long": [1, True], "next": [1, True], "lost": False}


def test_a_reading_of_one_connection_that_never_comes_does_not_leave_the_others_unwatched():
    got = _node("""
const { call } = group([{ offerer: true }, { offerer: false }]);
await pass(3000);
const from = sent.length;
call.people.get('u0').pc.getStats = () => new Promise(() => {});
call.people.get('u1').pc.mute = true;
await pass(12000);
out(sent.slice(from).some((d) => d.type === 'restart'));
""")
    assert got is True


def test_the_other_side_of_a_pair_started_over_goes_on_saying_that_the_connection_is_lost():
    got = _node(SDP + """
const { G, call, get } = group([{ offerer: false }]);
call.people.get('u0').remoteGen = 7;
await pass(16000);
gone('silent');
await pass(9000);
net.sockets = false;
back('silent');
net.media = false;
get(0, { type: 'offer', sdp: sdp('BB'), gen: 9 });
await pass(4000);
const at = [made, call.people.get('u0').remoteGen, call.lost];
net.sockets = true;
await pass(5000);
const later = call.lost;
call.people.get('u0').pc.connectionState = 'connected';
call.people.get('u0').connected = true;
net.media = true;
await pass(2000);
out({ at, later, back: call.lost, going: !!G.call });
""")
    assert got == {"at": [2, 9, True], "later": True, "back": False, "going": True}


def test_a_group_call_lost_with_its_only_connection_ended_comes_back_when_the_vault_is_reached():
    got = _node(SDP + """
const { G, call, up } = group([{ offerer: true }]);
await pass(16000);
const first = call.people.get('u0').pc;
gone('event');
first.dtls = 'failed';
first.mute = true;
await pass(8000);
net.sockets = false;
back('event');
await pass(3000);
const during = made;
net.sockets = true;
await pass(3500);
const seen = [made, call.lost, sent[sent.length - 1].type];
up(0, 8);
await pass(1500);
out({ during, seen, lost: call.lost, going: !!G.call });
""")
    assert got == {"during": 1, "seen": [2, True, "offer"], "lost": False, "going": True}


# ---- the tab of a call made small

DOCK = r"""
const { document } = require('./tests/js/mini_dom.js').install();
const E = Object.getPrototypeOf(document.createElement('div'));
Object.defineProperty(E, 'offsetWidth', { get() { return 44; } });
Object.defineProperty(E, 'offsetHeight', { get() { return 90; } });
const page = Object.assign({ innerWidth: 390, innerHeight: 800, matchMedia: () => ({ matches: true }) }, win);
const localStorage = { getItem: () => null, setItem() {} };
run(Object.assign({ window: page, document, navigator: {}, localStorage }, clock), text('call_dock.js'));
const show = () => {
    const frame = document.createElement('div');
    document.body.appendChild(frame);
    page.CallDock.show('pair', frame, { initials: 'A', name: 'Ada', open() {} });
    return document.getElementById('call-tab');
};
"""


@pytest.mark.parametrize("pressed", [False, True])
def test_a_call_that_ends_leaves_nothing_of_its_tab_running_even_under_a_finger(pressed):
    got = _node(DOCK + f"""
const tab = show();
const first = [tab.style.top, tab.dataset.side];
if ({str(pressed).lower()}) tab.dispatch('pointerdown', {{ clientX: 380, clientY: 300, pointerId: 1 }});
await pass(400);
page.CallDock.clear('pair');
await pass(3000);
const left = timers.size;
const next = show();
out({{ first, next: [next.style.top, next.dataset.side], left, running: timers.size }});
""")
    assert got["first"][0] and got["next"] == got["first"], got
    assert got["left"] == 0 and got["running"] == 1, got


def test_the_tab_stands_clear_of_a_windows_close_button():
    got = _node(DOCK + """
const close = document.createElement('button');
close.className = 'modal-close';
close.getBoundingClientRect = () => ({ left: 340, right: 384, top: 230, bottom: 274, width: 44, height: 44 });
const free = parseFloat(show().style.top);
page.CallDock.clear('pair');
document.body.appendChild(close);
out({ free, beside: parseFloat(show().style.top) });
""")
    assert got["free"] < 274 and got["free"] + 90 > 230, got            # it would lie over the button
    assert got["beside"] >= 274 or got["beside"] + 90 <= 230, got
