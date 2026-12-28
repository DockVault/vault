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
import re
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
let onMade = null;
const makePc = () => {
    let bytes = 1;
    made += 1;
    const pc = {
        lines: [], added: [], set: [], getConfiguration: () => ({ iceTransportPolicy: 'relay', iceServers: [] }),
        setConfiguration: (c) => { pc.set.push(c); }, addTransceiver: (t, o) => { pc.added.push([t, o]); },
        dtls: 'connected', closed: false, close() { pc.closed = true; pc.signalingState = 'closed'; },
        getTransceivers: () => pc.lines,
        getSenders: () => [{ transport: null }, { transport: { state: pc.dtls } }], createAnswer: async () => ({}),
        connectionState: 'connected', iceConnectionState: 'connected', signalingState: 'stable',
        localDescription: { sdp: 'x' }, taken: [],
        getStats: async () => {
            if (net.up && net.media && !pc.mute) bytes += 100;
            return new Map([[1, { type: 'transport', bytesReceived: bytes }]]);
        },
        createOffer: async () => ({}),
        // With each text of its own the browser looks for this device's addresses: found at once here, unless a test
        // says otherwise. ``finds`` tells of one, and of the end (null).
        listen: new Set(), addEventListener: (t, fn) => { if (t === 'icecandidate') pc.listen.add(fn); },
        removeEventListener: (t, fn) => { pc.listen.delete(fn); },
        finds: (candidate) => { Array.from(pc.listen).forEach((fn) => fn({ candidate })); },
        looks: () => { pc.finds(null); },
        setLocalDescription: async () => { pc.signalingState = 'have-local-offer'; pc.looks(); },
        setRemoteDescription: async (d) => { pc.taken.push(d.sdp); pc.signalingState = 'stable'; },
    };
    if (onMade) onMade(pc);
    return pc;
};
// A call between two, connected (number 1 on both sides): what static/js/calls.js does from its first connection on,
// with the keys, the worker and the browser's lines left out. A half 'bad' opens nowhere, and 'other' is another answer
// to an offer answered before.
let wires = 0;
let broken = 0;                         // how many connections cannot be made
let page;
const keys = { n: 1, now: { number: 1, half: 'mine 1' }, seen: 1, open: true };
const opens = ({ number, half }, answer) => {
    if (half === 'bad') return { result: 'refused', why: 'not opened' };
    if (half === 'other') return { result: 'refused', why: 'answered', startOver: true };
    if (number < keys.seen) return { result: 'old' };
    if (number === keys.seen) return { result: 'same', answer };
    keys.seen = number;
    return { result: 'new', secret: 's', answer };
};
const half = () => { keys.n += 1; keys.now = { number: keys.n, half: 'mine ' + keys.n }; return keys.now; };
const makeWire = () => {
    if (broken) { broken -= 1; throw new Error('no certificate'); }
    wires += 1;
    say('connection');
    const wire = { pc: makePc(), dc: { readyState: 'open', send() {}, close() {} }, fingerprint: 'F', mine: 0, theirs: 0,
        tried: 0, asks: 0, numbered: false, held: [], flows: false, close() {}, quiet() {}, carry: async () => true,
        agreed: () => true, unlock: async () => true, flow: async () => { wire.flows = true; } };
    wire.pc.connectionState = 'new';
    return wire;
};
win.CallCrypto = { fits: () => true, taken: (sdp) => sdp };
const pair = (role) => {
    const src = text('calls.js');
    const C = { call: null, config: { alive_seconds: ALIVE } };
    const over = (what) => (why) => {
        say(what + ' ' + why);
        C.call.timers.forEach(clock.clearTimeout);
        C.call = null;
    };
    const first = makeWire();
    Object.assign(first, { mine: 1, theirs: 1, flows: true, said: true });
    first.pc.connectionState = 'connected';
    log.length = 0;
    const names = Object.assign({ C, DEVICE: 'd', window: win, api, renewAppSocket, render() {}, tick() {},
        quality() {}, noteVault() {}, answeredMeanwhile() {}, pictureAllowed: () => true,
        newWire: async () => makeWire(), knows: async () => true, ownText: () => 'v=0', put() {}, putPicture() {},
        watchSpeech() {}, adaptPicture() {}, firstLines: async (c, w) => w.pc.setLocalDescription(),
        finish: over('finish'), hangUp: over('hangUp') }, clock);
    const code = part(src, '    function sendSignal(call, data) {', '    // Whether the microphone gives')
        + part(src, '    function pcEnded(pc) {', '    // ---- placing a call')
        + part(src, '    function onSignal(ev) {', "    // ---- the call's encryption")
        + part(src, '    // One step after another: a message about the keys', '    async function prepareSealed(')
        + part(src, '    // The call goes over this connection from', '    // The answer came, with the other')
        + part(src, "    // The caller's half of the secret", "    // A line's first frame opened")
        + part(src, '    // Sound comes, and none of it opens', '    const WHY_ENDED = {')
        + part(src, '    async function sayHere(call) {', '    const LOST_FOR_GOOD');
    page = run(names, code + '\nreturn { watchLink, keepAlive, onSignal, lose, relayGiven, offerAnew, onConnection, '
        + 'hearsNothing, offerSealed, sendCandidate };');
    const call = { id: 'c', role, timers: [], state: 'connected', sendChain: Promise.resolve(), tries: 0,
        offeredAt: 0, asked: false, reconnecting: false, lostAt: 0, line: N.line(api), offerSent: true, replaced: 0,
        turns: Promise.resolve(), relay: null, unheard: false, pendingRemote: [], heard: 0, voice: null,
        peerState: { mic: true, cam: false, screen: false }, remote: { getTracks: () => [] },
        local: { getAudioTracks: () => [] }, wire: first, pc: first.pc, dc: first.dc,
        sign: { stands() {}, has() {} }, seal: { links: [], tab: { publicKey: 'K' } },
        pair: { name: 'them', again: () => ({ ...keys.now }), close: async () => {}, offer: async () => half(),
            offered: async (m) => opens(m, m.number === keys.seen ? keys.now : half()),
            answered: async (m) => opens(m) } };
    C.call = call;
    net.answer = () => ({ call: { state: 'active' } });
    page.keepAlive(call);
    page.watchLink(call);
    const get = (signal) => page.onSignal({ call_id: 'c', to_device: 'd', signal });
    let theirs = 1;
    const it = { C, call, page, get, relayGiven: page.relayGiven, offer: page.offerAnew, lose: () => page.lose(call),
        // The other side: a new connection of theirs offered, the last offer of this side answered; and it is up.
        offers: (more) => { theirs += 1; return get({ type: 'offer', gen: theirs, key: 'K', half: 'H', sdp: 'v=0',
            ...more }); },
        answers: (more) => { theirs += 1; return get({ type: 'answer', gen: theirs, half: 'H', sdp: 'v=0',
            ...(call.wire.tried ? { try: call.wire.tried } : null), ...more }); },
        up: () => { call.pc.connectionState = 'connected'; page.onConnection(call); },
        // The connection's own encryption ends, and the browser says so or does not.
        ends: (told) => {
            call.pc.dtls = 'failed';
            if (told) { call.pc.connectionState = 'failed'; page.onConnection(call); }
        },
        // One made in the place of the one that ended, whichever side begins it.
        whole: async () => {
            const n = wires;
            for (let k = 0; k < 200 && wires === n && C.call; k += 1) await pass(50);
            if (!C.call) return false;
            await (role === 'caller' ? it.answers() : it.offers());
            await settle();
            it.up();
            return true;
        },
    };
    return it;
};
const types = () => sent.map((d) => [d.type, d.gen || 0, d.ended || 0, d.try || 0]);
// A group call with these people (each {offerer}) connected: what static/js/group_calls.js does about lost connections.
// It has no ``mesh``, so it shows how the page's own steps settle on one connection; no call is like that any more
// (tests/test_group_call_page.py, tests/test_group_call_crypto.py have the ones with keys).
const group = (people, mine = 'me') => {
    const src = text('group_calls.js');
    const G = { call: null, config: { video: true } };
    const names = Object.assign({ G, crypto: globalThis.crypto, DEVICE: 'd', CONNECT_MS: 20000, MAX_RETRIES: 3,
        SAID_AGAIN: 2,
        window: win, api, renewAppSocket,
        RELEASE_MS: 1200, sendsPicture: () => true, pictureLimits: () => ({}),
        outgoingPicture: () => null, sendState() {}, watchAnswered() {}, linked: () => true, connections: 100,
        RTCPeerConnection: function () { return Object.assign(makePc(), {
            connectionState: 'new', createDataChannel: () => ({ close() {} }) }); },
        navigator: nav, watchDevice() {},
        MediaStream: function () { return { getTracks: () => [] }; },
        render() {}, showLost() {}, dock() {}, watchConnect() {}, stopPictures() {}, pictureRefused() {},
        pictureAllowed: () => true, freshConfig: async () => G.config, me: () => mine, toast: (w) => say('toast ' + w),
        leave: () => { say('leave'); G.call.timers.forEach(clock.clearTimeout); G.call = null; },
        alive: () => { call.line.ask('/x/alive', {}).catch(() => {}); } }, clock);
    const code = part(src, '    function send(call, peer, data) {', '    // An offer or answer refused (403). Video')
        + part(src, '    function addPeer(call, userId, device, offerer, certificate) {', '    function releasePeer(call, userId) {')
        + part(src, '    function closePeer(peer) {', '    function send(call, peer, data) {')
        + part(src, '    async function offer(call, peer) {', '    // The side that answers: a pair not connected')
        + part(src, '    function renewalsOf(call, userId) {', '    function onEnded(ev) {')
        + part(src, '    function watchLink(call) {', '    function showLost(call) {')
        + part(src, '    function nextWord(call) {', '    // Who shows a screen by the vault')
        + part(src, '    // The browser\'s microphone, taken into the call',
               '    // A picture is allowed while video calls')
        + part(src, "    // The relay's credential ends after", '    // What the picture line of each connection')
        + part(src, '    // The sound or the picture line of a connection',
               '    // What this page sends on the picture line')
        + part(src, '    // The answering side: its microphone',
               '    function addPeer(call, userId, device, offerer, certificate) {');
    const f = run(names, code + '\nreturn { watchLink, onSignal, nextWord, tryAgain, retry, offer, speak, anotherMic, '
        + 'relayGiven, newRelay };');
    const call = { id: 'c', people: new Map(), timers: [], line: N.line(api), lost: false, early: new Map(),
        known: new Map(), renewals: new Map(), turns: new Map(), relay: null, released: new Map(),
        local: { getAudioTracks: () => [] } };
    people.forEach((p, i) => call.people.set('u' + i, { userId: 'u' + i, device: 'e' + i, gen: 1, remoteGen: null,
        offerer: p.offerer, chain: Promise.resolve(), tries: 0, retries: 0, connected: true, pc: makePc(), pending: [],
        said: 0, state: { mic: true, cam: false, screen: false }, dc: { readyState: 'open', send() {} } }));
    G.call = call;
    f.watchLink(call);
    return { G, call, tryAgain: f.tryAgain, retry: f.retry, offer: f.offer, speak: f.speak, anotherMic: f.anotherMic,
        relayGiven: f.relayGiven,
        // The page's own word that it is there, every 10 to 15 s.
        keepWord: () => {
            const word = run(Object.assign({ G, DEVICE: 'd', noteVault() {}, wordBody: () => '{}', render() {},
                newRelay: f.newRelay, nextWord() {}, sharerOf: () => null, renderBars() {}, releasePeer() {},
                me: () => mine }, clock), part(src, '    async function alive(call, screen) {', '\n    }\n')
                + '\n    }\nreturn alive;');
            G.cards = new Map();
            call.timers.push(clock.setInterval(() => { word(call); }, 15000));
        },
        nextWord: () => f.nextWord(call),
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


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_what_goes_to_the_other_side_is_the_text_with_the_ranks_for_it(role):
    """Never the browser's own text, neither in an offer nor in an answer."""
    got = _node(f"const role = '{role}';" + """
const it = pair(role);
it.call.pc.localDescription = { sdp: "the browser's own" };
const from = sent.length;
if (role === 'caller') { it.offer(it.call); await pass(1000); }
else { await it.offers({ gen: it.call.wire.theirs, try: 1 }); await settle(); }
out(sent.slice(from).filter((d) => d.sdp).map((d) => [d.type, d.sdp]));
""")
    assert got == [["offer" if role == "caller" else "answer", "v=0"]], got


def _ranks(texts):
    return [[int(rank) for rank in re.findall(r"candidate:\S+ \d+ \S+ (\d+)", text)] for text in texts]


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_what_a_page_says_of_its_addresses_carries_the_ranks_for_the_other_side(kind):
    """In its texts and one by one: those of the second network, which Firefox ranks lower, stand above the first."""
    got = _node(f"const kind = '{kind}';" + """
const src = text(kind === 'pair' ? 'calls.js' : 'group_calls.js');
const made = [];
const names = Object.assign({ window: win, C: { config: {} }, G: { config: {} }, CallKeys: { fingerprintIn: () => 'F' },
    sendState() {}, render() {}, onConnection() {}, connections: 0, closePeer() {},
    RTCPeerConnection: function () { return { createDataChannel: () => ({}) }; },
    MediaStream: function () {},
    sendCandidate: (call, data) => made.push(data.candidate.candidate),
    send: (call, peer, data) => (data.candidates || [{ candidate: data.sdp }]).forEach((c) => made.push(c.candidate)),
}, clock);
const own = '    function ownText(';
const code = kind === 'pair'
    ? part(src, '    function makePeer(call, certificate) {', '    function shownTrack(call) {')
        + part(src, own, '    // The call goes over this connection from') + 'return { makePeer, ownText };'
    : part(src, '    function addPeer(call, userId, device, offerer, certificate) {',
           '    function releasePeer(call, userId) {')
        + part(src, own, '    // The side that answers: a pair not connected') + 'return { addPeer, ownText };';
const page = run(names, code);
const call = { people: new Map(), known: new Map(), early: new Map() };
if (kind === 'group') page.addPeer(call, 'u', 'd', false, {});
const peer = kind === 'group' ? call.people.get('u') : page.makePeer(call, {});
const { pc } = peer;
Object.assign(call, { pc });
const one = (rank) => `candidate:1 1 udp ${rank} 192.0.2.1 5000 typ host`;
for (const [name, first, later] of [['a', 2122252543, 1686052863], ['b', 2122187007, 1685987327]]) {
    pc.localDescription = { sdp: `a=ice-ufrag:${name}\\r\\na=${one(first)}\\r\\n` };
    made.push(page.ownText(kind === 'pair' ? { pc, fingerprint: 'F' } : peer));
    pc.onicecandidate({ candidate: { toJSON: () => ({ candidate: one(later), usernameFragment: name }) } });
    await pass(300);
}
// One of the first search that is found only now, though the text is the second one's.
pc.onicecandidate({ candidate: { toJSON: () => ({ candidate: one(1686052863), usernameFragment: 'a' }) } });
await pass(300);
out(made);
""")
    first, first_late, second, second_late, last = [ranks[0] for ranks in _ranks(got)]
    assert len(got) == 5 and first_late < first < second_late < second and last == first_late, got


@pytest.mark.parametrize("kind", ["pair", "group"])
@pytest.mark.parametrize("offers", [True, False])
def test_no_sign_of_life_is_asked_for_while_new_addresses_are_on_their_way_or_being_tried(kind, offers):
    # Firefox ends the connection's own encryption when it has to send while no way stands.
    got = _node(f"const kind = {json.dumps(kind)}, offers = {json.dumps(offers)};" + """
(async () => {
    const pings = {};
    for (const moved of [false, true]) {
        const it = kind === 'pair' ? pair(offers ? 'caller' : 'callee') : group([{ offerer: offers }]);
        const one = kind === 'pair' ? it.call : it.call.people.get('u0');
        let n = 0;
        one.dc.send = (text) => { if (JSON.parse(text).t === 'ping') n += 1; };
        await pass(3000);
        const seen = [n];
        net.media = false;                          // nothing comes any more, though the vault is reached
        if (moved) tell('online');
        await pass(1200);
        seen.push(n);
        one.pc.signalingState = 'stable';           // their addresses are here, and are tried
        one.asked = false;
        one.pc.iceConnectionState = 'checking';
        await pass(400);
        seen.push(n);
        one.pc.iceConnectionState = 'connected';    // a way stands, and still no sound: a microphone unplugged, say
        await pass(500);
        pings[moved] = [...seen, n];
        net.media = true;
        (kind === 'pair' ? it.C : it.G).call = null;
        it.call.timers.forEach(clock.clearTimeout);
    }
    out(pings);
})();
""")
    assert got == {"false": [0, 1, 1, 1], "true": [0, 0, 0, 1]}, got


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_page_in_a_call_sees_that_the_way_in_use_goes_to_an_address_nobody_named(kind):
    """Read with what arrives, of the connection there is now."""
    got = _node(f"const kind = '{kind}';" + """
const it = kind === 'pair' ? pair('callee') : group([{ offerer: false }]);
const one = kind === 'pair' ? it.call : it.call.people.get('u0');
const said = (name) => `a=ice-ufrag:${name}\\r\\na=candidate:1 1 udp ${64 * 2 ** 21 + 5} x`;
const raised = (name) => N.raised(one.pc, said(name)) !== said(name);
await pass(600);
const before = raised('a');
const real = one.pc.getStats;
one.pc.getStats = async () => new Map([...await real(),
    ['P', { id: 'P', type: 'candidate-pair', selected: true, remoteCandidateId: 'R' }],
    ['R', { id: 'R', type: 'remote-candidate', candidateType: 'prflx' }]]);
await pass(600);
out([before, raised('b')]);
""")
    assert got == [False, True], got


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_what_the_other_side_says_of_its_addresses_reaches_the_browser_raised(role):
    """In its text and one by one, once the way in use goes to an address nobody named."""
    got = _node(f"const role = '{role}';" + """
const it = pair(role);
const low = 64 * 2 ** 21 + 5;
const one = (name) => `candidate:1 1 udp ${low} 192.0.2.1 9 typ host ufrag ${name}`;
const taken = [];
it.call.pc.addIceCandidate = async (c) => { taken.push(c.candidate); };
it.call.pc.remoteDescription = { sdp: 'a=ice-ufrag:t' };
N.flow().note(new Map([['P', { id: 'P', type: 'candidate-pair', selected: true, remoteCandidateId: 'R' }],
    ['R', { id: 'R', type: 'remote-candidate', candidateType: 'prflx' }]]), 0, it.call.pc);
const sdp = `v=0\\r\\na=ice-ufrag:t\\r\\na=${one('t')}\\r\\n`;
const gen = it.call.wire.theirs;                 // new addresses for the connection there is
// One came before the text it belongs to.
it.call.pendingRemote.push({ gen, candidate: { candidate: one('t'), usernameFragment: 't' } });
if (role === 'caller') { tell('online'); await settle(); await it.answers({ sdp, gen }); }
else await it.offers({ sdp, gen, try: 1 });
await settle();
it.get({ type: 'candidate', gen: it.call.wire.theirs, candidate: { candidate: one('t'), usernameFragment: 't' } });
await settle();
out([...it.call.pc.taken, ...taken].map((t) => Number(/udp (\\d+)/.exec(t)[1]) >= 111 * 2 ** 24));
""")
    assert got == [True] * 3, got


def test_an_offer_with_new_addresses_goes_once_they_are_found_and_those_found_later_after_it():
    """An address named after the offer only can come after the first packet from it, and the other browser may then
    leave the new way alone for seconds. The second search does not end: the offer waits a moment for it, not longer."""
    got = _node("""
const { call, page, offer } = pair('caller');
await pass(16000);
const { pc } = call;
pc.listen.add(({ candidate }) => { if (candidate) page.sendCandidate(call, { type: 'candidate', candidate }); });
const tries = [];
for (const found of [[['one', 50], ['two', 100], [null, 150]], [['three', 50], ['four', 1000]]]) {
    pc.looks = () => found.forEach(([one, ms]) => clock.setTimeout(() => pc.finds(one), ms));
    const [from, at] = [sent.length, (now - T0) / 1000];
    offer(call);
    await pass(1500);
    tries.push({ went: sent.slice(from).map((d) => d.candidate || d.type), after: said('signal offer', at)[0] - at });
}
out({ tries, listen: pc.listen.size });
""")
    ended, held_up = got["tries"]
    assert ended["went"] == ["offer", "one", "two"] and 0.15 <= ended["after"] <= 0.2, got
    assert held_up["went"] == ["offer", "three", "four"] and 0.3 <= held_up["after"] <= 0.4, got
    assert got["listen"] == 1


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
await get({ type: 'answer', gen: 1, half: 'H', sdp: 'late', try: tries - 1 });
const late = call.pc.taken.slice();
await get({ type: 'answer', gen: 1, half: 'H', sdp: 'fits', try: tries });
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
KINDS = """// What this side said of the connection: the kind, its number, and what goes with it.
const kinds = (from) => sent.slice(from || 0).filter((d) => d.type !== 'candidate')
    .map((d) => d.type + (d.gen || '') + (d.try ? ' try' + d.try : '') + (d.ended === undefined ? '' : ' ended' + d.ended));
"""


def test_a_connection_that_ended_is_replaced_by_the_caller_at_once_and_once():
    """New addresses are offered first, as for any loss; then the browser says that the connection has ended."""
    got = _node(KINDS + """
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
out({ before, now1, made, offers: kinds() });
""")
    assert got["before"] == [1, ["offer1 try1"]], got
    assert got["now1"] == [2, ["offer1 try1", "offer2"], True, True], got
    # Offered again, the same new connection.
    assert got["made"] == 2 and len(got["offers"]) > 2 and {o.split()[0] for o in got["offers"][1:]} == {"offer2"}, got


def test_the_person_called_says_which_connection_ended_and_asks_for_addresses_only_while_it_has_not():
    got = _node(KINDS + """
const { call, get } = pair('callee');
await get({ type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'v=0', try: 4 });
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
    assert got["plain"] == ["answer1 try4", "restart"] and got["ended"] == ["restart ended1"], got
    assert set(got["later"]) == {"restart ended1"} and 2 <= len(got["later"]) <= 4 and got["made"] == 2, got


@pytest.mark.parametrize("role, says", [
    ("caller", ["offer1 try1", "offer2"]), ("callee", ["answer1 try4", "restart ended1"])])
def test_a_connection_that_ended_right_after_an_offer_is_told_of_without_another_look_at_it(role, says):
    got = _node(KINDS + f"const role = {json.dumps(role)};" + """
const { call, get, lose } = pair(role);
await get(role === 'caller' ? { type: 'restart' }
    : { type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'v=0', try: 4 });
await settle();
call.pc.dtls = 'failed';
call.pc.getStats = () => new Promise(() => {});
lose();
await settle();
out({ said: kinds(), made });
""")
    assert got == {"said": says, "made": 2}


def test_asked_for_a_new_connection_twice_the_caller_makes_one():
    """Both sides say at once that it ended, or a request is heard twice: they settle on one new connection."""
    got = _node(KINDS + """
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
await pass(4000);
await get({ type: 'restart', ended: call.wire.mine });
await settle();
const theNewOne = made;
await pass(1500);
await get({ type: 'restart' });
await settle();
out({ plain, own, twice, theNewOne, after: made });
""")
    assert got["plain"] == [1, ["offer1 try1"]], got
    assert got["own"][0] == 2 and got["own"][1][1] == "offer2", got
    assert got["twice"][0] == 2 and len(got["twice"][1]) > len(got["own"][1]), got     # the new one is offered again
    assert got["theNewOne"] == got["after"] == 3, got       # that one ended too; then only addresses are asked for


def test_told_of_an_ended_connection_the_caller_replaces_it_at_once_also_just_after_an_offer():
    got = _node(KINDS + """
const { call, get } = pair('caller');
await pass(3000);
await get({ type: 'restart' });
await pass(100);
await get({ type: 'restart', ended: 1 });
await settle();
out({ made, offers: kinds() });
""")
    assert got == {"made": 2, "offers": ["offer1 try1", "offer2"]}


def test_a_late_reading_of_the_connection_replaced_since_does_not_ask_for_another():
    got = _node(KINDS + """
const { call, offers } = pair('callee');
await pass(3000);
const first = call.pc;
let read = null;
first.getStats = () => new Promise((r) => { read = r; });
net.media = false;
gone('event');
await pass(700);
back('event');
await offers();
first.dtls = 'failed';
const from = sent.length;
read(new Map());
await settle();
out({ made, reading: !!read, said: kinds(from) });
""")
    assert got == {"made": 2, "reading": True, "said": []}


def test_an_offer_of_another_number_is_a_new_connection_and_an_older_offer_is_left():
    got = _node(KINDS + """
const { call, get, offers } = pair('callee');
const old = (n) => get({ type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'v=0', try: n });
await old(0);
await old(1);
const same = made;
const first = call.pc;
await offers();
const other = [made, first.closed, call.pc.taken.length];
const { pc } = call;
await old(2);
out({ same, other, stands: call.pc === pc, answers: kinds() });
""")
    assert got == {"same": 1, "other": [2, True, 1], "stands": True, "answers": ["answer1", "answer1 try1", "answer2"]}


@pytest.mark.parametrize("state, offers", [("ringing", 1), ("connected", 0)])
def test_an_answer_said_twice_takes_a_call_up_once(state, offers):
    """The event that a call was answered can come after the page has learned it from the server: the call stands. A
    second half of the keys would be made for the same connection too."""
    got = _node("""
        const src = text('calls.js');
        const C = { call: { id: 'c', role: 'caller', state: STATE, ready: Promise.resolve(), timers: [], pc: {} } };
        const met = [];
        const f = run(Object.assign({ C, DEVICE: 'd', window: win, noteVault() {}, render() {},
            finish: (w) => say('finish ' + w), hangUp: (w) => say('hangUp ' + w), inTurn: (c, step) => step(),
            later: (c, fn, ms) => clock.setTimeout(fn, ms), meetThem: (c, key) => met.push(key) }, clock),
            part(src, '    async function onAnswered(ev) {', "    // The socket's word that the call was answered")
            + part(src, '    function connectWithin(call) {', '    // ---- setup messages') + 'return onAnswered;');
        await f({ call_id: 'c', device: 'e', about_keys: { key: 'K' } });
        if (STATE === 'ringing') { C.call.state = 'connected'; await f({ call_id: 'c', device: 'e' }); }
        await pass(30000);
        out({ met, state: C.call.state, log });
    """.replace("STATE", json.dumps(state)))
    assert (got["met"], got["state"], got["log"]) == (["K"] * offers, "connected", [])


def test_a_connection_closed_while_it_was_read_does_not_stop_the_call_from_coming_back():
    got = _node("""
const { call, answers, up } = pair('caller');
await pass(3000);
call.pc.getStats = () => new Promise(() => {});
await pass(1000);
call.pc.dtls = 'failed';
gone('event');
await pass(1000);
back('event');
await settle();
await answers();
up();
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


@pytest.mark.parametrize("after, asks", [(500, "restart"), (100, "restart"), (500, "offer")])
def test_a_first_offer_lost_as_their_socket_opened_is_said_again_when_they_ask_for_the_old_connection(after, asks):
    """Their word for the connection before shows that they never got it: said again within a second, not three."""
    got = _node(SDP + f"""
const {{ call, get }} = group([{{ offerer: true }}]);
call.people.get('u0').remoteGen = 7;
await pass(3000);
call.people.get('u0').pc.dtls = 'failed';
while (!sent.some((d) => d.type === 'offer' && d.gen > 1)) await pass(20);
await pass({after});
const from = sent.length;
await get(0, {{ type: '{asks}', sdp: sdp('AA'), try: 4, gen: 7 }});
await pass(700);
out({{ said: sent.slice(from).map((d) => d.type), made }});
""")
    assert got == {"said": ["offer"], "made": 2}, got


@pytest.mark.parametrize("theirs, says", [(7, ["offer"]), (8, ["answer"])])
def test_an_offer_for_the_connection_just_closed_is_not_answered_with_another_one(theirs, says):
    """It comes while this side is about to offer a new connection. Between two Firefox, the answer of the new one
    paired with their old one for good: "connecting" on one side, "connected" and silent on the other. An offer of a
    new connection of theirs is answered."""
    got = _node(SDP + f"""
const {{ call, get }} = group([{{ offerer: false }}]);
call.people.get('u0').remoteGen = 7;
await pass(3000);
const first = call.people.get('u0').pc;
first.mute = true;
first.dtls = 'failed';
await pass(600);
const from = sent.length;
const closed = first.closed;
get(0, {{ type: 'offer', sdp: sdp('AA'), try: 2, gen: {theirs} }});
await pass(1900);
out({{ closed, said: sent.slice(from).map((d) => d.type), made, over: call.people.get('u0').over }});
""")
    assert got["closed"] and got["said"] == says and got["made"] == 2, got
    assert theirs == 8 or got["over"] == 7, got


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
def test_one_person_nothing_comes_from_is_asked_again_until_an_answer_comes_and_then_given_time(offers):
    """The others are heard, so the call is not lost: an answer that went astray is still asked for again, over a
    socket opened anew once, as the one there may only look open. Answered, the pair has a while to connect with the
    new addresses, and is given others when it does not: those may have been of the network before."""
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
await pass(4000);
const soon = sent.length - answered;
await pass(4500);
out({{ waiting, soon, after: sent.slice(answered).map((d) => d.type), lost: call.lost,
    sockets: said('socket').length }});
""")
    one = "offer" if offers else "restart"
    assert got["after"] and set(got.pop("after")) == {one}
    assert got == {"waiting": [one] * 3, "soon": 0, "lost": False, "sockets": 1}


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


# ---- setup messages in order, and said again


def test_two_offers_in_a_row_are_taken_one_after_the_other():
    """The second one comes while the browser still takes the first."""
    got = _node("""
const { call, get } = pair('callee');
const steps = [];
const take = call.pc.setRemoteDescription, own = call.pc.setLocalDescription;
call.pc.lines = ['audio', 'video'].map((kind) => ({ receiver: { track: { kind } }, sender: {}, direction: 'recvonly' }));
call.pc.setRemoteDescription = async (d) => {
    steps.push('their ' + d.sdp);
    await new Promise((r) => { clock.setTimeout(r, 200); });
    return take(d);
};
call.pc.setLocalDescription = async (d) => { steps.push('ours'); return own(d); };
await pass(1000);
const from = sent.length;
get({ type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'one', try: 1 });
get({ type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'two', try: 2 });
await pass(2000);
out({ answers: sent.slice(from).map((d) => [d.type, d.try]), steps, ways: call.pc.lines.map((t) => t.direction), made });
""")
    assert got == {"answers": [["answer", 1], ["answer", 2]], "steps": ["their one", "ours", "their two", "ours"],
                   "ways": ["sendrecv", "sendrecv"], "made": 1}


OFFERED = """
const { call, get, offer } = group([{ offerer: true }]);
const peer = call.people.get('u0');
Object.assign(peer, { connected: false, retries: 0 });
peer.pc.connectionState = 'new';
let text = 0;
peer.pc.createOffer = async () => { text += 1; peer.pc.localDescription = { sdp: `text ${text}` }; return {}; };
const from = sent.length;
const offers = () => sent.slice(from).filter((d) => d.type === 'offer').map((d) => [d.try, d.sdp]);
await offer(call, peer);
"""


def test_an_offer_of_a_pair_is_said_again_as_it_is_so_that_a_late_answer_fits():
    """Each new offer left the answers to the one before unread: where they took longer than the time between two offers,
    the pair never came up."""
    got = _node(OFFERED + """
await pass(45000);
const waiting = offers();
await get(0, { type: 'answer', sdp: 'late', try: waiting[0][0], gen: 7 });
const { signalingState } = peer.pc;
// The other two answers: the browser would not take them, and nothing begins anew for them.
peer.pc.setRemoteDescription = async () => { throw new Error('stable'); };
await get(0, { type: 'answer', sdp: 'late', try: waiting[0][0], gen: 7 });
await get(0, { type: 'answer', sdp: 'late', try: waiting[0][0], gen: 7 });
peer.pc.connectionState = 'connected';
await pass(60000);
out({ waiting, signalingState, taken: peer.pc.taken, all: offers().length, made: call.people.get('u0') === peer });
""")
    assert got == {"waiting": [[1, "text 1"]] * 3, "signalingState": "stable", "taken": ["late"], "all": 3,
                   "made": True}, got


def test_an_offer_said_again_twice_gives_way_to_one_with_new_addresses_and_the_pair_is_given_up_as_soon_as_before():
    got = _node(OFFERED + """
await pass(79000);
const before = !!peer.unreachable;
await pass(2000);
const { unreachable } = peer;
await pass(60000);
out({ offers: offers(), before, unreachable });
""")
    assert got == {"offers": [[1, "text 1"]] * 3 + [[2, "text 2"]], "before": False, "unreachable": True}, got


def test_an_offer_is_said_again_while_something_said_before_it_hangs():
    got = _node(OFFERED + """
peer.chain = new Promise(() => {});
await pass(21000);
out(offers());
""")
    assert got == [[1, "text 1"]] * 2, got


def test_an_offer_that_was_answered_is_not_said_again():
    """Answered and not up: it is given one more period, and then new addresses."""
    got = _node(OFFERED + """
await pass(5000);
await get(0, { type: 'answer', sdp: 'fits', try: 1, gen: 7 });
peer.pc.connectionState = 'connecting';
await pass(34000);
const before = offers().length;
await pass(2000);
out({ before, offers: offers() });
""")
    assert got == {"before": 1, "offers": [[1, "text 1"], [2, "text 2"]]}, got


@pytest.mark.parametrize("says", ["the network", "the other side"])
def test_an_offer_is_not_said_again_with_the_addresses_of_a_network_that_went(says):
    """Neither after this device's own network went, nor when the other side asks for new addresses."""
    how = "gone('event'); await pass(3000); back('event');" if says == "the network" else (
        "await pass(3000); await get(0, { type: 'restart', gen: 7 });")
    got = _node(OFFERED + f"""
await pass(5000);
{how}
await pass(1000);
out(offers());
""")
    assert got[0] == [1, "text 1"], got
    assert [1, "text 1"] not in got[1:] and len(got) > 1, got


def test_an_answer_to_the_first_offer_of_a_pair_is_not_taken_for_that_of_the_second():
    """It came after the second offer had gone: taken for the answer to that one, the two sides had addresses that do
    not fit, and the pair of a group was not heard for many seconds more."""
    got = _node("""
const { call, get, offer, retry } = group([{ offerer: true }]);
const peer = call.people.get('u0');
peer.connected = false;
await offer(call, peer);
const first = sent.at(-1).try;
await pass(3000);
peer.offeredAt = 0;
retry(call, peer);
await settle();
const second = sent.at(-1).try;
await get(0, { type: 'answer', sdp: 'late', try: first, gen: 7 });
const late = peer.pc.taken.slice();
await get(0, { type: 'answer', sdp: 'fits', try: second, gen: 7 });
out({ first, second, late, taken: peer.pc.taken });
""")
    assert got == {"first": 1, "second": 2, "late": [], "taken": ["fits"]}, got


@pytest.mark.parametrize("answered", [False, True])
@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_request_just_after_an_offer_that_was_lost_is_not_forgotten(kind, answered):
    """The other side's socket opened a moment after the offer went, so it never came, and they ask for one: as one had
    only just gone, nothing was sent, and both waited the same three seconds, again and again."""
    begin = "pair('caller')" if kind == "pair" else "group([{ offerer: true }])"
    ask = "get({ type: 'restart' })" if kind == "pair" else "get(0, { type: 'restart', gen: 7 })"
    peer = "call" if kind == "pair" else "call.people.get('u0')"
    got = _node(f"""
const {{ call, get }} = {begin};
await pass(3000);
const from = sent.length;
await {ask};
await settle();
const one = sent.slice(from).filter((d) => d.type === 'offer').length;
await pass(100);
await {ask};
await settle();
const still = sent.slice(from).filter((d) => d.type === 'offer').length;
if ({str(answered).lower()}) {peer}.pc.signalingState = 'stable';
await pass(700);
out({{ one, still, all: sent.slice(from).filter((d) => d.type === 'offer').length }});
""")
    assert got == {"one": 1, "still": 1, "all": 1 if answered else 2}, got


def test_what_hangs_from_before_the_socket_opened_anew_is_given_up_as_it_opens():
    """Else what is to be said next waits behind it, over the few connections a browser keeps."""
    got = _node("""
const cut = [];
const line = N.line((path, o) => new Promise((yes, no) => {
    o.signal.addEventListener('abort', () => { cut.push(path); no(new Error('cut')); }); }));
line.ask('/before', {}).catch(() => {});
await pass(500);
line.closed();
await pass(500);
line.ask('/while closed', {}).catch(() => {});
await pass(500);
line.opened();
const closed = cut.slice();
line.back(clock.performance.now());
const all = cut.slice();
await pass(500);
line.ask('/after', {}).catch(() => {});
await pass(500);
line.opened();
out({ closed, all, end: cut });
""")
    assert got["closed"] == ["/before"] and got["all"] == got["end"] == ["/before", "/while closed"], got


AGAIN = """
const cut = [];
const begun = [];
const asked = [];
const line = N.line((path, o) => new Promise((yes, no) => {
    const at = clock.performance.now();
    begun.push(path);
    asked.push({ path, yes });
    o.signal.addEventListener('abort', () => { cut.push([path, clock.performance.now() - at]); no(new Error('cut')); });
}));
const results = [];
const ask = (path) => {
    line.ask(path, {}).then((out) => results.push([path, out]), () => results.push([path, 'no']));
};
"""


def test_after_a_change_of_network_a_request_that_hangs_is_sent_again_soon_and_answered_once():
    """Firefox sends it over a connection it kept from the network before, where it hung for seconds, and so did the
    next ones: an offer to a person of a group came after eight."""
    got = _node(AGAIN + """
ask('/before');
await pass(9000);
const calm = begun.length;
line.back(clock.performance.now());
win.dockvaultSocketState = 'open';
await settle();
cut.length = 0; begun.length = 0; asked.length = 0; results.length = 0;
ask('/offer');
await pass(3500);
const tries = begun.length;
asked.at(-1).yes('taken');
await settle();
ask('/after');
await pass(20000);
out({ calm, tries, cut, begun, results });
""")
    assert got["calm"] == 1 and got["tries"] == 3, got
    assert got["cut"] == [["/offer", 1000], ["/offer", 2000]], got
    assert got["begun"] == ["/offer"] * 3 + ["/after"] and got["results"] == [["/offer", "taken"]], got


def test_a_hanging_request_waits_for_the_socket_and_is_not_sent_again_without_end():
    got = _node(AGAIN + """
net.sockets = false;
line.back(clock.performance.now());
ask('/offer');
await pass(5000);
const closed = begun.length;
net.sockets = true;
await pass(30000);
const open = begun.length;
line.back(clock.performance.now());
await settle();
out({ closed, open, results });
""")
    assert got == {"closed": 1, "open": 4, "results": [["/offer", "no"]]}, got


# ---- a connection that ends again and again

@pytest.mark.parametrize("offers", [True, False])
def test_a_pair_of_a_group_call_whose_connections_end_at_once_is_not_made_anew_without_end(offers):
    """By itself, or by a changed page on the other side: twice a second it was, with a new microphone line each."""
    got = _node(f"""
onMade = null;
const {{ call, tryAgain }} = group([{{ offerer: {str(offers).lower()} }}, {{ offerer: true }}]);
onMade = (pc) => {{ pc.dtls = 'failed'; }};
await pass(3000);
call.people.get('u0').pc.dtls = 'failed';
await pass(20000);
const early = made;
await pass(580000);
const late = made;
await pass(100000);
const tile = call.people.get('u0').unreachable;
const whole = call.people.get('u1').pc.closed;
tryAgain(call, 'u0');
await pass(2000);
const pressed = made;
await pass(200000);
out({{ early, late, pressed, end: made, tile, whole }});
""")
    assert 5 <= got["early"] <= 8 and got["late"] == 2 + 10 and got["tile"] and not got["whole"], got
    assert got["pressed"] > got["late"] and got["end"] == got["late"] + 10, got      # the button begins anew


def test_a_call_between_two_whose_connections_end_at_once_makes_five_and_ends():
    got = _node("""
const { C, call } = pair('caller');
onMade = (pc) => { pc.dtls = 'failed'; pc.mute = true; };
await pass(3000);
Object.assign(call.pc, { dtls: 'failed', mute: true });
await pass(10000);
const early = [made, !!C.call];
await pass(16000);
out({ early, all: made, end: !!C.call, log: log.map((l) => l[1]).filter((w) => w.startsWith('hangUp')) });
""")
    assert got["early"] in ([3, True], [4, True]) and got["all"] == 6 and not got["end"], got      # with the first one
    assert got["log"] == ["hangUp changed"], got


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_call_whose_network_changes_often_is_made_anew_at_once_each_time(kind):
    """Each connection was heard for some seconds, so none of the waits of one that ends at once is due."""
    begin = "pair('caller')" if kind == "pair" else "group([{ offerer: true }])"
    now = "x.call.pc" if kind == "pair" else "x.call.people.get('u0').pc"
    up = "await x.answers(); x.up();" if kind == "pair" else "x.up(0, 7 + k);"
    got = _node(f"""
const x = {begin};
await pass(3000);
const at = [];
for (let k = 0; k < 14; k += 1) {{
    const was = made;
    Object.assign({now}, {{ dtls: 'failed', mute: true }});
    await pass(4000);
    at.push(made - was);
    {up}
    await pass(3600);
}}
out({{ at, all: made }});
""")
    assert got == {"at": [1] * 14, "all": 15}, got


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_back_on_a_network_a_connection_is_made_without_the_wait_of_those_before(kind):
    begin = "pair('caller')" if kind == "pair" else "group([{ offerer: true }])"
    now = "x.call.pc" if kind == "pair" else "x.call.people.get('u0').pc"
    got = _node(f"""
const x = {begin};
onMade = (pc) => {{ pc.dtls = 'failed'; pc.mute = true; }};
await pass(3000);
Object.assign({now}, {{ dtls: 'failed', mute: true }});
const from = made;
while (made < from + 5) await pass(50);
await pass(300);
const was = made;
gone('event');
await pass(100);
back('event');
await pass(2000);
out({{ was: was - from, more: made - was }});
""")
    assert got["was"] == 5 and got["more"] >= 1, got


def test_a_connection_asked_for_too_soon_is_made_when_its_time_has_come_without_another_word():
    """This side's own is well. A plain request that comes meanwhile does not take the place of it."""
    got = _node("""
const { call, get } = pair('caller');
await pass(5000);
await get({ type: 'restart', ended: call.wire.mine });
await pass(300);
const one = made;
await get({ type: 'restart', ended: call.wire.mine });
await pass(300);
const two = made;
await get({ type: 'restart' });
await pass(1000);
const three = made;
await pass(9000);
out({ one, two, three, end: made });
""")
    assert got == {"one": 2, "two": 2, "three": 2, "end": 3}, got


def test_the_person_called_tells_of_an_ended_connection_at_once_whatever_was_made_before():
    """The caller waits, not they."""
    got = _node(KINDS + """
const { call, offers } = pair('callee');
await pass(3000);
for (const wait of [1200, 2200, 2500]) { await offers(); await pass(wait); }
await offers();
const from = sent.length;
Object.assign(call.pc, { dtls: 'failed', mute: true });
await pass(3200);
out({ made, said: kinds(from) });
""")
    assert got["made"] == 6 and got["said"][:1] == ["restart ended5"], got


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_setup_messages_that_hang_from_before_the_socket_closed_are_given_up_as_it_opens(kind):
    begin = "pair('caller')" if kind == "pair" else "group([{ offerer: true }])"
    ask = "x.get({ type: 'restart' })" if kind == "pair" else "x.get(0, { type: 'restart', gen: 7 })"
    got = _node(f"""
const x = {begin};
await pass(3000);
net.up = false;
{ask};
await pass(200);
const hung = net.hanging;
win.dockvaultSocketState = 'closed';
tell('dockvault:socket', {{ detail: {{ state: 'closed' }} }});
await pass(200);
net.up = true;
win.dockvaultSocketState = 'open';
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});
await settle();
out({{ hung, left: net.hanging }});
""")
    assert got["hung"] >= 1 and got["left"] == 0, got


SOUND = """
let packets = 0;
const speaks = (pc) => {
    let bytes = 0;
    pc.getStats = async () => { bytes += 100; if (pc.talks) packets += 5; return new Map([
        [1, { type: 'transport', bytesReceived: bytes }],
        [2, { type: 'inbound-rtp', kind: 'audio', bytesReceived: packets * 50, packetsReceived: packets }]]); };
    pc.talks = true;
};
"""


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_call_that_carries_no_sound_is_said_only_while_the_microphone_there_is_on(kind):
    begin = "pair('caller')" if kind == "pair" else "group([{ offerer: true }])"
    who = "x.call" if kind == "pair" else "x.call.people.get('u0')"
    state = f"{who}.{'peerState' if kind == 'pair' else 'state'}"
    got = _node(SOUND + f"""
const x = {begin};
speaks({who}.pc);
const seen = [];
const look = async (ms) => {{ await pass(ms); seen.push({who}.unheard); }};
await look(8000);
{who}.pc.talks = false;
await look(3000);
await look(4000);
{state}.mic = false;
await look(1000);
await look(8000);
{state}.mic = true;
await look(3000);
await look(4000);
{who}.pc.talks = true;
await look(1000);
out(seen);
""")
    assert got == [False, False, True, False, False, False, True, False], got


def test_what_comes_over_the_data_channel_of_a_pair_is_a_sign_of_life():
    """Firefox shows a page nothing else of a pair whose sound has stopped."""
    got = _node("""
const { call, tryAgain, up } = group([{ offerer: true }]);
await pass(3000);
tryAgain(call, 'u0');
await pass(2000);
up(0, 8);
const peer = call.people.get('u0');
await pass(1000);
peer.pc.mute = true;
const quiet = [];
for (const words of [true, false]) {
    for (let k = 0; k < 10; k += 1) {
        if (words) peer.dc.onmessage({ target: peer.dc, data: JSON.stringify({ t: 'pong' }) });
        await pass(500);
    }
    quiet.push(peer.quiet);
}
out(quiet);
""")
    assert got == [False, True], got


def test_a_second_offer_of_a_call_not_connected_yet_is_said_again_too():
    got = _node("""
const { call, offer } = pair('caller');
call.state = 'connecting';
await offer(call);
await pass(6500);
call.pc.signalingState = 'stable';
await pass(9000);
out(sent.map((d) => d.type + d.try));
""")
    assert got == ["offer1"] * 3, got


def test_only_the_side_that_offers_gives_new_addresses():
    got = _node("""
const { call, retry } = group([{ offerer: false }]);
await pass(1000);
const from = sent.length;
retry(call, call.people.get('u0'));
await settle();
out({ made, said: sent.slice(from).map((d) => d.type) });
""")
    assert got == {"made": 1, "said": []}, got


def test_two_offers_of_one_person_are_answered_one_after_the_other():
    got = _node(SDP + """
const { call, get } = group([{ offerer: false }]);
await pass(3000);
const { pc } = call.people.get('u0');
const steps = [];
const slowly = (what) => { steps.push(what); return new Promise((go) => { clock.setTimeout(go, 100); }); };
pc.setRemoteDescription = (d) => slowly('take ' + d.sdp.slice(-3));
pc.createAnswer = async () => { await slowly('answer'); return {}; };
pc.setLocalDescription = async () => {};
get(0, { type: 'offer', sdp: 'one', gen: 7, try: 1 });
get(0, { type: 'offer', sdp: 'two', gen: 7, try: 2 });
await pass(1000);
out(steps);
""")
    assert got == ["take one", "answer", "take two", "answer"], got


def test_an_offer_that_has_just_gone_is_not_made_again_for_a_request_that_crossed_it():
    got = _node("""
const { call, get, retry } = group([{ offerer: true }]);
await pass(3000);
const from = sent.length;
const offers = () => sent.slice(from).filter((d) => d.type === 'offer').length;
retry(call, call.people.get('u0'));
await pass(100);
get(0, { type: 'restart', gen: 7 });
await settle();
const one = offers();
await pass(700);
out({ one, all: offers() });
""")
    assert got == {"one": 1, "all": 2}, got


def test_in_a_group_the_other_sides_new_connections_are_not_taken_faster_than_they_may_be_made():
    got = _node(SDP + """
const { call, get, up } = group([{ offerer: false }]);
up(0, 7);
await pass(3000);
for (let k = 0; k < 200; k += 1) {
    get(0, { type: 'offer', sdp: sdp('B' + k), try: 1, gen: 10 + k });
    await pass(100);
}
out({ made });
""")
    assert 5 <= got["made"] <= 10, got


# ---- Firefox: new addresses do not bring back a connection that has ended

@pytest.mark.parametrize("says", ["offers", "is offered"])
def test_a_pair_that_ended_before_it_ever_stood_is_started_over_not_given_new_addresses(says):
    """Given new addresses, it says that it is connected, and nothing of this side goes out on it."""
    got = _node(SDP + f"""
const {{ call, get, retry }} = group([{{ offerer: {str(says == "offers").lower()} }}]);
const peer = call.people.get('u0');
Object.assign(peer, {{ connected: false, flow: null }});
await pass(1000);
peer.pc.connectionState = 'failed';
peer.pc.dtls = 'failed';
const from = sent.length;
if ('{says}' === 'offers') retry(call, peer);
else get(0, {{ type: 'offer', sdp: sdp('AA'), gen: 1, try: 2 }});
await pass(3000);
const last = call.people.get('u0');
out({{ made, closed: peer.pc.closed, taken: peer.pc.taken, said: sent.slice(from).map((d) => [d.type, d.gen]),
    gen: last.gen }});
""")
    assert got["made"] == 2 and got["closed"] and got["taken"] == []
    assert got["said"] == [["offer", got["gen"]]] and got["gen"] > 1


@pytest.mark.parametrize("told", [True, False])
@pytest.mark.parametrize("offers", [True, False])
def test_a_pair_that_ended_as_it_came_up_is_started_over_by_the_side_that_sees_it(offers, told):
    """Before the page had looked at it once. The side that had answered left it to the other one, whose browser took
    the connection for a good one: neither made another, and the two were not heard again. told: the browser says so."""
    got = _node(SDP + f"""
const {{ call, get, retry }} = group([{{ offerer: {str(offers).lower()} }}], 'a');
const peer = call.people.get('u0');
Object.assign(peer, {{ connected: false, flow: null, again: false, remoteGen: 7 }});
await pass(1000);
peer.pc.connectionState = 'failed';
peer.pc.dtls = 'failed';
const from = sent.length;
if ({str(told).lower()}) {{ retry(call, peer); await settle(); }}
const atOnce = !!peer.pc.closed;
await pass(2000);
const said = sent.slice(from).map((d) => d.type);
// A late word for the connection that ended is known for one: the new one stays, and is offered again.
get(0, {{ type: 'offer', sdp: sdp('AA'), gen: 7, try: 2 }});
await settle();
out({{ atOnce, made, closed: peer.pc.closed, said, last: sent.at(-1).type }});
""")
    assert got == {"atOnce": told, "made": 2, "closed": True, "said": ["offer"], "last": "offer"}, got


# ---- a microphone that comes later, and one that is muted

GROUP_LINES = """
const track = (id) => ({ kind: 'audio', id, enabled: true, readyState: 'live', muted: false, addEventListener() {} });
const line = (kind) => {
    const t = { receiver: { track: { kind } }, sender: { track: null }, direction: 'recvonly' };
    t.sender.replaceTrack = async (x) => { t.sender.track = x; };
    return t;
};
"""


@pytest.mark.parametrize("muted", [False, True])
def test_a_microphone_that_comes_later_goes_onto_every_pairs_line_and_is_muted_as_the_call_is(muted):
    got = _node(GROUP_LINES + f"""
const {{ call, speak, anotherMic }} = group([{{ offerer: true }}, {{ offerer: false }}]);
call.muted = {str(muted).lower()};
const own = [];
call.local = {{ getAudioTracks: () => own, addTrack: (t) => own.push(t) }};
const all = Array.from(call.people.values());
all.forEach((p) => p.pc.lines.push(line('video'), line('audio')));
nav.mediaDevices = {{ getUserMedia: async () => ({{ getAudioTracks: () => [track('new')] }}) }};
const both = await Promise.all([anotherMic(call), anotherMic(call)]);
speak(call);
await settle();
out({{ taken: both.filter(Boolean).length, open: own.map((t) => t.enabled),
    on: all.map((p) => p.pc.lines.map((t) => t.sender.track && t.sender.track.id)) }});
""")
    assert got == {"taken": 1, "open": [not muted], "on": [[None, "new"], [None, "new"]]}


def test_a_microphone_that_opens_after_the_call_ended_is_let_go():
    got = _node(GROUP_LINES + """
const { G, call, anotherMic } = group([{ offerer: true }]);
let stopped = 0;
let give = null;
nav.mediaDevices = { getUserMedia: () => new Promise((go) => { give = go; }) };
const asked = anotherMic(call);
await settle();
G.call = null;
give({ getAudioTracks: () => [Object.assign(track('late'), { stop() { stopped += 1; } })] });
out({ got: await asked, stopped });
""")
    assert got == {"got": None, "stopped": 1}


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_the_end_of_one_call_is_repeated_once_not_twice_and_forgotten_when_it_is_answered(kind):
    file, call, ends, start, stop = {
        "pair": ("calls.js", "sayEnd('c')", "C", "    function sayEnd(id, failed) {", "    // Until every end is"),
        "group": ("group_calls.js", "sayLeft('c', 'k')", "G", "    function sayLeft(id, conversationId) {",
                  "    // Until each of these leaves is")}[kind]
    got = _node(f"""
const {ends} = {{ endings: new Map() }};
const say2 = run({{ {ends}, api, DEVICE: 'd', window: win }}, part(text('{file}'), '{start}', '{stop}')
    + '\\nreturn () => {call.replace("'", '"')};');
net.up = false;
const one = say2();
const two = say2();
await pass(500);
const hung = net.hanging;
net.up = true;
tell('dockvault:socket', {{ detail: {{ state: 'open' }} }});
await pass(500);
out({{ same: one === two, hung, left: {ends}.endings.size }});
""")
    assert got == {"same": True, "hung": 1, "left": 0}, got


def test_a_setup_message_waits_for_the_one_before_and_is_dropped_once_the_call_is_over():
    got = _node("""
const did = [];
let done = null;
const call = { id: 'a', pc: {}, turns: Promise.resolve() };
const C = { call };
const hearSealed = (c, data) => { did.push(data.n); return new Promise((go) => { done = go; }); };
const onSignal = run({ C, DEVICE: 'd', hearSealed, hangUp() {} },
    part(text('calls.js'), '    function onSignal(ev) {', '\\n    }\\n') + '\\n    }\\n'
    + part(text('calls.js'), '    function inTurn(call, step) {', '\\n    }\\n') + '\\n    }\\nreturn onSignal;');
const comes = (n) => onSignal({ call_id: 'a', to_device: 'd', signal: { n } });
(async () => {
    comes(1); comes(2); await settle();
    const first = did.slice();
    done(); await settle();
    const then = did.slice();
    comes(3); C.call = null; done(); await settle();
    out([first, then, did]);
})();
""")
    assert got == [[1], [1, 2], [1, 2]], got


@pytest.mark.parametrize("shares", [True, False])
def test_a_person_who_shares_the_screen_goes_on_showing_it_on_a_new_connection(shares):
    got = _node(f"""
const did = [];
const page = run(Object.assign({{ dropWire: () => did.push('closed'), showSign() {{}}, adaptPicture() {{}},
    put: async (c, kind, track, source) => did.push([c.wire.n, kind, track, source]) }}, clock),
    part(text('calls.js'), '    function shownTrack(call) {{', '\\n    }}\\n') + '\\n    }}\\n'
    + part(text('calls.js'), '    async function putPicture(call) {{', '\\n    }}\\n') + '\\n    }}\\n'
    + part(text('calls.js'), '    function useWire(call, wire) {{', '\\n    }}\\n') + '\\n    }}\\nreturn {{ useWire }};');
const call = {{ sharing: {str(shares).lower()}, screen: {{ getVideoTracks: () => ['screen'] }}, cam: 'camera',
    local: {{ getAudioTracks: () => ['voice'] }}, remote: {{ getTracks: () => [] }}, replaced: 0, wire: {{ n: 1, asks: 0 }} }};
page.useWire(call, {{ n: 2 }});
await settle();
out(did);
""")
    shown = ["screen", "screen"] if shares else ["camera", "camera"]
    assert got == ["closed", [2, "audio", "voice", "microphone"], [2, "video", *shown]], got


def test_the_vaults_own_word_that_the_call_is_over_leaves_the_end_on_its_way_alone():
    """It comes a moment before the answer to that end; cut off then, the end would count as failed in the browser.
    Nothing is said again. An end that no longer counts is cut off."""
    got = _node("""
const did = {};
for (const how of ['enough', 'stop']) {
    did[how] = [];
    const end = N.insist((signal) => { did[how].push(signal); return new Promise(() => {}); });
    end[how]();
}
(async () => {
    await pass(60000);
    out(Object.values(did).map((signals) => signals.map((s) => s.aborted)));
})();
""")
    assert got == [[False], [True]], got


@pytest.mark.parametrize("kind", ["pair", "group"])
def test_a_tab_that_closes_tells_the_vault_of_the_call_it_is_in_and_of_those_it_left_unheard(kind):
    file, ends, path = {"pair": ("calls.js", "C", "calls/%s/end"),
                        "group": ("group_calls.js", "G", "group-calls/%s/leave")}[kind]
    got = _node(f"""
const {ends} = {{ endings: new Map([['before', {{}}]]), call: {{ id: 'now', people: new Map() }} }};
const went = [];
run({{ {ends}, window: win, DEVICE: 'd', API_BASE: '', authToken: 't', authHeaders: () => ({{}}), closePeer() {{}},
    fetch: (url, o) => went.push([url, o.method, o.keepalive]), finish() {{}} }},
    part(text('{file}'), "    window.addEventListener('pagehide', (e) => {{", '\\n    }});\\n') + '\\n    }});');
tell('pagehide', {{}});
out(went);
""")
    assert got == [["/chat/" + path % name, "POST", True] for name in ("before", "now")], got


@pytest.mark.parametrize("answered", [True, False])
def test_a_call_is_placed_once_the_vault_has_heard_that_the_one_before_ended(answered):
    """The other person counts as busy until then. After three seconds it is tried all the same."""
    got = _node(f"""
let heard = null;
const C = {{ endings: new Map([['before', {{ answered: new Promise((go) => {{ heard = go; }}) }}]]) }};
const went = [];
const place = run({{ C, setTimeout: clock.setTimeout, conversationId: 'c', kind: 'audio', DEVICE: 'd', call: {{}},
    speaks: () => null,
    post: async (path) => went.push(now - T0) }},
    part(text('calls.js'), '    function ended(ms) {{', '\\n    }}\\n') + '\\n    }}\\nreturn async () => {{ let out;'
    + part(text('calls.js'), '        // The call before, whose end the vault', '        }} catch (e) {{')
    + '}} catch (e) {{}} }};');
(async () => {{
    place(); await pass(1000);
    if ({str(answered).lower()}) heard();
    await pass(5000);
    out(went);
}})();
""")
    assert got == [1050 if answered else 3000], got


@pytest.mark.parametrize("answered", [True, False])
def test_a_group_call_is_joined_again_once_the_leave_before_was_heard_or_given_up(answered):
    """A leave that arrives after the join would take the new place away."""
    got = _node(f"""
let heard = null;
const did = [];
const one = (id, conversationId, answered) => [id, {{ conversationId, answered, stop: () => did.push('stop ' + id) }}];
const call = {{ conversationId: 'c', local: {{}} }};
const G = {{ call, endings: new Map([one('here', 'c', new Promise((go) => {{ heard = go; }})),
    one('elsewhere', 'x', new Promise(() => {{}}))]) }};
const join = run({{ G, call, known: null, keys: null, setTimeout: clock.setTimeout, stopStream() {{}},
    request: async () => did.push(now - T0) }},
    part(text('group_calls.js'), '    function soon(', '\\n    }}\\n') + '\\n    }}\\nreturn async () => {{ let out;'
    + part(text('group_calls.js'), "        // A leave of this conversation's call that", '        }} catch (e) {{')
    + '}} catch (e) {{}} }};');
(async () => {{
    join(); await pass(1000);
    if ({str(answered).lower()}) heard();
    await pass(5000);
    out(did);
}})();
""")
    assert got == ["stop here", 1050 if answered else 3000], got


def test_an_end_is_said_no_more_once_the_other_side_has_ended_the_call_too():
    got = _node("""
const stopped = [];
const said = (ids) => new Map(ids.map((id) => [id, { enough: () => stopped.push(id) }]));
const C = { call: null, endings: said(['a', 'b']), declined: said(['c', 'd']) };
const none = () => {};
const onEnded = run(
    { C, unanswered: none, dropIncoming: none, tellTabs: none, finish: none, toast: none, me: () => 'x' },
    part(text('calls.js'), '    function onEnded(ev) {', '\\n    }\\n') + '\\n    }\\nreturn onEnded;');
onEnded({ call_id: 'a', outcome: 'ended' });
onEnded({ call_id: 'd', outcome: 'ended' });
out(stopped);
""")
    assert got == ["a", "d"], got


def test_a_call_that_began_over_the_relay_alone_stays_so_on_every_connection():
    """The setting is read again during a call; a person whose address was kept from the other keeps it so."""
    got = _node("""
const C = { config: { relay_only: true } };
const asked = [];
class RTCPeerConnection {
    constructor(o) { asked.push(o.iceTransportPolicy); }
    createDataChannel() { return {}; }
}
const makePeer = run({ C, RTCPeerConnection, window: win },
    part(text('calls.js'), '    function makePeer(call, certificate) {', "\\n        // Both sides make the same channel")
    + '\\n    }\\nreturn makePeer;');
const call = {};
makePeer(call);
C.config = { relay_only: false };
makePeer(call);
makePeer({});
out(asked);
""")
    assert got == ["relay", "relay", "all"], got


@pytest.mark.parametrize("with_mic", [True, False])
def test_the_sound_line_is_open_both_ways_also_without_a_microphone(with_mic):
    """Closed one way, a microphone plugged in later was put on it, and nobody heard it."""
    got = _node(SDP + GROUP_LINES + f"""
const own = {"[track('m')]" if with_mic else "[]"};
const {{ call, get, tryAgain }} = group([{{ offerer: true }}, {{ offerer: false }}]);
call.local = {{ getAudioTracks: () => own }};
onMade = (pc) => {{ pc.lines.push(line('audio')); }};
tryAgain(call, 'u0');
await pass(1500);
const offered = call.people.get('u0').pc.added.map(([t, o]) => [t && (t.id || t), o.direction]);
get(1, {{ type: 'offer', sdp: sdp('AA'), gen: 9 }});
call.people.get('u1').remoteGen = 1;
await pass(3000);
const l = call.people.get('u1').pc.lines[0];
out({{ offered: offered[0], answered: [l.sender.track && l.sender.track.id, l.direction] }});
""")
    assert got == {"offered": ["m" if with_mic else "audio", "sendrecv"],
                   "answered": ["m" if with_mic else None, "sendrecv"]}


def test_a_person_who_is_muted_stays_so_on_the_tile_when_their_connection_is_made_anew():
    got = _node("""
const { call, tryAgain } = group([{ offerer: true }]);
const say = (o) => call.people.get('u0').dc.onmessage({
    target: { readyState: 'open', send() {} }, data: JSON.stringify(o) });
tryAgain(call, 'u0');
await pass(1500);
const first = call.people.get('u0').state.mic;
say({ t: 'state', mic: false, cam: false, screen: false });
tryAgain(call, 'u0');
await pass(3000);
out({ first, then: call.people.get('u0').state.mic, made });
""")
    assert got == {"first": True, "then": False, "made": 3}


# ---- the relay's credential, and the end of a call

@pytest.mark.parametrize("kind", ["pair", "group"])
def test_the_relays_credential_is_asked_for_anew_before_it_ends(kind):
    got = _node(f"""
const {{ call, relayGiven, keepWord }} = {kind}({"'caller'" if kind == "pair" else "[{ offerer: true }]"});
if (keepWord) keepWord();
const {{ pc }} = {"call" if kind == "pair" else "call.people.get('u0')"};
const answer = {{ call: {{ state: 'active', people: [{{ user_id: 'me', device: 'd' }}] }},
    ice_servers: [{{ urls: 'turn:new' }}], ice_seconds: 600 }};
net.answer = () => answer;
relayGiven(call, {{ ice_servers: [{{ urls: 'turn:old' }}], ice_seconds: 600 }});
await pass(280000);
const before = said('ice').length;
await pass(40000);
out({{ before, after: said('ice').length, set: pc.set, ice: call.ice }});
""")
    assert got["before"] == 0 and got["after"] == 1
    assert got["ice"] == [{"urls": "turn:new"}]
    assert got["set"] == [{"iceTransportPolicy": "relay", "iceServers": got["ice"]}]


def test_a_credential_that_ended_while_the_computer_slept_is_waited_for_but_not_for_long():
    got = _node("""
const { call, relayGiven, offer } = pair('caller');
call.timers.splice(0).forEach(clock.clearTimeout);
relayGiven(call, { ice_servers: [], ice_seconds: 600 });
await offer(call);
await pass(1500);
const asked = said('ice').length;
now += 700000;
net.up = false;
call.pc.dtls = 'failed';
const from = (now - T0) / 1000;
offer(call);
await pass(2500);
const early = made;
await pass(1000);
out({ asked, early, made });
""")
    assert got == {"asked": 0, "early": 1, "made": 2}


END = """
const end = (id) => N.insist((signal) => api('/chat/calls/' + id + '/end', { method: 'POST', body: '{}', signal }));
let over = 0;
"""


@pytest.mark.parametrize("sign", ["'dockvault:socket', { detail: { state: 'open' } }", "'online'"])
def test_the_end_of_a_call_is_said_until_the_vault_has_heard_it_and_at_once_as_the_way_is_open(sign):
    got = _node(END + f"""
gone('silent');
end('c').answered.then(() => {{ over += 1; }});
await pass(20000);
const [hung, tries] = [net.hanging, said('hangs: end').length];
net.up = true;
tell({sign});
await pass(200);
const heard1 = [said('end').length, over, net.hanging];
await pass(90000);
out({{ hung, tries, heard1, later: said('end').length }});
""")
    assert got["hung"] == 1 and 4 <= got["tries"] <= 6
    assert got["heard1"] == [1, 1, 0] and got["later"] == 1


@pytest.mark.parametrize("status", [None, 409])
def test_an_end_the_vault_has_answered_is_not_cut_off_and_one_it_has_not_is(status):
    """The browser would call the answered one broken off."""
    refuse = f"throw Object.assign(new Error('no'), {{ status: {status} }})" if status else "return {}"
    got = _node(f"""
const signals = [];
const answered = N.insist(async (signal) => {{ signals.push(signal); {refuse}; }});
await settle();
const hangs = N.insist((signal) => {{ signals.push(signal); return new Promise(() => {{}}); }});
await settle();
hangs.stop();
out(signals.map((s) => s.aborted));
""")
    assert got == [False, True], got


@pytest.mark.parametrize("status, tries", [(409, 1), (404, 1), (429, 13), (503, 13)])
def test_a_refusal_ends_it_and_a_vault_that_cannot_answer_does_not_for_a_while(status, tries):
    from app.core import calls
    got = _node(END + f"""
net.status = {status};
end('c').answered.then(() => {{ over += 1; }});
await pass(200000);
out({{ at: said('end'), over, left: timers.size }});
""")
    assert got["over"] == 1 and got["left"] == 0 and abs(len(got["at"]) - tries) <= 1, got
    # Said on for as long as the vault may take to end the call by itself, and not much longer.
    assert tries == 1 or calls.STALE_SECONDS - 10 <= got["at"][-1] <= calls.STALE_SECONDS + 15, got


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


# ---- an encrypted call (static/js/calls.js): the same losses, with a connection whose keys are its own

# The part that begins a connection anew and hears the other side ask, with the keys and the browser's parts left out:
# ``made`` counts the connections, ``log`` has what was said. 
SEALED = r"""
const made = () => log.filter((l) => l[1].startsWith('connection')).length;
const wire = (n) => ({ n, mine: 10 * n, theirs: 0, tried: 0, flows: true, asks: 0,
    pc: { n, signalingState: 'stable' } });
const sealed = (role, more) => {
    const call = Object.assign({ id: 'x', role, seal: {}, state: 'connected', timers: [], heard: 0, asked: false,
        offeredAt: 0, offerSent: true, reconnecting: false, turns: Promise.resolve(), wire: wire(1),
        pair: { close: async () => say('closed') } }, more);
    call.pc = call.wire.pc;
    let n = 1;
    const C = { call };
    const src = text('calls.js');
    const later = (c, fn, ms) => clock.setTimeout(fn, ms);
    const page = run(Object.assign({ C, call, window: win, later, console,
        sendSignal: (c, data) => say(data.type + (data.ended ? ' ended ' + data.ended : '')),
        freshRelay: async () => say('credential'), accepted() {}, firstLines: async () => {},
        newWire: async () => { n += 1; say('connection ' + n); return wire(n); },
        useWire: (c, w) => { Object.assign(c, { wire: w, pc: w.pc }); },
        offerHalf: async () => {}, offerSealed: async () => { say('offer'); call.offeredAt = now; },
        offerAnew: () => { say('addresses'); call.offeredAt = now; }, hangUp: (why) => say('hung up ' + why),
        waitsForAnswer: (c) => c.pc.signalingState === 'have-local-offer',
        stopFor: (c, why) => say('stopped ' + why) }, clock),
        part(src, '    // One step after another: a message about the keys', '\n    async function prepareSealed(')
        + part(src, '    const STEP_MS = 4000;', "\n    // The other side's setup messages.\n    async function hear")
        + '\nreturn { beginAnew, askedAnew, standsSealed, inTurn, STEP_MS, MOST_ANEW };');
    return { call, page };
};
"""


def test_the_person_called_says_which_connection_ended_and_the_caller_makes_one_at_once():
    """Not new addresses first for the one that is gone. The credential of the relay is looked at before each."""
    got = _node(SEALED + """
(async () => {
    const b = sealed('callee'); b.call.wire.theirs = 10;
    await b.page.beginAnew(b.call);
    const asked = log.splice(0).map((l) => l[1]);
    const a = sealed('caller');
    await a.page.askedAnew(a.call, 10);
    out([asked, log.map((l) => l[1]), b.call.asked]);
})();
""")
    assert got == [["credential", "connection 2", "closed", "restart ended 10"],
                   ["credential", "connection 2", "offer"], True], got


def test_the_person_called_still_says_which_one_ended_when_the_next_one_never_got_an_offer():
    got = _node(SEALED + """
(async () => {
    const b = sealed('callee'); b.call.wire.theirs = 10;
    await b.page.beginAnew(b.call);
    await pass(5000);
    await b.page.beginAnew(b.call);
    out(log.map((l) => l[1]).filter((w) => w.startsWith('restart')));
})();
""")
    assert got == ["restart ended 10"] * 2, got


def test_asked_again_for_a_connection_replaced_since_the_new_one_is_offered_again():
    got = _node(SEALED + """
(async () => {
    const a = sealed('caller');
    await pass(1000);
    await a.page.askedAnew(a.call, 9);
    await a.page.askedAnew(a.call, undefined);          // just offered: not twice
    const at_once = log.splice(0).map((l) => l[1]);
    a.call.pc.signalingState = 'have-local-offer';
    await pass(600);
    const unanswered = log.splice(0).map((l) => l[1]);
    await a.page.askedAnew(a.call, undefined);
    a.call.pc.signalingState = 'stable';
    await pass(600);
    const answered = log.splice(0).map((l) => l[1]);
    const b = sealed('callee');
    await pass(1000);
    await b.page.askedAnew(b.call, 10);
    out([at_once, unanswered, answered, log]);
})();
""")
    assert got[0] == ["addresses"] and got[2:] == [[], []], got
    assert got[1] == ["addresses"], got


def test_a_connection_asked_for_too_soon_waits_unless_another_took_its_place():
    got = _node(SEALED + """
(async () => {
    const a = sealed('caller');
    await a.page.beginAnew(a.call);
    await pass(1000);
    await a.page.beginAnew(a.call); await a.page.beginAnew(a.call);
    const soon = made();
    await pass(4000);
    const waited = made();
    await pass(1000);
    await a.page.beginAnew(a.call);                     // waits again
    Object.assign(a.call, { anew: 0, begunAt: 0 });     // the network came back
    await a.page.beginAnew(a.call);
    const back = made();
    await pass(6000);
    out([soon, waited, back, made()]);
})();
""")
    assert got == [1, 2, 3, 3], got


@pytest.mark.parametrize("stands,why", [("whole", ""), ("deaf", "stopped changed"), ("lost", "stopped changed"),
                                        ("never flowed", "stopped changed")])
def test_only_connections_that_did_not_work_count_towards_the_end_of_an_encrypted_call(stands, why):
    """Eight changes in a call in which nobody has a microphone, so that no frame ever opens. Nothing is wrong there; a
    connection over which frames come and none opens, or that never comes up, is no such one."""
    got = _node(SEALED + f"""
(async () => {{
    const a = sealed('caller');
    for (let n = 0; n < 8; n += 1) {{
        await a.page.beginAnew(a.call);
        a.call.wire.opensNone = '{stands}' === 'deaf';
        a.call.wire.flows = '{stands}' !== 'never flowed';
        a.call.reconnecting = '{stands}' === 'lost';
        for (let k = 0; k < 12; k += 1) {{ await pass(500); a.page.standsSealed(a.call, now); }}
    }}
    out([made(), log.map((l) => l[1]).filter((w) => w.startsWith('stopped'))[0] || '']);
}})();
""")
    assert got == [8 if not why else 5, why], got


def test_a_connection_that_stood_a_moment_only_still_counts():
    got = _node(SEALED + """
(async () => {
    const a = sealed('caller');
    for (let n = 0; n < 8; n += 1) {
        await a.page.beginAnew(a.call);
        if (log.some((l) => l[1].startsWith('stopped'))) break;
        // Up for three seconds, away, and up for two.
        for (let k = 0; k < 12; k += 1) {
            a.call.reconnecting = k === 6;
            await pass(500);
            a.page.standsSealed(a.call, now);
        }
    }
    out([made(), log.map((l) => l[1]).filter((w) => w.startsWith('stopped')).length > 0]);
})();
""")
    assert got == [5, True], got


@pytest.mark.parametrize("then", ["nothing", "answered", "connected", "replaced", "new addresses"])
def test_the_first_offer_of_an_encrypted_call_is_said_again_until_it_is_answered(then):
    got = _node(f"""
const pc = {{ signalingState: 'have-local-offer' }};
const wire = {{ mine: 3, tried: 0, asks: 0, pc }};
const call = {{ state: 'connecting', wire, pc, tries: 0, turns: Promise.resolve(), sendChain: null,
    pair: {{ again: () => ({{ number: 3, half: 'H' }}) }}, seal: {{ tab: {{ publicKey: 'K' }} }} }};
const C = {{ call }};
const said = [];
const page = run(Object.assign({{ C, window: win, hangUp: say, ownText: () => 'v=0',
    later: (c, fn, ms) => clock.setTimeout(fn, ms), saidNumber() {{}},
    sendSignal: (c, data) => said.push([(now - T0) / 1000, JSON.stringify(data)]) }}, clock),
    part(text('calls.js'), '    function inTurn(', '\\n    async function prepareSealed(')
    + part(text('calls.js'), '    async function offerSealed(', '\\n    // A new connection with a new certificate')
    + '\\nreturn {{ offerSealed }};');
(async () => {{
    await page.offerSealed(call, false);
    await pass(3500);
    if ('{then}' === 'answered') pc.signalingState = 'stable';
    if ('{then}' === 'connected') call.state = 'connected';
    if ('{then}' === 'replaced') call.wire = {{}};
    if ('{then}' === 'new addresses') wire.tried = 1;
    await pass(6000);
    out([said, wire.asks]);
}})();
""")
    said, asks = got
    assert [at for at, _ in said][:2] == [0, 3] and len(said) == (4 if then == "nothing" else 2), got
    assert {one for _, one in said} == {json.dumps(
        {"type": "offer", "sdp": "v=0", "gen": 3, "key": "K", "half": "H"}, separators=(",", ":"))}, got
    assert asks == 1, "one offer, whose answer is waited for once"


@pytest.mark.parametrize("role,says", [("caller", ["offer", 2, 0, 0]), ("callee", ["restart", 0, 1, 0])])
def test_an_encrypted_connection_that_says_it_ended_is_replaced_at_once(role, says):
    got = _node(f"""
const it = pair('{role}');
await pass(1000);
const n = wires;
it.ends(true);
await settle();
out([wires - n, types()[0]]);""")
    assert got == [1, says], got


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_an_encrypted_connection_that_ends_just_after_new_addresses_is_replaced_without_another_look(role):
    """Only the way to the other side is lost at first."""
    got = _node(f"""
const it = pair('{role}');
await pass(1000);
const n = wires;
it.call.pc.connectionState = 'disconnected';
page.onConnection(it.call);
await pass(100);
const lost = [wires - n, it.call.reconnecting];
it.ends(true);
await settle();
out([lost, wires - n]);""")
    assert got == [[0, True], 1], got


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_an_encrypted_connection_that_ended_is_made_once_however_often_it_is_said(role):
    got = _node(f"""
const it = pair('{role}');
await pass(1000);
const n = wires;
const {{ pc }} = it.call;
it.ends(true);
page.onConnection(it.call);
pc.dtls = 'failed';
await it.whole();
await settle();
await pass(9000);
out([wires - n, !!it.C.call]);""")
    assert got == [1, True], got


def test_an_encrypted_connection_that_could_not_be_made_is_tried_again():
    """The browser gave no certificate, once. The connection that ended says nothing more."""
    got = _node("""
const it = pair('caller');
await pass(1000);
const n = wires;
broken = 1;
it.ends(true);
await settle();
const at_first = wires - n;
await pass(6000);
out([at_first, wires - n]);""")
    assert got == [0, 1], got


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_another_network_makes_an_encrypted_connection_at_once_and_offers_no_addresses_for_the_one_that_ended(role):
    """Also when the last one was made a moment ago (else four seconds are waited). Said again as the socket opens."""
    got = _node(f"""
const it = pair('{role}');
await pass(1000);
it.ends(true);
await it.whole();
await pass(1000);
gone('event');
await pass(500);
it.ends(false);
sent.length = 0;
const n = wires;
back('event');
await pass(600);
out([wires - n, types().filter(([type]) => type !== 'candidate')]);""")
    assert got[0] == 1, got
    first = ["offer", 3, 0, 0] if role == "caller" else ["restart", 0, 2, 0]
    assert got[1][0] == first and [said[:3] for said in got[1]] == [first[:3]] * len(got[1]), got


@pytest.mark.parametrize("deaf", [False, True])
def test_a_long_encrypted_call_outlives_any_number_of_changes_but_not_connections_of_which_nothing_opens(deaf):
    got = _node(f"""
const it = pair('caller');
await pass(1000);
let times = 0;
for (; times < 12 && it.C.call; times += 1) {{
    it.ends(true);
    if (!await it.whole()) break;
    if ({str(deaf).lower()}) {{
        await pass(2000);
        if (it.C.call) page.hearsNothing(it.call, it.call.wire, 1);
    }}
    await pass(7000);
}}
out([times, log.map((l) => l[1]).filter((w) => w.startsWith('hangUp'))]);""")
    assert got == ([5, ["hangUp changed"]] if deaf else [12, []]), got


def test_the_person_called_goes_on_saying_which_connection_ended_until_an_offer_comes():
    got = _node("""
const it = pair('callee');
await pass(1000);
it.ends(true);
await pass(10000);
const asked = types();
await it.offers();
await settle();
out([asked.length > 2, asked, types().slice(asked.length).map(([type]) => type), wires]);""")
    assert got[0] and got[1] == [["restart", 0, 1, 0]] * len(got[1]), got
    assert "answer" in got[2] and got[3] == 2, got


@pytest.mark.parametrize("how", ["said again", "new connection"])
def test_an_encrypted_offer_does_not_wait_behind_what_hangs_on_a_network_that_went(how):
    got = _node(f"""
const it = pair('caller');
const again = '{how}' === 'said again';
if (again) {{
    // Not connected yet, and its first offer hangs.
    Object.assign(it.call, {{ state: 'connecting' }});
    it.call.pc.signalingState = 'have-local-offer';
}}
net.up = false;
if (again) page.offerSealed(it.call, false);
else page.offerSealed(it.call, true);
await pass(100);
net.up = true;
sent.length = 0;
const from = (now - T0) / 1000;
if (again) await pass(3100);
else {{ it.ends(true); await pass(100); }}
out([types().map(([type]) => type), log.filter((l) => l[1] === 'signal offer' && l[0] >= from).length]);""")
    assert got == [["offer"], 1], got


def test_new_addresses_for_an_encrypted_connection_that_ended_here_are_told_so_not_answered():
    got = _node("""
const it = pair('callee');
await pass(5000);
it.call.pc.dtls = 'failed';
await it.get({ type: 'offer', gen: 1, key: 'K', half: 'H', sdp: 'v=0', try: 1 });
await settle();
out(types());""")
    assert got == [["restart", 0, 1, 0]], got


@pytest.mark.parametrize("role", ["caller", "callee"])
def test_a_new_encrypted_connection_late_in_a_call_waits_for_a_credential_that_holds(role):
    """On the side that offers it, and on the one that answers."""
    got = _node(f"""
const it = pair('{role}');
net.answer = () => ({{ call: {{ state: 'active' }}, ice_servers: [{{ urls: 'turn:x' }}], ice_seconds: 600 }});
it.call.relay = {{ half: Infinity, ends: now + 5000 }};
if ('{role}' === 'caller') it.ends(true); else it.offers();
await pass(200);
out(log.map((l) => l[1]).filter((w) => w === 'ice' || w === 'connection'));""")
    assert got == ["ice", "connection"], got


@pytest.mark.parametrize("role", ["caller", "callee"])
@pytest.mark.parametrize("right", [False, True])
def test_a_half_that_does_not_open_ends_a_call_that_does_not_go_yet(role, right):
    """Nobody takes a call down with a half they made up while the right one comes too."""
    got = _node(f"""
const it = pair('{role}');
const says = '{role}' === 'caller' ? it.answers : it.offers;
Object.assign(it.call.wire, {{ flows: false, theirs: 0 }});
it.call.state = 'connecting';
if ('{role}' === 'caller') it.call.pc.signalingState = 'have-local-offer';
await says({{ half: 'bad' }});
await pass(3000);
const soon = !!it.C.call;
if ({str(right).lower()}) await says();
await pass(4000);
out([soon, log.map((l) => l[1]).filter((w) => w.startsWith('hangUp'))]);""")
    assert got == [True, [] if right else ["hangUp changed"]], got


def _declared_twice(source):
    """The functions two of which stand in the outermost block of a script: only the last one is ever called."""
    names = re.findall(r"^    (?:async )?function\*? (\w+)\(", source, re.M)
    return sorted({name for name in names if names.count(name) > 1})


def test_no_function_of_the_calls_scripts_is_declared_twice():
    assert _declared_twice("    function a() {\n        function b() {}\n    }\n    async function a() {}\n") == ["a"]
    scripts = [p for p in (ROOT / "static" / "js").glob("*.js") if re.match(r"(group_)?calls?[_.]", p.name)]
    assert len(scripts) > 4
    for path in scripts:
        assert _declared_twice(path.read_text(encoding="utf-8")) == [], path.name


def test_no_connection_of_a_call_is_made_without_the_certificate_its_keys_are_bound_to():
    """A browser makes none with ``certificates: [undefined]`` (tests/test_ui_calls_encrypted.py), and with the second
    word Chromium sends nothing on a line that does not go through the worker."""
    made = {path.name: path.read_text(encoding="utf-8").split("new RTCPeerConnection(")[1:]
            for path in sorted((ROOT / "static/js").glob("*.js"))}
    made = {name: parts for name, parts in made.items() if parts}
    assert {name: len(parts) for name, parts in made.items()} == {"calls.js": 1, "group_calls.js": 1}
    for name, (config,) in made.items():
        assert "\n            certificates: [certificate],\n            encodedInsertableStreams: true,\n" in \
            config[:config.index("});")], name
