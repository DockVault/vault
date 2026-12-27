"""An incoming call in the tabs of a browser (static/js/calls.js): every tab shows it, one of them rings
(static/js/live.js decides which: tests/test_live_front_and_ring.py), and it stops in all of them at once.

The SHIPPED file is run under Node, once for each tab. The tabs share a BroadcastChannel; the vault's live signals are
handed to a tab as its own line would. So:

  * a call taken or declined in one tab goes from the others before the vault says a word;
  * a call that ended while its card was being made never shows, and one whose end came while the page was away goes
    when the page has asked again, and from the other tabs with it;
  * a call taken where the vault could not be reached is shown again in every tab, for as long as it rings there, also
    in a tab that reaches the vault for the calls and not for their settings, and in whatever order the tabs hear of it;
  * a request that hangs is given up, and all goes on as if it had failed; a call declined is told until it is heard;
  * a call answered in another one hangs that one up only once the vault was reached;
  * of two questions asked close together the later one's answer stands;
  * a group call that could not be joined for the same reason keeps its card (static/js/group_calls.js), and its notice;
  * a call that nobody answered says that nobody is at the page, one that was taken or declined does not;
  * the tab says that it rings for as long as a card is there and it has no call of its own, and that somebody is there
    only once it has a call.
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
const SOURCES = {};
for (const file of ['call_connection.js', 'calls.js', 'group_calls.js']) {
    SOURCES[file] = fs.readFileSync('static/js/' + file, 'utf8');
}
const CID = '11111111-2222-4333-8444-555555555555';
const settle = async () => { for (let i = 0; i < 10; i += 1) await new Promise((r) => setImmediate(r)); };
const channels = [];
class Channel {
    constructor(name) { this.name = name; this.fns = []; channels.push(this); }
    addEventListener(type, fn) { this.fns.push(fn); }
    postMessage(data) {
        const copy = JSON.parse(JSON.stringify(data));
        channels.filter((c) => c !== this && c.name === this.name)
            .forEach((c) => setImmediate(() => c.fns.forEach((fn) => fn({ data: copy }))));
    }
}

// A page as small as the card needs it: elements that hold children and the function of a press.
function element(tag) {
    const e = {
        tag, children: [], dataset: {}, style: { setProperty() {} }, attributes: {}, on: {}, className: '',
        hidden: false,
        classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
        appendChild(c) { e.children.push(c); c.parent = e; return c; },
        append(...all) { all.forEach((c) => e.appendChild(c)); },
        replaceChildren(...all) { e.children = []; all.forEach((c) => e.appendChild(c)); },
        remove() { if (e.parent) e.parent.children = e.parent.children.filter((c) => c !== e); },
        setAttribute(k, v) { e.attributes[k] = v; }, removeAttribute(k) { delete e.attributes[k]; },
        getAttribute: (k) => (k in e.attributes ? e.attributes[k] : null),
        toggleAttribute(k, on) { if (on) e.attributes[k] = ''; else delete e.attributes[k]; },
        play: () => Promise.resolve(), pause() {}, load() {},
        addEventListener(type, fn) { e.on[type] = fn; }, removeEventListener() {},
        querySelector: () => null, contains: () => false, focus() {},
        querySelectorAll: (q) => e.children.flatMap((c) => [...(` ${c.className} `.includes(` ${q.slice(1)} `) ? [c] : []),
            ...c.querySelectorAll(q)]),
    };
    return e;
}

function tab(name, vault, { slow = null, file = 'calls.js' } = {}) {
    const heard = {};
    const t = { name, asked: [], rings: [], calls: [], closed: [], nobody: [], said: [], broken: null,
        rungOut: [], hung: { 5: [], 10: [] }, hangs: null, lacks: null, breaks: null,
        opened: 0, told: [] };
    const body = element('body');
    const byId = (node, id) => (node.id === id ? node : node.children.reduce((f, c) => f || byId(c, id), null));
    const listen = (type, fn) => { (heard[type] = heard[type] || []).push(fn); };
    const ctx = {
        console, Promise, Math, JSON, Map, Set, Object, Array, Number, String, Error, Date, URL, isFinite,
        // The card's own end after the time a call can ring comes when a test says so (rungOut), and so does the end
        // of the wait for a request: after five seconds a question's, after ten a press's (hung).
        setTimeout: (fn, ms) => {
            if (ms === 5000 || ms === 10000) { t.hung[ms / 1000].push(fn); return 0; }
            return ms > 5000 ? t.rungOut.push(fn) && 0 : setTimeout(fn, Math.min(ms || 0, 5));
        },
        clearTimeout,
        setInterval: () => 0, clearInterval() {}, requestAnimationFrame: (fn) => setImmediate(fn),
        performance: { now: () => 0 }, crypto: globalThis.crypto, BroadcastChannel: Channel, AbortController,
        MutationObserver: class { observe() {} disconnect() {} },
        ResizeObserver: class { observe() {} disconnect() {} },
        CustomEvent: class { constructor(type, o) { this.type = type; this.detail = o && o.detail; } },
        localStorage: { getItem: () => null, setItem() {} }, sessionStorage: { getItem: () => null, setItem() {} },
        navigator: { userAgent: 'x', mediaDevices: {} }, matchMedia: () => ({ matches: false, addEventListener() {} }),
        document: {
            body, documentElement: element('html'), createElement: element, createElementNS: (ns, tag) => element(tag),
            createTextNode: (text) => Object.assign(element('#text'), { textContent: text }),
            getElementById: (id) => byId(body, id), querySelector: () => null, querySelectorAll: () => [],
            addEventListener: listen, removeEventListener() {}, visibilityState: 'visible', hasFocus: () => true,
        },
        addEventListener: listen, removeEventListener() {}, dispatchEvent() {},
        currentUser: { id: 'me' }, showToast: (text) => { t.said.push(text); },
        apiRequest: async (path, o) => {
            t.asked.push(path);
            if (path.endsWith('/can-take')) t.told.push(JSON.parse(o.body).can);
            if (t.unanswered) return new Promise(() => {});
            // A network that swallows the request: nothing comes until the page itself gives it up.
            if (t.hangs && t.hangs(path)) {
                await new Promise((_, no) => {
                    if (o && o.signal) o.signal.addEventListener('abort', () => no(new Error('given up')));
                });
            }
            if (t.broken && t.broken(path)) throw t.broken(path);
            if (path === '/chat/calls/config') return { available: true, video: true, ring_seconds: 45 };
            if (path === '/chat/calls/live') {
                const now = vault.live.slice();
                if (slow) await slow;
                return { calls: now };
            }
            if (path.startsWith('/chat/conversations/')) {
                if (slow && !t.quick) await slow;
                const members = [{ id: 'me', username: 'me' }, { id: 'ada', username: 'ada' }];
                return { conversation: { id: CID, members } };
            }
            if (path.endsWith('/answer')) return { call: { media: { v: 1 } } };
            return {};
        },
        Sounds: { cue() {}, quiet() {}, context: () => null, vaultDefault() {} },
        Live: { inCall: (kind, on, has) => { t.calls.push([on, has]); }, ring: (on) => { t.rings.push(on); },
            nobody: () => { t.nobody.push(t.cards().length); }, flash() {} },
        Push: { closeCall: (id) => { t.closed.push(id); } },
        // What seals a call (static/js/call_crypto.js, with tests of its own) is pretended: it can, and makes a key.
        CallCrypto: { VERSION: 1, OLD_PAGE: 'This page is from before the update. Reload it, then call.',
            lacks: () => t.lacks, whyNot: async () => { await t.reads; return t.breaks; },
            CannotCall: class extends Error {},
            Seal: { make: async () => {
                if (t.breaks) throw new ctx.CallCrypto.CannotCall(t.breaks);
                return { tab: { publicKey: 'key' }, join: async () => null, end() {}, stop() {} };
            } } },
        CallSign: { TwoPeople: class { close() {} stands() {} full() { return element('div'); } small() {} } },
        GroupCallCrypto: { Mesh: { open: async () => ({ tab: {}, each: [], all: [], way: null, nameOf: () => '',
            close() {}, begin() {}, sends() {}, speaks: async () => ({ media: { v: 1 }, key: 'key' }) }) } },
        GroupCallSign: { shownAs: () => new Map(), People: class {
            constructor() { this.node = element('div'); this.warning = ''; }
            ready() {} close() {} stands() {} dressOwn() {} } },
        CallWaiting: { listed: () => [], View: class { constructor() { this.root = element('div'); }
            to() {} close() {} shows() {} people() {} } },
        // A call is taken as far as the vault's answer: a microphone, and a connection that goes nowhere.
        RTCPeerConnection: class {
            constructor() { this.localDescription = null; }
            addTrack() { return {}; } addTransceiver() { return { sender: {}, setDirection() {} }; }
            getSenders() { return []; } getTransceivers() { return []; } addEventListener() {} close() {}
            createDataChannel() { return { close() {}, addEventListener() {} }; }
        },
        MediaStream: class {
            getTracks() { return []; } getAudioTracks() { return []; } getVideoTracks() { return []; }
        },
    };
    ctx.navigator.mediaDevices.getUserMedia = async () => { t.opened += 1; return new ctx.MediaStream(); };
    ctx.window = ctx;
    vm.createContext(ctx);
    ['call_connection.js', file].forEach((f) => new vm.Script(SOURCES[f], { filename: f }).runInContext(ctx));
    t.Calls = ctx.Calls;
    t.page = ctx;
    t.on = (type, detail) => (heard[type] || []).forEach((fn) => fn({ detail }));
    t.live = (event, id) => t.on('dockvault:call', Object.assign({ call_id: id, conversation_id: CID }, event));
    t.cards = () => Array.from(ctx.Calls._state.incoming.keys());
    t.ringing = () => t.rings[t.rings.length - 1] === true;
    t.press = (label) => {
        const find = (n) => ((n.attributes['aria-label'] === label || n.title === label) ? n
            : n.children.reduce((f, c) => f || find(c), null));
        const b = find(body);
        if (!b) throw new Error('no button ' + label);
        return b.on.click ? b.on.click({ stopPropagation() {}, preventDefault() {} }) : b.onclick();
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


RINGING = "{ id: 'c1', conversation_id: CID, kind: 'audio', state: 'ringing', you: 'callee' }"


@pytest.mark.parametrize("press", ["Decline", "Accept"])
def test_a_call_declined_or_taken_in_one_tab_goes_from_the_others_at_once(press):
    """The vault has said nothing yet, neither to the tab in which it was pressed nor to the other."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
const shown = [a.cards(), b.cards(), a.ringing(), b.ringing()];
a.unanswered = true;
a.press('%s');
await settle();
out({ shown, after: [a.cards(), b.cards(), b.ringing()], closed: b.closed });
""" % (RINGING, press))
    assert out["shown"] == [["c1"], ["c1"], True, True]
    assert out["after"] == [[], [], False]
    assert out["closed"] == ["c1"], "the notice of the call goes too"


def test_a_call_that_ended_while_its_card_was_made_never_shows_and_never_rings():
    out = _node("""
let go;
const a = tab('a', { live: [%s] }, { slow: new Promise((r) => { go = r; }) });
a.live({ call_event: 'ring', kind: 'audio' }, 'c1');
await settle();
const asked = a.asked.some((p) => p.startsWith('/chat/conversations/'));
a.live({ call_event: 'ended', reason: 'missed' }, 'c1');
go();
await settle();
out({ asked, cards: a.cards(), rang: a.rings.includes(true) });
""" % RINGING)
    assert out == {"asked": True, "cards": [], "rang": False}


def test_a_card_whose_call_ended_while_the_page_was_away_goes_when_it_asks_again():
    """... and one that came after the question was sent stays."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
const before = a.cards();
vault.live = [];
a.on('dockvault:catch-up');
await settle();
const gone = [a.cards(), a.ringing()];

let go;
const b = tab('b', vault, { slow: new Promise((r) => { go = r; }) });
b.quick = true;                                // only the question is slow
b.on('dockvault:catch-up');
await settle();
b.live({ call_event: 'ring', kind: 'audio' }, 'c2');
await settle();
const shown = b.cards();
go();
await settle();
out({ before, gone, shown, came: b.cards() });
""" % RINGING)
    assert out == {"before": ["c1"], "gone": [[], False], "shown": ["c2"], "came": ["c2"]}


def test_a_call_taken_on_another_device_while_the_page_was_away_shows_no_card_any_more():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
vault.live = [Object.assign({}, vault.live[0], { state: 'active' })];
a.on('dockvault:catch-up');
await settle();
out({ cards: a.cards(), ringing: a.ringing() });
""" % RINGING)
    assert out == {"cards": [], "ringing": False}


def test_a_tab_with_a_call_of_its_own_does_not_ring_for_another():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
const before = a.ringing();
a.press('Accept');                             // taken as far as the vault's answer
await settle();
a.live({ call_event: 'ring', kind: 'audio' }, 'c2');
await settle();
out({ before, during: [!!a.Calls._state.call, a.cards(), a.ringing()] });
""" % RINGING)
    assert out == {"before": True, "during": [True, ["c2"], False]}


def test_whoever_signs_in_next_is_rung_for_a_call_that_ended_for_the_last_one():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
a.press('Decline');
await settle();
const declined = a.cards();
a.Calls.reset();
a.on('dockvault:signed-in');
await settle();
out({ declined, next: a.cards() });
""" % RINGING)
    assert out == {"declined": [], "next": ["c1"]}


def test_a_ringing_call_says_nothing_of_a_person_at_the_page():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
out({ last: a.calls[a.calls.length - 1], ringing: a.ringing() });
""" % RINGING)
    assert out == {"last": [True, False], "ringing": True}


# --------------------------------------------------------------------------- Accept that did not reach the vault

GONE = "() => new TypeError('Failed to fetch')"


@pytest.mark.parametrize("fails", ["/chat/calls/config", "/chat/calls/c1/answer"])
def test_a_call_whose_accept_did_not_reach_the_vault_is_shown_again_in_every_tab_while_it_rings(fails):
    """The network drops as Accept is pressed. The vault has heard nothing and the call rings on there."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
const gone = %s;
let times = 0;
a.broken = (path) => (path === '%s' && (times += 1) <= 1 ? gone() : null);
a.press('Accept');
await settle();
const pressed = a.cards().length;
await new Promise((r) => setTimeout(r, 60));
const back = [a.cards(), b.cards(), a.ringing(), b.ringing()];
a.broken = null;
a.press('Accept');
await settle();
out({ times, pressed, back, said: a.said, after: [a.cards(), b.cards(), b.ringing()], call: !!a.Calls._state.call,
      answered: a.asked.filter((p) => p.endsWith('/answer')).length });
""" % (RINGING, GONE, fails))
    assert out["times"] >= 1, "the request that fails was never sent: the test shows nothing"
    assert out["back"] == [["c1"], ["c1"], True, True]
    assert out["said"] == ["The vault could not be reached, so the call was not answered."]
    assert out["after"] == [[], [], False] and out["call"] is True, "the second press takes the call as ever"


@pytest.mark.parametrize("word", [None, 503])
def test_the_call_comes_back_also_in_a_tab_that_cannot_read_the_settings_again(word):
    """Three tabs. Accept fails in the first, whose requests for the settings all fail, and so do the third's: the
    calls that ring are still told, so each shows the call, once, at the first asking."""
    out = _node("""
const vault = { live: [%s] };
const tabs = ['a', 'b', 'c'].map((name) => tab(name, vault));
tabs.forEach((t) => t.on('dockvault:signed-in'));
await settle();
const lost = (path) => (path === '/chat/calls/config' ? Object.assign(new Error('no'), %s) : null);
tabs[0].broken = lost; tabs[2].broken = lost;
tabs[0].press('Accept');
await settle();
const asked = tabs.map((t) => t.asked.filter((p) => p === '/chat/calls/live').length);
out({ asked, cards: tabs.map((t) => t.cards()), ringing: tabs.map((t) => t.ringing()), said: tabs[0].said });
""" % (RINGING, "{ status: %d }" % word if word else "{}"))
    assert out["said"] == ["no" if word else "The vault could not be reached, so the call was not answered."]
    assert out["cards"] == [["c1"]] * 3, "a call that rings on shows nowhere, or not in every tab"
    assert out["ringing"] == [True] * 3 and out["asked"] == [2, 2, 2]


def test_a_vault_that_refuses_the_settings_brings_no_call_back():
    """Calls were turned off, or are not this person's to use: that is an answer, and the tab does not go on asking."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
const no = Object.assign(new Error('Calls are off.'), { status: 403 });
a.broken = (path) => (path === '/chat/calls/config' ? no : null);
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
const asked = (path) => a.asked.filter((p) => p === path).length;
out({ cards: a.cards(), said: a.said, settings: asked('/chat/calls/config'), live: asked('/chat/calls/live') });
""" % RINGING)
    assert out == {"cards": [], "said": ["Calls are off."], "settings": 3, "live": 1}


def test_a_call_is_taken_and_placed_though_the_settings_were_asked_for_too_often():
    """All of a person's pages count together, and one that a call's notice opens asks several times by itself. Not
    where they were never read. Mutations: the refusal passed on; any other failure taken for this one: caught (above)."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', { live: [] }), c = tab('c', { live: [] });
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
const often = Object.assign(new Error('Too many requests.'), { status: 429 });
const placed = Object.assign(new Error('They are away.'), { status: 409 });
[a, b, c].forEach((t) => { t.broken = (path) => (path === '/chat/calls/config' ? often
    : (/\\/conversations\\/.*\\/calls?$/.test(path) ? placed : null)); });
a.press('Accept');
b.Calls.start(CID, 'audio');
c.Calls.start(CID, 'audio');
await new Promise((r) => setTimeout(r, 60));
out({ said: [a.said, b.said, c.said], taken: !!a.Calls._state.call,
      answered: a.asked.filter((p) => p.endsWith('/answer')).length });
""" % RINGING)
    assert out == {"said": [[], ["They are away."], ["Too many requests."]], "taken": True, "answered": 1}


# --------------------------------------------------------------------------- a page that cannot encrypt a call

@pytest.mark.parametrize("known", ["lacks", "breaks"])
def test_a_page_that_cannot_encrypt_rings_nobody_and_says_why(known):
    """Known at once (a file that is missing, an older browser), or found as what seals a call is loaded and tried."""
    out = _node("""
const a = tab('a', { live: [] });
a.on('dockvault:signed-in');
await settle();
a.%s = 'Not here.';
await a.Calls.start(CID, 'audio');
await settle();
out({ said: a.said, call: !!a.Calls._state.call, opened: a.opened,
      asked: a.asked.filter((p) => p.endsWith(`/${CID}/calls`)).length });
""" % known)
    assert out == {"said": ["Not here."], "call": False, "opened": 0, "asked": 0}


@pytest.mark.parametrize("known", ["lacks", "breaks"])
def test_a_page_that_cannot_encrypt_offers_no_accept_and_tells_the_vault(known):
    out = _node("""
const a = tab('a', { live: [%s] });
a.%s = 'Not here.';
a.on('dockvault:signed-in');
await settle();
const words = (n) => [n.textContent].concat(...n.children.map(words)).filter(Boolean);
const card = a.Calls._state.incoming.get('c1').node;
out({ accept: card.querySelectorAll('.is-accept').length, said: words(card).includes('Not here.'), told: a.told });
""" % (RINGING, known))
    assert out == {"accept": 0, "said": True, "told": [False]}


def test_a_call_that_ends_while_the_cryptography_is_read_is_not_answered_for():
    """Nobody waits for the word that this page can take it: the call is not ringing any more."""
    out = _node("""
const a = tab('a', { live: [%s] });
let read;
a.reads = new Promise((done) => { read = done; });
a.on('dockvault:signed-in');
await settle();
const shown = a.cards();
a.live({ call_event: 'ended', reason: 'missed' }, 'c1');
await settle();
read();
await settle();
out({ shown, told: a.told, left: a.cards() });
""" % RINGING)
    assert out == {"shown": ["c1"], "told": [], "left": []}


@pytest.mark.parametrize("known", ["lacks", "breaks"])
def test_an_accept_that_cannot_be_encrypted_takes_no_call_and_it_rings_on_in_every_window(known):
    """What it needs went away after the card was shown: another window of the same person may still take it."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
const told = a.told.slice();
a.%s = 'Not here.';
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
out({ told, said: a.said, call: !!a.Calls._state.call, opened: a.opened, cards: [a.cards(), b.cards()],
      ringing: b.ringing(), answered: a.asked.filter((p) => p.endsWith('/answer')).length });
""" % (RINGING, known))
    assert out == {"told": [True], "said": ["Not here."], "call": False, "opened": 0, "cards": [["c1"], ["c1"]],
                   "ringing": True, "answered": 0}


def test_a_vault_that_places_a_call_without_keys_gets_nothing():
    """The caller's side of the same: the call is ended before anybody is connected."""
    out = _node("""
const a = tab('a', { live: [] });
a.on('dockvault:signed-in');
await settle();
const real = a.page.apiRequest;
a.page.apiRequest = async (path, o) => {
    const r = await real(path, o);
    return path.endsWith(`/${CID}/calls`) ? { call: { id: 'c2', kind: 'audio', state: 'ringing' } } : r;
};
await a.Calls.start(CID, 'audio');
await new Promise((r) => setTimeout(r, 60));
out({ said: a.said, call: !!a.Calls._state.call, ended: a.asked.filter((p) => p.endsWith('/c2/end')).length });
""")
    assert out == {"said": ["This page is from before the update. Reload it, then call."], "call": False, "ended": 1}


def test_a_vault_that_answers_with_a_call_without_keys_gets_nothing():
    """One of a release before the calls were encrypted, or one that says so."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
const real = a.page.apiRequest;
a.page.apiRequest = async (path, o) => { const r = await real(path, o); return path.endsWith('/answer') ? {} : r; };
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
out({ said: a.said, call: !!a.Calls._state.call, ended: a.asked.filter((p) => p.endsWith('/c1/end')).length });
""" % RINGING)
    assert out == {"said": ["This page is from before the update. Reload it, then call."], "call": False, "ended": 1}


def test_a_tab_that_never_read_the_settings_asks_until_it_has_them():
    out = _node("""
const a = tab('a', { live: [%s] });
let away = 3;
a.broken = (path) => (path === '/chat/calls/config' && away > 0 ? (away -= 1, new TypeError('Failed to fetch')) : null);
new Channel('dockvault.calls').postMessage({ back: 'c1' });      // as another tab says it
await new Promise((r) => setTimeout(r, 120));
out({ away, cards: a.cards() });
""" % RINGING)
    assert out == {"away": 0, "cards": ["c1"]}


@pytest.mark.parametrize("when, between", [("before", []), ("meanwhile", []), ("after", ["c1"])])
def test_an_answer_whose_reply_was_lost_leaves_no_card_in_whatever_order_the_tabs_hear_of_it(when, between):
    """The vault has the answer, the page that gave it does not know: it brings the call back in every tab. The word
    that it was answered reaches the tabs before that, while the other tab asks what rings, or once its card is back."""
    out = _node("""
let go;
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault, { slow: new Promise((r) => { go = r; }) });
b.quick = true;                                 // only the question is slow
a.on('dockvault:signed-in'); b.live({ call_event: 'ring', kind: 'audio' }, 'c1');
await settle();
const shown = [a.cards(), b.cards()];
const when = '%s';
const answered = () => {
    vault.live = [Object.assign({}, vault.live[0], { state: 'active' })];
    [a, b].forEach((t) => t.live({ call_event: 'answered', device: a.Calls._device }, 'c1'));
};
a.broken = (path) => {
    if (!path.endsWith('/answer')) return null;
    if (when === 'before') answered();
    return new TypeError('Failed to fetch');
};
a.press('Accept');
await settle();
const asks = b.asked.filter((p) => p === '/chat/calls/live').length;
if (when === 'meanwhile') answered();
go();
await settle();
const between = b.cards();
if (when === 'after') answered();
await new Promise((r) => setTimeout(r, 60));
out({ shown, asks, between, cards: [a.cards(), b.cards()], ringing: [a.ringing(), b.ringing()] });
""" % (RINGING, when))
    assert out["shown"] == [["c1"], ["c1"]] and out["asks"] == 1, "the other tab was not asking: not this order"
    assert out["between"] == between
    assert out["cards"] == [[], []] and out["ringing"] == [False, False]


@pytest.mark.parametrize("hangs, seconds", [("/chat/calls/config", 5), ("/chat/calls/c1/answer", 10)])
def test_an_accept_that_hangs_is_given_up_and_the_call_shown_again(hangs, seconds):
    """The network swallows the request: it never fails by itself, and no tab showed the call until it had ended."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
Object.values(a.hung).forEach((all) => all.splice(0));      // the waits of the questions answered
a.hangs = (path) => path === '%s';
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
const hanging = [a.cards(), b.cards(), a.said.length];
a.hangs = null;
a.hung[%d].forEach((over) => over());
await new Promise((r) => setTimeout(r, 60));
const back = [a.cards(), b.cards(), a.ringing()];
const free = !a.Calls._state.call;
a.press('Accept');
await settle();
out({ hanging, back, free, said: a.said, call: !!a.Calls._state.call });
""" % (RINGING, hangs, seconds))
    assert out["hanging"] == [[], [], 0], "the request did not hang: the test shows nothing"
    assert out["back"] == [["c1"], ["c1"], True] and out["free"] is True
    assert out["said"] == ["The vault could not be reached, so the call was not answered."]
    assert out["call"] is True, "the second press takes the call as ever"


def test_a_question_that_hangs_is_given_up_and_asked_again():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.hangs = (path) => path === '/chat/calls/live';
new Channel('dockvault.calls').postMessage({ back: 'c1' });      // as another tab says it
await new Promise((r) => setTimeout(r, 40));
const before = a.cards();
a.hangs = null;
a.hung[5].forEach((over) => over());
await new Promise((r) => setTimeout(r, 60));
out({ before, after: a.cards() });
""" % RINGING)
    assert out == {"before": [], "after": ["c1"]}


@pytest.mark.parametrize("way", ["fails", "hangs"])
def test_a_decline_is_told_until_the_vault_has_heard_it(way):
    """Lost on its way, the caller heard it ring on for a call that was declined."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
const said = () => a.asked.filter((p) => p === '/chat/calls/c1/decline').length;
const drop = (path) => path.endsWith('/decline') && said() <= 2;            // the first two
if ('%s' === 'fails') a.broken = (path) => (drop(path) ? new TypeError('Failed to fetch') : null); else a.hangs = drop;
a.press('Decline');
await new Promise((r) => setTimeout(r, 120));
const heard = said();
await new Promise((r) => setTimeout(r, 60));
out({ heard, after: said(), left: a.Calls._state.declined.size, cards: a.cards() });
""" % (RINGING, way))
    assert out == {"heard": 3, "after": 3, "left": 0, "cards": []}


def test_a_decline_is_not_told_on_with_the_session_of_whoever_signs_in_next():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
a.broken = (path) => (path.endsWith('/decline') ? new TypeError('Failed to fetch') : null);
a.press('Decline');
await settle();
a.Calls.reset();
const said = () => a.asked.filter((p) => p.endsWith('/decline')).length;
const then = said();
await new Promise((r) => setTimeout(r, 60));
out({ then, after: said() });
""" % RINGING)
    assert out["then"] == out["after"] >= 1


def test_a_call_begun_while_the_settings_were_read_is_not_hung_up_for_the_one_answered():
    """The call this tab was in had ended by then and another was begun: only the first would have been hung up."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
a.press('Accept');
await new Promise((r) => setTimeout(r, 30));             // the card has left the page
vault.live = [Object.assign({}, vault.live[0], { id: 'c2' })];
a.live({ call_event: 'ring', kind: 'audio' }, 'c2');
await settle();
const answer = a.page.apiRequest;
let go;
a.page.apiRequest = async (path, o) => {
    if (path === '/chat/calls/config') await new Promise((r) => { go = r; });
    return answer(path, o);
};
a.press('Accept');
await settle();
const S = a.Calls._state;
S.call = Object.assign({}, S.call, { id: 'c9' });
a.asked.length = 0;
go();
await settle();
out({ call: S.call && S.call.id, asked: a.asked.filter((p) => p.startsWith('/chat/calls/c')) });
""" % RINGING)
    assert out == {"call": "c9", "asked": ["/chat/calls/config", "/chat/calls/c2/decline"]}


@pytest.mark.parametrize("fails, said", [
    ("new TypeError('Failed to fetch')", "The vault could not be reached, so the call was not started."),
    ("Object.assign(new Error('Calls are off.'), { status: 403 })", "Calls are off.")])
def test_a_call_that_cannot_be_placed_says_why_in_plain_words(fails, said):
    out = _node("""
const a = tab('a', { live: [] });
a.on('dockvault:signed-in');
await settle();
a.broken = (path) => (path === '/chat/calls/config' ? %s : null);
await a.Calls.start(CID, 'audio');
out(a.said);
""" % fails)
    assert out == [said]


@pytest.mark.parametrize("reached", [True, False])
def test_answering_a_second_call_hangs_up_the_first_only_when_the_vault_was_reached(reached):
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
a.press('Accept');
await new Promise((r) => setTimeout(r, 30));             // the card has left the page
vault.live = [Object.assign({}, vault.live[0], { id: 'c2' })];
a.live({ call_event: 'ring', kind: 'audio' }, 'c2');
await settle();
const before = [a.Calls._state.call.id, a.cards()];
a.asked.length = 0;
if (!%s) a.broken = (path) => (path === '/chat/calls/config' ? new TypeError('Failed to fetch') : null);
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
const at = (path) => a.asked.indexOf(path);
out({ before, call: a.Calls._state.call && a.Calls._state.call.id, cards: a.cards(), said: a.said,
      order: [at('/chat/calls/config'), at('/chat/calls/c1/end'), at('/chat/calls/c2/answer')] });
""" % (RINGING, "true" if reached else "false"))
    assert out["before"] == ["c1", ["c2"]]
    read, hung_up, answered = out["order"]
    if reached:
        assert out["call"] == "c2" and out["cards"] == [] and out["said"] == []
        assert 0 <= read < hung_up < answered
    else:
        assert out["call"] == "c1" and out["cards"] == ["c2"], "the one call was ended and the other not taken"
        assert hung_up == answered == -1
        assert out["said"] == ["The vault could not be reached, so the call was not answered."]


@pytest.mark.parametrize("first", ["older", "later"])
def test_of_two_questions_asked_close_together_the_later_answer_stands(first):
    """The older one still says that the call rings; it was answered elsewhere before the later one was asked, and the
    word of that was lost. Whichever answer comes first, no card is left."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
const answer = a.page.apiRequest;
const waits = [];
a.page.apiRequest = async (path, o) => {
    if (path !== '/chat/calls/live') return answer(path, o);
    const now = vault.live.slice();
    await new Promise((go) => waits.push(go));
    return { calls: now };
};
a.on('dockvault:signed-in');
await settle();
vault.live = [];
a.on('dockvault:catch-up');
await settle();
const asked = waits.length;
const order = '%s' === 'older' ? [0, 1] : [1, 0];
waits[order[0]]();
await settle();
const between = a.cards();
waits[order[1]]();
await settle();
out({ asked, between, cards: a.cards(), ringing: a.ringing() });
""" % (RINGING, first))
    assert out["asked"] == 2
    assert out["between"] == (["c1"] if first == "older" else [])
    assert out["cards"] == [] and out["ringing"] is False


def test_a_card_still_being_made_from_an_older_answer_never_shows():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
const answer = a.page.apiRequest;
let made;
a.page.apiRequest = async (path, o) => {
    if (path.startsWith('/chat/conversations/')) await new Promise((go) => { made = go; });
    return answer(path, o);
};
a.on('dockvault:signed-in');
await settle();
const making = !!made;
vault.live = [];
a.on('dockvault:catch-up');
await settle();
made();
await settle();
out({ making, cards: a.cards() });
""" % RINGING)
    assert out == {"making": True, "cards": []}


@pytest.mark.parametrize("hangs, seconds, said", [
    ("/chat/calls/config", 5, "Calls are not available."),
    ("/group-call", 10, "The vault could not be reached, so the call was not started.")])
def test_a_group_call_whose_start_hangs_is_given_up_too(hangs, seconds, said):
    out = _node("""
const t = tab('t', { live: [] }, { file: 'group_calls.js' });
const chat = { byId: new Map([[CID, { id: CID, kind: 'group', members: [{ id: 'ada', username: 'ada' }] }]]),
    config: { settings: { calls: true, group_calls: true } } };
t.page.Chat = { _state: chat };
const bar = t.page.document.createElement('div');
t.page.document.body.appendChild(bar);
t.page.GroupCalls.attach(bar, CID);
await settle();
t.hangs = (path) => path.endsWith('%s');
const words = (n) => [n.textContent].concat(...n.children.map(words)).filter(Boolean);
const find = (n, text) => (n.on.click && words(n).includes(text) ? n
    : n.children.reduce((f, c) => f || find(c, text), null));
find(bar, 'Start a group call').on.click();
await new Promise((r) => setTimeout(r, 60));
const before = t.said.length;
t.hung[%d].forEach((over) => over());
await new Promise((r) => setTimeout(r, 60));
out({ before, said: t.said, call: !!t.page.GroupCalls._state.call });
""" % (hangs, seconds))
    assert out == {"before": 0, "said": [said], "call": False}


@pytest.mark.parametrize("way", ["taken", "refused", "lost", "hangs"])
def test_the_notice_of_a_group_call_goes_only_once_it_is_joined(way):
    """Until then it is a way into the call. A join given up may have got there all the same: its place is left."""
    out = _node("""
const way = '%s';
const call = { id: 'g1', kind: 'audio', state: 'active', max_people: 6, media: { v: 1 },
    people: [{ user_id: 'ada', device: 'x' }] };
const t = tab('t', { live: [] }, { file: 'group_calls.js' });
const chat = { byId: new Map([[CID, { id: CID, kind: 'group', members: [{ id: 'ada', username: 'ada' }] }]]),
    config: { settings: { calls: true, group_calls: true } } };
t.page.Chat = { _state: chat };
t.on('dockvault:signed-in');
const answer = t.page.apiRequest;
let closedAtJoin = null;
t.page.apiRequest = async (path, o) => {
    if (path.endsWith('/group-call')) return { call };
    if (path.endsWith('/join')) {
        closedAtJoin = t.closed.length;
        await answer(path, o);
        return { call: Object.assign({}, call, { people: [] }) };
    }
    return answer(path, o);
};
if (way === 'refused') {
    t.broken = (path) => (path.endsWith('/join') ? Object.assign(new Error('Full.'), { status: 409 }) : null);
}
if (way === 'lost') t.broken = (path) => (path.endsWith('/join') ? new TypeError('Failed to fetch') : null);
if (way === 'hangs') t.hangs = (path) => path.endsWith('/join');
const bar = t.page.document.createElement('div');
t.page.document.body.appendChild(bar);
t.page.GroupCalls.attach(bar, CID);
await settle();
const words = (n) => [n.textContent].concat(...n.children.map(words)).filter(Boolean);
const find = (n, text) => (n.on.click && words(n).includes(text) ? n
    : n.children.reduce((f, c) => f || find(c, text), null));
find(bar, 'Join').on.click();
await new Promise((r) => setTimeout(r, 60));
const waiting = t.said.length === 0;
t.hung[10].forEach((over) => over());
await new Promise((r) => setTimeout(r, 60));
out({ closedAtJoin, waiting, closed: t.closed, said: t.said, join: words(bar).includes('Join'),
      left: t.asked.filter((p) => p === '/chat/group-calls/g1/leave').length });
""" % way)
    assert out["closedAtJoin"] == 0, "the notice went before the join was sent"
    assert out["closed"] == (["g1"] if way == "taken" else [])
    assert out["waiting"] is (way in ("taken", "hangs"))
    said = {"taken": [], "refused": ["Full."]}
    assert out["said"] == said.get(way, ["The vault could not be reached, so the call was not joined."])
    assert out["join"] is (way != "taken")
    assert out["left"] == (1 if way in ("lost", "hangs") else 0)


@pytest.mark.parametrize("says, stays", [("{}", True), ("{ status: 503 }", True), ("{ status: 404 }", False)])
def test_a_group_call_that_could_not_be_joined_keeps_its_card_unless_the_vault_says_otherwise(says, stays):
    """A Join lost with the network asks again who is in the call, which is lost too: the call goes on, and the way
    into it stays, where the bar offered to start another."""
    out = _node("""
const call = { id: 'g1', kind: 'audio', state: 'active', max_people: 6, media: { v: 1 },
    people: [{ user_id: 'ada', device: 'x' }] };
const t = tab('t', { live: [] }, { file: 'group_calls.js' });
const chat = { byId: new Map([[CID, { id: CID, kind: 'group', members: [{ id: 'ada', username: 'ada' }] }]]),
    config: { settings: { calls: true, group_calls: true } } };
t.page.Chat = { _state: chat };
t.on('dockvault:signed-in');
const answer = t.page.apiRequest;
t.page.apiRequest = async (path, o) => (path.endsWith('/group-call') && !(t.broken && t.broken(path)) ? { call }
    : answer(path, o));
const bar = t.page.document.createElement('div');
t.page.document.body.appendChild(bar);
t.page.GroupCalls.attach(bar, CID);
await settle();
const words = (n) => [n.textContent].concat(...n.children.map(words)).filter(Boolean);
const before = words(bar);
t.broken = () => Object.assign(new Error('no'), %s);
const find = (n, text) => (n.on.click && words(n).includes(text) ? n
    : n.children.reduce((f, c) => f || find(c, text), null));
find(bar, 'Join').on.click();
await settle();
out({ before, after: words(bar), said: t.said });
""" % says)
    assert "Join" in out["before"] and "A group call is going on" in out["before"]
    assert out["said"] == (["no"] if "status" in says
                           else ["The vault could not be reached, so the call was not joined."]), out
    assert ("Join" in out["after"]) is stays and ("Start a group call" in out["after"]) is not stays


def test_a_network_that_stays_away_is_asked_again_and_the_card_comes_with_it():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault);
a.on('dockvault:signed-in');
await settle();
let away = 4;                                   // the next four requests go nowhere
a.broken = () => (away > 0 ? (away -= 1, new TypeError('Failed to fetch')) : null);
a.press('Accept');
await new Promise((r) => setTimeout(r, 120));
out({ away, cards: a.cards(), ringing: a.ringing() });
""" % RINGING)
    assert out == {"away": 0, "cards": ["c1"], "ringing": True}


def test_a_call_that_rings_no_more_is_not_shown_again():
    """The caller gave up, or the answer arrived and only its reply was lost: the vault no longer says that it rings."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
a.broken = (path) => { if (!path.endsWith('/answer')) return null; vault.live = []; return new TypeError('gone'); };
a.press('Accept');
await new Promise((r) => setTimeout(r, 60));
const asked = b.asked.filter((p) => p === '/chat/calls/live').length;
out({ asked, cards: [a.cards(), b.cards()], ringing: [a.ringing(), b.ringing()] });
""" % RINGING)
    assert out == {"asked": 2, "cards": [[], []], "ringing": [False, False]}


# --------------------------------------------------------------------------- the end of a call, in every tab

@pytest.mark.parametrize("event", ["{ call_event: 'answered', device: 'phone' }",
                                   "{ call_event: 'ended', outcome: 'cancelled' }"])
def test_a_tab_whose_own_line_is_dead_hears_from_the_others_that_a_call_rings_no_more(event):
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
const before = [b.cards(), b.ringing()];
a.live(%s, 'c1');
await settle();
out({ before, after: [a.cards(), b.cards(), b.ringing()] });
""" % (RINGING, event))
    assert out == {"before": [["c1"], True], "after": [[], [], False]}


def test_a_tab_that_asked_the_vault_tells_the_others_which_calls_ring_no_more():
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
vault.live = [];
a.on('dockvault:catch-up');
await settle();
out({ after: [a.cards(), b.cards(), b.ringing()] });
""" % RINGING)
    assert out == {"after": [[], [], False]}


# --------------------------------------------------------------------------- nobody answered

@pytest.mark.parametrize("event,told", [
    ("{ call_event: 'ended', outcome: 'missed' }", 1),
    ("{ call_event: 'ended', outcome: 'cancelled' }", 1),
    ("{ call_event: 'ended', outcome: 'declined' }", 0),        # on another device: the person is somewhere
    ("{ call_event: 'answered', device: 'phone' }", 0),
])
def test_a_call_that_rang_here_and_that_nobody_answered_says_that_nobody_is_there(event, told):
    """In every tab in which it rang, also in one whose own line is dead, and once for each call."""
    out = _node("""
const vault = { live: [%s] };
const a = tab('a', vault), b = tab('b', vault);
a.on('dockvault:signed-in'); b.on('dockvault:signed-in');
await settle();
a.live(%s, 'c1');
await settle();
out({ a: a.nobody.length, b: b.nobody.length });
""" % (RINGING, event))
    assert out == {"a": told, "b": told}


def test_a_call_that_rang_its_time_out_here_says_it_also_when_the_vaults_word_never_came():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
const rings = [a.cards(), a.nobody.length];
a.rungOut.forEach((end) => end());
await settle();
out({ rings, after: [a.cards(), a.nobody.length] });
""" % RINGING)
    assert out == {"rings": [["c1"], 0], "after": [[], 1]}


def test_the_line_a_missed_call_leaves_can_say_it_before_the_calls_end_does():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
a.Calls.unanswered('some-older-call');
const other = a.nobody.length;
a.Calls.unanswered('c1');
const line = a.nobody.length;
a.live({ call_event: 'ended', outcome: 'missed' }, 'c1');
await settle();
a.Calls.unanswered('c1');
out({ other, line, end: a.nobody.length });
""" % RINGING)
    assert out == {"other": 0, "line": 1, "end": 1}


def test_whoever_pressed_a_button_of_the_call_is_there_also_when_it_is_missed_after_all():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
a.unanswered = true;
a.press('Accept');
await settle();
a.live({ call_event: 'ended', outcome: 'missed' }, 'c1');
await settle();
out({ nobody: a.nobody.length });
""" % RINGING)
    assert out == {"nobody": 0}
