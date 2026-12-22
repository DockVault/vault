"""An incoming call in the tabs of a browser (static/js/calls.js): every tab shows it, one of them rings
(static/js/live.js decides which: tests/test_live_front_and_ring.py), and it stops in all of them at once.

The SHIPPED file is run under Node, once for each tab. The tabs share a BroadcastChannel; the vault's live signals are
handed to a tab as its own line would. So:

  * a call taken or declined in one tab goes from the others before the vault says a word;
  * a call that ended while its card was being made never shows, and one whose end came while the page was away goes
    when the page has asked again;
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
const SOURCE = fs.readFileSync('static/js/calls.js', 'utf8');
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
        addEventListener(type, fn) { e.on[type] = fn; }, removeEventListener() {},
        querySelector: () => null, querySelectorAll: () => [], contains: () => false, focus() {},
    };
    return e;
}

function tab(name, vault, { slow = null } = {}) {
    const heard = {};
    const t = { name, asked: [], rings: [], calls: [], closed: [] };
    const body = element('body');
    const byId = (node, id) => (node.id === id ? node : node.children.reduce((f, c) => f || byId(c, id), null));
    const listen = (type, fn) => { (heard[type] = heard[type] || []).push(fn); };
    const ctx = {
        console, Promise, Math, JSON, Map, Set, Object, Array, Number, String, Error, Date, URL, isFinite,
        // The card's own end after the time a call can ring is not waited for here.
        setTimeout: (fn, ms) => (ms > 5000 ? 0 : setTimeout(fn, Math.min(ms || 0, 5))), clearTimeout,
        setInterval: () => 0, clearInterval() {}, requestAnimationFrame: (fn) => setImmediate(fn),
        performance: { now: () => 0 }, crypto: globalThis.crypto, BroadcastChannel: Channel,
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
        currentUser: { id: 'me' }, showToast() {},
        apiRequest: async (path, o) => {
            t.asked.push(path);
            if (t.unanswered) return new Promise(() => {});
            if (path === '/chat/calls/config') return { available: true, video: true, ring_seconds: 45 };
            if (path === '/chat/calls/live') {
                const now = vault.live.slice();
                if (slow) await slow;
                return { calls: now };
            }
            if (path.startsWith('/chat/conversations/')) {
                if (slow) await slow;
                const members = [{ id: 'me', username: 'me' }, { id: 'ada', username: 'ada' }];
                return { conversation: { id: CID, members } };
            }
            return {};
        },
        Sounds: { cue() {}, quiet() {}, context: () => null, vaultDefault() {} },
        Live: { inCall: (kind, on, has) => { t.calls.push([on, has]); }, ring: (on) => { t.rings.push(on); },
            flash() {} },
        Push: { closeCall: (id) => { t.closed.push(id); } },
        CallConnection: { line: () => ({}) },
    };
    ctx.window = ctx;
    vm.createContext(ctx);
    new vm.Script(SOURCE, { filename: 'calls.js' }).runInContext(ctx);
    t.Calls = ctx.Calls;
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
b.on('dockvault:catch-up');
await settle();
b.live({ call_event: 'ring', kind: 'audio' }, 'c2');
go();
await settle();
out({ before, gone, came: b.cards() });
""" % RINGING)
    assert out == {"before": ["c1"], "gone": [[], False], "came": ["c2"]}


def test_a_ringing_call_says_nothing_of_a_person_at_the_page():
    out = _node("""
const a = tab('a', { live: [%s] });
a.on('dockvault:signed-in');
await settle();
out({ last: a.calls[a.calls.length - 1], ringing: a.ringing() });
""" % RINGING)
    assert out == {"last": [True, False], "ringing": True}
