"""The page's side of notices on a device (static/js/push.js): the SHIPPED file run under Node with a browser of fakes
(a service worker registration, its push manager, the page's storage and the vault's API), so:

  * a sign-in that finds the browser subscribed for another account, or for nobody known on this device, turns the
    subscription off before anything else and gives the server nothing (a shared computer never shows the last
    person's notices), and so does one with a temporary credential, also of that very account, whose device the
    server then deletes; where the browser gave the address up by itself, the notices shown go all the same;
  * the same person's subscription is given again to the server for this sign-in; one made for another key of the
    vault is turned off;
  * a full sign-out of the person who turned notices on turns the browser's subscription off too; another tab's sign-out
    message, or a subscription of someone else, is left alone;
  * turning notices on asks the browser's permission, registers the vault's one worker (/download-sw.js, scope "/"),
    subscribes with the vault's key and visible notices only, and gives the server the address; turning them off
    turns the subscription off and tells the server;
  * a click on a notice opens only a conversation address of the vault's shape;
  * the notice of what the person has read is closed on this device, and nothing else is: not one of a newer message,
    nor one of a missed call before the person has looked at its conversation here; the server is told whether the
    browser's worker closes notices, so it never tells one that would show something instead;
  * the page says "in front of the person" as static/js/live.js judges it, and at once when that changes.
"""
import html
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from _js_source import _regex_can_start_here, strip_comments

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "static" / "js" / "push.js"
CID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const SOURCE = fs.readFileSync(process.argv[2], 'utf8');
const CID = process.argv[3];
// The page's own reading of a session's claims (static/js/app.js).
const CLAIMS = /^function _tokenClaims\(token\) \{[\s\S]*?^\}\n/m
    .exec(fs.readFileSync('static/js/app.js', 'utf8').replace(/\r\n/g, '\n'))[0];
const b64url = (bytes) => Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const KEY = b64url(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]));
const OTHER_KEY = b64url(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 9)]));
// The key of this device's call tags the server gives the page (the bytes 0 to 31), and the tags it makes, by hand:
// "ended-call-" and the first 16 hex characters of HMAC-SHA256 of the call's id under it (tests/test_push_notices.py
// checks both against the server's).
const CALL_TAG_KEY = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';
const C1_TAG = 'ended-call-6bfa1bc231b634e3';
const C2_TAG = 'ended-call-533abff5db22b5cb';
const tick = () => new Promise((r) => setTimeout(r, 20));

// configKey: the key of the call tags GET /push/config gives (null: none, as for a device whose row still points at
// the sign-in that ended; the answer to the subscribe gives it). subscribed: a promise the answer to the subscribe
// waits for (a slow answer).
function page({ owner = null, sub = null, user = 'u1', permission = 'granted', hang = false,
                configKey = CALL_TAG_KEY, subscribed = null, worker = null, screen = null, live = null,
                temporary = false, visited = false } = {}) {
    const log = [];
    const store = new Map(owner ? [['dockvault.push.owner', owner]] : []);
    const state = { sub: null, registered: false };
    const subscription = (endpoint, key) => ({
        endpoint,
        options: { applicationServerKey: Uint8Array.from(Buffer.from(key.replace(/-/g, '+').replace(/_/g, '/'), 'base64')).buffer },
        toJSON: () => ({ endpoint, keys: { p256dh: 'P256', auth: 'AUTH' } }),
        unsubscribe: async () => {
            log.push(['unsubscribe', endpoint]);
            if (hang) await new Promise(() => {});          // a push service that never answers
            if (state.sub && state.sub.endpoint === endpoint) state.sub = null;
            return true;
        },
    });
    if (sub) { state.sub = subscription(sub.endpoint, sub.key); state.registered = true; }
    if (visited) state.registered = true;                  // the vault's worker, without a push address
    // ``screen``: [tag, address, what else the notice knows of itself] of each notice shown (``ago``: how long, in ms),
    // closed under its tag; else two nobody looks into.
    const shown = screen
        ? screen.map(([tag, url, { ago = 60000, ...data } = {}]) => ({
            tag, timestamp: Date.now() - ago, data: { url, ring: false, ...data },
            close: () => { log.push(['close', tag]); },
        }))
        : [1, 2].map((n) => ({ close: () => { log.push(['close', n]); } }));
    const heard = {};
    const calling = [['call-c1', true, 'ring'], ['call-c1', false, 'missed'], ['call-c2', true, 'other ring'],
                     ['chat-c1', false, 'message'], [C1_TAG, true, 'nameless ring'],
                     [C1_TAG, false, 'nameless missed'], [C2_TAG, true, 'other nameless ring'],
                     ['ended-chat', false, 'nameless message']]
        .map(([tag, ring, what]) => ({ tag, data: { url: '/', ring }, close: () => { log.push(['close', what]); } }));
    const reg = {
        // ``worker``: 'closes' answers that it closes notices, 'earlier' says nothing.
        active: worker ? { postMessage: (m, [port]) => {
            log.push(['worker', m]);
            if (worker === 'closes') port.postMessage({ closes: true });
            if (worker === 'cannot') port.postMessage({ closes: false });
            if (worker === 'slow') state.answer = () => port.postMessage({ closes: true });
        } } : null,
        getNotifications: async (o) => {
            log.push(['getNotifications']);
            return o && o.tag ? calling.filter((n) => n.tag === o.tag) : shown;
        },
        pushManager: {
            getSubscription: async () => state.sub,
            subscribe: async (o) => {
                log.push(['subscribe', o.userVisibleOnly, b64url(new Uint8Array(o.applicationServerKey))]);
                state.sub = subscription('https://fcm.googleapis.com/fcm/send/new', b64url(new Uint8Array(o.applicationServerKey)));
                return state.sub;
            },
        },
    };
    const answers = {
        '/push/config': { available: true, key: KEY, devices: 1, this_device: true, hide_names: false, here_every: 30,
                          call_tag_key: configKey },
        '/push/subscriptions': { devices: 1, this_device: true, hide_names: false, call_tag_key: CALL_TAG_KEY },
        '/push/unsubscribe': { devices: 0, this_device: false, hide_names: false },
        '/push/here': { ok: true },
    };
    const ctx = {
        console, Promise, Date, Math, JSON, Uint8Array, ArrayBuffer, String, Number, Object, Error,
        atob, btoa, setTimeout, clearTimeout, setInterval, clearInterval,
        crypto: { getRandomValues: (a) => { a.fill(1); return a; }, subtle: require('crypto').webcrypto.subtle },
        TextEncoder,
        isSecureContext: true,
        PushManager: function PushManager() {},
        Notification: { permission: 'default', requestPermission: async () => { log.push(['permission']); return permission; } },
        matchMedia: () => ({ matches: false }),
        addEventListener: (type, fn) => { heard[type] = fn; },
        MessageChannel,
        Live: live,
        navigator: {
            userAgent: 'Mozilla/5.0 (X11; Linux x86_64)',
            serviceWorker: {
                register: async (url, o) => { log.push(['register', url, o]); state.registered = true; return reg; },
                getRegistration: async (scope) => { log.push(['getRegistration', scope]); return state.registered ? reg : undefined; },
                ready: Promise.resolve(reg),
                addEventListener: (type, fn) => { if (type === 'message') state.workerSaid = fn; },
            },
        },
        document: {
            readyState: 'complete', visibilityState: 'hidden', hasFocus: () => false,
            getElementById: () => null, querySelector: () => null, addEventListener: () => {},
        },
        localStorage: {
            getItem: (k) => (store.has(k) ? store.get(k) : null),
            setItem: (k, v) => { store.set(k, String(v)); },
            removeItem: (k) => { store.delete(k); },
        },
        currentUser: user ? { id: user } : null,
        authToken: 'session.' + b64url(JSON.stringify({ sub: user, is_temporary: temporary })) + '.s1',
        apiRequest: async (path, o) => {
            log.push(['api', path, (o && o.method) || 'GET', o && o.body ? JSON.parse(o.body) : null,
                      !!(o && o.keepalive)]);
            if (path === '/push/subscriptions' && subscribed) await subscribed;
            return JSON.parse(JSON.stringify(answers[path] || {}));
        },
        AccountMenu: { show: () => {} },
        showToast: () => {},
        navigateToSection: (s) => { log.push(['section', s]); },
        Chat: { want: (id) => { log.push(['want', id]); } },
        keepNoticeForSignIn: (url) => { log.push(['keep', url]); },
    };
    ctx.window = ctx;
    vm.createContext(ctx);
    new vm.Script(CLAIMS + SOURCE, { filename: 'push.js' }).runInContext(ctx);
    const owned = () => (store.has('dockvault.push.owner') ? store.get('dockvault.push.owner') : null);
    return { Push: ctx.Push, log, owned, state, heard, ctx, answer: () => state.answer() };
}

const calls = (log, kind) => log.filter((e) => e[0] === kind);
const posts = (log) => log.filter((e) => e[0] === 'api' && e[2] !== 'GET').map((e) => [e[1], e[3]]);
const out = {};

(async () => {
    const OLD = 'https://fcm.googleapis.com/fcm/send/old';
    for (const [name, opts] of Object.entries({
        other_owner: { owner: 'someone-else', sub: { endpoint: OLD, key: KEY } },
        no_owner: { owner: null, sub: { endpoint: OLD, key: KEY } },
        same: { owner: 'u1', sub: { endpoint: OLD, key: KEY } },
        new_key: { owner: 'u1', sub: { endpoint: OLD, key: OTHER_KEY } },
        nobody_signed_in: { owner: 'u1', sub: { endpoint: OLD, key: KEY }, user: null },
        temporary_of_the_owner: { owner: 'u1', sub: { endpoint: OLD, key: KEY }, temporary: true },
        temporary_of_another: { owner: 'someone-else', sub: { endpoint: OLD, key: KEY }, temporary: true },
        address_gone_other_owner: { owner: 'someone-else', visited: true },
        address_gone_temporary: { owner: 'u1', visited: true, temporary: true },
        address_gone_same: { owner: 'u1', visited: true },
        never_on: { visited: true },
        never_on_temporary: { visited: true, temporary: true },
    })) {
        const p = page(opts);
        await p.Push.start();
        out['start_' + name] = { unsubscribed: calls(p.log, 'unsubscribe').length, posts: posts(p.log), owner: p.owned(),
                                 closed: calls(p.log, 'close').length };
    }

    {
        const p = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, temporary: true, hang: true });
        p.Push.start();
        for (let i = 0; i < 5; i += 1) await tick();
        out.start_slow = { closed: calls(p.log, 'close').length, posts: posts(p.log).length, owner: p.owned() };
    }

    for (const [name, opts, mode, asked, stillHere] of [
        ['end_mine', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', true],
        ['end_mine_slow', { owner: 'u1', sub: { endpoint: OLD, key: KEY }, hang: true }, 'end', true],
        ['end_not_mine', { owner: 'someone-else', sub: { endpoint: OLD, key: KEY } }, 'end', true],
        ['ran_out', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', false],
        ['refused', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', undefined],
        ['another_tab', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'tab', false],
        ['another_tab_asked', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'tab', true],
        ['signed_in_again_elsewhere', { owner: 'u1', sub: { endpoint: OLD, key: KEY } }, 'end', true, true],
    ]) {
        const p = page(opts);
        let settled = false;
        const answer = p.Push.reset(mode, asked, stillHere);
        if (answer && typeof answer.then === 'function') answer.then(() => { settled = true; });
        for (let i = 0; i < 5; i += 1) await tick();
        out['reset_' + name] = { unsubscribed: calls(p.log, 'unsubscribe').length, owner: p.owned(),
                                 closed: calls(p.log, 'close').length, settled };
    }

    {
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY } });
        await q.Push.closeCall('c1');               // before the sign-in gave the page its key
        const before = calls(q.log, 'close').map((e) => e[1]);
        await q.Push.start();
        q.log.length = 0;
        await q.Push.closeCall('c1');
        await q.Push.closeCall('');
        out.close_call = { before, after: calls(q.log, 'close').map((e) => e[1]) };
    }

    {
        // The next sign-in on a device whose sign-in had ended: its row still points at that sign-in, so the config
        // gives no key; the page has it from the answer to the subscribe.
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, configKey: null });
        await q.Push.start();
        q.log.length = 0;
        await q.Push.closeCall('c1');
        out.close_call_key_from_subscribe = calls(q.log, 'close').map((e) => e[1]);
    }

    {
        // The call is taken while that answer is still on its way.
        let answer;
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, configKey: null,
                         subscribed: new Promise((r) => { answer = r; }) });
        const started = q.Push.start();
        for (let i = 0; i < 5; i += 1) await tick();
        const asked = posts(q.log).length;
        q.log.length = 0;
        const closing = q.Push.closeCall('c1');
        for (let i = 0; i < 5; i += 1) await tick();
        const early = calls(q.log, 'close').map((e) => e[1]);
        answer();
        await started;
        await closing;
        out.close_call_during_start = { asked, early, after: calls(q.log, 'close').map((e) => e[1]) };
    }

    let p = page({ owner: null });
    await p.Push.start();
    await p.Push.turnOn();
    out.turn_on = { permission: calls(p.log, 'permission').length, register: calls(p.log, 'register'),
                    subscribe: calls(p.log, 'subscribe'), posts: posts(p.log), owner: p.owned(), key: KEY };

    p = page({ owner: null, permission: 'denied' });
    await p.Push.start();
    try { await p.Push.turnOn(); out.turn_on_denied = { thrown: null }; }
    catch (e) { out.turn_on_denied = { thrown: e.message }; }
    out.turn_on_denied.register = calls(p.log, 'register').length;
    out.turn_on_denied.subscribe = calls(p.log, 'subscribe').length;
    out.turn_on_denied.owner = p.owned();

    p = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY } });
    await p.Push.start();
    p.log.length = 0;
    await p.Push.turnOff();
    out.turn_off = { unsubscribed: calls(p.log, 'unsubscribe').length, posts: posts(p.log), owner: p.owned() };

    for (const worker of ['closes', 'earlier', 'cannot']) {
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, worker });
        await q.Push.start();
        out['worker_' + worker] = { asked: calls(q.log, 'worker').map((e) => e[1]), said: posts(q.log)[0][1].closes };
    }

    const OTHER = CID.replace('1b4e', '2b4e');
    const chat = (id) => '/#chat=' + id;
    // As the worker keeps them (static/js/download-sw.js): the message's number, and whether the call was missed.
    const screen = [['chat-' + CID, chat(CID), { seq: 7 }], ['call-missed', chat(CID), { missed: true }],
                    ['call-answered', chat(CID), { missed: false }], ['call-earlier-release', chat(CID)],
                    ['call-rings', chat(CID), { ring: true, missed: false }],
                    ['chat-' + OTHER, chat(OTHER), { seq: 3 }],
                    ['room-message', '/#rooms'], ['room-call', '/#rooms'], ['ended-chat', '/'], ['ended-call-x', '/']];
    const read = (more) => [Object.assign({ id: CID, unread: 0, last_read_seq: 7, last_seq: 7, read_to: 7 }, more)];
    out.read = {};
    for (const [name, doing] of Object.entries({
        muted_or_left: (P) => P.seen('chat:' + CID),
        looked_at: (P) => P.seen('chat:' + CID, 7, true),
        looked_at_before_it_came: (P) => P.seen('chat:' + CID, 6, true),
        looked_at_twice: (P) => { P.seen('chat:' + CID, 7, true); P.seen('chat:' + CID, 5); },
        looked_at_and_listed: (P) => { P.seen('chat:' + CID, 7, true); P.listed(read()); },
        not_a_chat: (P) => { P.seen('bell'); P.seen('room:' + CID); P.seen('chat:' + CID + '0'); },
        listed_read: (P) => P.listed(read()),
        listed_read_up_to_an_older_one: (P) => P.listed(read({ last_read_seq: 6, last_seq: 6, read_to: 6 })),
        listed_with_a_call_not_read: (P) => P.listed(read({ last_seq: 8 })),
        listed_with_a_missed_call: (P) => P.listed(read({ unread: 1, missed_calls: 1, last_seq: 8 })),
        listed_with_a_message_and_a_missed_call: (P) => P.listed(read({ unread: 2, missed_calls: 1, last_seq: 9 })),
        listed_unread: (P) => P.listed(read({ unread: 2, last_read_seq: 5 })),
        rooms_read: (P) => P.counted('rooms', 0),
        rooms_unread: (P) => P.counted('rooms', 3),
        all_read: (P) => { P.counted('rooms', 0); P.counted('chats', 0); },
        chats_read_rooms_not: (P) => { P.counted('rooms', 1); P.counted('chats', 0); },
        another_number: (P) => P.counted('compliance', 0),
        signed_out_meanwhile: (P) => { P.seen('chat:' + CID); P.counted('rooms', 0); P.reset('end', false); },
    })) {
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, screen });
        await q.Push.start();
        q.log.length = 0;
        doing(q.Push);
        await new Promise((r) => setTimeout(r, 400));
        out.read[name] = calls(q.log, 'close').map((e) => e[1]);
    }
    {
        // What came to the device after the page heard that everything was read: a room's message carries no number.
        const late = [['room-message', '/#rooms', { ago: -200 }], ['ended-chat', '/', { ago: -200 }],
                      ['call-answered', chat(CID), { ago: -200, missed: false }]];
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, screen: late });
        await q.Push.start();
        q.log.length = 0;
        q.Push.counted('rooms', 0);
        q.Push.counted('chats', 0);
        q.Push.listed(read());
        await new Promise((r) => setTimeout(r, 400));
        out.read.came_after = calls(q.log, 'close').map((e) => e[1]);
    }
    {
        // The worker answers that it closes notices only once the person has signed out.
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, worker: 'slow' });
        const started = q.Push.start().catch(() => {});
        await tick();
        q.Push.reset('end', false);
        q.log.length = 0;
        q.answer();
        await started;
        await tick();
        out.signed_out_before_the_worker_said = posts(q.log).map(([path]) => path);
    }

    {
        // The page is shown and has the focus throughout; whether somebody uses it is live.js's to say.
        const live = { there: () => live.now, now: true };
        const q = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, live });
        q.ctx.document.visibilityState = 'visible';
        q.ctx.document.hasFocus = () => true;
        const wait = q.ctx.setTimeout;
        q.ctx.setTimeout = (fn, ms) => wait(fn, Math.min(ms, 5));
        let later = 0;
        q.ctx.Date = { now: () => Date.now() + later };
        const every = [];
        q.ctx.setInterval = (fn, ms) => { every.push([fn, ms]); return every.length; };
        await q.Push.start();
        for (let i = 0; i < 3; i += 1) await tick();
        const here = () => q.log.filter((e) => e[1] === '/push/here');
        const said = () => here().map((e) => e[3].here);
        const change = async () => {
            q.heard['dockvault:front']();
            for (let i = 0; i < 3; i += 1) await tick();
            return said();
        };
        const [timer, ms] = every[every.length - 1];
        const first = said();
        const same = await change();
        later = 31000;                          // the server's mark ends: said again with any change, and by the clock
        const again = await change();
        timer();
        const clock = said();
        live.now = false;
        const left = await change();
        timer();
        const nobody = said();
        live.now = true;
        const back = await change();
        q.log.length = 0;
        await q.Push.turnOff();                 // the last device: the page takes back its word with the next change
        const off = await change();
        out.front = { first, same, again, clock, ms, left, nobody, back, off };

        const r = page({ owner: 'u1', sub: { endpoint: OLD, key: KEY }, live: { there: () => true } });
        r.ctx.setTimeout = (fn, ms) => wait(fn, Math.min(ms, 5));
        await r.Push.start();
        for (let i = 0; i < 3; i += 1) await tick();
        r.heard.pagehide();
        out.front.closed = r.log.filter((e) => e[1] === '/push/here').map((e) => [e[3].here, e[4]]);
    }

    p = page({});
    for (const url of ['/#chat=' + CID, '/#chat=../../x', 'https://evil.example/#chat=' + CID, '/', '/#rooms', '/#calendar',
                       '/#users']) p.Push.opened(url);
    out.opened = p.log.filter((e) => e[0] === 'want' || e[0] === 'section');

    // A tapped notice handed on by the worker, with the port it waits on: the answer goes first, then the page acts;
    // a page nobody is signed in on keeps the conversation for the sign-in.
    const tapped = (q, url, ports) => {
        q.state.workerSaid({ data: { type: 'dv-notice-open', url }, ports });
        return q.log.filter((e) => ['answer', 'want', 'section', 'keep'].includes(e[0]));
    };
    const port = (q) => [{ postMessage: (m) => q.log.push(['answer', m]) }];
    p = page({});
    out.tapped = tapped(p, '/#chat=' + CID, port(p));
    p = page({});
    out.tapped_rooms = tapped(p, '/#rooms', port(p));
    p = page({ user: null });
    out.tapped_signed_out = tapped(p, '/#chat=' + CID, port(p));
    p = page({});
    out.tapped_no_port = tapped(p, '/#chat=' + CID, []);
    p = page({});
    p.state.workerSaid({ data: { type: 'dv-notices-close' }, ports: port(p) });
    out.other_message = p.log.filter((e) => e[0] === 'answer');

    process.stdout.write(JSON.stringify(out));
    process.exit(0);
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""


@pytest.fixture(scope="module")
def seen():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-", str(PAGE), CID], input=HARNESS, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("case", ["other_owner", "no_owner", "nobody_signed_in"])
def test_a_sign_in_finding_a_subscription_given_for_someone_else_turns_it_off_and_tells_the_server_nothing(seen, case):
    """... and closes the notices the browser shows, the last person's."""
    assert seen[f"start_{case}"] == {"unsubscribed": 1, "posts": [], "owner": None, "closed": 2}


def test_a_temporary_credential_of_the_same_account_is_somebody_else_and_the_server_deletes_the_device(seen):
    """Its sign-in carries the id of the account it is of, so the notices of that account's owner, names and all, stayed
    on the screen for whoever was given the credential, and their later ones came."""
    assert seen["start_temporary_of_the_owner"] == {
        "unsubscribed": 1, "owner": None, "closed": 2,
        "posts": [["/push/unsubscribe", {"endpoint": "https://fcm.googleapis.com/fcm/send/old"}]]}
    assert seen["start_temporary_of_another"] == {"unsubscribed": 1, "posts": [], "owner": None, "closed": 2}


def test_the_last_persons_notices_go_at_once_even_while_the_push_service_has_not_answered(seen):
    assert seen["start_slow"] == {"closed": 2, "posts": 1, "owner": None}


@pytest.mark.parametrize("case", ["other_owner", "temporary"])
def test_the_last_persons_notices_go_also_where_the_browser_gave_the_address_up_by_itself(seen, case):
    assert seen[f"start_address_gone_{case}"] == {"unsubscribed": 0, "posts": [], "owner": None, "closed": 2}


def test_a_sign_in_that_finds_nobody_elses_notices_closes_none(seen):
    assert seen["start_address_gone_same"] == {"unsubscribed": 0, "posts": [], "owner": "u1", "closed": 0}
    for case in ("never_on", "never_on_temporary"):
        assert seen[f"start_{case}"] == {"unsubscribed": 0, "posts": [], "owner": None, "closed": 0}


def test_the_same_persons_subscription_is_given_again_for_this_sign_in(seen):
    assert seen["start_same"] == {
        "unsubscribed": 0, "owner": "u1", "closed": 0,
        "posts": [["/push/subscriptions", {"endpoint": "https://fcm.googleapis.com/fcm/send/old",
                                           "keys": {"p256dh": "P256", "auth": "AUTH"}, "closes": False}]]}


def test_a_subscription_made_for_another_key_of_the_vault_is_turned_off(seen):
    assert seen["start_new_key"] == {"unsubscribed": 1, "posts": [], "owner": None, "closed": 0}


def test_a_sign_out_the_person_asked_for_turns_off_their_subscription_and_closes_what_it_shows(seen):
    assert seen["reset_end_mine"] == {"unsubscribed": 1, "owner": None, "closed": 2, "settled": True}
    assert seen["reset_end_not_mine"] == {"unsubscribed": 0, "owner": "someone-else", "closed": 2, "settled": True}


def test_the_notices_shown_are_closed_at_once_even_while_the_push_service_has_not_answered_the_turning_off(seen):
    """The person's own sign-out closes the notices the browser shows on a path of its own: a push service slow to
    answer the turning off (Firefox waits for its reply) never keeps them for the next person, and the promise the
    page waits on settles only once both are done."""
    assert seen["reset_end_mine_slow"] == {"unsubscribed": 1, "owner": None, "closed": 2, "settled": False}


def test_the_server_is_told_whether_the_browsers_worker_closes_notices(seen):
    """A worker of an earlier release says nothing: the vault then never tells it what was read, which it would show
    as a notice."""
    assert seen["worker_closes"] == {"asked": [{"type": "dv-notices-close"}], "said": True}
    assert seen["worker_earlier"] == {"asked": [{"type": "dv-notices-close"}], "said": False}
    assert seen["worker_cannot"] == {"asked": [{"type": "dv-notices-close"}], "said": False}


def test_a_device_is_not_given_to_the_vault_once_the_person_signed_out_while_the_worker_was_asked(seen):
    assert "/push/subscriptions" not in seen["signed_out_before_the_worker_said"]


def test_a_notice_goes_once_what_it_tells_of_is_read_and_no_other_does(seen):
    chat = f"chat-{CID}"
    # Of a notice an earlier release's worker shows nothing is known: it goes as a missed call's does.
    calls_of_it = ["call-missed", "call-answered", "call-earlier-release"]
    assert seen["read"] == {
        "muted_or_left": [chat],
        "looked_at": [chat, *calls_of_it],
        "looked_at_before_it_came": calls_of_it,
        "looked_at_twice": [chat, *calls_of_it],
        "looked_at_and_listed": [chat, *calls_of_it],
        "not_a_chat": [],
        "listed_read": [chat, "call-answered"],
        "listed_read_up_to_an_older_one": ["call-answered"],
        "listed_with_a_call_not_read": [chat],
        "listed_with_a_missed_call": [chat],
        "listed_with_a_message_and_a_missed_call": [],
        "listed_unread": [],
        "rooms_read": ["room-message"],
        "rooms_unread": [],
        "all_read": ["room-message", "ended-chat"],
        "chats_read_rooms_not": [],
        "another_number": [],
        "signed_out_meanwhile": [],
        "came_after": [],
    }


def test_the_page_says_it_is_in_front_only_while_somebody_uses_it(seen):
    on = [True]
    assert seen["front"] == {
        "first": on, "same": on, "again": on * 2, "clock": on * 3, "ms": 30000,
        "left": [*on * 3, False], "nobody": [*on * 3, False], "back": [*on * 3, False, True], "off": [False],
        # A page that closes says it in a request the browser sends after the page is gone.
        "closed": [[True, False], [False, True]]}


@pytest.mark.parametrize("case", ["ran_out", "refused", "another_tab", "another_tab_asked",
                                  "signed_in_again_elsewhere"])
def test_a_session_that_ran_out_or_was_refused_keeps_the_subscription_for_the_same_persons_next_sign_in(seen, case):
    """A session that ran out (the warning unanswered) or that the server refused signs out without being asked:
    the browser keeps its subscription and its owner, and start() gives it again at that person's next sign-in. A tab
    told that another tab signed out leaves both to that tab."""
    assert seen[f"reset_{case}"] == {"unsubscribed": 0, "owner": "u1", "closed": 0, "settled": True}


def test_the_page_tells_push_whether_the_person_asked_to_sign_out():
    """app.js's logout hands Push.reset whether the sign-out was the person's own choice: a refused request and an
    unanswered session warning call logout() without it."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "const asked = _signOutAskedFor(how);" in app
    assert "pushReset = window.Push.reset(mode, asked, stillHere)" in app
    # The page is replaced once that is done, or after a short while at most.
    assert "signOutOver = Promise.all([signOutOver, pushDone])" in app
    assert re.search(r"const PUSH_RESET_WAIT_MS = (\d+);", app) and 500 <= int(
        re.search(r"const PUSH_RESET_WAIT_MS = (\d+);", app).group(1)) <= 2000
    watch = (ROOT / "static" / "js" / "session-watch.js").read_text(encoding="utf-8")
    assert re.search(r"logout\(undefined\s*[,)]", watch), "the warning's own end signs out unasked"


# The page's sign-outs nobody asked for: each keeps the device's subscription and lets the server send nameless
# notices until the renewal limit, so each is named here on purpose. (file, the call as written, why.)
UNASKED_SIGN_OUTS = [
    ("app.js", "logout(undefined, (status === 403", "refusal: a request of the session was refused"),
    ("app.js", "logout(refused ? undefined : SIGN_OUT_THIS_TAB)", "refusal: the page's own check at load"),
    ("session-watch.js", "logout(undefined, sentence)", "warning: the session ran out or was refused"),
    ("sso.js", "logout(undefined, 'You unlinked", "unlinking the provider this session came through"),
]
# logout's first argument written out: the person's own choice, this tab alone, or another tab's message.
SIGN_OUT_KINDS = r"(?:SIGN_OUT_ASKED|SIGN_OUT_THIS_TAB|SIGN_OUT_TOLD|'asked'|'this-tab'|'told')"
# Words "logout" that call nothing: app.js names an address's action after it.
NOT_CALLS = [("app.js", "if (a.includes('logout')) return 'logout';")]


def _code_only(code: str) -> str:
    """``code`` (JavaScript, its comments gone) with the insides of its strings, template literals and regular
    expressions turned to spaces, at the same offsets: what is left is code alone. An expression inside a template
    literal (``${...}``) is code and stays."""
    out = list(code)
    n = len(code)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    def template_text(j):
        """Blank a template literal's text from j to its closing backtick or the next ``${``; where it stopped."""
        k = j
        while k < n and code[k] != "`" and not (code[k] == "$" and code[k + 1:k + 2] == "{"):
            k += 2 if code[k] == "\\" else 1
        blank(j, k)
        return k

    templates, depth, i = [], 0, 0
    while i < n:
        c = code[i]
        if c in "'\"":
            j = i + 1
            while j < n and code[j] != c and code[j] != "\n":
                j += 2 if code[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
            continue
        if c == "`" or (c == "}" and templates and depth - 1 == templates[-1]):
            if c == "}":
                templates.pop()
                depth -= 1
            k = template_text(i + 1)
            if k < n and code[k] == "$":
                templates.append(depth)
                depth += 1
                i = k + 2
            else:
                i = k + 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == "/" and _regex_can_start_here(code, i):
            j, in_class = i + 1, False
            while j < n and code[j] != "\n":
                if code[j] == "\\":
                    j += 2
                    continue
                if in_class:
                    in_class = code[j] != "]"
                elif code[j] == "[":
                    in_class = True
                elif code[j] == "/":
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
            continue
        i += 1
    return "".join(out)


def _page_scripts(page: str) -> list:
    """The JavaScript a page of static/ runs written into it: its inline scripts, its handlers (on...="...") and its
    javascript: addresses, each as the browser reads it."""
    inline = r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>"
    scripts = [m.group(1) for m in re.finditer(inline, page, re.S | re.I)]
    for m in re.finditer(r"""\son[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')""", page, re.I):
        scripts.append(html.unescape(m.group(1) if m.group(1) is not None else m.group(2)))
    for m in re.finditer(r"""\s(?:href|src|action)\s*=\s*(?:"\s*javascript:([^"]*)"|'\s*javascript:([^']*)')""",
                         page, re.I):
        scripts.append(html.unescape(m.group(1) if m.group(1) is not None else m.group(2)))
    return scripts


_LOGOUT = re.compile(r"(?<![\w$])logout(?![\w$])")


def _sign_out_findings(name: str, source: str):
    """Each use of the name logout in ``source`` (JavaScript of the file ``name``): (the unasked sign-outs named in
    UNASKED_SIGN_OUTS it holds, what is wrong). Comments, and the insides of strings and regular expressions, are not
    code. A call that says its kind is right; one that does not must be named in UNASKED_SIGN_OUTS. The function
    itself handed on without a call (to addEventListener, a promise's then, a timer, through .call or .bind, or
    stored) is wrong: what it is called with is not written there, and an event or other value is read as the
    person's own sign-out. Its own definition, and a look whether it exists (typeof), are neither."""
    code = strip_comments(source)
    bare = _code_only(code)
    found, wrong = [], []
    for m in _LOGOUT.finditer(bare):
        before = bare[:m.start()].rstrip()
        line = code.count("\n", 0, m.start())
        where = f"{name}:{line + 1}: {code.splitlines()[line].strip()}"
        if re.search(r"(?<![\w$.])(?:function|typeof)$", before):
            continue
        if not re.match(r"\s*\(", bare[m.end():]):
            wrong.append(where)
            continue
        rest = re.sub(r"^logout\s*\(", "logout(", code[m.start():])
        if re.match(r"logout\(\s*" + SIGN_OUT_KINDS + r"\s*[,)]", rest):
            continue
        named = [u for u in UNASKED_SIGN_OUTS if u[0] == name and rest.startswith(u[1])]
        if named:
            found.append(named[0])
        else:
            wrong.append(where)
    # A call by name (a module that calls window.logout through a helper) says its kind as well.
    for number, line in enumerate(code.splitlines(), 1):
        for m in re.finditer(r"""['"]logout['"]""", line):
            if any(n[0] == name and n[1] in line for n in NOT_CALLS):
                continue
            if re.search(r"""['"]logout['"]\s*,\s*\[\s*""" + SIGN_OUT_KINDS + r"\s*[,\]]", line[m.start():]):
                continue
            wrong.append(f"{name}:{number}: {line.strip()}")
    return found, wrong


def test_every_sign_out_of_the_page_says_whether_the_person_asked_or_is_named_as_unasked():
    """A call of logout() without its kind is a sign-out nobody asked for: the browser keeps its subscription and the
    notices it shows, and the server sends nameless notices until the renewal limit. So every use of logout in
    static/js, and in the scripts and handlers written into the pages of static/, either says its kind, or is one of
    the few unasked ones named above; a new unasked caller has to be added there on purpose. logout handed on without
    a call (a listener given the function itself) is refused: the page would read the event it is called with as the
    person's own sign-out (_signOutAskedFor), whoever calls it."""
    found_unasked, wrong = [], []
    for path in sorted((ROOT / "static" / "js").glob("*.js")):
        found, bad = _sign_out_findings(path.name, path.read_text(encoding="utf-8"))
        found_unasked += found
        wrong += bad
    pages = sorted((ROOT / "static").glob("*.html"))
    assert pages
    for path in pages:
        for script in _page_scripts(path.read_text(encoding="utf-8")):
            found, bad = _sign_out_findings(path.name, script)
            found_unasked += found
            wrong += bad
    assert wrong == [], "a sign-out that says neither its kind nor why it is unasked"
    # Each unasked caller named is still there, once: the list says what the page does.
    assert sorted(found_unasked) == sorted(UNASKED_SIGN_OUTS)


@pytest.mark.parametrize("source, page, wrong", [
    ("btn.addEventListener('click', logout);", False, True),
    ("fetch(url).then(logout);", False, True),
    ("setTimeout(logout, 5);", False, True),
    ("const f = logout;", False, True),
    ("logout.call(null, 'asked');", False, True),
    ("logout();", False, True),
    ("window.logout();", False, True),
    ("logout (undefined, 'x');", False, True),
    ("const t = `${logout()}`;", False, True),
    ("call('logout', []);", False, True),
    ('<button onclick="logout()">Sign out</button>', True, True),
    ("<button onclick='logout(event)'>Sign out</button>", True, True),
    ('<a href="javascript:logout()">Sign out</a>', True, True),
    ("<script>document.body.onclick = logout;</script>", True, True),
    ("// btn.onclick = logout\n", False, False),
    ("/* fetch(u).then(logout) */", False, False),
    ("const s = 'logout()'; const d = \"then(logout)\";", False, False),
    ("const t = `logout() ${x}`;", False, False),
    ("const r = /then\\(logout\\)/;", False, False),
    ("function logout(how, reason) {}", False, False),
    ("logout(SIGN_OUT_ASKED);", False, False),
    ("window.logout('asked');", False, False),
    ("if (typeof logout === 'function') logout(SIGN_OUT_TOLD);", False, False),
    ("const logoutBtn = 1; x.logout_url = 2;", False, False),
    ("call('logout', ['asked']);", False, False),
    ('<button id="i-logout" class="dropdown-logout-btn">Sign out</button>', True, False),
    ("<script src=\"/static/js/x.js\">logout</script>", True, False),
])
def test_the_sign_out_scan_sees_logout_handed_on_and_not_what_is_only_written(source, page, wrong):
    """The scan above on lines written for it: the function handed on, called without its kind, called by a name
    with a property before it or inside a template's expression, and in a page's handler, address or script, is
    found; a comment, a string, a template's text, a regular expression, the definition, a call with its kind and an
    id with the word in it are not."""
    scripts = _page_scripts(source) if page else [source]
    findings = [_sign_out_findings("example.js", script)[1] for script in scripts]
    assert any(findings) is wrong, findings


def test_a_sign_out_handed_a_clicks_event_is_the_persons_own_and_one_left_out_or_named_is_not():
    """_signOutAskedFor, the shipped function, under Node: a button whose handler is logout itself calls it with the
    click's event, so anything that is neither left out nor a word counts as asked; left out, or another tab's or
    this tab's word, does not."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    start = app.index("\nfunction _signOutAskedFor(") + 1
    lifted = "".join(re.search(rf"\nconst {name} = [^\n]*\n", app).group(0)
                     for name in ("SIGN_OUT_THIS_TAB", "SIGN_OUT_TOLD", "SIGN_OUT_ASKED"))
    lifted += app[start:app.index("\n}\n", start) + 3]
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = lifted + """
console.log(JSON.stringify([
  _signOutAskedFor(SIGN_OUT_ASKED), _signOutAskedFor({ type: 'click', isTrusted: true }), _signOutAskedFor(null),
  _signOutAskedFor(0), _signOutAskedFor(undefined), _signOutAskedFor(), _signOutAskedFor(SIGN_OUT_THIS_TAB),
  _signOutAskedFor(SIGN_OUT_TOLD), _signOutAskedFor('something else')]));
"""
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout) == [True, True, True, True, False, False, False, False, False]


def test_the_client_task_views_sign_out_is_the_persons_own():
    """The Sign out among a running task's ways out is the person's own choice, like the other Sign out buttons."""
    views = (ROOT / "static" / "js" / "client_task_views.js").read_text(encoding="utf-8")
    assert "else if (action === 'sign-out') call('logout', ['asked']);" in views


def test_turning_notices_on_asks_the_browser_registers_the_one_worker_and_subscribes_with_the_vaults_key(seen):
    on = seen["turn_on"]
    assert on["permission"] == 1
    assert on["register"] == [["register", "/download-sw.js", {"scope": "/"}]]
    assert on["subscribe"] == [["subscribe", True, on["key"]]]
    assert on["posts"] == [["/push/subscriptions", {"endpoint": "https://fcm.googleapis.com/fcm/send/new",
                                                    "keys": {"p256dh": "P256", "auth": "AUTH"}, "closes": False}]]
    assert on["owner"] == "u1"


def test_a_browser_that_refuses_its_permission_subscribes_nothing(seen):
    assert seen["turn_on_denied"] == {"thrown": "The browser did not allow notices for this site.", "register": 0,
                                      "subscribe": 0, "owner": None}


def test_turning_notices_off_turns_the_subscription_off_and_tells_the_server(seen):
    assert seen["turn_off"] == {"unsubscribed": 1, "owner": None,
                                "posts": [["/push/unsubscribe", {"endpoint": "https://fcm.googleapis.com/fcm/send/old"}]]}


def test_a_click_on_a_notice_opens_only_a_conversation_of_the_vault(seen):
    assert seen["opened"] == [["want", CID], ["section", "chats"], ["section", "rooms"], ["section", "calendar"]]


def test_a_tapped_notice_is_answered_before_the_page_acts_on_it(seen):
    """The worker loads the window anew when no answer comes (static/js/download-sw.js openNotice): a page that lives
    answers first. Mutation: the answer dropped, or sent after the page acted."""
    taken = ["answer", {"type": "dv-notice-taken"}]
    assert seen["tapped"] == [taken, ["want", CID], ["section", "chats"]]
    assert seen["tapped_rooms"] == [taken, ["section", "rooms"]]
    assert seen["tapped_no_port"] == [["want", CID], ["section", "chats"]]
    assert seen["other_message"] == []


def test_a_tapped_notice_on_a_page_nobody_is_signed_in_on_is_kept_for_the_sign_in(seen):
    """It was dropped there. Mutation: the page acts or keeps nothing without a person signed in."""
    assert seen["tapped_signed_out"] == [["answer", {"type": "dv-notice-taken"}], ["keep", f"/#chat={CID}"]]


def test_a_page_that_takes_a_call_closes_only_that_calls_ringing_notice(seen):
    """The page answered, declined or joined a call, or learnt it no longer rings: of the notices the browser shows,
    only that call's ringing one closes; its missed call's notice, another call's ring and a message stay. A ring of
    that call shown while the sign-in had ended names no call: its tag is made of this device and the call, under the
    key the server gives the page, and the page makes the same one, so it closes too; another call's nameless ring,
    and a nameless missed call or message, stay. Before the page has its key, only the call's own ring closes."""
    assert seen["close_call"] == {"before": ["ring"], "after": ["ring", "nameless ring"]}
    for name in ("calls.js", "group_calls.js"):
        source = (ROOT / "static" / "js" / name).read_text(encoding="utf-8")
        assert "window.Push.closeCall(id)" in source, name
    calls_js = (ROOT / "static" / "js" / "calls.js").read_text(encoding="utf-8")
    assert re.search(r"function dropIncoming\(id\) \{[^}]*\n        closeNotice\(id\);", calls_js)
    group_js = (ROOT / "static" / "js" / "group_calls.js").read_text(encoding="utf-8")
    assert re.search(r"function onEnded\(ev\) \{\s*closeNotice\(ev\.call_id\);", group_js)
    # Once the join has been answered: until then the notice is a way into the call.
    assert re.search(r"call\.id = out\.call\.id;\s*closeNotice\(call\.id\);", group_js)
    assert "closeNotice(card.id)" not in group_js
    # Joined on another device of the person's.
    assert re.search(r"function onJoined\(ev\) \{\s*if \(String\(ev\.actor_id\) === me\(\)\) "
                     r"closeNotice\(ev\.call_id\);", group_js)


def test_the_key_of_the_call_tags_given_only_with_the_subscribe_answer_still_closes_the_nameless_ring(seen):
    """At the next sign-in on a device whose sign-in had ended, GET /push/config gives no key (the device's row still
    points at the sign-in that ended); the answer to the subscribe the page sends gives it, and the page keeps it: a
    call taken then closes its nameless ring too."""
    assert seen["close_call_key_from_subscribe"] == ["ring", "nameless ring"]


def test_a_call_taken_before_the_subscribe_answer_came_closes_its_nameless_ring_once_it_has(seen):
    """The person signs in to take a call that rang on this device while its sign-in had ended, and takes it before
    the answer to the subscribe (which brings the key) has come: the call's own ring closes at once, the nameless one
    once the answer is there."""
    assert seen["close_call_during_start"] == {"asked": 1, "early": ["ring"], "after": ["ring", "nameless ring"]}


def test_every_page_a_notice_opens_is_kept_for_the_sign_in():
    """A tapped notice's address on the sign-in page (static/js/app.js keepNoticeForSignIn): whatever the vault's worker
    opens is kept and opened after the sign-in, and nothing else is. Mutation: without "#calendar" there, a tapped
    reminder of an event opens the first page after the sign-in: caught."""
    script = r"""
const fs = require('fs');
const read = (name) => fs.readFileSync('static/js/' + name, 'utf8').replace(/\r\n/g, '\n');
const keep = /^function keepNoticeForSignIn\(url\) \{[\s\S]*?^\}\n/m.exec(read('app.js'))[0];
const opens = new Function('return ' + /^const NOTICE_URL = (.*);$/m.exec(read('download-sw.js'))[1])();
const kept = new Function('url', "let _hashForSignIn = '', currentUser = null, _replacing = false, "
    + '_signInReloadStarted = false, authToken = null;' + keep + 'keepNoticeForSignIn(url); return _hashForSignIn;');
const out = {};
for (const url of JSON.parse(process.argv[2])) out[url] = [opens.test(url), kept(url)];
console.log(JSON.stringify(out));
"""
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    pages = [f"/#chat={CID}", "/#rooms", "/#calendar"]
    others = ["/#settings", "/#calendar/x", "https://evil.example/#calendar", "/#chat=../x"]
    run = subprocess.run([node, "-", json.dumps(pages + others)], input=script, cwd=ROOT, capture_output=True,
                         text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout) == {**{url: [True, url[1:]] for url in pages}, **{url: [False, ""] for url in others}}
