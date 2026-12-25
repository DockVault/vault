'use strict';

// Several tabs of one signed-in browser, for the tests of what keeps a session going (static/js/session-watch.js with
// static/js/live.js, static/js/kept-text.js and the sign-out channel of static/js/app.js, as shipped). The tabs share
// what a browser's tabs share: the storage, the locks (Web Locks), the channels (BroadcastChannel) and one clock, which
// only the test moves. The server is a stand-in that keeps to the server's rules: a renewal ends the token it was
// asked with, ends no later than the sign-in's limit, and is refused at that limit.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { install, Element } = require('./mini_dom.js');

Element.prototype.getClientRects = function rects() { return this.hidden ? [] : [{}]; };

const STATIC = path.join(__dirname, '..', '..', 'static', 'js');
const read = (name) => fs.readFileSync(path.join(STATIC, name), 'utf8');
const SECOND = 1000;
const MIN = 60 * SECOND;
const LIMIT = 'You have been signed in for as long as this vault allows at a stretch; sign in again.';

// ---- one clock for the browser and the server
const START = 1_800_000_000_000;
let clock = START;
let timers = [];
let ids = 0;
const settled = async () => { for (let i = 0; i < 12; i += 1) await new Promise((r) => setImmediate(r)); };
async function pass(ms) {
    const end = clock + ms;
    for (;;) {
        await settled();
        const due = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!due) break;
        timers = timers.filter((t) => t !== due);
        clock = Math.max(clock, due.at);
        if (due.every) timers.push(Object.assign(due, { at: clock + due.every }));
        due.fn();
    }
    clock = end;
    await settled();
}

// ---- the server
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64').replace(/=+$/, '')
    .replace(/\+/g, '-').replace(/\//g, '_');
const claimsOf = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64').toString());

function server({ timeout = 30 * MIN, limit = 24 * 60 * MIN, takes = 50, says = true } = {}) {
    // `loses`: the answer of a renewal never reaches the page, or as something else, once: the vault has renewed.
    const s = { live: new Set(), asked: [], renewals: 0, down: false, refuse: null, loses: '', timeout, made: 0 };
    const at = () => Math.floor(clock / 1000);
    s.extends = () => s.asked.filter((a) => a.what === 'auth/session/extend');
    s.token = (signedIn, more) => {
        const last = signedIn + limit / 1000;
        s.made += 1;
        const token = `session.${b64({ sub: '7', username: 'ana', is_temporary: false, iat: at(),
            exp: Math.min(at() + timeout / 1000, last), auth_time: signedIn, sign_in_id: `s-${signedIn}`,
            ...(says ? { stay_until: last } : {}), ...more })}.${`t${s.made}`.padStart(40, '-')}`;
        s.live.add(token);
        return token;
    };
    const answer = (status, body) => ({ status, ok: status < 300, json: async () => body,
        text: async () => JSON.stringify(body),
        headers: { get: (name) => (name === 'Date' ? new Date(at() * 1000).toUTCString() : null) } });
    // `later`: the clock's time the answer takes. The old session is ended as the request arrives.
    s.fetch = (tab, later) => (url, init) => {
        const token = tab.ctx.authToken;
        const what = String(url).split('/').slice(1).join('/');
        s.asked.push({ tab: tab.name, what, at: clock - START });
        return new Promise((resolve, reject) => {
            if (init && init.signal) init.signal.addEventListener('abort', () => reject(new Error('aborted')));
            if (s.down) { later(() => reject(new Error('no network')), 10); return; }
            let said;
            if (claimsOf(token).exp * 1000 <= clock) said = answer(401, { detail: 'Invalid authentication credentials' });
            else if (!s.live.has(token)) said = answer(401, { detail: 'Session has been terminated. Please login again.' });
            else if (what === 'auth/session/extend') {
                const claims = claimsOf(token);
                if (s.refuse) said = answer(s.refuse.status, { detail: s.refuse.detail });
                else if (at() >= claims.auth_time + limit / 1000) said = answer(403, { detail: LIMIT });
                else {
                    s.live.delete(token);
                    s.renewals += 1;
                    said = answer(200, { session: s.token(claims.auth_time) });
                    const lost = s.loses;
                    s.loses = '';
                    if (lost === 'lost') { later(() => reject(new Error('the line broke')), takes); return; }
                    if (lost) {
                        said.status = lost === 'cut short' ? 200 : 502;
                        said.ok = said.status === 200;
                        said.json = async () => { throw new Error('not what a vault says'); };
                    }
                }
            } else said = answer(200, {});
            later(() => resolve(said), takes);
        });
    };
    return s;
}

// ---- what the browser's tabs share
function browser(vault, { withLocks = true, withChannels = true } = {}) {
    const b = { vault, tabs: [], store: new Map(), channels: [] };
    const locks = { held: [], waiting: [] };
    const release = (one) => { locks.held = locks.held.filter((h) => h !== one); grant(); };
    function grant() {
        for (const one of locks.waiting.slice()) {
            const same = locks.held.filter((h) => h.name === one.name);
            const before = locks.waiting.slice(0, locks.waiting.indexOf(one)).some((w) => w.name === one.name);
            if (before || !(one.mode === 'shared' ? same.every((h) => h.mode === 'shared') : !same.length)) continue;
            locks.waiting.splice(locks.waiting.indexOf(one), 1);
            locks.held.push(one);
            Promise.resolve().then(() => one.fn(one)).then(one.done, one.fail).finally(() => release(one));
        }
    }
    const manager = (tab) => ({
        request: (name, options, fn) => {
            if (typeof options === 'function') { fn = options; options = {}; }
            return new Promise((done, fail) => {
                const one = { name, mode: options.mode || 'exclusive', fn, done, fail, tab };
                if (options.ifAvailable && locks.held.concat(locks.waiting).some((h) => h.name === name)) {
                    Promise.resolve(fn(null)).then(done, fail);
                    return;
                }
                if (options.signal) {
                    options.signal.addEventListener('abort', () => {
                        if (!locks.waiting.includes(one)) return;
                        locks.waiting.splice(locks.waiting.indexOf(one), 1);
                        fail(new Error('aborted'));
                    });
                }
                locks.waiting.push(one);
                grant();
            });
        },
        query: async () => ({ held: locks.held.map((h) => ({ name: h.name })), pending: [] }),
    });

    // ``hand``: somebody does something in the tab, every so often until it is told otherwise.
    b.tab = (name, { token, front = false, scripts = [] } = {}) => {
        const { document: doc } = install();
        const heard = {};
        const tab = { name, front, shown: front, signedOut: [], notices: [], dialogs: 0, open: true, doc, copied: [] };
        const listen = (type, fn) => { (heard[type] = heard[type] || []).push(fn); };
        const later = (fn, ms, every) => {
            ids += 1;
            const one = { id: ids, at: clock + Math.max(0, Number(ms) || 0), every, fn: () => { if (tab.open) fn(); } };
            timers.push(one);
            return ids;
        };
        const cancel = (id) => { timers = timers.filter((t) => t.id !== id); };
        ['session-expiry-modal', 'session-expiry-text', 'session-expiry-seconds', 'session-ring-fill', 'session-stay',
            'session-signout', 'session-call-notice', 'session-call-notice-text', 'session-call-notice-close', 'login-error']
            .forEach((id) => {
                const node = doc.createElement('div');
                node.id = id;
                node.hidden = id === 'session-call-notice';
                doc.body.appendChild(node);
            });
        class Channel {
            constructor(called) { this.called = called; this.heard = []; this.tab = tab; b.channels.push(this); }
            addEventListener(type, fn) { this.heard.push(fn); }
            postMessage(data) {
                const copy = JSON.stringify(data);
                b.channels.filter((c) => c !== this && c.called === this.called && c.tab.open).forEach((c) => {
                    setImmediate(() => c.heard.forEach((fn) => fn({ data: JSON.parse(copy) })));
                });
            }
        }
        const when = class extends Date {
            constructor(...given) { super(...(given.length ? given : [clock])); }
            static now() { return clock; }
        };
        doc.hasFocus = () => tab.front;
        Object.defineProperty(doc, 'visibilityState', { get: () => (tab.shown ? 'visible' : 'hidden') });
        Object.defineProperty(doc, 'hidden', { get: () => !tab.shown });
        doc.addEventListener = listen;
        doc.removeEventListener = (type, fn) => { heard[type] = (heard[type] || []).filter((f) => f !== fn); };
        const ctx = {
            console, Promise, Math, JSON, Map, Set, Object, Array, Number, String, Error, RegExp, isNaN, AbortController,
            Date: when, document: doc, API_BASE: '', isSecureContext: true,
            atob: (s) => Buffer.from(s, 'base64').toString('binary'), TextDecoder, Uint8Array,
            decodeURIComponent, encodeURIComponent, escape, unescape,
            setTimeout: (fn, ms) => later(fn, ms), clearTimeout: cancel,
            setInterval: (fn, ms) => later(fn, ms, ms), clearInterval: cancel, queueMicrotask,
            MutationObserver: class { observe() {} disconnect() {} },
            CustomEvent: class { constructor(type, o) { this.type = type; this.detail = o && o.detail; } },
            localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
            storage: { getItem: (k) => (b.store.has(k) ? b.store.get(k) : null),
                       setItem: (k, v) => b.store.set(k, String(v)), removeItem: (k) => b.store.delete(k) },
            navigator: { userActivation: { hasBeenActive: true }, locks: withLocks ? manager(name) : undefined,
                         clipboard: { writeText: async (text) => { tab.copied.push(text); } } },
            addEventListener: listen,
            removeEventListener: (type, fn) => { heard[type] = (heard[type] || []).filter((f) => f !== fn); },
            dispatchEvent: (event) => (heard[event.type] || []).slice().forEach((fn) => fn(event)),
            Sounds: { context: () => ({ state: 'suspended' }), cue: () => {}, quiet: () => {} },
            Push: { seen: () => {}, on: () => false },
            showError: () => {}, showSuccess: () => {}, showToast: () => {},
            SIGN_OUT_TOLD: 'told',
            // As the page's sign-out does it (static/js/app.js): the texts first, while the page stands, and only for
            // the ends the page keeps them for.
            logout: (how, reason) => {
                tab.kept = ctx.KeptText ? ctx.KeptText.take(how !== 'asked' && ctx._endedByItself(reason)) : [];
                tab.signedOut.push({ how: how || '', reason: reason || '', at: clock - START });
                const ended = ctx.authToken;
                if (how !== 'told') { vault.live.delete(ended); b.store.delete('authToken'); ctx._tellOtherTabsSignedOut(ended, ''); }
                ctx.SessionWatch.disarm();
                ctx.Live.reset();
                ctx.authToken = null;
            },
        };
        if (withChannels) ctx.BroadcastChannel = Channel;
        ctx.window = ctx;
        ctx.globalThis = ctx;
        tab.ctx = vm.createContext(ctx);
        ctx.fetch = vault.fetch(tab, later);
        const run = (source, filename) => new vm.Script(source, { filename }).runInContext(ctx);
        // The page's own word of a sign-out's reasons and its channel, from its source.
        const app = read('app.js');
        const cut = (from, to) => {
            const start = app.indexOf(from);
            const end = app.indexOf(to, start);
            if (start < 0 || end < 0) throw new Error(`app.js no longer has ${from}`);
            return app.slice(start, end);
        };
        run('var authToken = null;', 'page');
        run(cut('const SIGNED_OUT_REASONS = {', '// A message half written when the session ended'), 'app.js (reasons)');
        run(cut('let _signOutChannel = null;', "// The sign-in screen's policy (which identifier"), 'app.js (channel)');
        run(read('live.js'), 'live.js');
        run(read('session-watch.js'), 'session-watch.js');
        scripts.forEach((script) => run(read(script), script));
        const { SessionWatch } = ctx;
        tab.on = (type, event) => {
            (heard[type] || []).slice().forEach((fn) => fn(Object.assign({ isTrusted: true, type }, event)));
        };
        tab.notice = () => (doc.getElementById('session-call-notice').hidden ? ''
            : doc.getElementById('session-call-notice-text').textContent);
        tab.dialog = () => doc.getElementById('session-expiry-modal').classList.contains('active');
        tab.token = () => ctx.authToken;
        tab.press = (id) => doc.getElementById(id).click();
        tab.toFront = () => { b.tabs.forEach((t) => { t.front = t.shown = t === tab; }); tab.on('focus'); };
        tab.close = () => {
            tab.open = false;
            locks.waiting = locks.waiting.filter((w) => w.tab !== name);
            locks.held.filter((h) => h.tab === name).forEach(release);
        };
        b.tabs.push(tab);
        const held = token || b.store.get('authToken');
        ctx.authToken = held;
        b.store.set('authToken', held);
        SessionWatch.armFromToken(held);
        ctx.dispatchEvent({ type: 'dockvault:signed-in' });
        return tab;
    };

    // `ms` go by while somebody presses a key in `tab` every twenty seconds (nobody: null), and what the tabs showed
    // meanwhile is kept: how often a dialog opened, and each notice once.
    b.pass = async (ms, tab, kind = 'keydown') => {
        const end = clock + ms;
        const was = new Map(b.tabs.map((t) => [t, t.dialog()]));
        while (clock < end) {
            if (tab && tab.open && (clock - START) % (20 * SECOND) === 0) tab.on(kind);
            await pass(Math.min(SECOND, end - clock));
            b.tabs.forEach((t) => {
                if (t.dialog() && !was.get(t)) t.dialogs += 1;
                was.set(t, t.dialog());
                const notice = t.notice();
                if (notice && !t.notices.some((n) => n.text === notice)) t.notices.push({ text: notice, at: clock - START });
            });
        }
    };
    return b;
}

module.exports = { MIN, SECOND, LIMIT, START, browser, server, pass, settled, claimsOf, now: () => clock,
    out: (o) => { process.stdout.write(JSON.stringify(o)); process.exit(0); } };
