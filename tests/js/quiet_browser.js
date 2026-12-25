'use strict';

// One browser that opens the vault again and again, for the tests of the sign-in it makes by itself
// (static/js/quiet-sign-in.js with static/js/sso.js, as shipped). Its tabs share what a browser's tabs share: the
// storage, the cookies, the locks and one clock, which only the test moves; each keeps its own sessionStorage through a
// reload, and a page of it goes when it leaves. The vault and the provider are stand-ins with the rules of the real
// ones: the vault takes a note it gave, the provider knows a person, or says no, or cannot be reached.
//
// `open` is what app.js does with these two scripts as a page loads (its DOMContentLoaded): the provider's answer first,
// then the try. That it does so is tested in the browser (tests/test_ui_sso_quiet_sign_in.py).

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const nodeCrypto = require('crypto');

// The browser's crypto, answered at once: the real one answers from another thread, and the clock would not wait for it.
const crypto = {
    getRandomValues: (array) => nodeCrypto.randomFillSync(array),
    subtle: { digest: async (_name, data) => {
        const sum = nodeCrypto.createHash('sha256').update(Buffer.from(data)).digest();
        return sum.buffer.slice(sum.byteOffset, sum.byteOffset + sum.length);
    } },
};

const STATIC = path.join(__dirname, '..', '..', 'static', 'js');
const read = (name) => fs.readFileSync(path.join(STATIC, name), 'utf8');
const PROVIDER = '11111111-1111-4111-8111-111111111111';
const ANOTHER = '22222222-2222-4222-8222-222222222222';
const MIN = 60 * 1000;
const DAY = 24 * 60 * MIN;

let clock = 1_800_000_000_000;
let timers = [];
let ids = 0;
const settled = async () => { for (let i = 0; i < 25; i += 1) await new Promise((r) => setImmediate(r)); };
async function pass(ms) {
    const end = clock + ms;
    for (;;) {
        await settled();
        const due = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id)[0];
        if (!due) break;
        timers = timers.filter((t) => t !== due);
        clock = Math.max(clock, due.at);
        due.fn();
    }
    clock = end;
    await settled();
}

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

function area(options = {}) {
    const held = new Map();
    return {
        held,
        getItem: (k) => (held.has(k) ? held.get(k) : null),
        setItem: (k, v) => { if (options.full && k.startsWith('dv_quiet_try')) throw new Error('QuotaExceededError'); held.set(k, String(v)); },
        removeItem: (k) => { held.delete(k); },
    };
}

function browser({ withLocks = true, full = false, port = '' } = {}) {
    const b = {
        PROVIDER, ANOTHER, MIN, DAY, pass, settled, now: () => clock,
        local: area({ full }), cookies: new Map(), tabs: [], toasts: [], signIns: 0,
        // The vault: what it gives a page to keep, and how it answers a start with it. `asked` is every request.
        vault: { reachable: true, answers: true, offers: true, provider: PROVIDER, label: 'Contoso', status: 200, asked: [], notes: 0 },
        // The provider: whom it knows (null: nobody), whether it can be reached at all (the browser shows its own page
        // then), and whether it answers (else the page stays where it was, and waits).
        provider: { knows: 'ana', reachable: true, hangs: false, asked: 0 },
    };
    const locks = { held: new Set(), async request(name, options, work) {
        if (locks.held.has(name)) return work(null);
        locks.held.add(name);
        try { return await work({ name }); } finally { locks.held.delete(name); }
    } };

    function answer(status, body) {
        return { ok: status < 300, status, json: async () => body };
    }

    function page(tab, hash) {
        const p = { tab, holds: [], left: null, gone: false };
        const listeners = {};
        const live = (fn) => (...args) => { if (!p.gone) return fn(...args); };
        const ctx = {
            console, crypto, TextEncoder, URL, AbortController, JSON, Math, Object, Array, Promise, String, Number,
            Set, Map, RegExp, Error, Uint8Array, encodeURIComponent,
            btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
            Date: class extends Date { constructor(...a) { super(...(a.length ? a : [clock])); } static now() { return clock; } },
            setTimeout: (fn, ms) => { ids += 1; timers.push({ id: ids, at: clock + (ms || 0), fn: live(fn) }); return ids; },
            clearTimeout: (id) => { timers = timers.filter((t) => t.id !== id); },
            localStorage: b.local, sessionStorage: tab.own,
            navigator: { ...(withLocks ? { locks } : {}), standalone: tab.standalone },
            matchMedia: (q) => ({ matches: !!tab.standalone && q.includes('standalone') }),
            API_BASE: '',
            authToken: null,
            storage: { getItem: (k) => b.local.getItem(k) },
            _tokenClaims: (marker) => {
                try { return JSON.parse(Buffer.from(String(marker).split('.')[1], 'base64').toString()); } catch (_) { return null; }
            },
            _signInHold: (kind, label) => { p.holds.push([kind, label || '']); },
            _signInHoldEnd: () => { p.holds.push(null); },
            showToast: (text) => { b.toasts.push(text); },
            history: { replaceState: () => { ctx.location.hash = ''; } },
            document: {
                getElementById: () => null,
                get cookie() { return [...b.cookies].map(([k, v]) => `${k}=${v}`).join('; '); },
                set cookie(text) {
                    const [pair, ...rest] = text.split('; ');
                    const [k, v] = pair.split('=');
                    if (rest.includes('Max-Age=0')) b.cookies.delete(k); else b.cookies.set(k, v);
                    b.cookieText = text;
                },
            },
            location: {
                hash, pathname: '/', search: '', port, protocol: 'https:', origin: 'https://vault.example', href: 'https://vault.example/',
                assign: () => { throw new Error('a quiet sign-in goes in place of the page'); },
                replace: (url) => { p.left = url; b.onLeave = [...b.local.held]; },
            },
            addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
            // The page's own requests, with the time an answer takes.
            fetch: (url, init) => new Promise((resolve, reject) => {
                b.vault.asked.push({ tab: tab.name, url, body: JSON.parse(init.body), kept: Object.fromEntries(b.local.held), at: clock });
                if (init.signal) init.signal.addEventListener('abort', live(() => reject(new Error('aborted'))));
                if (!b.vault.reachable) { ctx.setTimeout(() => reject(new TypeError('Failed to fetch')), 5); return; }
                if (!b.vault.answers) return;
                ctx.setTimeout(() => resolve(answer(b.vault.status, b.vault.status < 300
                    ? { authorization_url: `https://idp.example/authorize?note=${JSON.parse(init.body).note}` } : { detail: 'no' })), 50);
            }),
            // GET /auth/sso/quiet of a signed-in page.
            apiRequest: (url) => new Promise((resolve, reject) => {
                b.vault.asked.push({ tab: tab.name, url, at: clock });
                ctx.setTimeout(() => {
                    if (!b.vault.reachable) { reject(new Error('no network')); return; }
                    b.vault.notes += 1;
                    resolve(b.vault.offers ? { provider: b.vault.provider, label: b.vault.label, note: `note-${b.vault.notes}` }
                        : { provider: null });
                }, b.vault.slow || 20);
            }),
        };
        ctx.stop = () => { p.left = null; p.stops = (p.stops || 0) + 1; };
        ctx.window = ctx;
        ctx.top = tab.framed ? {} : ctx;
        vm.createContext(ctx);
        ['sso.js', 'quiet-sign-in.js'].forEach((name) => vm.runInContext(read(name), ctx, { filename: name }));
        p.ctx = ctx;
        p.quiet = ctx.QuietSignIn;
        p.event = (type) => (listeners[type] || []).forEach((fn) => fn({ type }));
        // The app is shown for a session: `more` are claims of its marker. The session's own request is answered as well
        // (app.js, loadSessionAccess), which says whether there is a note for it.
        p.signIn = async (more) => {
            b.signIns += 1;
            const marker = `session.${b64({ sub: '7', username: 'ana', is_temporary: false, idp: PROVIDER, sign_in_id: `s-${b.signIns}`, ...more })}.x`;
            b.local.setItem('authToken', marker);
            ctx.authToken = marker;
            p.shown = true;
            p.event('dockvault:signed-in');
            await pass(5);
            if (b.vault.reachable) p.quiet.sessionKnown({ role: 'user', ...(b.vault.offers && (more || {}).idp !== null ? { quiet_sign_in: true } : {}) });
            await pass(1000);
        };
        // The page loaded again with the session running.
        p.shows = async () => { ctx.authToken = b.local.getItem('authToken'); p.shown = true; p.event('dockvault:signed-in');
            p.quiet.sessionKnown(b.vault.offers ? { quiet_sign_in: true } : {}); await pass(1000); };
        // A session ends in this page (app.js, logout), which a new page of the tab replaces.
        p.end = async (asked, reason, code) => {
            p.quiet.ended(asked, reason, code, !!p.shown);
            b.local.removeItem('authToken');
            ctx.authToken = null;
        };
        return p;
    }

    // A tab, and a page in it: `again` is the reload, or the same tab brought back by the browser.
    b.tab = (options) => {
        const tab = { name: `tab ${b.tabs.length + 1}`, own: area(), ...options };
        b.tabs.push(tab);
        tab.open = async (hash = '') => {
            if (tab.page) tab.page.gone = true;
            const p = tab.page = page(tab, hash);
            const back = p.ctx.Sso.takeReturn();
            const no = p.quiet.refused(back);
            if (!no && back && back.kind === 'sso' && back.flow) { await p.signIn(); return p; }
            p.said = no || !back ? null : back.kind;          // what the sign-in screen has to say of it
            if (!back && !b.local.getItem('authToken') && p.quiet.may()) p.quiet.go('');
            await pass(1000);
            // Gone to the provider: it sends the browser back at once, shows its own page, or cannot be reached.
            if (p.left && !b.provider.hangs) {
                b.provider.asked += 1;
                p.gone = true;
                if (!b.provider.reachable) return p;
                return tab.open(b.provider.knows === 'ana' ? '#sso=code' : '#sso-quiet=no');
            }
            return p;
        };
        return tab;
    };
    b.starts = () => b.vault.asked.filter((a) => a.url.startsWith('/auth/sso/') && a.url.endsWith('/quiet') && a.body);
    b.note = () => JSON.parse(b.local.getItem('dv_quiet_note') || 'null');
    // Somebody signed in through the provider with a press, and the note is kept; the session is over by itself since.
    b.usedBefore = async (more) => {
        const tab = b.tab();
        const p = tab.page = page(tab, '');
        await p.signIn(more);
        b.local.removeItem('authToken');
        await pass(12 * 60 * MIN);
        b.vault.asked = [];
        return tab;
    };
    return b;
}

module.exports = { browser, PROVIDER, ANOTHER, MIN, DAY, pass, settled };
