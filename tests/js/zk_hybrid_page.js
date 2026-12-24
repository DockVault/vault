#!/usr/bin/env node
'use strict';

// The page's own code around a person's post-quantum key, run whole: the functions of static/js/app.js that unlock,
// set up, change, export and restore the account key, lifted out as they are shipped, with static/js/zk-hybrid-page.js,
// static/js/zk-hybrid-keys.js and the page's crypto library. The server is the one of zk_hybrid_keys.js, reached
// through a fetch() that answers as the network does. The dialogs are answered by their titles, and the window of the
// set-up (static/js/key-set-up.js, whole) by its step and form: static/js/key-window.js, which draws it, is not here.
//
// Reads {"run": [names]} on stdin and writes the outcome of each scenario below.

const fs = require('fs');
const path = require('path');
const { randomUUID, createHash, createPublicKey, webcrypto } = require('crypto');
const { Server, refusal, realLibrary, realChecks, USER } = require('./zk_hybrid_keys.js');

const js = path.resolve(__dirname, '../../static/js');
const app = fs.readFileSync(path.join(js, 'app.js'), 'utf8').replace(/\r\n/g, '\n');
const glue = fs.readFileSync(path.join(js, 'zk-hybrid-page.js'), 'utf8');
const keySetUp = fs.readFileSync(path.join(js, 'key-set-up.js'), 'utf8');
const ZkHybridKeys = require(path.join(js, 'zk-hybrid-keys.js'));
/** What the flows ask of the library, but for giving a key up. */
const USED = [...new Set(Array.from(fs.readFileSync(path.join(js, 'zk-hybrid-keys.js'), 'utf8')
    .matchAll(/\blib\.(\w+)\(/g), m => m[1]))].filter(name => !name.startsWith('forget'));

/**
 * No clock says here when something is over: on a busy computer any time is too short. Node says when nothing is left
 * to do: no answer, no derivation and no pause on its way. Then come, one after the other as long as somebody waits
 * for it: the set-up's window, which has waited long enough for an answer (patience), the person's answers to the open
 * dialogs, the look at what a run left (settled), and the end of what waits for something that never comes (never).
 */
// PATIENCE_MS and SLOW_MS in static/js/key-set-up.js, and what openEncryptionKeyModal in static/js/app.js waits.
const LONG_FOR_THE_WINDOW = [3000, 400, 600];
const standstill = { patience: [], answer: [], settled: [], never: [] };
const waitFor = which => new Promise((resolve) => { standstill[which].push(resolve); });
const settled = () => waitFor('settled');
const never = () => waitFor('never').then(() => 'never ends');
let running = null;
process.on('beforeExit', () => {
    const next = Object.values(standstill).find(waiting => waiting.length);
    if (next) {
        setImmediate(() => next.splice(0).forEach(go => go()));
    } else if (running) {
        process.stderr.write(`${running}: never ends`);
        process.exit(1);
    }
});

/**
 * One passphrase, one salt and one number of rounds give one key, so each is derived once: six of seven derivations
 * here ask for one again, and with all of them a run took over three minutes of four processors on Windows. A key that
 * was derived before comes in a later turn too, as an answer of the browser does.
 */
(function deriveOnce() {
    const subtle = Object.getPrototypeOf(webcrypto.subtle);
    const { importKey, deriveKey } = subtle;
    const typed = new WeakMap();        // the passphrase of each key that was made of one
    const made = new Map();
    const hex = data => Buffer.from(data.buffer || data, data.byteOffset || 0, data.byteLength).toString('hex');
    subtle.importKey = async function (form, data, algorithm, ...rest) {
        const key = await importKey.call(this, form, data, algorithm, ...rest);
        if ((algorithm.name || algorithm) === 'PBKDF2') typed.set(key, hex(data));
        return key;
    };
    subtle.deriveKey = async function (algorithm, key, ...wanted) {
        if (algorithm.name !== 'PBKDF2' || !typed.has(key)) return deriveKey.call(this, algorithm, key, ...wanted);
        const name = JSON.stringify([typed.get(key), hex(algorithm.salt), algorithm.iterations, algorithm.hash, wanted]);
        if (made.has(name)) await new Promise(setImmediate);
        else made.set(name, deriveKey.call(this, algorithm, key, ...wanted));
        return made.get(name);
    };
}());

/** A function of app.js, as it is shipped. */
function shipped(name) {
    const at = app.search(new RegExp(`^(async )?function ${name}\\(`, 'm'));
    if (at < 0) throw new Error(`no function ${name}`);
    const line = app.slice(at, app.indexOf('\n', at));
    return line.endsWith('}') ? `${line}\n` : app.slice(at, app.indexOf('\n}\n', at) + 3);
}

/** A constant of app.js, as it is shipped. */
function constant(name) {
    const at = app.indexOf(`\nconst ${name} = `) + 1;
    if (!at) throw new Error(`no constant ${name}`);
    return `${app.slice(at, app.indexOf(';\n', at) + 1)}\n`;
}

const SHIPPED = ['ZK_MISMATCH_SENTENCE', 'ZK_AUTH_SENTENCE', 'SET_UP_TWO_FACTOR', 'zkState', 'BUSY_RETRIES',
    'BUSY_WAIT_MOST_MS', 'LISTS_ASKED_AGAIN', 'LIST_KEPT_MOST', '_listsKept'].map(constant).join('') + [
    'authHeaders', '_listKept', '_keepList', '_consoleAddress',
    'apiRequest', '_apiRequestNow', '_fetchWhenFree', 'vaultHeaderNames', '_zkLeftBehind',
    '_zkSteps', 'zkResetKeys', 'zkEnsureUnlocked',
    'zkFetchPrivateEnvelope', 'notesKeyIs', '_zkUnlockOnce', 'zkRegisterNewKeypair', 'zkChangePassphrase', 'zkExportRecoveryKey',
    'zkRestoreFromRecoveryKey', 'zkPutPrivateEnvelope', 'zkWrapPrivateKey', 'zkIsPossessionChallengeRefusal',
    'errorKind', 'safeMessageForCode', 'isCodedCryptoError', 'formatBytes', 'zkBeside', 'refreshEncryptionKeyStatus',
    'zkIsPublicHalfOf', 'showOwnSecurityCode',
    'openEncryptionKeyModal', 'openKeySetUp', 'zkAskNewPassphrase', 'zkServerKeyName',
].map(shipped).join('');

/** What the server calls an account key: as register_public_key() in app/api/ecc_router.py makes it. */
function nameOf(pem) {
    const { x, y } = createPublicKey(pem).export({ format: 'jwk' });
    const odd = Buffer.from(y, 'base64url').at(-1) & 1;
    return createHash('sha256').update(Buffer.concat([Buffer.of(2 + odd), Buffer.from(x, 'base64url')])).digest('hex')
        .slice(0, 16);
}

/** The server with the routes an account begins with, its list of vaults and the keys of those. */
class Account extends Server {
    /** `sent`: every account key that was sent, whether it arrives or not. */
    async request(route, options = {}) {
        if (route === '/ecc/keys/register') (this.sent = this.sent || []).push(JSON.parse(options.body).public_key);
        return super.request(route, options);
    }

    async answer(method, route, body, proof) {
        const at = `${method} ${route}`;
        if (at === 'GET /ecc/keys/public' && !this.pem) return { has_keypair: false };
        if (at === 'GET /ecc/keys/private' && !this.pem) return { has_keypair: false };
        if (at === 'POST /ecc/keys/register/challenge') return this.challenge('register');
        if (at === 'POST /ecc/keys/register') {
            if (this.pem) throw refusal(409, undefined, 'There is a key already.');
            const given = JSON.parse(body);
            this.spend(given.pop.challenge_id, 'register');
            this.pem = given.public_key;
            this.text = given.encrypted_private_key;
            return { message: 'stored', user_id: USER, fingerprint: nameOf(this.pem), key_id: `key_${USER}` };
        }
        if (at === 'GET /vaults' && this.vaults) return this.vaults;
        const [, vault, epoch] = /^GET \/ecc\/vaults\/([^/]+)\/keys\?key_version=(\d+)$/.exec(at) || [];
        if (vault) return (this.vaultKeys || {})[`${vault} ${epoch}`] || { has_access: false };
        return super.answer(method, route, body, proof);
    }
}

/**
 * One tab. `says` answers the dialogs by title, and the set-up's window by its step and form: with an answer or a list
 * of them in turn. One it does not name ends the run, except where `stopAt` signs the person out first. `events` lists
 * every dialog, step and request in order, `calls` every use of the library by the flows; `stopIn` signs the person out
 * as that one begins. `lacks` is the file of the post-quantum key that did not load, 'page' or 'keys'.
 */
function tab(server, says = {}, { lib = realLibrary(), stopAt = null, stopIn = null,
    passphraseRule = () => null, lacks = null } = {}) {
    const events = [];
    const shown = [];
    const files = [];
    const headers = [];
    const waits = [];
    const again = [];   // each question that came back, with the reason in its window
    const drawn = [];   // the set-up's window, each time it was drawn
    const wrong = [];   // the errors under its fields
    const alive = new Set();
    const make = lib.hybridKeyOfEnvelope.bind(lib);
    lib.hybridKeyOfEnvelope = async (...args) => { const key = await make(...args); alive.add(key); return key; };
    const drop = lib.forgetHybridKey.bind(lib);
    lib.forgetHybridKey = async (key) => { await drop(key); alive.delete(key); };
    // The bytes of every private key an envelope gave.
    const secrets = [];
    const openV2 = lib._openPrivateEnvelopeV2.bind(lib);
    lib._openPrivateEnvelopeV2 = async (...args) => {
        const opened = await openV2(...args);
        secrets.push(...opened.records.map(r => r.secret));
        return opened;
    };
    const calls = [];
    for (const name of USED) {
        const real = lib[name].bind(lib);
        lib[name] = (...args) => {
            const use = calls.push(name);
            const done = real(...args);
            if (stopIn === use) {
                p.signOut();
                stop();
            }
            return done;
        };
    }
    const left = {};
    const p = { status: { inside: [], appendChild(e) { this.inside.push(e); },
        replaceChildren(...lines) { this.inside = lines; } },
    button: { style: {} }, open: false, modal: { querySelector: () => null, classList: {
        add() { p.open = true; }, remove() { p.open = false; }, contains: () => p.open } } };
    const elements = { 'encryption-key-status': p.status, 'encryption-key-setup-btn': p.button,
        'encryption-key-modal': p.modal };
    let stop;
    p.stopped = new Promise((resolve) => { stop = resolve; });
    const event = (name) => {
        events.push(name);
        if (p.at) p.at(name);
        if (stopAt === events.length) {
            p.signOut();
            stop();
        }
    };
    const dialog = (kind, message, title, problem = null) => {
        shown.push([kind, title, message]);
        if (problem) again.push([title, problem]);
        event(`${kind}: ${title}`);
        if (stopAt !== null && events.length >= stopAt) return Promise.resolve(kind === 'ask' ? null : false);
        return answered(title);
    };
    const answered = (title) => {
        const given = says[title];
        if (given === undefined) return Promise.reject(new Error(`nobody answers: ${title}`));
        left[title] = left[title] || (Array.isArray(given) ? given.slice() : null);
        const one = left[title] ? left[title].shift() : given;
        if (one === undefined) return Promise.reject(new Error(`nobody answers any more: ${title}`));
        // A person takes a moment, in which what was asked beside the question is answered, if it ever is.
        return waitFor('answer').then(() => (typeof one === 'function' ? one(p, server) : one));
    };
    let heard = null;       // the window of the set-up that is open
    const keyWindow = {
        draw(view, act) {
            const name = view.form ? `${view.at} ${view.form}` : view.at;
            const mine = { name, steps: view.steps, parts: { ...view.parts }, from: view.from, why: view.why,
                busy: !!view.busy, failed: !!view.failed, says: view.says ? [view.says.kind, view.says.text] : null };
            drawn.push(mine);
            heard = act;
            if (view.busy || view.form === 'working') return;
            event(`step: ${name}`);
            if (stopAt !== null && events.length >= stopAt) return;
            answered(name).then((did) => { if (heard && drawn[drawn.length - 1] === mine) act(did); },
                (e) => { p.nobody = e.message; });
        },
        wrong(errors) { wrong.push(...Object.entries(errors)); },
        empty: () => false,
        close() {
            const act = heard;
            heard = null;
            if (act) act({ press: 'close' });
        },
    };
    p.held = [];        // what a part of the window said when its top was told to stay, before it said more
    const Dialogs = { holdTop(part) { p.held.push(part.inside.map(line => line.textContent)); } };
    const env = {
        ECCCryptoLibrary: function none() {}, ZkHybridKeys: lacks === 'keys' ? undefined : ZkHybridKeys,
        API_BASE: '', window: { KeyWindow: keyWindow, Dialogs }, Dialogs, KeyWindow: keyWindow,
        state: { allVaults: [] },
        console: { log() {}, warn() {}, error(...said) { shown.push(['console', said.join(' ')]); } },
        eccLib: () => lib,
        takeAhead: () => null,          // nothing was asked for ahead: every question goes to the server
        fetch: async (url, options) => {
            headers.push([url, options.headers['X-DV-Crypto']]);
            event(`${options.method || 'GET'} ${url.replace(/[0-9a-f-]{36}/, 'ID')}`);
            let status = 200;
            let body;
            let wait = null;
            try {
                body = await server.request(url, options);
            } catch (e) {
                if (!e.status) throw e;
                status = e.status;
                body = { detail: e.detail || e.message, reason: e.reason, envelope_sha256: e.envelopeSha256 };
                wait = e.retryAfterMs ? String(e.retryAfterMs / 1000) : null;
            }
            const page = body === undefined;
            return { ok: status < 400, status, text: async () => (page ? '<h1>Sign in</h1>' : JSON.stringify(body)),
                headers: { get: name => ({ 'content-type': page ? 'text/html' : 'application/json',
                    'Retry-After': wait }[name] || null) } };
        },
        showPrompt: (message, title, { problem }) => dialog('ask', message, title, problem),
        showConfirm: (message, title, typed, button) => dialog('confirm', message + (typed ? ` [${typed}]` : '')
            + (button ? ` <${button}>` : ''), title),
        showWarning: message => shown.push(['warning', message]),
        showToast: (message, type, ms) => shown.push(['warning', message, ms]),
        showPermissionDenied: message => shown.push(['denied', message]),
        showSuccess: message => shown.push(['success', message]), showInfo: message => shown.push(['info', message]),
        showError: message => shown.push(['error', message]),
        zkPassphraseProblem: passphraseRule, zkNudgeWeakPassphrase() {}, zkAfterUnlock() {}, clientTasksAt() {},
        // The person closes the window that asks for a second factor.
        requestStepUpReceipt: async () => null,
        zkKeyIsOpen() { p.armed = (p.armed || 0) + 1; },
        zkReleaseEnvelopeHold: async () => { server.releases += 1; server.heldBack = false; },
        _retryAfterMs: value => (value ? Number(value) * 1000 : null), noteVaultRefusal: async () => {},
        parseServerTime: text => new Date(text),
        setTimeout: (work, ms) => {
            if (LONG_FOR_THE_WINDOW.includes(ms)) return waitFor('patience').then(work);
            waits.push(ms);
            return setTimeout(work, 1);
        },
        clearTimeout() {},
        URL: { createObjectURL: blob => blob.parts.join(''), revokeObjectURL() {} },
        zkKeyFingerprint: async () => (p.fingerprint ? p.fingerprint() : null),
        notifOwnKeys: new Set(),
        Blob: function Blob(parts) { this.parts = parts; },
        document: {
            createElement: () => ({ style: {}, inside: [], remove() {}, appendChild(e) { this.inside.push(e); },
                setAttribute(name, value) { this[name] = value; },
                addEventListener(kind, does) { this[`on${kind}`] = does; },
                append(...all) { this.inside.push(...all); }, replaceChildren(...all) { this.inside = all; },
                click() { files.push([this.download, this.href]); } }),
            body: { appendChild() {} },
            getElementById: id => elements[id] || null,
        },
    };
    const names = Object.keys(env);
    Object.assign(p, new Function(...names, `
        let authToken = 'session.x.y', _sessionsEnded = 0, _zkUnlockInFlight = null, _zkSignOuts = 0;
        let _encryptionKeyDraws = 0, _zkIdleLockMinutes = 0;
        ${SHIPPED}
        ${lacks === 'page' ? '' : glue.replace("'use strict';", '')}
        ${keySetUp}
        var KeySetUp = window.KeySetUp;
        let looked = null;
        const look = typeof zkHybridAfterUnlock === 'function' && zkHybridAfterUnlock;
        if (look) zkHybridAfterUnlock = (passphrase) => { looked = look(passphrase); return looked; };
        return {
            zkState, zkEnsureUnlocked, zkRegisterNewKeypair, zkChangePassphrase, zkExportRecoveryKey,
            zkRestoreFromRecoveryKey, zkResetKeys, refreshEncryptionKeyStatus, safeMessageForCode, isCodedCryptoError,
            openEncryptionKeyModal, setUp: how => KeySetUp.open(how),
            lock() { zkResetKeys(); },
            looked: () => looked, apiRequest,
            signOut() {
                zkResetKeys();
                _zkSignOuts += 1;
                _sessionsEnded += 1;
                _zkUnlockInFlight = null;
                KeySetUp.reset();
            },
        };`)(...names.map(name => env[name])));
    const inMemory = () => alive.size + secrets.filter(s => s.some(b => b)).length;
    return Object.assign(p, { left: inMemory, server, events, calls, shown, files, headers, waits, again, lib, drawn,
        wrong,
        state: env.state,
        titles: () => events.filter(e => /^(ask|confirm): /.test(e)),
        steps: () => events.filter(e => e.startsWith('step: ')).map(e => e.slice(6)),
        // What the window said at the top of a step, but for what it says while the work goes on.
        told: () => drawn.filter(d => d.says && !d.busy).map(d => d.says[1]),
        read: () => shown.filter(([kind]) => kind === 'confirm').map(([, , text]) => text),
        warned: () => shown.filter(([kind]) => kind === 'warning').map(([, text]) => text) });
}

/** What a run came to, as the page's callers would say it. */
async function run(p, flow, work) {
    try {
        const got = await Promise.race([work().then(() => 'done'), never()]);
        return p.nobody || got;
    } catch (e) {
        return p.isCodedCryptoError(e) ? p.safeMessageForCode(e.code, flow) : e.message;
    }
}

/** What a person does in the window of the set-up: its buttons, and what stands in the fields then. */
const MAIN = { press: 'main' };
const OTHER = { press: 'other' };       // the button beside it: "Cancel" at the first step, then "Later"
const typed = (one, again = one) => ({ ...MAIN, new: one, again });
const NEW_KEY = { passphrase: typed('old'), 'file new': OTHER, done: MAIN };
const SAVE_KIT = { 'file new': typed('recovery'), 'file saved': MAIN, done: MAIN };
const RULE = text => (text === 'short' ? 'The passphrase is too short.' : null);
const UNLOCK = { 'Unlock encryption key': 'old' };
const CHANGE = { 'Change passphrase': 'old', 'New passphrase': 'new', 'Confirm new passphrase': 'new' };
const SAME_KIT = { ...SAVE_KIT, 'file new': [typed('old'), typed('recovery')] };
const EXPORT = { ...SAVE_KIT, 'file export': { ...typed('recovery'), current: 'old' } };
const EARLY = 'post-quantum choice';
const [NOW, NOT_NOW] = ['now', 'later'].map(choice => ({ ...MAIN, choice }));
const RESTORE = { 'Restore access': 'recovery', 'New passphrase': 'new', 'Confirm new passphrase': 'new' };

const checks = realChecks(realLibrary());
const cannot = refusal(503, 'crypto-unavailable', 'The vault cannot do this right now.');
/** A write that needs a second factor, and the person has none or does not give it. */
const secondFactor = reason => (n, m) => (m === 'PUT' ? Object.assign(refusal(403), {
    detail: { second_factor_required: true, action: 'account.encryption_key.replace', reason, methods: ['totp'] },
}) : null);
const rows = server => server.rows.map(r => `${r.generation} ${r.status}`);
const formatOf = text => (JSON.parse(text).v === 2 ? 'v2' : 'earlier');

/** The flows without the page around them. */
const flowsOf = server => ZkHybridKeys.create({ lib: realLibrary(), request: (r, o) => server.request(r, o),
    pause() {}, release() {}, ask: {} });

/** An account with its key; `hybrid` with a post-quantum key too, and the recovery files the person saved. */
let made = null;
function originals() {
    made = made || (async () => {
        const plain = new Account(checks, { older: true });
        await tab(plain, NEW_KEY).setUp();
        const early = tab(plain, EXPORT);
        await early.setUp({ at: 'file' });
        const full = new Account(checks, { pem: plain.pem, text: plain.text });
        const p = tab(full, { ...CHANGE, ...EXPORT });
        // The key is made as a set-up does it.
        await flowsOf(full).setUp('old');
        await p.setUp({ at: 'file' });
        return { plain, full, files: { early: early.files[0][1], newest: p.files[0][1] } };
    })();
    return made;
}

async function account({ hybrid = true, ...given } = {}) {
    const { plain, full, files } = await originals();
    const from = hybrid ? full : plain;
    const server = new Account(checks, { pem: from.pem, text: from.text, last: hybrid ? 1 : 0,
        rows: hybrid ? from.rows.map(r => ({ ...r })) : [], ...given });
    return { server, files };
}

/** An account whose key was begun, by a page that was closed before the end. */
async function begun() {
    return { rows: (await originals()).full.rows.map(r => ({ ...r, status: 'pending-pop', kit: null })) };
}

/** What the key window's line about the post-quantum key holds, a button last. */
const lineOf = p => (p.status.inside.find(e => e.inside.length && e.inside[0].textContent !== 'Security code: ')
    || { inside: [] }).inside;
const FINISH = 'Finish it now';
const theButton = p => lineOf(p).find(e => e.textContent === FINISH);

/** A library whose answer to the server's challenge is not in use yet: the last step on the way to a key. */
function partMissing(lib) {
    const set = lib._crypto();
    lib._crypto = () => ({ ...set, hybridKem: (use) => {
        if (use === 'proof.possession') lib._fail('CRYPTO_UNAVAILABLE', 'provider.reserved');
        return set.hybridKem(use);
    } });
    return lib;
}

const scenarios = {
    async setUp() {
        const out = {};
        const from = async (name, given, says, how = {}) => {
            const server = new Account(checks, given);
            const lib = realLibrary();
            if (how.noLibrary) lib.pqLoader = async () => { throw new Error('blocked'); };
            if (how.cannot) partMissing(lib);
            if (how.anotherTab) {
                const answer = server.request.bind(server);
                let began = false;
                server.request = async (route, options) => {
                    if (route === '/ecc/keys/hybrid' && server.pem && !began) {
                        began = true;
                        await flowsOf(server).setUp('old');
                    }
                    return answer(route, options);
                };
            }
            const p = tab(server, { ...NEW_KEY, ...says }, { lib, ...(how.rule ? { passphraseRule: RULE } : {}) });
            const got = await run(p, 'unlock', () => p.setUp());
            const opens = async (text) => {
                const one = tab(server, { 'Unlock encryption key': text });
                return await run(one, 'unlock', () => one.zkEnsureUnlocked()) === 'done';
            };
            out[name] = { got, steps: p.steps(), told: p.told(), wrong: p.wrong, rows: rows(server),
                opensWith: how.opens ? [await opens('old'), await opens('new')].map((is, i) => is && ['old', 'new'][i])
                    .filter(Boolean) : null,
                format: server.text ? formatOf(server.text) : null, asked: p.titles(),
                parts: (p.drawn.filter(d => d.name === 'done').pop() || {}).parts,
                why: (p.drawn.filter(d => d.name === 'done').pop() || {}).why,
                corner: p.shown.filter(([kind]) => kind !== 'console').map(([, text]) => text),
                stands: p.drawn.filter(d => d.failed && !d.busy).map(d => d.parts),
                days: p.drawn.filter(d => d.failed && !d.busy).map(d => d.from || null),
                proofs: p.events.filter(e => e === 'POST /ecc/keys/hybrid/pop').length,
                sent: [(server.sent || []).length, new Set(server.sent).size],     // how often, and how many keys
                unlocked: !!p.zkState.privateKey, warned: p.warned(), left: p.left(), files: p.files.map(f => f[0]),
                acknowledged: server.rows.some(r => !!r.kit),
                console: p.shown.filter(([kind]) => kind === 'console').map(([, text]) => text),
                kit: p.files.length ? lib.parseRecoveryKitFile(p.files[0][1]).kit.version : null,
                named: p.headers.every(([url, reads]) => reads === (url.startsWith('/ecc/') ? '0x0503' : undefined)) };
        };
        const AGAIN = 'post-quantum again';
        const { plain: theirs } = await originals();
        // The answer to the registration, once; with `andAfter` the look at what is stored gets none either.
        const lost = (when, andAfter = false) => function fault(n, m, r) {
            if (this.told || (r !== '/ecc/keys/register' && !(this.once && r === '/ecc/keys/public'))) return null;
            if (this.once) this.told = true;
            else {
                this.once = true;
                this.told = !andAfter;
                return when;
            }
            return 'before';
        };
        const WAITING = { state: 'waiting', offered: true, ends: '2027-01-24T00:00:00Z' };
        const PART = { press: 'part', part: 'post-quantum' };
        // From the first proof on nothing is answered, until the person's press named by answeringAgain().
        const silentAfterTheProof = (when = 'after') => ({ fault(n, m, r) {
            if (this.back) return null;
            if (r.endsWith('/pop')) {
                this.silent = true;
                return when;
            }
            return this.silent ? 'before' : null;
        } });
        const answeringAgain = did => (p, server) => {
            server.back = true;
            return did;
        };
        await Promise.all([
            from('made at once', {}, SAVE_KIT),
            from('typed differently', { older: true }, { passphrase: [typed('new', 'newer'), typed('old')] }),
            from('refused by the rule', { older: true }, { passphrase: [typed('short'), typed('old')] },
                { rule: true }),
            from('refused by the rule, then cancelled', { older: true }, { passphrase: [typed('short'), OTHER] },
                { rule: true }),
            from('one passphrase for both', {}, SAME_KIT),
            from('one passphrase for both, then later', {}, { 'file new': [typed('old'), OTHER] }),
            from('made by another tab', {}, SAVE_KIT, { anotherTab: true }),
            from('no recovery key now', {}, {}),
            from('file not found again', {}, { ...SAVE_KIT, 'file saved': { press: 'later' } }),
            from('the file once more', {}, { ...SAVE_KIT, 'file saved': [OTHER, MAIN] }),
            from('chosen early', { state: 'waiting', offered: true }, { ...SAVE_KIT, [EARLY]: NOW }),
            from('not chosen', { state: 'waiting', offered: true }, { [EARLY]: NOT_NOW }),
            from('neither chosen', { state: 'waiting', offered: true }, { [EARLY]: [MAIN, NOT_NOW] }),
            from('off', { state: 'off' }, {}),
            from('older server', { older: true }, {}),
            from('without the library', {}, { [AGAIN]: OTHER }, { noLibrary: true }),
            from('a part does not work', {}, {}, { cannot: true }),
            from('a part does not work, offered early', { state: 'waiting', offered: true }, {}, { cannot: true }),
            from('refused', { fault: (n, m, r) => (r === '/ecc/keys/hybrid' && m === 'POST'
                ? refusal(409, 'pq-key-writes-off', 'Not made here now.') : null) }, { [AGAIN]: OTHER }),
            from('refused once', { fault(n, m, r) {
                if (!r.endsWith('/pop') || this.once) return null;
                this.once = true;
                return refusal(403, undefined, 'Forbidden');
            } }, { ...SAVE_KIT, [AGAIN]: MAIN }),
            from('the answer about the key is lost', { fault(n, m, r) {
                if (!r.endsWith('/pop') || this.once) return null;
                this.once = true;
                return 'after';
            } }, SAVE_KIT),
            from('busy for long, made', { fault(n, m, r) {
                if (!r.endsWith('/pop')) return null;
                this.lost = refusal(503, undefined, 'busy', { retryAfterMs: 90000 });
                return 'after';
            } }, {}),
            from('busy for long, not made', { fault: (n, m, r) => (r.endsWith('/pop')
                ? refusal(503, undefined, 'busy', { retryAfterMs: 90000 }) : null) }, { [AGAIN]: OTHER }),
            from('the server cannot, before the key', { fault: (n, m, r) => (r === '/ecc/keys/hybrid' && m === 'POST'
                ? cannot : null) }, { [AGAIN]: OTHER }),
            from('the server cannot, at the end', { fault: (n, m, r) => (r.endsWith('/pop') ? cannot : null) },
                { [AGAIN]: OTHER }),
            from('refused at the end', { fault: (n, m, r) => (r.endsWith('/pop')
                ? refusal(409, 'something-new', 'Not made here now.') : null) }, { [AGAIN]: OTHER }),
            from('the check of the key cannot be read', { possession: async () => (
                { challenge_id: randomUUID(), expires_at: 1766400000, sealed_challenge: 'x' }) }, { [AGAIN]: OTHER }),
            from('the note of the file is lost', { fault: (n, m, r) => (r.endsWith('/statements') ? 'before' : null) },
                { ...SAVE_KIT, 'file saved': [MAIN, { press: 'later' }] }),
            from('the note of the file is lost once', { fault(n, m, r) {
                if (!r.endsWith('/statements') || this.once) return null;
                this.once = true;
                return 'before';
            } }, { ...SAVE_KIT, 'file saved': [MAIN, MAIN] }),
            from('a page in place of the note of the file', { fault(n, m, r) {
                if (!r.endsWith('/statements') || this.once) return null;
                this.once = true;
                return 'page';
            } }, { ...SAVE_KIT, 'file saved': [MAIN, MAIN] }),
            // The post-quantum key: neither its last answer comes nor one to the question after it.
            from('no answer at all, then one', silentAfterTheProof(), { [AGAIN]: answeringAgain(MAIN) }),
            from('no answer at all, twice, then one', silentAfterTheProof(),
                { [AGAIN]: [MAIN, answeringAgain(MAIN)] }),
            from('no answer at all, then later', silentAfterTheProof(), { [AGAIN]: OTHER }),
            from('no answer at all, the file after it', silentAfterTheProof(), { 'file new': typed('recovery'),
                'file saved': { press: 'later' }, [AGAIN]: answeringAgain(OTHER), done: [PART, MAIN] }),
            from('no answer at all, begun and not finished', silentAfterTheProof('before'),
                { ...SAVE_KIT, [AGAIN]: answeringAgain(MAIN) }),
            from('no answer at all, locked there', silentAfterTheProof(), { 'file export': OTHER, [AGAIN]: [
                (p) => { setTimeout(() => p.lock(), 20); return new Promise(() => {}); }, answeringAgain(MAIN)] }),
            from('no answer at all, after the file', { ...silentAfterTheProof(), ...WAITING },
                { ...SAVE_KIT, [EARLY]: [NOT_NOW, NOW], 'post-quantum unlock': { ...MAIN, current: 'old' },
                    [AGAIN]: OTHER, done: [PART, answeringAgain(PART), MAIN] }),
            from('added on another device after the file', { ...WAITING }, { ...SAVE_KIT, [EARLY]: NOT_NOW, done: [
                async (p, server) => {
                    server.state = 'ready';
                    await flowsOf(server).setUp('old');
                    return PART;
                }, MAIN] }),
            from('the change cannot be looked at', { fault(n, m, r) {
                if (m === 'PUT' && !this.once) {
                    this.once = true;
                    return 'before';
                }
                if (r !== '/ecc/keys/private' || !this.once || this.seen) return null;
                this.seen = true;
                return 'before';
            } }, { ...SAVE_KIT, [AGAIN]: MAIN }),
            // The account key itself: an answer that never came, before and after the server stored it.
            from('a page in place of the account key', { older: true, fault: lost('page') },
                { passphrase: [typed('old'), typed('old')] }, { opens: true }),
            from('the account key stored, and a page for an answer', { older: true, fault: lost('page after') }, {},
                { opens: true }),
            from('the answer about the account key is lost', { older: true, fault: lost('after') }, {},
                { opens: true }),
            from('the account key does not arrive', { older: true, fault: lost('before') },
                { passphrase: [typed('old'), typed('old')] }, { opens: true }),
            from('it had arrived, and another passphrase is entered', { older: true, fault: lost('after', true) },
                { passphrase: [typed('old'), typed('new')] }, { opens: true }),
            // The vault lost its database as it stored the key, and cannot tell whether it did: not known, as above.
            from('it may have arrived, and another passphrase is entered', { older: true, fault: lost('after', true),
                lost: refusal(503, 'database-unsure', 'It cannot tell whether it was saved.') },
                { passphrase: [typed('old'), typed('new')] }, { opens: true }),
            from('it had not, and another passphrase is entered', { older: true, fault: lost('before') },
                { passphrase: [typed('old'), typed('new')] }, { opens: true }),
            // The vault is too busy for one step of it, once.
            ...['/ecc/keys/register/challenge', '/ecc/keys/register'].map(route => from(`busy at ${route}`,
                { older: true, fault(n, m, r) {
                    if (r !== route || this.once) return null;
                    this.once = true;
                    return refusal(503, undefined, 'The vault is busy with this right now. Try again in a moment.');
                } }, { passphrase: [typed('old'), typed('old')] }, { opens: true })),
            from('another tab made one', { older: true, fault(n, m, r) {
                if (r !== '/ecc/keys/register' || this.pem) return null;
                Object.assign(this, { pem: theirs.pem, text: theirs.text });
                return refusal(409, undefined, 'There is a key already.');
            } }, { 'file export': OTHER }),
        ]);
        return out;
    },

    async unlock() {
        const out = {};
        const from = async (name, given, says = UNLOCK, first = null, lib = realLibrary()) => {
            const { server } = await account(given);
            if (given.silent) {
                const answer = server.request.bind(server);
                server.request = (route, options) => (route.startsWith(given.silent) ? new Promise(() => {})
                    : answer(route, options));
            }
            const p = tab(server, says, { lib });
            if (first) await first(p);
            const got = await run(p, 'unlock', () => p.zkEnsureUnlocked());
            const atOnce = !!p.zkState.privateKey;
            if (!given.silent) await p.looked();
            await settled();
            out[name] = { got, atOnce, format: formatOf(server.text),
                unlocked: !!p.zkState.privateKey, warned: p.warned(), rows: rows(server),
                writes: p.events.filter(e => /^(POST|PUT) /.test(e)),
                titles: p.titles().slice(1), left: p.left(),
                console: p.shown.filter(([k]) => k === 'console').length };
        };
        const { plain, full } = await originals();
        const bare = plain.text;
        // Another page's set-up, which ends at its first write to this route.
        const cut = at => async ({ server }) => {
            server.fault = (n, m, r) => (r === at && m === 'POST' ? 'before' : null);
            await flowsOf(server).setUp('old').catch(() => {});
            server.fault = () => null;
        };
        await Promise.all([
            from('held', {}),
            from('no post-quantum key', { hybrid: false }),
            from('the wait goes on', { hybrid: false, state: 'waiting', offered: true }),
            from('none is made', { hybrid: false, state: 'off' }),
            from('refused', { hybrid: false, fault: (n, m, r) => (r === '/ecc/keys/hybrid' && m === 'POST'
                ? refusal(409, 'pq-key-writes-off', 'Not made here now.') : null) }),
            from('no answer about the key', { hybrid: false, silent: '/ecc/keys/hybrid' }),
            from('no answer about the wait', { hybrid: false, silent: '/ecc/keys/envelope-wait' }),
            from('no answer to the challenge', { hybrid: false, silent: '/ecc/keys/private/challenge' }),
            from('busy', { hybrid: false, fault: (n, m) => (m === 'GET' ? null
                : refusal(503, undefined, 'busy', { retryAfterMs: 90000 })) }),
            from('a set-up broke off', { hybrid: false }, UNLOCK, cut('/ecc/keys/hybrid')),
            from('a set-up broke off before the answer', { hybrid: false }, UNLOCK, cut('/ecc/keys/hybrid/pop')),
            from('busy for a moment', { hybrid: false, fault(n, m, r) {
                if (r !== '/ecc/keys/envelope-wait' || this.once) return null;
                this.once = true;
                return refusal(503, undefined, 'busy', { retryAfterMs: 7000 });
            } }),
            from('another tab finishes it first', { hybrid: false }, UNLOCK, async ({ server }) => {
                const answer = server.request.bind(server);
                let looks = 0;
                server.request = async (route, options) => {
                    const got = await answer(route, options);
                    if (route === '/ecc/keys/envelope-wait' && (looks += 1) === 1) {
                        server.request = answer;
                        await flowsOf(server).setUp('old');
                    }
                    return got;
                };
            }),
            from('no file noted, twice', { rows: full.rows.map(r => ({ ...r, kit: null })) }, UNLOCK, async (p) => {
                await p.zkEnsureUnlocked();
                await p.looked();
                p.lock();
            }),
            ...[['none is made any more', refusal(409, 'pq-key-writes-off', 'Not made here now.')],
                ['one is made later', refusal(409, 'pq-key-waiting', 'Not yet.')],
                ['the server cannot', cannot],
                ['refused for no reason given', refusal(403, undefined, 'Forbidden')]].map(([name, e]) => from(
                `${name}, three times`, { hybrid: false, fault: (n, m, r) => (
                    r === '/ecc/keys/hybrid' && m === 'POST' ? e : null) }, UNLOCK, async (p) => {
                    for (let i = 0; i < 2; i += 1) {
                        await p.zkEnsureUnlocked();
                        await p.looked();
                        p.lock();
                    }
                })),
            from('a part does not work, three times', { hybrid: false }, UNLOCK, async (p) => {
                for (let i = 0; i < 2; i += 1) {
                    await p.zkEnsureUnlocked();
                    await p.looked();
                    p.lock();
                }
            }, partMissing(realLibrary())),
            from('older server', { hybrid: false, older: true }),
            from('wrong passphrase', {}, { 'Unlock encryption key': 'x' }),
            from('missing', { text: bare }),
            from('missing, after a lock', { text: bare }, UNLOCK, async (p) => {
                await p.zkEnsureUnlocked();
                await p.looked();
                p.lock();
            }),
            from('missing, no file saved', { text: bare, rows: full.rows.map(r => ({ ...r, kit: null })) }),
            from('the list does not come', { fault: (n, m, r) => (r === '/ecc/keys/hybrid' ? 'before' : null) }),
        ]);
        return out;
    },

    async change() {
        const out = {};
        const from = async (name, given, says = {}, how = {}) => {
            const { server } = await account(given);
            const before = server.text;
            const p = tab(server, { ...CHANGE, ...EXPORT, ...says }, how);
            if (how.first) {
                await how.first(p);
                await settled();
            }
            p.events.length = 0;
            const got = await run(p, 'change', () => p.zkChangePassphrase());
            await settled();        // the window for a new key in the place of one that was given up
            const again = tab(server, { 'Unlock encryption key': 'new' });
            out[name] = { got: p.nobody || got, titles: p.titles(), steps: p.steps(), same: server.text === before,
                format: formatOf(server.text), rows: rows(server), read: p.read(), left: p.left(),
                warned: p.warned(), again: p.again,
                script: !!p.zkState.privateKey && p.zkState.privateKey.extractable, armed: p.armed || 0,
                unlocked: !!p.zkState.privateKey,
                releases: server.releases,
                waits: p.waits,
                opensWithNew: await run(again, 'unlock', () => again.zkEnsureUnlocked()) === 'done' };
            await settled();
        };
        let busy = 0;
        const bare = { text: (await originals()).plain.text };
        const GO_ON = { 'Do you have a recovery file?': true, 'Go on and lose access?': true, ...SAVE_KIT };
        const loss = { vaults: [{ vault_id: 'one', whole: true, files: 0, epochs: [1] }], links_lost: 0 };
        await Promise.all([
            from('changed', {}),
            from('the same passphrase', {}, { 'New passphrase': ['old', 'new'] }),
            from('the same passphrase, then cancelled', {}, { 'New passphrase': ['old', null] }),
            from('key in use missing, goes on', { ...bare, loss }, GO_ON),
            from('key in use missing, has a file', { ...bare, loss }, { 'Do you have a recovery file?': false }),
            from('key in use missing, not confirmed', { ...bare, loss }, { ...GO_ON, 'Go on and lose access?': false }),
            from('busy for a moment', { fault: (n, m) => (m === 'PUT' && !busy++
                ? refusal(503, 'busy', 'Try again.', { retryAfterMs: 7000 }) : null) }),
            from('no post-quantum key', { hybrid: false }),
            from('no post-quantum key, older server', { hybrid: false, older: true }),
            from('no post-quantum key, changed elsewhere meanwhile', { hybrid: false }, {
                'Confirm new passphrase': (p, server) => {
                    server.text = JSON.stringify({ ...JSON.parse(server.text), theirs: true });
                    return 'new';
                } }),
            from('older server', { older: true }),
            from('another way to unlock goes', {}, {}, { first: ({ lib }) => {
                const write = lib.writePrivateEnvelope.bind(lib);
                lib.writePrivateEnvelope = async (...given) => ({ ...await write(...given), droppedUnlocks: true });
            } }),
            from('wrong passphrase', {}, { 'Change passphrase': 'x' }),
            from('typed differently', {}, { 'New passphrase': ['other', 'new'], 'Confirm new passphrase': ['newer',
                'new'] }),
            from('typed differently, then cancelled', {}, { 'New passphrase': ['new', null],
                'Confirm new passphrase': 'newer' }),
            from('three times', {}, { 'New passphrase': ['short', '', 'old', 'other', 'new'],
                'Confirm new passphrase': ['newer', 'new'] }, { passphraseRule: RULE }),
            from('after a lock', {}, {}, { first: async (p) => { await p.setUp({ at: 'file' }); p.lock(); } }),
            from('refused by the rule', {}, { 'New passphrase': ['short', 'new'] }, { passphraseRule: RULE }),
            from('refused by the rule, then cancelled', {}, { 'New passphrase': ['short', null] },
                { passphraseRule: RULE }),
            from('cancelled', {}, { 'New passphrase': null }),
            from('held back', { heldBack: true }),
            from('no second factor given', { fault: secondFactor('step_up_required') }),
            from('no second factor to give', { fault: secondFactor('enroll_required') }),
            from('the server cannot list the keys', { fault: (n, m, r) => (r === '/ecc/keys/hybrid' ? cannot : null) }),
            from('the server cannot store it', { fault: (n, m) => (m === 'PUT' ? cannot : null) }),
            from('again after a key was given up', { ...bare, loss }, { ...GO_ON,
                'Change passphrase': ['old', 'between'], 'New passphrase': ['between', 'new'],
                'Confirm new passphrase': ['between', 'new'] },
            { first: p => p.zkChangePassphrase() }),
            from('locked meanwhile', { fault: (n, m) => (m === 'PUT' ? refusal(500, undefined, 'x') : null) },
                { 'New passphrase': (p) => { p.lock(); return 'new'; } }),
            from('a request it could not read', {
                fault: (n, m) => (m === 'PUT' ? refusal(422, undefined, 'x') : null) }),
        ]);
        return out;
    },

    async restore() {
        const out = {};
        const KNOWN = 'Do you know your current passphrase?';
        const NEWER = 'You have a newer recovery file';
        const LOSS = 'Restore and lose access?';
        const vaults = [{ vault_id: 'one', whole: true, files: 12, epochs: [1] },
            { vault_id: 'two', whole: false, files: 0, epochs: [1] },
            { vault_id: 'x', whole: true, files: 3, epochs: [1] }];
        const from = async (name, file, given, says = {}, first = null) => {
            const { server, files } = await account(given);
            const before = server.text;
            const { request } = server;
            if (given.silent) {
                server.request = (route, options = {}) => (route === given.silent && (options.method || 'GET') === 'GET'
                    ? new Promise(() => {}) : request.call(server, route, options));
            }
            const p = tab(server, { ...RESTORE, ...says });
            if (first) {
                await first(p);
                await settled();
            }
            p.state.allVaults.push({ id: 'one', name: 'Papers' }, { id: 'two', name: 'Photos' },
                { id: 'x', name: null });
            const got = await run(p, 'restore', () => p.zkRestoreFromRecoveryKey(files[file]));
            await settled();
            server.request = request;
            server.heldBack = false;
            const again = tab(server, { 'Unlock encryption key': 'new' });
            out[name] = { got: p.nobody || got, titles: p.titles(), steps: p.steps(), rows: rows(server),
                same: server.text === before,
                format: formatOf(server.text), left: p.left(), warned: p.warned(), releases: server.releases,
                again: p.again,
                asked: (p.shown.find(([, title]) => title === LOSS) || [])[2],
                known: (p.shown.find(([, title]) => title === KNOWN) || [])[2],
                unlocked: !!p.zkState.privateKey,
                script: !!p.zkState.privateKey && p.zkState.privateKey.extractable, armed: p.armed || 0,
                opensWithNew: await run(again, 'unlock', () => again.zkEnsureUnlocked()) === 'done' };
            await settled();
        };
        const giveUp = { [NEWER]: true, [KNOWN]: true, [LOSS]: true };
        const loss = { vaults, links_lost: 2 };
        await Promise.all([
            from('newest file', 'newest', {}),
            from('the recovery passphrase again', 'newest', {}, { 'New passphrase': ['recovery', 'new'] }),
            from('while the stored key is held back', 'newest', { heldBack: true }),
            from('stored key damaged', 'newest', { text: '{"v":0}' }),
            from('early file, no post-quantum key', 'early', { hybrid: false }),
            from('early file, no post-quantum key, held back', 'early', { hybrid: false, heldBack: true }),
            from('early file, no post-quantum key, changed elsewhere meanwhile', 'early', { hybrid: false }, {
                'Confirm new passphrase': (p, server) => {
                    server.text = JSON.stringify({ ...JSON.parse(server.text), theirs: true });
                    return 'new';
                } }),
            from('early file, older server', 'early', { hybrid: false, older: true }),
            from('early file, older server, held back', 'early', { hybrid: false, older: true, heldBack: true }),
            ...[['', {}], [', has one', { hybrid: true }]].flatMap(([has, given]) => [
                ['refused by a firewall', refusal(403, undefined, 'Forbidden')],
                ['busy', refusal(503, 'busy', 'busy', { retryAfterMs: 7000 })], ['cannot', cannot],
                ['no answer', null],
            ].map(([name, e]) => from(`early file, held back${has}, ${name}`, 'early', { hybrid: false, heldBack: true,
                ...given, ...(e ? { fault: (n, m, r) => (r === '/ecc/keys/hybrid' ? e : null) }
                    : { silent: '/ecc/keys/hybrid' }) }))),
            from('early file, no post-quantum key, the question fails', 'early', { hybrid: false,
                fault: (n, m, r) => (r === '/ecc/keys/hybrid' ? 'before' : null) }),
            from('early file, no post-quantum key, server known', 'early', { hybrid: false }, {},
                p => p.refreshEncryptionKeyStatus()),
            from('early file, the stored key never comes', 'early', { hybrid: false, older: true,
                silent: '/ecc/keys/private' }),
            ...['waiting', 'off'].map(state => from(`newest file, a key the server never knew, ${state}`, 'newest',
                { hybrid: false, state })),
            from('no second factor given', 'newest', { fault: secondFactor('step_up_required') }),
            from('no second factor to give', 'newest', { fault: secondFactor('enroll_required') }),
            from('newest file, older server', 'newest', { hybrid: false, older: true }),
            from('early file, given up', 'early', { loss }, { ...giveUp, ...SAVE_KIT }),
            from('early file, newer one is there', 'early', { loss }, { [NEWER]: false }),
            from('early file, passphrase known', 'early', { loss }, { [NEWER]: true, [KNOWN]: false }),
            from('early file, not confirmed', 'early', { loss }, { ...giveUp, [LOSS]: false }),
            from('no file in what is lost', 'early', { loss: { vaults: [{ ...vaults[1] }], links_lost: 0 } },
                { ...giveUp, [LOSS]: false }),
            from('a whole vault without a file', 'early', { loss: { vaults: [{ ...vaults[0], files: 0 }],
                links_lost: 0 } }, { ...giveUp, [LOSS]: false }),
            from('one file', 'early', { loss: { vaults: [{ ...vaults[0], files: 1 }], links_lost: 0 } },
                { ...giveUp, [LOSS]: false }),
            from('not counted anywhere', 'early', { loss: { vaults: [{ ...vaults[0], files: null }], links_lost: 0 } },
                { ...giveUp, [LOSS]: false }),
            from('counted in part', 'early', { loss: { links_lost: 0, vaults: [vaults[0], { ...vaults[1], files: null },
                { ...vaults[2], files: null }, { vault_id: 'y', whole: true, files: 2, epochs: [1] }] } },
            { ...giveUp, [LOSS]: false }),
            from('one link alone', 'early', { loss: { vaults: [], links_lost: 1 } }, { ...giveUp, [LOSS]: false }),
        ]);
        return out;
    },

    /** The person whose file's key the server never knew comes back when it makes such keys: at the next unlock they
     * get one of their own, and the same file still restores the account key. */
    async later() {
        const { server, files } = await account({ hybrid: false, state: 'waiting' });
        const step = async (says, flow, work) => {
            const p = tab(server, says);
            const got = await run(p, flow, () => work(p));
            await p.looked();
            await settled();
            return { got: p.nobody || got, titles: p.titles(), steps: p.steps(),
                said: [...p.warned(), ...p.read(), ...p.told()], rows: rows(server),
                left: p.left(), unlocked: !!p.zkState.privateKey,
                console: p.shown.filter(([k]) => k === 'console').length, format: formatOf(server.text) };
        };
        const restore = p => p.zkRestoreFromRecoveryKey(files.newest);
        const out = { restored: await step(RESTORE, 'restore', restore) };
        server.state = 'ready';
        out.back = await step({ 'Unlock encryption key': 'new' }, 'unlock', p => p.zkEnsureUnlocked());
        out.again = await step({ 'Unlock encryption key': 'new' }, 'unlock', p => p.zkEnsureUnlocked());
        out.sameFile = await step({ ...RESTORE, 'New passphrase': 'third', 'Confirm new passphrase': 'third',
            'Do you know your current passphrase?': true, ...NEW_KEY }, 'restore', restore);
        out.end = await step({ 'Unlock encryption key': 'third' }, 'unlock', p => p.zkEnsureUnlocked());
        return out;
    },

    /** What the question about a loss calls vaults with sealed names, on a page whose key is locked. */
    async names() {
        const { server, files } = await account({});
        const lib = realLibrary();
        const mine = await lib.importPublicKeyPEM(server.pem);
        const made = { type: 'zero_knowledge', created_at: '2026-11-05T12:00:00Z', total_size_bytes: 5 * 1024 * 1024 };
        server.vaults = [];
        server.vaultKeys = {};
        const seal = async (name, epoch, how, more = {}) => {
            const id = randomUUID();
            const dek = await lib.generateVaultDEK();
            const to = { vaultId: id, recipientUserId: USER, dekEpoch: epoch };
            const answer = { has_access: true, key_version: epoch, recipient_user_id: USER };
            const wrap = w => ({ wrapped_dek: w.wrappedDEK, ephemeral_public_key: w.ephemeralPublicKey });
            if (how === 'direct') Object.assign(answer, wrap(await lib.wrapVaultDEKV2(dek, mine, to)));
            if (how === 'team') {
                const team = await lib.generateKeypair();
                const priv = await lib.wrapTeamPrivateKeyV2(team.privateKey, mine, to);
                Object.assign(answer, wrap(await lib.wrapTeamDEKV2(dek, team.publicKey, to)), {
                    wrapped_team_privkey: priv.wrappedKey, team_ephemeral_public_key: priv.ephemeralPublicKey });
            }
            if (how) server.vaultKeys[`${id} ${epoch}`] = answer;
            server.vaults.push({ ...made, id, name: null, name_key_version: epoch,
                enc_name: await lib.encryptName(name, dek, id, 'name', epoch, id), ...more });
            return id;
        };
        const ids = [await seal('Papers', 1, 'direct'), await seal('Family', 3, 'team'),
            await seal('Secret', 2, null, { name: 'Box 7' }), await seal('Secret', 2, null)];
        server.vaults.push({ id: 'plain', name: 'Shared', type: 'standard' });
        server.loss = { links_lost: 0, vaults: [...ids, 'plain', 'nowhere'].map(
            (id, i) => ({ vault_id: id, whole: i % 2 === 0, files: [4, 0, 2, null, 0, 0][i], epochs: [1] })) };
        const p = tab(server, { ...RESTORE, 'You have a newer recovery file': true,
            'Do you know your current passphrase?': true, 'Restore and lose access?': false });
        const got = await run(p, 'restore', () => p.zkRestoreFromRecoveryKey(files.early));
        const { vaultDeks, teamKeys, privateKey } = p.zkState;
        return { got, read: p.read(),
            kept: Object.keys(vaultDeks).length + Object.keys(teamKeys).length + !!privateKey, left: p.left() };
    },

    async exported() {
        const out = {};
        const EXPORTED = EXPORT['file export'];
        const from = async (name, given, says = {}, first = null, passphraseRule = undefined) => {
            const { server } = await account(given);
            for (const r of server.rows) r.kit = null;
            const p = tab(server, { ...EXPORT, ...says }, { passphraseRule });
            if (first) await first(p);
            p.events.length = 0;
            const got = await run(p, 'export', () => p.setUp({ at: 'file' }));
            out[name] = { got, titles: p.titles(), steps: p.steps(), files: p.files.length, warned: p.warned(),
                left: p.left(), told: p.told(), wrong: p.wrong,
                parts: (p.drawn.filter(d => d.name === 'done').pop() || {}).parts,
                looks: p.events.filter(e => e === 'GET /ecc/keys/private').length,
                kit: p.files.length ? p.lib.parseRecoveryKitFile(p.files[0][1]).kit.version : null,
                acknowledged: server.rows.some(r => !!r.kit) };
        };
        const { plain } = await originals();
        await Promise.all([
            from('saved', {}),
            from('not saved', {}, { 'file saved': { press: 'later' } }),
            from('not now', {}, { 'file export': OTHER }),
            from('one passphrase for both', {}, { 'file export': [{ ...typed('old'), current: 'old' }, EXPORTED] }),
            from('wrong passphrase', {}, { 'file export': [{ ...EXPORTED, current: 'x' }, EXPORTED] }),
            from('wrong passphrase, no post-quantum key', { hybrid: false },
                { 'file export': [{ ...EXPORTED, current: 'x' }, EXPORTED] }),
            from('nothing entered', {}, { 'file export': [{ ...typed(''), current: '' }, OTHER] }, null,
                text => (text ? null : 'The passphrase is too short.')),
            from('held back', { heldBack: true }),
            from('no post-quantum key', { hybrid: false }),
            from('older server', { hybrid: false, older: true }),
            from('key in use missing', { text: plain.text }),
            // The key is made elsewhere as the file is: at the first look at the stored key, or after the last before
            // the file is made. This tab knows already that the server makes them.
            ...[['before it is read', '/ecc/keys/private', 1], ['after it is read', '/ecc/keys/private', 2]].map(
                ([when, at, nth]) => from(`made meanwhile, ${when}`, { hybrid: false, state: 'waiting' },
                    { ...UNLOCK, 'file export': [EXPORTED, OTHER] }, async (p) => {
                        await p.zkEnsureUnlocked();
                        await p.looked();
                        const { server } = p;
                        const answer = server.request.bind(server);
                        let asked = 0;
                        server.request = async (route, options) => {
                            const got = await answer(route, options);
                            if (route !== at || (asked += 1) !== nth) return got;
                            server.request = answer;
                            server.state = 'ready';
                            await flowsOf(server).setUp('old');
                            return got;
                        };
                    })),
            from('nothing made meanwhile', { hybrid: false, state: 'waiting' }, UNLOCK, async (p) => {
                await p.zkEnsureUnlocked();
                await p.looked();
            }),
        ]);
        return out;
    },

    /**
     * An account whose key stands alone, and a question about post-quantum keys that gets any answer at all: every
     * operation goes as if it had not been asked. Then the accounts that have such a key.
     */
    async unanswered() {
        const list = '/ecc/keys/hybrid';
        const refuse = e => server => ({ fault: (n, m, r) => (r === list ? e : null), server });
        const ANSWERS = {
            'none here': refuse(null),
            'a plain 500': refuse(refusal(500, undefined, 'Internal Server Error')),
            'a firewall refuses': refuse(refusal(403, undefined, 'Forbidden')),
            'cannot be read': refuse(Object.assign(refusal(422, undefined, 'x'), {
                detail: [{ loc: ['body'], msg: 'Field required', type: 'missing' }] })),
            'busy': refuse(refusal(503, undefined, 'busy', { retryAfterMs: 90000 })),
            'busy for a moment': refuse(refusal(429, undefined, 'slow', { retryAfterMs: 1000 })),
            'the line is lost': refuse('before'),
            'a page of its own': () => ({ says: {} }),
            'no answer': () => ({ says: null }),
        };
        const { plain, files } = await originals();
        const operations = {
            setUp: [NEW_KEY, p => p.setUp()],
            unlock: [UNLOCK, p => p.zkEnsureUnlocked()],
            change: [CHANGE, p => p.zkChangePassphrase()],
            exported: [{ ...EXPORT, 'file export': [EXPORT['file export'], OTHER] }, p => p.setUp({ at: 'file' })],
            restore: [RESTORE, (p, kit) => p.zkRestoreFromRecoveryKey(kit)],
        };
        const out = {};
        const from = async (name, answer, operation, given, kit, how = {}) => {
            const [says, work] = operations[operation];
            const server = new Account(checks, { ...given });
            const { fault, says: instead } = answer(server);
            if (fault) server.fault = fault;
            if (instead !== undefined) {
                const real = server.request.bind(server);
                server.request = (route, options) => {
                    if (route !== list) return real(route, options);
                    server.log.push(`GET ${route}`);
                    return instead === null ? new Promise(() => {}) : Promise.resolve(instead);
                };
            }
            const before = server.text;
            const p = tab(server, says, how);
            const got = await run(p, operation, () => work(p, kit));
            await settled();
            out[name] = { got, titles: p.titles(), steps: p.steps(), told: p.told(),
                warned: p.warned(), waits: p.waits, files: p.files.length,
                left: p.left(), releases: server.releases, format: formatOf(server.text), rows: rows(server),
                same: server.text === before, asked: server.log.filter(l => l === `GET ${list}`).length,
                unlocked: !!p.zkState.privateKey, console: p.shown.filter(([k]) => k === 'console').length };
        };
        const alone = { pem: plain.pem, text: plain.text, older: true };
        const { full } = await originals();
        const has = { pem: full.pem, text: full.text, last: 1, rows: full.rows };
        for (const [name, answer] of Object.entries(ANSWERS)) {
            await Promise.all([
                from(`setUp: ${name}`, answer, 'setUp', { older: true }),
                from(`setUp, held back: ${name}`, answer, 'setUp', { older: true, heldBack: true }),
                ...['unlock', 'change', 'exported', 'restore'].map(
                    o => from(`${o}: ${name}`, answer, o, alone, files.early)),
                ...(name === 'none here' ? [] : ['change', 'exported', 'restore'].flatMap(o => [
                    from(`${o}, has one: ${name}`, answer, o, { ...has, rows: has.rows.map(r => ({ ...r })) },
                        files.newest),
                    from(`${o}, has one, alone: ${name}`, answer, o, { ...has, text: plain.text,
                        rows: has.rows.map(r => ({ ...r })) }, files.early)])),
                ...(name === 'none here' || name === 'no answer' ? [] : [
                    from(`restore, has one, early file: ${name}`, answer, 'restore',
                        { ...has, rows: has.rows.map(r => ({ ...r })) }, files.early)]),
            ]);
        }
        const whole = () => ({});
        const nameless = server => ({ fault: (n, m, r) => (m === 'GET' && r === '/ecc/keys/private'
            ? refusal(500, undefined, 'Internal Server Error') : null), server });
        await from('restore: the stored key cannot be read', nameless, 'restore', alone, files.early);
        await from('restore: neither can be read', server => ({ fault: (n, m, r) => (m === 'GET'
            && ['/ecc/keys/private', list].includes(r) ? refusal(500, undefined, 'x') : null), server }),
        'restore', alone, files.early);
        for (const lacks of ['page', 'keys']) {
            await from(`setUp: without ${lacks}`, whole, 'setUp', { older: true }, null, { lacks });
            await from(`setUp: without ${lacks}, newer server`, whole, 'setUp', {}, null, { lacks });
            for (const o of ['unlock', 'change', 'exported', 'restore']) {
                await from(`${o}: without ${lacks}`, whole, o, alone, files.early, { lacks });
                await from(`${o}, has one: without ${lacks}`, whole, o, has, files.newest, { lacks });
            }
            const p = tab(new Account(checks, alone), {}, { lacks });
            out[`window: without ${lacks}`] = await run(p, 'window', () => p.refreshEncryptionKeyStatus());
        }
        // Held back by a server that does make such keys: the next unlock asks for the code, and makes it.
        await from('setUp, held back: newer server', whole, 'setUp', { heldBack: true });
        await from('setUp, held back: newer server, offered', whole, 'setUp',
            { heldBack: true, state: 'waiting', offered: true });
        // Asked once in a sign-in, however often the key is unlocked, and again after the next sign-in.
        const server = new Account(checks, alone);
        const p = tab(server, UNLOCK);
        const asked = () => server.log.filter(l => l === `GET ${list}`).length;
        const counts = [];
        for (const between of [() => p.lock(), () => p.signOut(), () => {}]) {
            await p.zkEnsureUnlocked();
            await p.looked();
            counts.push(asked());
            between();
        }
        out.counts = counts;
        // Somebody else's key under this account's passphrase.
        const other = new Account(checks, { older: true });
        await tab(other, NEW_KEY).setUp();
        await from('unlock: the key of somebody else', whole, 'unlock', { ...alone, text: other.text });
        return out;
    },

    /** "Finish it now" in the key window, which opens the set-up's window at that step. */
    async finish() {
        const out = {};
        const AT = 'post-quantum finish';
        const from = async (name, given, says = {}) => {
            const { server } = await account({ ...await begun(), ...given });
            const p = tab(server, { [AT]: { ...MAIN, current: 'old' }, ...NEW_KEY, ...says });
            await p.refreshEncryptionKeyStatus();
            await settled();
            const before = server.text;
            theButton(p).onclick();
            await settled();
            out[name] = { got: p.nobody || null, steps: p.steps(), titles: p.titles(), told: p.told(), wrong: p.wrong,
                says: lineOf(p).map(e => e.textContent), again: !!theButton(p), rows: rows(server),
                same: server.text === before, warned: p.warned(), files: p.files.length, releases: server.releases,
                left: p.left(), first: (p.drawn[0] || {}).steps,
                // Drawn while it works, with the passphrase's field: a wrong one is said under it.
                busy: p.drawn.filter(d => d.busy).map(d => d.name),
                console: p.shown.filter(([kind]) => kind === 'console').map(([, text]) => text) };
        };
        const last = '/ecc/keys/hybrid/pop';
        const twice = then => [{ ...MAIN, current: 'old' }, then];
        await Promise.all([
            from('finished', {}, SAVE_KIT),
            from('no recovery key now', {}),
            from('finished in another tab meanwhile', {}, { [AT]: async (p, server) => {
                await flowsOf(server).setUp('old');
                return { ...MAIN, current: 'old' };
            } }),
            from('held back', { heldBack: true }, SAVE_KIT),
            from('wrong passphrase', {}, { [AT]: [{ ...MAIN, current: 'x' }, OTHER] }),
            from('wrong passphrase, then right', {}, { [AT]: ['x', 'old'].map(current => ({ ...MAIN, current })) }),
            from('nothing entered', {}, { [AT]: [{ ...MAIN, current: '' }, OTHER] }),
            from('later', {}, { [AT]: OTHER }),
            from('refused again', { fault: (n, m, r) => (r === last ? refusal(403, undefined, 'Forbidden') : null) },
                { [AT]: twice(OTHER) }),
            from('no answer again', { fault: (n, m, r) => (r === last ? 'before' : null) }, { [AT]: twice(OTHER) }),
            from('the stored key does not come', { fault: (n, m, r) => (r === '/ecc/keys/private'
                ? refusal(500, undefined, 'Server error: 500') : null) }, { [AT]: twice(OTHER) }),
            from('locked at the field', {}, { [AT]: [(p) => { p.lock(); return { press: 'nothing' }; }, OTHER] }),
        ]);
        return out;
    },

    /** The person signs out at every dialog and every request of an operation. */
    async signedOut(name) {
        const LOSS = { 'You have a newer recovery file': true, 'Do you know your current passphrase?': true,
            'Restore and lose access?': true };
        const operations = {
            setUp: [async () => ({ server: new Account(checks, { state: 'waiting', offered: true }) }),
                { ...NEW_KEY, passphrase: [typed('new', 'newer'), typed('old')], [EARLY]: NOW, ...SAME_KIT },
                p => p.setUp()],
            unlock: [account, UNLOCK, p => p.zkEnsureUnlocked()],
            finish: [() => account({ hybrid: false }), UNLOCK,
                async (p) => { await p.zkEnsureUnlocked(); await p.looked(); }],
            finishNow: [async () => account(await begun()),
                { 'post-quantum finish': { ...MAIN, current: 'old' }, ...SAVE_KIT },
                p => p.setUp({ at: 'post-quantum' })],
            change: [account, { ...CHANGE, 'New passphrase': ['old', 'new'] }, p => p.zkChangePassphrase()],
            goOn: [async () => account({ text: (await originals()).plain.text,
                loss: { vaults: [{ vault_id: 'one', whole: true, files: 1, epochs: [1] }], links_lost: 0 } }),
            { ...CHANGE, 'Do you have a recovery file?': true, 'Go on and lose access?': true, ...SAVE_KIT },
            p => p.zkChangePassphrase()],
            exported: [account, EXPORT, p => p.setUp({ at: 'file' })],
            restore: [() => account({ loss: { links_lost: 0,
                vaults: [{ vault_id: 'one', whole: true, files: 1, epochs: [1] }] } }),
                { ...RESTORE, ...LOSS, ...SAVE_KIT }, (p, files) => p.zkRestoreFromRecoveryKey(files.early)],
        };
        const [start, says, work] = operations[name];
        const whole = await start();
        const p = tab(whole.server, says);
        await work(p, whole.files);
        if (name === 'unlock') await p.looked();
        await settled();
        const steps = p.events;
        const uses = p.calls.length;
        const went = [];
        const once = async (how) => {
            const { stopAt } = how;
            const { server, files } = await start();
            const one = tab(server, says, how);
            let got = 'never ends';
            work(one, files).then(() => { got = 'ended'; }, (e) => { got = `said: ${e.message}`; });
            await one.stopped;
            const then = one.events.length;
            // A derivation on its way ends first.
            await settled();
            went.push({ ...how, at: stopAt ? steps[stopAt - 1] : one.calls[how.stopIn - 1], got,
                more: one.events.length - then, left: one.left(), key: !!one.zkState.privateKey,
                warned: one.warned().length, files: one.files.length, saved: then });
        };
        const all = [...steps.map((_, i) => ({ stopAt: i + 1 })),
            ...Array.from({ length: uses }, (_, i) => ({ stopIn: i + 1 }))];
        for (let from = 0; from < all.length; from += 10) await Promise.all(all.slice(from, from + 10).map(once));
        // Over before its last events: an unlock looks at the keys in the background, a change or a restore that gives
        // a key up is over when the file is stored, and the window when the last button in it is pressed.
        const stored = steps.indexOf('PUT /ecc/keys/private') + 3;
        const its = { unlock: steps.length - 1, goOn: stored, restore: stored }[name]
            || steps.lastIndexOf('step: done') + 1 || steps.length;
        const over = w => w.got !== 'never ends' && w.saved <= its;
        const file = steps.indexOf('step: file saved') + 1;
        return { steps, uses, wrong: went.filter(w => w.more || w.left || w.key || w.warned || over(w)
            || w.files !== (file && w.saved >= file ? 1 : 0)) };
    },

    async window() {
        const out = {};
        const from = async (name, given) => {
            const { server } = await account(given);
            const p = tab(server);
            await p.refreshEncryptionKeyStatus();
            await settled();
            const badge = p.status.inside[0], row = p.status.inside.at(-1);      // between them: the security code
            out[name] = row.inside.map(l => l.textContent);
            out.set = (out.set !== false) && /set up and active/.test(badge.textContent)
                && (row.style.marginTop === '8px') === (row.inside.length > 0);
        };
        const { full } = await originals();
        const other = tab((await account()).server);
        await run(other, 'x', () => other.apiRequest('/vaults', { silent: true }));
        out.elsewhere = other.headers.map(([url, reads]) => [url, reads === undefined]);
        await from('in use', {});
        await from('no file saved', { rows: full.rows.map(r => ({ ...r, kit: null })) });
        await from('waiting', { hybrid: false, state: 'waiting' });
        await from('offered', { hybrid: false, state: 'waiting', offered: true, ends: '2027-01-24T12:00:00Z' });
        await from('offered, no day yet', { hybrid: false, state: 'waiting', offered: true });
        await from('not begun', { hybrid: false });
        await from('not finished', await begun());
        await from('older server', { hybrid: false, older: true });
        await from('no answer', { fault: (n, m, r) => (r === '/ecc/keys/public' ? null : 'before') });
        return out;
    },

    /**
     * What the key window says at each request and question while its button sets the key up, and at the end. `then`
     * happens at the event `on`, before what the window says there is read.
     */
    async working() {
        const out = {};
        const offered = { state: 'waiting', offered: true };
        const chosen = { [EARLY]: NOW };
        const AGAIN = { 'post-quantum again': OTHER };
        const window = p => p.status.inside.map(e => e.textContent).filter(Boolean);
        const from = async (name, given, says, { on = null, then = null } = {}) => {
            const server = new Account(checks, given);
            const p = tab(server, { ...NEW_KEY, ...says });
            await p.openEncryptionKeyModal();
            const seen = [];
            const after = [];
            p.at = (event) => {
                if (event === on && then) after.push(then(p));
                seen.push([event, window(p), p.status.inside.map(e => e.role || null), p.button.style.display]);
            };
            const got = await run(p, 'unlock', () => p.setUp());
            await Promise.all(after);
            await settled();
            out[name] = { got, seen, warned: p.warned(), told: p.told(), end: window(p), rows: rows(server) };
        };
        await Promise.all([
            from('chosen', offered, chosen),
            from('due already', {}, {}),
            from('opened again', offered, chosen,
                { on: 'POST /ecc/keys/hybrid', then: p => p.openEncryptionKeyModal() }),
            // The answer to this look comes when the work has begun.
            from('opened at the question', offered, { [EARLY]: (p) => {
                p.openEncryptionKeyModal();
                return NOW;
            } }),
            from('not chosen', offered, { [EARLY]: NOT_NOW }),
            from('off', { state: 'off' }, {}),
            from('older server', { older: true }, {}),
            from('refused', { ...offered, fault: (n, m, r) => (r === '/ecc/keys/hybrid' && m === 'POST'
                ? refusal(409, 'pq-key-writes-off', 'Not made here now.') : null) }, { ...chosen, ...AGAIN }),
            from('the choice is refused', { ...offered, fault: (n, m, r) => (r.endsWith('/statements')
                ? refusal(409, 'something-new', 'Not taken now.') : null) }, { ...chosen, ...AGAIN }),
            from('no answer at the end', { ...offered, fault: (n, m, r) => (r.endsWith('/pop')
                ? refusal(503, undefined, 'busy', { retryAfterMs: 90000 }) : null) }, { ...chosen, ...AGAIN }),
        ]);
        // The person signs out while the key is being made, and somebody else opens the window.
        const server = new Account(checks, offered);
        const p = tab(server, { ...NEW_KEY, ...chosen });
        p.at = (event) => { if (event === 'POST /ecc/keys/hybrid') p.signOut(); };
        run(p, 'unlock', () => p.setUp());
        await settled();
        await p.openEncryptionKeyModal();
        out.somebodyElse = window(p);
        // An unlock makes the key beside the person's work, and the window is looked at meanwhile.
        const { server: due } = await account({ hybrid: false });
        const one = tab(due, UNLOCK);
        const said = [];
        const lines = [];
        one.at = (event) => {
            if (event === 'POST /ecc/keys/hybrid') {
                said.push(one.openEncryptionKeyModal().then(() => window(one)));
            } else if (event === 'POST /ecc/keys/hybrid/pop') lines.push(lineOf(one).map(e => e.textContent));
        };
        await one.zkEnsureUnlocked();
        await one.looked();
        await settled();
        lines.push(lineOf(one).map(e => e.textContent));
        out.unlock = { said: await Promise.all(said), rows: rows(due), lines, held: one.held };
        // The window is opened a second time while the first look is on its way, or just before it is drawn to the end.
        const { server: twice } = await account({});
        const two = tab(twice);
        two.openEncryptionKeyModal();
        await two.openEncryptionKeyModal();
        await settled();
        out.twice = [two.status.inside.length];
        const late = tab(twice, UNLOCK);
        await late.zkEnsureUnlocked();
        await late.looked();
        late.fingerprint = () => {
            late.fingerprint = () => 'AB CD';
            late.openEncryptionKeyModal();
            return 'AB CD';
        };
        await late.openEncryptionKeyModal();
        await settled();
        out.twice.push(late.status.inside.length);
        return out;
    },
};

(async () => {
    const { run: names } = JSON.parse(fs.readFileSync(0, 'utf8'));
    const out = { user: USER };
    for (const name of names) {
        const [scenario, of] = name.split(' ');
        running = name;
        out[name] = await scenarios[scenario](of);
    }
    running = null;
    process.stdout.write(JSON.stringify(out));
})().catch((e) => {
    process.stderr.write(String(e && e.stack));
    process.exit(1);
});
