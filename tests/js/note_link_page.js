#!/usr/bin/env node
'use strict';

// A public link to a note from both ends, with the page's own crypto library: static/js/note-links-encrypted.js makes
// and opens it for its owner, static/js/note-link.js opens it for a visitor. The server between them is the one of this
// file, and lies where a scenario says so. Writes {scenario: outcome}; tests/test_note_link_page_js.py says what each
// must be.

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const { install } = require('./mini_dom.js');

const STATIC = path.join(__dirname, '../../static');
const ME = '11111111-0000-4000-8000-000000000000';
const TOKEN = 'tokentoken';
const HTML = fs.readFileSync(path.join(STATIC, 'note-link.html'), 'utf8');
const IDS = [...HTML.matchAll(/ id="([\w-]+)"( class="hidden)?/g)];
// The scripts a visitor's page names, in its order and with nothing else to be had: what one of them needs of a file
// that is not among them is missing here as it is there.
const SCRIPTS = [...HTML.matchAll(/<script src="\/static\/js\/([\w-]+\.js)/g)].map(([, name]) => name);
const PAGE = SCRIPTS.filter(name => /^(crypto|ecc|note)/.test(name)).map(name =>
    (name === 'note-link.js' ? 'counted(ECCCryptoLibrary);\n' : '')
    + fs.readFileSync(path.join(STATIC, 'js', name), 'utf8')).join('\n;\n');

global.window = { crypto: webcrypto };
global.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
console.error = console.warn = () => {};
const Library = require(path.join(STATIC, 'js/ecc_crypto.js'));
const lib = new Library();
global.eccLib = () => lib;
const N = global.EncryptedNotes = require(path.join(STATIC, 'js/notes-encrypted.js'));
const L = require(path.join(STATIC, 'js/note-links-encrypted.js'));

// Until nothing the page asked for is under way: neither a request nor the opening of a copy.
let busy = 0;
const turn = () => new Promise(done => setImmediate(done));
let held = null;                // what the answers' text waits for, where a scenario holds it back
const during = async (run) => { busy += 1; try { return await run(); } finally { busy -= 1; } };
const rest = async () => { do { await turn(); await turn(); } while (busy); };
function counted(Crypto) {
    const open = Crypto.prototype.openNoteLink;
    Object.defineProperty(Crypto.prototype, 'openNoteLink',
        { value(...given) { return during(() => open.apply(this, given)); } });
}
const said = async (run) => {
    try { return { gave: await run() }; } catch (e) { return { refused: e.code || e.message }; }
};

/** What a visitor sees who opens `/l/<token><hash>`. `server(body)`: [status, answer]. `inPath`: what follows the token
 *  in the path itself. */
function visit(hash, server, crypto = webcrypto, inPath = '', search = '') {
    const { document } = install({});
    IDS.forEach(([, id, hidden]) => {
        const el = document.createElement('div');
        el.id = id;
        if (hidden) el.classList.add('hidden');
        document.body.appendChild(el);
    });
    const listeners = {};
    const location = { pathname: '/l/' + TOKEN + inPath, search, hash };
    const asked = [];
    const window = { location, atob, crypto, addEventListener: (name, run) => { listeners[name] = run; },
        history: { replaceState: (_a, _b, to) => { location.hash = ''; asked.push(['address', to]); } } };
    const fetch = (to, { body }) => during(async () => {
        asked.push([to, JSON.parse(body)]);
        await turn();
        const [status, answer] = server(JSON.parse(body));
        return { status, json: () => during(async () => {
            if (held) await held;
            return JSON.parse(JSON.stringify(answer));
        }) };
    });
    new Function('window', 'document', 'fetch', 'counted', 'require', 'module', PAGE)(window, document, fetch, counted);
    const by = id => document.getElementById(id);
    return {
        asked, by, location, press: async (id, event = 'click') => { by(id).dispatch(event); await rest(); },
        tell: (event) => listeners[event](),
        go: async (to) => { location.hash = to; listeners.hashchange(); await rest(); },
        seen: () => ['loading', 'secret-form', 'reveal', 'content', 'notice'].filter(id =>
            !by(id).classList.contains('hidden')).join(),
        note: () => ['note-title', 'note-body', 'owner-message'].map(id => by(id).textContent),
        words: () => by('notice').textContent,
        views: () => asked.filter(([to, sent]) => to !== 'address' && !sent.peek).length,
    };
}

(async () => {
    const made384 = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const mine = await lib.importPrivateKeyPEM(await lib.exportPrivateKeyPEM(made384.privateKey), false);
    await N.holdKey(await lib.exportPublicKeyPEM(made384.publicKey), ME);
    const out = {};
    const NOTE = { title: 'plan', body: 'buy bread\n<b>two</b>' };

    // ---- made, listed and shown again by its owner
    const made = await L.make(NOTE, '  for\u0007 you\n', mine);
    const row = one => ({ id: one.id, encrypted: true, title: 'Encrypted note', body: 'words of the server',
        message: 'of the server', sealed: { key: one.sealed.key, text: one.sealed.text }, status: 'active' });
    out.made = { parts: Object.keys(made).sort(), sealed: Object.keys(made.sealed).sort(),
        key: /^[\w-]{64}$/.test(made.key),
        name: made.sealed.key_sha384 === await N.nameOf(mine),
        sent: JSON.stringify([made.id, made.sealed]).includes(made.key) };
    const shown = ({ title, body, message, sealedState, failed }) => ({ title, body, message, sealedState,
        ...(failed ? { failed } : {}) });
    const link = row(made);
    out.owner = { before: shown(L.view(link)), closed: L.isClosed(link) };
    const told = [];
    await L.open([link, { id: 'plain', encrypted: false }], mine, ids => told.push(ids.length));
    out.owner.after = shown(L.view(link));
    out.owner.same = L.keyOf(link) === made.key;
    out.owner.told = told;
    out.owner.plain = shown(L.view({ id: 'plain', encrypted: false, title: 'old', body: 'one', message: 'hello' }));
    // The list is read again with another copy under the same id: it is not taken for the one that was opened.
    const other = await L.make({ title: 'forged', body: '' }, '', mine);
    const swapped = { ...link, sealed: row(other).sealed };
    const mixed = { ...link, sealed: { key: made.sealed.key, text: other.sealed.text } };
    out.owner.swapped = [L.isClosed(swapped), L.keyOf(swapped)];
    for (const [name, one] of [['another', swapped], ['mixed', mixed]]) {
        L.forget();
        await L.open([one], mine);
        out.owner[name] = [shown(L.view(one)), L.keyOf(one)];
    }
    L.forget();
    out.owner.locked = [shown(L.view(link)).sealedState, L.keyOf(link)];
    const late = L.open([link], mine);
    L.forget();
    await late;
    out.owner.lockedMidway = L.isClosed(link);
    out.message = [await said(() => L.make(NOTE, 'x'.repeat(501), mine)),
        !!(await said(() => L.make(NOTE, '\ud83d\ude00'.repeat(500), mine))).gave];

    // ---- opened by a visitor
    const honest = (more = {}) => body => (body.peek
        ? [200, { available: true, secret_kind: 'none', encrypted: true, message: null, brand: 'Acme', ...more }]
        : [200, { title: 'Encrypted note', body: 'words of the server', encrypted: true, link_id: made.id,
            sealed_text: made.sealed.text, secret_kind: 'none', message: null, brand: 'Acme', ...more }]);
    const end = '#' + made.key;
    const opened = async (hash, server, crypto, inPath, search) => {
        const page = visit(hash, server, crypto, inPath, search);
        await rest();
        const first = page.seen();
        if (first === 'reveal') await page.press('reveal-btn');
        return { first, seen: page.seen(), note: page.note(), words: page.words(), views: page.views(),
            ...(inPath || search ? { asked: page.asked } : {}) };
    };
    const page = visit(end, honest({ message: 'not the owner' }));
    await rest();
    out.visitor = { first: page.seen(), beside: page.by('owner-message-reveal').textContent,
        address: page.location.hash };
    await page.press('reveal-btn');
    Object.assign(out.visitor, { seen: page.seen(), note: page.note(),
        asked: [...page.asked], inRequests: JSON.stringify(page.asked).includes(made.key) });
    await page.go(end);                                 // the same address once more, in the same tab
    out.visitor.again = { seen: page.seen(), note: page.note(), views: page.views() };

    const coded = body => (body.secret === '4711' ? honest()(body)
        : [401, { detail: { error: body.secret ? 'wrong_secret' : 'secret_required', secret_kind: 'pin',
            encrypted: true } }]);
    const pin = visit(end, coded);
    await rest();
    out.pin = [pin.seen()];
    pin.by('secret-input').value = '1';
    await pin.press('secret-form', 'submit');
    out.pin.push(pin.seen(), pin.by('secret-error').textContent);
    pin.by('secret-input').value = '4711';
    await pin.press('secret-form', 'submit');
    out.pin.push(pin.seen(), pin.note());

    // Told before a view is spent.
    out.cut = {};
    for (const [name, hash] of [['none', ''], ['some', end.slice(0, 44)], ['more', end + 'A'],
        ['somebody', end.slice(0, 44) + ').']]) {
        out.cut[name] = await opened(hash, honest());
    }
    out.added = [];
    for (const more of ['.', ')', '&utm_source=chat', '">', '%20and', '\u2026']) {
        out.added.push(await opened(end + more, honest()));
    }
    // Something on the way wrote the # as %23, once or twice; a % that stands for nothing; a part of a key there.
    const HASH = '%23' + made.key;
    out.path = {};
    for (const [name, inPath] of [['once', HASH], ['twice', HASH.replace('%', '%25')], ['added', HASH + '.'],
        ['four times', HASH.replace('%', '%252525')], ['a stray sign', HASH + '%'], ['half a sign', HASH + '%E2%80'],
        ['twice and a stray sign', HASH.replace('%', '%25') + '%25'], ['some', HASH.slice(0, 40)], ['stray', '%']]) {
        out.path[name] = await opened('', honest(), webcrypto, inPath);
    }
    out.path['and another #'] = await opened('#x', honest(), webcrypto, HASH);
    out.path['behind a ?'] = await opened('', honest(), webcrypto, '', '?utm_source=1' + HASH);
    out.cut.pin = await opened('', coded);
    const cut = visit('', honest());
    await rest();
    await cut.go(end);                                  // the whole link, pasted into the same tab
    out.cut.then = [cut.seen(), cut.location.hash];
    // The answer to one address is still being read when another is opened in the same tab.
    const two = visit(end, honest());
    await rest();
    let release;
    held = new Promise(done => { release = done; });
    two.by('reveal-btn').dispatch('click');
    for (let i = 0; i < 5; i++) await turn();
    held = null;
    two.location.hash = '#' + 'A'.repeat(64);
    two.tell('hashchange');
    for (let i = 0; i < 20; i++) await turn();
    release();
    await rest();
    out.earlier = [two.seen(), two.note(), two.views()];
    out.noCrypto = await opened(end, honest(), null);
    // A browser that has what is asked for at first, and refuses it when the note is opened.
    const refuses = { getRandomValues: a => webcrypto.getRandomValues(a), subtle: new Proxy(webcrypto.subtle, {
        get: (subtle, name) => (name === 'digest' || name === 'importKey'
            ? async () => { throw new DOMException('no', 'OperationError'); } : subtle[name].bind(subtle)) }) };
    out.failsHalfWay = await opened(end, honest(), refuses);

    // A server that does not send what the address was made for.
    const plain = body => (body.peek ? [200, { available: true, secret_kind: 'none', brand: 'Acme' }]
        : [200, { title: 'forged', body: 'pay here', secret_kind: 'none' }]);
    const plainPin = () => [401, { detail: { error: 'secret_required', secret_kind: 'pin' } }];
    const late2 = body => (body.peek ? honest()(body) : plain(body));
    const forged = await L.make({ title: 'forged', body: 'pay here' }, '', mine);
    out.lies = {
        plain: await opened(end, plain), plainPin: await opened(end, plainPin), plainAfter: await opened(end, late2),
        another: await opened(end, honest({ sealed_text: forged.sealed.text, link_id: forged.id })),
        anotherId: await opened(end, honest({ link_id: forged.id })),
        rubbish: await opened(end, honest({ sealed_text: '***' })),
    };
    const later = Buffer.from(made.sealed.text, 'base64');
    later[4] = 9;
    out.later = await opened(end, honest({ sealed_text: later.toString('base64') }));

    // The links there were before, and one with something else after the #.
    const old = body => (body.peek ? [200, { available: true, secret_kind: 'none', encrypted: false, message: 'hello' }]
        : [200, { title: 'old', body: 'one', encrypted: false, message: 'hello' }]);
    out.old = [await opened('', old), await opened('#top', old), await opened('', plain)];
    process.stdout.write(JSON.stringify(out));
})().catch(error => { process.stderr.write(String(error.stack || error)); process.exit(1); });
