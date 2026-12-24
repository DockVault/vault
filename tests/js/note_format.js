#!/usr/bin/env node
'use strict';

// Harness for the page's reader and writer of encrypted notes and links to notes (static/js/ecc_crypto.js, with its
// providers and the vendored library). It reads one JSON object from its input and prints one; the answers are held by
// tests/test_note_format_js.py.
//
//   in:  rebuilt   the sealed texts the vector file keeps by their SHA-256 alone, by case, in base64
//        waiting   what another implementation sealed just now, to be opened here
//   out: opened    every case of tests/fixtures/crypto/note-v1/, as the page read it
//        refused   every refusal: the code, and the step that gave it
//        writer    what the writer refuses
//        waited    what was sealed just now, as the page read it
//        sealed    what the page wrote, for another implementation to open
//        fresh     how much of two seals of one note is the same
//        left      which secrets were still in memory after a call, ended well or not
//        spelled   what isNoteLinkKey and noteWrapSuite answer

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = require('crypto');

const text = file => fs.readFileSync(path.resolve(__dirname, '../..', file), 'utf8');
global.window = { crypto: webcrypto };
console.error = console.warn = () => {};
const page = { TextEncoder, crypto: { getRandomValues() { throw new Error('the library drew randomness'); } } };
vm.runInNewContext(text('static/js/vendor/noble/noble-pq.js') + '\nthis.loaded = DockVaultNoble;\n', page,
    { filename: 'noble-pq.js' });

const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();
lib.pqLoader = async () => page.loaded;

const VECTORS = JSON.parse(text('tests/fixtures/crypto/note-v1/note-v1.json'));
const REFUSALS = JSON.parse(text('tests/fixtures/crypto/note-v1/note-v1-refusals.json'));
const GIVEN = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');

const joined = (value) => {
    if (Array.isArray(value)) return value.join('');
    return value && typeof value === 'object' ? value.unit.repeat(value.count) : value;
};
const hex = value => Uint8Array.from(Buffer.from(joined(value), 'hex'));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const fromB64 = value => Uint8Array.from(Buffer.from(value, 'base64'));

const keys = new Map();
async function keyOf(name) {
    if (!keys.has(name)) {
        const k = VECTORS.keys.find(one => one.name === name);
        const publicBytes = hex(k.public_key);
        keys.set(name, k.type === 'hybrid'
            ? { publicBytes, privateKey: await lib.hybridKeyFromSeed(hex(k.seed), publicBytes) }
            : {
                privateKey: await webcrypto.subtle.importKey('pkcs8', hex(k.pkcs8),
                    { name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits', 'deriveKey']),
                publicKey: await webcrypto.subtle.importKey('raw', publicBytes,
                    { name: 'ECDH', namedCurve: 'P-384' }, true, []),
            });
    }
    return keys.get(name);
}

const caseOf = name => VECTORS.cases.find(c => c.name === name);

function sealedOf(entry, change) {
    let sealed = change.sealed !== undefined ? change.sealed : entry.inputs.sealed;
    sealed = sealed && typeof sealed === 'object' && !Array.isArray(sealed)
        ? fromB64(GIVEN.rebuilt[entry.name]) : hex(sealed);
    if (change.sealed_zeros_to) {
        const longer = new Uint8Array(change.sealed_zeros_to);
        longer.set(sealed);
        return longer;
    }
    return sealed;
}

async function call(name, entry, change = {}) {
    const given = { ...entry.inputs, ...change };
    if (name === 'link') {
        return lib.openNoteLink(sealedOf(entry, change), joined(given.address_key), { linkId: given.subject_id });
    }
    const { privateKey } = await keyOf(given.recipient_key);
    const reader = { privateKey, suiteId: given.suite, recipientGeneration: given.recipient_generation };
    if (name === 'link-key') {
        const context = { linkId: given.subject_id, ownerId: given.recipient_id };
        return lib.openNoteLinkKey(joined(given.wrap), context, reader);
    }
    return lib.openNote({ sealedKey: joined(given.wrap), sealedText: sealedOf(entry, change) },
        { noteId: given.subject_id, ownerId: given.recipient_id, revision: given.revision }, reader);
}

const refusalOf = async (run) => {
    try {
        await run();
        return 'nothing refused';
    } catch (error) {
        return `${error && error.code} @ ${error && error.operation}`;
    }
};

async function opened() {
    const out = {};
    for (const entry of VECTORS.cases) {
        out[entry.name] = entry.part === 'note' ? { note: await call('note', entry) }
            : { link: await call('link', entry), key: await call('link-key', entry) };
    }
    return out;
}

async function refused() {
    const out = {};
    for (const r of REFUSALS.cases) {
        out[r.name] = await refusalOf(() => call(r.call, caseOf(r.case), r.inputs));
    }
    // A link's revision is no argument of the page's reader: it reads every link at 1.
    return out;
}

/** Seal as a page does, from the values of a vector's case. */
async function seal(entry, change = {}) {
    const c = { ...entry.content, ...(change.content || {}) };
    const given = { ...entry.inputs, ...(change.inputs || {}) };
    const { publicKey } = await keyOf(VECTORS.keys.find(k => k.type !== 'hybrid').name);
    const words = { title: joined(c.title), text: joined(c.text) };
    if (entry.part === 'note') {
        return lib.sealNote(words, { noteId: given.subject_id, ownerId: given.recipient_id,
            revision: given.revision, savedAt: c.saved_at }, publicKey);
    }
    return lib.sealNoteLink({ ...words, message: joined(c.message) },
        { linkId: given.subject_id, ownerId: given.recipient_id, savedAt: c.saved_at }, publicKey);
}

async function writer() {
    const out = {};
    for (const r of REFUSALS.writer_refusals) out[r.name] = await refusalOf(() => seal(caseOf(r.case), r));
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    out['no text at all'] = await refusalOf(() => seal(note, { content: { text: null } }));
    out['a suite of another kind'] = await refusalOf(() => lib._sealWrapV4('note', new Uint8Array(32),
        { suiteId: '0x0271' }, 'sealNote'));
    out['a kind there is not'] = await refusalOf(() => lib._sealWrapV4('direct', new Uint8Array(32), {}, 'sealNote'));
    return out;
}

/** Everything the page can write of a case, in both suites, for another implementation to open. */
async function sealed() {
    const out = {};
    const hybrid = VECTORS.keys.find(k => k.type === 'hybrid').name;
    for (const entry of VECTORS.cases) {
        if (entry.reader_only) continue;
        const one = await seal(entry);
        const K = webcrypto.getRandomValues(new Uint8Array(32));
        out[entry.name] = {
            wrap: one.sealedKey || one.ownerKey, sealed: b64(one.sealedText), ...(one.key ? { key: one.key } : {}),
            recipient_key: VECTORS.keys.find(k => k.type !== 'hybrid').name,
            hybrid: { recipient_key: hybrid, recipient_generation: 7, K: Buffer.from(K).toString('hex'),
                wrap: await lib._sealWrapV4(entry.part === 'note' ? 'note' : 'notelink', K, {
                    suiteId: entry.part === 'note' ? '0x0262' : '0x0272', subjectId: entry.inputs.subject_id,
                    recipientId: entry.inputs.recipient_id, revision: entry.inputs.revision, recipientGeneration: 7,
                    recipientPublicKey: (await keyOf(hybrid)).publicBytes }, 'sealNote') },
        };
    }
    return out;
}

async function waited() {
    const out = {};
    for (const w of GIVEN.waiting || []) {
        const { privateKey } = await keyOf(w.recipient_key);
        const reader = { privateKey, suiteId: w.suite, recipientGeneration: w.recipient_generation };
        out[w.name] = w.part === 'note'
            ? await lib.openNote({ sealedKey: w.wrap, sealedText: fromB64(w.sealed) },
                { noteId: w.subject_id, ownerId: w.recipient_id, revision: w.revision }, reader)
            : await lib.openNoteLink(fromB64(w.sealed), await lib.openNoteLinkKey(w.wrap,
                { linkId: w.subject_id, ownerId: w.recipient_id }, reader), { linkId: w.subject_id });
    }
    return out;
}

async function fresh() {
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const drawn = [];
    const draw = lib._randomBytes;
    lib._randomBytes = function (n) {
        const bytes = draw.call(this, n);
        if (n === 32) drawn.push(Buffer.from(bytes).toString('hex'));
        return bytes;
    };
    const two = [await seal(note), await seal(note)];
    delete lib._randomBytes;
    return { keys: new Set(drawn).size, drawn: drawn.length, wraps: new Set(two.map(o => o.sealedKey)).size,
        texts: new Set(two.map(o => b64(o.sealedText))).size };
}

/** Every secret array a call made, looked at once the call has ended. */
async function left() {
    const out = {};
    const watch = async (name, run) => {
        const held = [];
        const spy = (method, pick) => {
            const inner = lib[method];
            lib[method] = function (...args) {
                const got = inner.apply(this, args);
                const keep = (value) => {
                    const one = pick(value, args);
                    if (one) held.push([method, one]);
                    return value;
                };
                return got && typeof got.then === 'function' ? got.then(keep) : keep(got);
            };
        };
        spy('_randomBytes', (value, [n]) => (n === 32 ? value : null));
        spy('_noteBlock', value => value);
        spy('_openWrapV4', value => value);
        spy('decryptFileV2', value => null);
        const read = lib._readNoteBlock;
        lib._readNoteBlock = function (block, ...rest) {
            held.push(['_readNoteBlock', block]);
            return read.call(this, block, ...rest);
        };
        await run().catch(() => {});
        for (const method of ['_randomBytes', '_noteBlock', '_openWrapV4', 'decryptFileV2', '_readNoteBlock']) {
            delete lib[method];
        }
        out[name] = { looked: held.map(([method]) => method).sort(),
            still: held.filter(([, bytes]) => bytes.some(byte => byte)).map(([method]) => method) };
    };
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const link = VECTORS.cases.find(c => c.part === 'link' && !c.reader_only);
    await watch('a note sealed', () => seal(note));
    await watch('a note that could not be wrapped', () => seal(note, { inputs: { revision: 0 } }));
    await watch('a note opened', () => call('note', note));
    await watch('a note whose text does not open', () => call('note', note, { sealed: '00'.repeat(600) }));
    await watch('a link sealed', () => seal(link));
    await watch('the key of a link', () => call('link-key', link));
    return out;
}

function spelled() {
    const key = VECTORS.cases.find(c => c.part === 'link').inputs.address_key;
    const wrap = joined(VECTORS.cases[0].inputs.wrap);
    return {
        keys: [key, key.slice(1), key + 'A', '', null, 7, [key], ' ' + key.slice(1)].map(k => lib.isNoteLinkKey(k)),
        suites: [wrap, wrap.slice(0, 12), wrap.slice(0, 8), '', null, '!!!!'].map(w => lib.noteWrapSuite(w)),
    };
}

(async () => ({ opened: await opened(), refused: await refused(), writer: await writer(), waited: await waited(),
    sealed: await sealed(), fresh: await fresh(), left: await left(), spelled: spelled() }))()
    .then(out => process.stdout.write(JSON.stringify(out)), (error) => {
        process.stderr.write(String(error && error.stack));
        process.exit(1);
    });
