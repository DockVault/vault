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
//        given     how the readers take the bytes they are given, and what a writer puts where a value is left out
//        readBack  what a writer answers when what it made does not read as what it was given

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
            ? { privateKey: await lib.hybridKeyFromSeed(hex(k.seed), publicBytes), publicBytes }
            : {
                privateKey: await webcrypto.subtle.importKey('pkcs8', hex(k.pkcs8),
                    { name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits', 'deriveKey']),
                publicKey: await webcrypto.subtle.importKey('raw', publicBytes,
                    { name: 'ECDH', namedCurve: 'P-384' }, true, []),
            });
    }
    return keys.get(name);
}

/** The reader a vector's inputs describe: a key named null is no key. */
async function readerOf(given) {
    const { privateKey, publicKey } = given.recipient_key ? await keyOf(given.recipient_key) : {};
    return { privateKey, publicKey, suiteId: given.suite, recipientGeneration: given.recipient_generation,
        storedPublicKey: given.stored_public_key ? (await keyOf(given.stored_public_key)).publicBytes : undefined };
}

const [OWNER, OTHER] = VECTORS.keys.filter(k => k.type === 'p384').map(k => k.name);
const HYBRID = VECTORS.keys.find(k => k.type === 'hybrid').name;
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
    const reader = await readerOf(given);
    if (name === 'link-key') {
        const context = { linkId: given.subject_id, ownerId: given.recipient_id };
        return lib.openNoteLinkKey(joined(given.wrap), await lib.noteTextHash(sealedOf(entry, change)), context,
            reader);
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
    const own = change.own === undefined ? await keyOf(OWNER) : change.own;
    const words = { title: joined(c.title), text: joined(c.text), message: joined(c.message) };
    if (entry.part === 'note') {
        return lib.sealNote(words, { noteId: given.subject_id, ownerId: given.recipient_id,
            revision: given.revision, savedAt: c.saved_at }, own);
    }
    return lib.sealNoteLink(words, { linkId: given.subject_id, ownerId: given.recipient_id, savedAt: c.saved_at }, own);
}

async function writer() {
    const out = {};
    for (const r of REFUSALS.writer_refusals) out[r.name] = await refusalOf(() => seal(caseOf(r.case), r));
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    out['no text at all'] = await refusalOf(() => seal(note, { content: { text: null } }));
    const text = new Uint8Array(600);
    const wrap = (kind, options, bytes = text) => refusalOf(
        () => lib._sealWrapV4(kind, new Uint8Array(32), options, bytes, 'sealNote'));
    out['a suite of another kind'] = await wrap('note', { suiteId: '0x0271' });
    out['a kind there is not'] = await wrap('direct', {});
    const own = await keyOf(OWNER);
    const { publicBytes, privateKey: hybrid } = await keyOf(HYBRID);
    out['a wrap for a hash and no text'] = await wrap('note', { ownKey: own }, await lib._textHash('wrap.note', text)
        .then(hash => Array.from(hash)));
    // Whose key it is sealed with: both halves of one's own P-384 pair, and nothing in its place.
    const unusable = { 'no key': null, 'the public half alone': own.publicKey, 'a private half alone':
        { privateKey: own.privateKey }, 'a public half for a private': { ...own, privateKey: own.publicKey },
    'a hybrid key': { privateKey: hybrid, publicKey: publicBytes, suiteId: '0x0262', recipientGeneration: 7 } };
    for (const [name, value] of Object.entries(unusable)) {
        out[name] = await refusalOf(() => seal(note, { own: value }));
    }
    return out;
}

/** Everything the page can write of a case, in both suites, for another implementation to open. */
async function sealed() {
    const out = {};
    const { privateKey } = await keyOf(HYBRID);
    for (const entry of VECTORS.cases) {
        if (entry.reader_only) continue;
        const one = await seal(entry);
        const K = webcrypto.getRandomValues(new Uint8Array(32));
        out[entry.name] = {
            wrap: one.sealedKey || one.ownerKey, sealed: b64(one.sealedText), ...(one.key ? { key: one.key } : {}),
            recipient_key: OWNER,
            hybrid: { recipient_key: HYBRID, recipient_generation: 7, K: Buffer.from(K).toString('hex'),
                wrap: await lib._sealWrapV4(entry.part === 'note' ? 'note' : 'notelink', K, {
                    suiteId: entry.part === 'note' ? '0x0262' : '0x0272', subjectId: entry.inputs.subject_id,
                    recipientId: entry.inputs.recipient_id, revision: entry.inputs.revision,
                    ownKey: { privateKey, recipientGeneration: 7 } }, one.sealedText, 'sealNote') },
        };
    }
    return out;
}

async function waited() {
    const out = {};
    for (const w of GIVEN.waiting || []) {
        const reader = await readerOf(w);
        out[w.name] = w.part === 'note'
            ? await lib.openNote({ sealedKey: w.wrap, sealedText: fromB64(w.sealed) },
                { noteId: w.subject_id, ownerId: w.recipient_id, revision: w.revision }, reader)
            : await lib.openNoteLink(fromB64(w.sealed), await lib.openNoteLinkKey(w.wrap,
                await lib.noteTextHash(fromB64(w.sealed)), { linkId: w.subject_id, ownerId: w.recipient_id }, reader),
            { linkId: w.subject_id });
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
    // One key, one text, wrapped twice: another one-time point and another nonce each time.
    const { subject_id: subjectId, recipient_id: recipientId, revision } = note.inputs;
    const wraps = [];
    for (let i = 0; i < 2; i++) {
        wraps.push(fromB64(await lib._sealWrapV4('note', new Uint8Array(32).fill(7),
            { subjectId, recipientId, revision, ownKey: await keyOf(OWNER) }, two[0].sealedText, 'sealNote')));
    }
    const parts = (from, to) => new Set(wraps.map(w => b64(w.subarray(from, to)))).size;
    return { keys: new Set(drawn).size, drawn: drawn.length, wraps: new Set(two.map(o => o.sealedKey)).size,
        texts: new Set(two.map(o => b64(o.sealedText))).size, points: parts(8, 105), nonces: parts(105, 117) };
}

/**
 * Every secret array a call made, looked at once the call has ended: what the providers gave (what two keys agree on,
 * a key read out, a text decrypted), what went into a derivation, the key of the note, its block.
 */
async function left() {
    const out = {};
    const watch = async (name, run) => {
        const held = [];
        const keep = (what, value) => {
            // Told by its shape: the library of ML-KEM makes its arrays in another realm.
            const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : value;
            if (ArrayBuffer.isView(bytes) && bytes.length) held.push([what, bytes]);
        };
        const spied = (family, bound, results, inputs = []) => {
            const own = { ...bound, ready: async () => (await bound.ready(), own) };
            for (const [method, pick] of Object.entries(results)) {
                own[method] = async (...args) => {
                    const got = await bound[method](...args);
                    keep(`${family}.${method}`, pick(got));
                    return got;
                };
            }
            for (const method of inputs) {
                own[method] = async (first, ...rest) => {
                    keep(`${family}.${method}`, first);
                    return bound[method](first, ...rest);
                };
            }
            return own;
        };
        const it = value => value;
        const providers = lib._crypto();
        const set = {
            ...providers,
            kem: use => spied('kem', providers.kem(use), { decapsulate: it, encapsulate: got => got.shared }),
            hybridKem: use => spied('hybridKem', providers.hybridKem(use),
                { decapsulate: it, encapsulate: got => got.shared, pskOf: it }),
            aead: use => spied('aead', providers.aead(use), { open: it, exportRaw: it }),
            kdf: use => spied('kdf', providers.kdf(use), {}, ['derive', 'deriveKey']),
        };
        lib._crypto = () => set;
        const spy = (method, look) => {
            const inner = lib[method];
            lib[method] = function (...args) {
                const got = inner.apply(this, args);
                look(got, args);
                return got;
            };
        };
        spy('_randomBytes', (got, [n]) => { if (n === 32) keep('the key drawn', got); });
        spy('_noteBlock', got => keep('the block made', got));
        spy('_readNoteBlock', () => {});
        spy('_arrayBufferToBase64', (got, [bytes]) => { if (bytes.byteLength === 32) keep('the key spelled', bytes); });
        spy('_base64ToArrayBuffer', (got) => { if (got.byteLength === 32) keep('the key of an address', got); });
        const read = lib.decryptFileV2;
        lib.decryptFileV2 = async function (...args) {
            const got = await read.apply(this, args);
            keep('the block read', got);
            return got;
        };
        let ended = 'well';
        await run().catch((error) => { ended = `${error.code} @ ${error.operation}`; });
        for (const method of ['_crypto', '_randomBytes', '_noteBlock', '_readNoteBlock', '_arrayBufferToBase64',
            '_base64ToArrayBuffer', 'decryptFileV2']) delete lib[method];
        out[name] = { ended, looked: [...new Set(held.map(([what]) => what))].sort(),
            still: held.filter(([, bytes]) => bytes.some(byte => byte)).map(([what]) => what) };
    };
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const link = VECTORS.cases.find(c => c.part === 'link' && !c.reader_only);
    const hybrid = VECTORS.cases.find(c => c.inputs.suite === '0x0262');
    const failing = REFUSALS.cases.find(r => r.case === note.name && r.step === 'text seal');
    const broken = REFUSALS.cases.find(r => r.case === note.name && r.name === 'a byte after DVN1');
    const { privateKey } = await keyOf(HYBRID);
    await watch('a note sealed', () => seal(note));
    await watch('a note opened', () => call('note', note));
    await watch('a note whose wrap does not open', () => call('note', note, { revision: 2 }));
    await watch('a note whose text does not open', () => call('note', note, failing.inputs));
    await watch('a note whose block is none', () => call('note', note, broken.inputs));
    await watch('a hybrid wrap sealed', () => lib._sealWrapV4('note', webcrypto.getRandomValues(new Uint8Array(32)), {
        suiteId: '0x0262', subjectId: note.inputs.subject_id, recipientId: note.inputs.recipient_id, revision: 1,
        ownKey: { privateKey, recipientGeneration: 7 } }, new Uint8Array(600), 'sealNote'));
    await watch('a hybrid note opened', () => call('note', hybrid));
    await watch('a link sealed', () => seal(link));
    await watch('a link opened', () => call('link', link));
    await watch('the key of a link', () => call('link-key', link));
    return out;
}

function spelled() {
    const key = VECTORS.cases.find(c => c.part === 'link').inputs.address_key;
    const wrap = joined(VECTORS.cases[0].inputs.wrap);
    return {
        keys: [key, key.slice(1), key + 'A', '', null, 7, [key], ' ' + key.slice(1)].map(k => lib.isNoteLinkKey(k)),
        suites: [wrap, wrap.slice(0, 11), wrap.slice(0, 10), '', null, '!!!!', 'A'.repeat(220), ' ' + wrap,
            b64(Uint8Array.from([0x44, 0x56, 0x5a, 0x32, 2, 6, 0, 0, 1, 2, 3])),
            b64(Uint8Array.from([0x44, 0x56, 0x5a, 0x32, 5, 8, 2, 0x61, 1, 2, 3]))].map(w => lib.noteWrapSuite(w)),
    };
}

/** What the readers take as bytes, and what a writer puts where a value is left out. */
async function given() {
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const link = VECTORS.cases.find(c => c.part === 'link' && !c.reader_only);
    const { subject_id: noteId, recipient_id: ownerId, revision } = note.inputs;
    const linkId = link.inputs.subject_id;
    const bytes = sealedOf(note, {});
    const open = sealedText => lib.openNote({ sealedKey: joined(note.inputs.wrap), sealedText },
        { noteId, ownerId, revision }, keys.get(OWNER));
    await keyOf(OWNER);
    const wrong = { 'its base64': b64(bytes), 'a list': Array.from(bytes), 'none': undefined, 'a number': 7,
        'another view': new Uint16Array(300) };
    const refusals = {};
    for (const [name, value] of Object.entries(wrong)) {
        refusals[name] = [await refusalOf(() => open(value)),
            await refusalOf(() => lib.openNoteLink(value, link.inputs.address_key, { linkId })),
            await refusalOf(() => lib.noteTextHash(value))];
    }
    const own = await keyOf(OWNER);
    const from = Date.now();
    const plain = await lib.sealNote({ title: 'a', text: 'b' }, { noteId, ownerId, revision }, own);
    const shared = await lib.sealNoteLink({ title: 'a', text: 'b' }, { linkId, ownerId }, own);
    const to = Date.now();
    const read = await lib.openNote(plain, { noteId, ownerId, revision }, own);
    const visited = await lib.openNoteLink(shared.sealedText, shared.key, { linkId });
    const now = one => one.savedAt >= from && one.savedAt <= to;
    return { refusals, buffer: (await open(bytes.slice().buffer)).title === joined(note.content.title),
        now: [now(read), now(visited)], message: visited.message,
        hash: await refusalOf(
            () => lib.openNoteLinkKey(shared.ownerKey, new Uint8Array(47), { linkId, ownerId }, own)) };
}

/** An engine that takes the other spellings of a point (06, 07) for the point itself, which this one does not. */
async function lenient() {
    const { inputs } = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const wrap = fromB64(joined(inputs.wrap));
    wrap[8] = 0x06 | (wrap[104] & 1);
    const take = lib._importRawPublicKey;
    let asked = 0;
    lib._importRawPublicKey = function (raw) {
        asked += 1;
        const bytes = new Uint8Array(raw).slice();
        bytes[0] = 0x04;
        return take.call(this, bytes.buffer);
    };
    const sealedText = sealedOf({ inputs }, {});
    const answer = await refusalOf(async () => lib.openNote({ sealedKey: b64(wrap), sealedText },
        { noteId: inputs.subject_id, ownerId: inputs.recipient_id, revision: inputs.revision }, await keyOf(OWNER)));
    delete lib._importRawPublicKey;
    return { answer, asked };
}

/** A writer that made something else than it was given: the machine's mistake or this code's. */
async function readBack() {
    const note = VECTORS.cases.find(c => c.part === 'note' && !c.reader_only);
    const link = VECTORS.cases.find(c => c.part === 'link' && !c.reader_only);
    const out = {};
    const withOther = async (name, method, make, entry) => {
        const inner = lib[method];
        lib[method] = async function (...args) {
            return make(await inner.apply(this, args));
        };
        out[name] = await refusalOf(() => seal(entry));
        delete lib[method];
    };
    await withOther('another title', 'openNote', got => ({ ...got, title: got.title + ' ' }), note);
    await withOther('another text', 'openNote', got => ({ ...got, text: got.text.slice(1) }), note);
    await withOther('another time', 'openNote', got => ({ ...got, savedAt: got.savedAt + 1 }), note);
    await withOther('a byte changed on its way', 'encryptFileV2', (got) => {
        got.bytes[got.bytes.length - 1] ^= 1;
        return got;
    }, note);
    await withOther('a wrap changed', '_sealWrapV4', got => got.slice(0, 200) + 'AAAA' + got.slice(204), note);
    await withOther('another message in a link', 'openNoteLink', got => ({ ...got, message: 'x' }), link);
    await withOther('another key for the owner of a link', 'openNoteLinkKey', () => link.inputs.address_key, link);
    const { publicKey } = await keyOf(OTHER);
    out['a public key of somebody else'] = await refusalOf(
        async () => seal(note, { own: { privateKey: (await keyOf(OWNER)).privateKey, publicKey } }));
    return out;
}

(async () => ({ opened: await opened(), refused: await refused(), writer: await writer(), waited: await waited(),
    sealed: await sealed(), fresh: await fresh(), left: await left(), spelled: spelled(), given: await given(),
    readBack: await readBack(), lenient: await lenient() }))()
    .then(out => process.stdout.write(JSON.stringify(out)), (error) => {
        process.stderr.write(String(error && error.stack));
        process.exit(1);
    });
