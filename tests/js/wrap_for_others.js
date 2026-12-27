#!/usr/bin/env node
'use strict';

// Harness for wrapKeyFor and unwrapKeyFrom of static/js/ecc_crypto.js: a key wrapped by one person for another. It
// reads one JSON object from its input and prints one; tests/test_wrap_for_others.py holds the answers.
//
//   in:  waiting   what another implementation wrapped just now
//   out: opened    every case of tests/fixtures/crypto/note-copy-v1/, as the library read it
//        refused   every refusal: the code, and the step that gave it
//        waited    what was wrapped just now, as the library read it
//        wrapped   what the library wrapped for each case, for another implementation to open
//        writer    what the writer refuses
//        oneself   a kind that never goes to somebody else, asked for either
//        lenient   the other person's point in another spelling, before an engine that takes any
//        kept      what became of the caller's own bytes, and of the library's copy of the key

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');

global.window = { crypto: webcrypto };
console.error = console.warn = () => {};
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();

const FILE = path.resolve(__dirname, '../fixtures/crypto/note-copy-v1/note-copy-v1.json');
const VECTORS = JSON.parse(fs.readFileSync(FILE, 'utf8'));
const GIVEN = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');

const joined = value => (Array.isArray(value) ? value.join('') : value);
const hex = value => Uint8Array.from(Buffer.from(joined(value), 'hex'));
const toHex = bytes => Buffer.from(bytes).toString('hex');
const named = new Map(VECTORS.keys.map(k => [k.name, k]));

const own = new Map();
async function keyOf(name) {
    if (!own.has(name)) {
        const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(hex(named.get(name).pkcs8)).toString('base64')}\n`
            + '-----END PRIVATE KEY-----';
        own.set(name, { privateKey: await lib.importPrivateKeyPEM(pem, false) });
    }
    return own.get(name);
}
/** A public key by its name, or as the bytes the vector gives in its place. */
const pointOf = value => (value === null ? undefined : hex(named.has(value) ? named.get(value).public_key : value));
const contextOf = i => ({ subjectId: i.subject_id, recipientId: i.recipient_id, revision: i.revision });

const refusalOf = async (run) => {
    try {
        await run();
        return 'nothing refused';
    } catch (error) {
        return `${error && error.code} @ ${error && error.operation}`;
    }
};

async function open(i) {
    const reader = i.recipient_key ? await keyOf(i.recipient_key) : {};
    return toHex(await lib.unwrapKeyFrom('notecopy', joined(i.wrap), hex(i.sealed), contextOf(i),
        { ...reader, suiteId: i.suite }, pointOf(i.sender_key)));
}

async function writer() {
    const [{ inputs, sender, K }] = VECTORS.cases;
    const good = { kind: 'notecopy', raw: hex(K), sealed: hex(inputs.sealed), context: contextOf(inputs),
        own: await keyOf(sender), point: pointOf(inputs.recipient_key) };
    const other = named.get(inputs.recipient_key);
    const bytes = pointOf(inputs.recipient_key);
    const longest = (more) => {
        const text = new Uint8Array(lib.NOTE_MAX_SEALED + more);
        text.set(hex(inputs.sealed).subarray(0, 28));
        return text;
    };
    const off = bytes.slice();
    off[96] ^= 1;
    const spelled = bytes.slice();
    spelled[0] = 6 + (bytes[96] & 1);
    const changes = {
        'nothing wrong with it': {},
        'a note, whose key is never wrapped by itself': { kind: 'note' },
        'a link': { kind: 'notelink' },
        'a kind there is not': { kind: 'constructor' },
        'a key of 31 bytes': { raw: hex(K).slice(1) },
        'a key in base64': { raw: Buffer.from(hex(K)).toString('base64') },
        'a hash in base64 for the text': { sealed: 'AAAA' },
        'an empty text': { sealed: new Uint8Array(0) },
        'three bytes for the text': { sealed: Uint8Array.of(1, 2, 3) },
        'a header cut short': { sealed: good.sealed.slice(0, 27) },
        'a text of another format': { sealed: Uint8Array.from(good.sealed, (byte, i) => (i === 0 ? 0 : byte)) },
        'a later version of the text': { sealed: Uint8Array.from(good.sealed, (byte, i) => (i === 4 ? 3 : byte)) },
        'an earlier version of the text': { sealed: Uint8Array.from(good.sealed, (byte, i) => (i === 4 ? 1 : byte)) },
        'a text of one byte more than a reader takes': { sealed: longest(1) },
        'the longest text a reader takes': { sealed: longest(0) },
        'no recipient': { point: undefined },
        'null for the recipient': { point: null },
        "the recipient's key as a key object": { point: await webcrypto.subtle.importKey('raw', bytes,
            { name: 'ECDH', namedCurve: 'P-384' }, true, []) },
        "the recipient's key in hex": { point: joined(other.public_key) },
        "the recipient's point compressed": { point: Uint8Array.from([2 + (bytes[96] & 1), ...bytes.slice(1, 49)]) },
        "the recipient's point in its hybrid form": { point: spelled },
        "the recipient's point off the curve": { point: off },
        'no private key': { own: null },
        "the public half as one's own key": { own: { privateKey: await webcrypto.subtle.importKey('raw', bytes,
            { name: 'ECDH', namedCurve: 'P-384' }, true, []) } },
        'an id that is none': { context: { ...good.context, subjectId: 'copy-1' } },
        'no recipient id': { context: { ...good.context, recipientId: undefined } },
        'revision 0': { context: { ...good.context, revision: 0 } },
        'no context': { context: null },
    };
    const out = {};
    for (const [name, change] of Object.entries(changes)) {
        const w = { ...good, ...change };
        out[name] = await refusalOf(() => lib.wrapKeyFor(w.kind, w.raw, w.sealed, w.context, w.own, w.point));
    }
    out['a kind there is not, for the reader'] = await refusalOf(() => lib.unwrapKeyFrom('note', joined(inputs.wrap),
        good.sealed, good.context, good.own, good.point));
    out['a text that is no bytes, for the reader'] = await refusalOf(() => lib.unwrapKeyFrom('notecopy',
        joined(inputs.wrap), 'AAAA', good.context, good.own, good.point));
    return out;
}

async function oneself() {
    const [{ inputs, sender, K }] = VECTORS.cases;
    const kinds = lib.V4_WRAPS;
    lib.V4_WRAPS = { ...kinds, notecopy: { ...kinds.notecopy, keyOnly: 'oneself' } };
    const [mine, theirs] = [pointOf(sender), pointOf(inputs.recipient_key)];
    const me = await keyOf(sender);
    const text = hex(inputs.sealed);
    const context = contextOf(inputs);
    try {
        const wrap = await lib.wrapKeyFor('notecopy', hex(K), text, context, me, mine);
        return {
            opened: toHex(await lib.unwrapKeyFrom('notecopy', wrap, text, context, me, mine)) === K,
            written: await refusalOf(() => lib.wrapKeyFor('notecopy', hex(K), text, context, me, theirs)),
            read: await refusalOf(() => lib.unwrapKeyFrom('notecopy', wrap, text, context, me, theirs)),
        };
    } finally {
        lib.V4_WRAPS = kinds;
    }
}

/** What a page of today says of the wraps of later ones, with no word from its caller of which suite it is. */
async function later() {
    const { inputs } = VECTORS.cases[0];
    const wrap = Uint8Array.from(Buffer.from(joined(inputs.wrap), 'base64'));
    const changed = (length, ...bytes) => {
        const out = new Uint8Array(length);
        out.set(wrap.subarray(0, Math.min(length, wrap.length)));
        for (const [at, value] of bytes) out[at] = value;
        return Buffer.from(out).toString('base64');
    };
    const suite = (number) => [[6, number >> 8], [7, number & 0xff]];
    const wraps = {
        'version 5': changed(165, [4, 5]),
        'version 5 at the length of a hybrid wrap': changed(1733, [4, 5]),
        'suite 0x0282, a hybrid wrap': changed(1733, ...suite(0x0282)),
        'suite 0x0282 at the length of today': changed(165, ...suite(0x0282)),
        "the kind's own next suite": changed(1733, ...suite(0x02c2)),
        'a suite this build only lists': changed(165, ...suite(0x0104)),
        'version 3': changed(165, [4, 3]),
        'a suite this build has for a note': changed(165, ...suite(0x0261)),
        "today's suite at another length": changed(1733),
        'another purpose': changed(165, [5, 8]),
    };
    const reader = await keyOf(inputs.recipient_key);
    const out = { good: toHex(await lib.unwrapKeyFrom('notecopy', changed(165), hex(inputs.sealed), contextOf(inputs),
        reader, pointOf(inputs.sender_key))) };
    for (const [name, one] of Object.entries(wraps)) {
        out[name] = await refusalOf(() => lib.unwrapKeyFrom('notecopy', one, hex(inputs.sealed), contextOf(inputs),
            reader, pointOf(inputs.sender_key)));
    }
    return out;
}

/** Not every engine refuses a point's other spellings: this one takes 06, 07 and a byte too many for the point. */
async function lenient() {
    const [{ inputs, sender, K }] = VECTORS.cases;
    const take = lib._importRawPublicKey;
    let asked = 0;
    lib._importRawPublicKey = function (raw) {
        asked += 1;
        const bytes = new Uint8Array(raw).slice(0, 97);
        bytes[0] = 0x04;
        return take.call(this, bytes.buffer);
    };
    const [recipient, writer] = [pointOf(inputs.recipient_key), pointOf(sender)];
    const spellings = point => [Uint8Array.from([6 + (point[96] & 1), ...point.slice(1)]),
        Uint8Array.from([...point, 0])];
    const out = { wrote: [], read: [] };
    try {
        for (const point of spellings(recipient)) {
            out.wrote.push(await refusalOf(async () => lib.wrapKeyFor('notecopy', hex(K), hex(inputs.sealed),
                contextOf(inputs), await keyOf(sender), point)));
        }
        for (const point of spellings(writer)) {
            out.read.push(await refusalOf(() => open({ ...inputs, sender_key: toHex(point) })));
        }
        out.good = await open(inputs) === K;
    } finally {
        delete lib._importRawPublicKey;
    }
    return { ...out, asked };
}

async function kept() {
    const [{ inputs, sender, K }] = VECTORS.cases;
    const [raw, text, point] = [hex(K), hex(inputs.sealed), pointOf(inputs.recipient_key)];
    const inside = [];
    const seal = lib._sealWrapV4;
    lib._sealWrapV4 = function (kind, key, ...more) { inside.push(key); return seal.call(this, kind, key, ...more); };
    // The caller goes on with its bytes while the wrap is made.
    const making = lib.wrapKeyFor('notecopy', raw, text, contextOf(inputs), await keyOf(sender), point);
    const untouched = [toHex(raw) === K, toHex(point) === toHex(pointOf(inputs.recipient_key))];
    raw.fill(7);
    point.fill(7);
    text.fill(7);
    const wrap = await making;
    lib._sealWrapV4 = seal;
    // Of a Buffer, slice() is the same memory: one key, wrapped for two people from one Buffer, is whole both times.
    const buffer = Buffer.from(K, 'hex');
    const twice = [];
    for (let i = 0; i < 2; i++) {
        twice.push(await open({ ...inputs, wrap: await lib.wrapKeyFor('notecopy', buffer, hex(inputs.sealed),
            contextOf(inputs), await keyOf(sender), pointOf(inputs.recipient_key)) }) === K);
    }
    return { untouched, twice, wiped: inside.length === 1 && inside[0].every(b => b === 0),
        opened: await open({ ...inputs, wrap }) === K };
}

(async () => {
    const out = { opened: {}, refused: {}, waited: [], wrapped: {} };
    for (const c of VECTORS.cases) {
        out.opened[c.name] = await open(c.inputs);
        out.wrapped[c.name] = await lib.wrapKeyFor('notecopy', hex(c.K), hex(c.inputs.sealed), contextOf(c.inputs),
            await keyOf(c.sender), pointOf(c.inputs.recipient_key));
    }
    for (const r of VECTORS.refusals) {
        out.refused[r.name] = await refusalOf(() => open({ ...VECTORS.cases[0].inputs, ...r.inputs }));
    }
    for (const w of GIVEN.waiting || []) out.waited.push(await open(w));
    out.writer = await writer();
    out.oneself = await oneself();
    out.later = await later();
    out.lenient = await lenient();
    out.kept = await kept();
    process.stdout.write(JSON.stringify(out));
})().catch((error) => { process.stderr.write(String(error && error.stack)); process.exit(1); });
