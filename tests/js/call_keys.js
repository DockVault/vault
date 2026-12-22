#!/usr/bin/env node
'use strict';

// Harness for the keys of a call (static/js/call_keys.js). It reads one step on each line of standard input, as JSON,
// and prints a line for each: { "result": ... }, or { "error": ... } when the step threw. tests/test_call_keys.py
// drives it, and holds as many tabs in one process as it wants.
//
// The page hands the module its cryptography. Here that is WebCrypto, noble's hybrid KEM from the test-only bundle
// (tests/js/vendor/noble-hybrid-test.js), and HPKE's key schedule written out below on the platform's HMAC.
//
// Steps; every byte string is hex, every tab has a name of the test's own:
//   {"do": "random", "values": [...]}                 the next random values, in order; real ones after that
//   {"do": "join", "tab", "call", "seed"}             a tab joins; the seed of its key pair, or a random one
//   {"do": "offer" | "again" | "close", "tab", "to", "kind", "mine"}
//   {"do": "offered" | "answered", "tab", "to", "kind", "message", "mine"}
//                                                     "mine" is the fingerprint of this tab's certificate
//   {"do": "fingerprints", "texts", "values"}         the one fingerprint of each session text, and of each of these
//   {"do": "meet", "tab", "kind", "key", "name"}      whether that public key is taken
//   {"do": "make" | "take", "tab", "message"} and {"do": "sealFor", "tab", "to"}
//   {"do": "begin", "tab", "round", "people"}, {"do": "promised" | "showed", "tab", "name", "value"}, {"do": "stop"}
//   {"do": "listed", "tab", "people"}, {"do": "heard", "tab", "name", "fits"}, {"do": "state", "tab"}
//   {"do": "leave", "tab"}                            how many pairs still hold something afterwards
//   {"do": "count", "tab"}    how many connections the tab has counted
//   {"do": "together", "steps": [...]}                started at the same moment
//   {"do": "zeroed"}                                  of the 32-byte values the module drew: how many are zeros now
//   {"do": "openedZeroed"}                            the same of the halves of others that it opened
//   {"do": "keysLeft"}                                how many keys it sealed or opened with and did not wipe
//   {"do": "holds", "tab", "to", "kind"}              whether the pair keeps a secret
// "to" is the public key of the other tab as text.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const nodeCrypto = require('crypto');

const ROOT = path.resolve(__dirname, '../..');
const CallKeys = require(path.join(ROOT, 'static/js/call_keys.js'));

function load(file, name) {
    const context = { crypto: nodeCrypto.webcrypto };
    context.globalThis = context;
    vm.createContext(context);
    vm.runInContext(`${fs.readFileSync(file, 'utf8')}\n;globalThis.out = ${name};`, context, { filename: file });
    return context.out;
}
const kem = load(path.join(ROOT, 'tests/js/vendor/noble-hybrid-test.js'), 'DockVaultNobleTest').ml_kem1024_p384;

const hex = bytes => Buffer.from(bytes).toString('hex');
const raw = value => Uint8Array.from(Buffer.from(value, 'hex'));
const cat = (...parts) => Uint8Array.from(Buffer.concat(parts.map(part => Buffer.from(part))));
const ascii = value => Buffer.from(value, 'ascii');

// ---- HPKE, base mode: RFC 9180, sections 4 and 5.1, KEM 0x0051, HKDF-SHA384, AES-256-GCM ---------------------------

const SUITE = cat(ascii('HPKE'), [0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
const hmac = (key, data) => nodeCrypto.createHmac('sha384', key).update(data).digest();
const extract = (salt, label, value) => hmac(salt.length ? salt : Buffer.alloc(48),
    cat(ascii('HPKE-v1'), SUITE, ascii(label), value));
// One block of SHA-384 is enough for a key and for a nonce.
const expand = (secret, label, info, length) => hmac(secret,
    cat([0, length], ascii('HPKE-v1'), SUITE, ascii(label), info, [1])).subarray(0, length);

function schedule(shared, info) {
    const none = new Uint8Array(0);
    const context = cat([0], extract(none, 'psk_id_hash', none), extract(none, 'info_hash', info));
    const secret = extract(shared, 'secret', none);
    return { key: expand(secret, 'key', context, 32), nonce: expand(secret, 'base_nonce', context, 12) };
}
async function aes(how, key, nonce, bytes) {
    const secret = await nodeCrypto.webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, [how]);
    return new Uint8Array(await nodeCrypto.webcrypto.subtle[how]({ name: 'AES-GCM', iv: nonce }, secret, bytes));
}

// ---- What the page hands in --------------------------------------------------------------------------------------

const queue = [];
const drawn = [];
const usedKeys = [];
const openedHalves = [];
function draw(length) {
    const value = queue.length ? raw(queue.shift()) : Uint8Array.from(nodeCrypto.randomBytes(length));
    if (value.length !== length) throw new Error(`the test gave ${value.length} bytes for ${length}`);
    return value;
}
const seeds = [];
const primitives = {
    random: async length => {
        const value = draw(length);
        if (length === 32) drawn.push(value);
        return value;
    },
    sha384: async bytes => new Uint8Array(await nodeCrypto.webcrypto.subtle.digest('SHA-384', bytes)),
    async hkdfSha384(secret, salt, info, length) {
        const key = await nodeCrypto.webcrypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
        const how = { name: 'HKDF', hash: 'SHA-384', salt, info };
        return new Uint8Array(await nodeCrypto.webcrypto.subtle.deriveBits(how, key, length * 8));
    },
    aesGcmSeal: (key, nonce, bytes) => { usedKeys.push(key); return aes('encrypt', key, nonce, bytes); },
    aesGcmOpen: (key, nonce, sealed) => { usedKeys.push(key); return aes('decrypt', key, nonce, sealed); },
    async newKeyPair() {
        const seed = seeds.shift() || Uint8Array.from(nodeCrypto.randomBytes(32));
        return { publicKey: Uint8Array.from(kem.keygen(seed).publicKey), privateKey: seed };
    },
    async sealTo(publicKey, info, bytes) {
        const { cipherText, sharedSecret } = kem.encapsulate(publicKey, draw(80));
        const { key, nonce } = schedule(sharedSecret, info);
        return cat(cipherText, await aes('encrypt', key, nonce, bytes));
    },
    async openFrom(privateKey, info, sealed) {
        const { key, nonce } = schedule(kem.decapsulate(sealed.slice(0, 1665), privateKey), info);
        const half = await aes('decrypt', key, nonce, sealed.subarray(1665));
        openedHalves.push(half);
        return half;
    },
};

// ---- The steps ---------------------------------------------------------------------------------------------------

const tabs = new Map();
const checks = new Map();
const plain = value => {
    if (value instanceof Uint8Array) return hex(value);
    if (Array.isArray(value)) return value.map(plain);
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([name, one]) => [name, plain(one)]));
    }
    return value === undefined ? null : value;
};
const pairOf = async ({ tab, to, kind = 'direct' }) => {
    const pair = await tabs.get(tab).meet(kind, to);
    if (!pair) throw new Error('no such pair');
    return pair;
};

const zeroed = values => [values.filter(value => value.every(byte => byte === 0)).length, values.length];

const steps = {
    random: step => { queue.push(...step.values); return queue.length; },
    async join(step) {
        if (step.seed) seeds.push(raw(step.seed));
        const tab = await CallKeys.join(primitives, step.call);
        tabs.set(step.tab, tab);
        return { publicKey: tab.publicKey, name: tab.name };
    },
    count: step => tabs.get(step.tab).count,
    meet: async step => {
        const pair = await tabs.get(step.tab).meet(step.kind, step.key, step.name);
        return pair && pair.name;
    },
    offer: async step => (await pairOf(step)).offer(step.mine),
    again: async step => (await pairOf(step)).again(),
    close: async step => (await pairOf(step)).close(),
    offered: async step => (await pairOf(step)).offered(step.message, step.mine),
    answered: async step => (await pairOf(step)).answered(step.message),
    fingerprints: step => ({
        texts: step.texts.map(text => CallKeys.fingerprintIn(text)),
        values: step.values.map(value => CallKeys.fingerprintOf(value)),
    }),
    make: step => tabs.get(step.tab).shared.make(step.message),
    take: step => tabs.get(step.tab).shared.take(step.message),
    sealFor: async step => tabs.get(step.tab).shared.sealFor(await pairOf({ kind: 'server', ...step })),
    async begin(step) {
        const check = await tabs.get(step.tab).checks.begin(step.round, step.people);
        if (check) checks.set(step.tab, check);
        return check && { promise: check.promise };
    },
    promised: step => checks.get(step.tab).promised(step.name, step.value),
    showed: step => checks.get(step.tab).showed(step.name, step.value),
    stop: step => checks.get(step.tab).stop(),
    listed: step => tabs.get(step.tab).checks.listed(step.people),
    heard: step => tabs.get(step.tab).checks.heard(step.name, step.fits),
    state: step => tabs.get(step.tab).checks.state(),
    suspicious: step => tabs.get(step.tab).checks.suspicious,
    async leave(step) {
        const tab = tabs.get(step.tab), pairs = [...tab.pairs.values()];
        await tab.leave();
        return pairs.filter(pair => pair.secret || pair.now).length;
    },
    holds: async step => Boolean((await pairOf(step)).secret),
    keysLeft: () => usedKeys.filter(key => key.some(byte => byte !== 0)).length,
    together: step => Promise.all(step.steps.map(one => steps[one.do](one))),
    zeroed: () => zeroed(drawn),
    openedZeroed: () => zeroed(openedHalves),
    hash: async step => CallKeys[step.which](primitives, step.people, step.keeper),
};

const lines = require('readline').createInterface({ input: process.stdin });
let last = Promise.resolve();
lines.on('line', line => {
    last = last.then(async () => {
        const step = JSON.parse(line);
        const answer = await Promise.resolve().then(() => steps[step.do](step))
            .then(result => ({ result: plain(result) }), error => ({ error: String(error && error.stack || error) }));
        process.stdout.write(`${JSON.stringify(answer)}\n`);
    });
});
lines.on('close', () => last.then(() => process.exit(0)));
