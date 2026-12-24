#!/usr/bin/env node
'use strict';

// Harness for the browser's crypto providers (static/js/crypto_providers.js). It prints one JSON
// object; tests/test_crypto_providers_js.py reads it.
//
//   known_answers  the values the providers check themselves against, as the module holds them
//   report         each family's self-test on this platform
//   effects        what the self-tests asked of the platform beyond the checks: key generation, randomness
//   lies           for each way the platform can answer wrongly, which families pass, and what a use of the
//                  family that failed answers, twice
//   platform       a page without crypto, then with it again
//   selection      what each use resolves to, family by family, what an unknown use answers, and whether the
//                  table of uses can be changed
//   registry       the same module over a registry with a suite reserved, a suite with two components of a
//                  role, and no registry at all
//   keys           the keys the providers return, as asked for
//   interfaces     a provider that lacks a method, and a set that lacks a family
//   library        the hybrid key type without its library, with one that arrives late, and with one that lacks a part
//   scalar_points  the hybrid key type in engines that refuse a step of working out a scalar's public point
//   hybrid_keys    the forms of a hybrid public key and a KEM output that are refused, and what the platform and the
//                  library were asked for by them
//   seeds          seeds that give no key, and what a new key does with one
//   secrets        what is left, after each operation, in the arrays that held a secret; what a private key shows
//   classical      the one form of a classical private key, and every other form of the same key
//   direction      what each write of each use answers, what the platform was asked for by the writes that
//                  were refused, and the same with a suite or its key suite made read-only or disabled
//
// The platform is Node's WebCrypto. A wrong platform is the real one behind a Proxy that changes one
// answer; the module's code is never changed.
//
// Given a file of operations as its one argument, it instead runs each through the providers, the way a
// page does, and prints { table, providers, results } for tests/test_crypto_provider_conformance.py:
//
//   table      the table of uses
//   providers  each family's provider: its name, and what it says it implements
//   results    for each operation, in order: the algorithm (or key suite) its use bound the family to, and
//              what the provider answered, or how it refused
//
// An operation is { use, family, inputs }, its byte strings in hex. It never carries an expected answer:
// the test compares.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = require('crypto');

const MODULE = path.resolve(__dirname, '../../static/js/crypto_providers.js');
const SUITES = path.resolve(__dirname, '../../static/js/crypto_suites.js');
const CryptoProviders = require(MODULE);
const CryptoSuites = require(SUITES);
const real = webcrypto.subtle;
const K = CryptoProviders.KNOWN_ANSWERS;

// The library with ML-KEM and SHA-3, as a page gets it: a classic script that defines one global. It finds no
// random source here, so one it asked for would throw.
const NOBLE = path.resolve(__dirname, '../../static/js/vendor/noble/noble-pq.js');
const noble = (() => {
    const page = { TextEncoder, crypto: { getRandomValues() { throw new Error('the library drew randomness'); } } };
    vm.runInNewContext(fs.readFileSync(NOBLE, 'utf8') + '\nthis.loaded = DockVaultNoble;\n', page,
        { filename: 'noble-pq.js' });
    return page.loaded;
})();
const makeSet = options => CryptoProviders.createSet(Object.assign({ pq: async () => noble }, options));
const drawn = n => webcrypto.getRandomValues(new Uint8Array(n));
const joinedHex = value => (Array.isArray(value) ? value.join('') : value);
const HYBRID_CASE = JSON.parse(fs.readFileSync(path.resolve(__dirname,
    '../fixtures/crypto/kat/mlkem1024-p384-cfrg-hybrid-kems.json'), 'utf8')).cases[0];

const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
const toHex = buf => Buffer.from(new Uint8Array(buf)).toString('hex');
const flip = buf => {
    const out = new Uint8Array(buf.slice(0));
    out[out.length - 1] ^= 0x01;
    return out.buffer;
};
// The generator of P-384 (FIPS 186-4, D.1.2.4), as a point.
const GENERATOR = '04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'
    + '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f';

function refusal(err) {
    if (err && err.code && err.operation) return `${err.code} @ ${err.operation}`;
    return `uncoded ${err && err.name}: ${err && err.message}`;
}

async function settle(fn) {
    try {
        await fn();
        return 'accepted';
    } catch (err) {
        return refusal(err);
    }
}

function describe(key) {
    const a = key.algorithm;
    const algorithm = { name: a.name };
    if (a.namedCurve) algorithm.namedCurve = a.namedCurve;
    if (a.length) algorithm.length = a.length;
    if (a.hash) algorithm.hash = a.hash.name;
    return { type: key.type, extractable: key.extractable, algorithm, usages: Array.from(key.usages) };
}

// The real platform with one answer changed.
function lying(change) {
    return new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            const fn = value.bind(target);
            return change[prop] ? (...args) => change[prop](fn, ...args) : fn;
        },
    });
}

const peer = hex(K.p384.peerPoint);
const named = params => (typeof params === 'string' ? params : params.name);
const notSupported = () => {
    const err = new Error('not supported here');
    err.name = 'NotSupportedError';
    throw err;
};
// The platform's answer for one algorithm (and hash), with its last byte changed; others as they are.
const flipWhen = (name, hash) => async (f, p, key, len) => (
    named(p) === name && (!hash || p.hash === hash) ? flip(await f(p, key, len)) : f(p, key, len));
// A key derived for one algorithm (and hash) with one parameter changed; others as they are.
const changeWhen = (name, change, hash) => (f, p, ...rest) =>
    f(named(p) === name && (!hash || p.hash === hash) ? Object.assign({}, p, change) : p, ...rest);
const flipDigest = hash => async (f, alg, data) => (named(alg) === hash ? flip(await f(alg, data)) : f(alg, data));
const flipHmac = hash => async (f, alg, key, data) => (
    named(alg) === 'HMAC' && key.algorithm.hash.name === hash ? flip(await f(alg, key, data)) : f(alg, key, data));
// The library with one of its answers changed.
const lyingLibrary = change => Object.assign({}, noble, change);
const lyingKem = change => lyingLibrary({ ml_kem1024: Object.assign({}, noble.ml_kem1024, change) });
const flipOne = (bytes, at) => { const out = Uint8Array.from(bytes); out[at] ^= 1; return out; };
// An import of one algorithm refused as unsupported; others as they are.
const missing = name => (f, fmt, data, alg, ...rest) =>
    (named(alg) === name ? notSupported() : f(fmt, data, alg, ...rest));

// Each way the platform or the library answers wrongly, and the provider that must notice. `also` names the ones
// that run the same operation and must notice too.
const LIES = {
    'digest gives another hash': {
        family: 'hash', change: { digest: flipDigest('SHA-256') } },
    'HMAC gives another tag': {
        family: 'mac', change: { sign: flipHmac('SHA-256') } },
    'HKDF gives other bits': {
        family: 'kdf',
        change: { deriveBits: flipWhen('HKDF', 'SHA-256') } },
    'HKDF gives another key': {
        family: 'kdf',
        change: { deriveKey: changeWhen('HKDF', { info: new Uint8Array(1) }, 'SHA-256') } },
    'SHA-384 gives another hash': {
        family: 'hash-sha384', also: ['kem-hybrid'], change: { digest: flipDigest('SHA-384') } },
    'HMAC-SHA384 gives another tag': {
        family: 'mac-sha384', change: { sign: flipHmac('SHA-384') } },
    'HKDF-SHA384 gives other bits': {
        family: 'kdf-sha384', also: ['kem-hybrid'],
        change: { deriveBits: flipWhen('HKDF', 'SHA-384') } },
    'HKDF-SHA384 gives another key': {
        family: 'kdf-sha384',
        change: { deriveKey: changeWhen('HKDF', { info: new Uint8Array(1) }, 'SHA-384') } },
    'SHAKE256 gives other bytes': {
        family: 'kem-hybrid', library: lyingLibrary({ shake256: (...a) => flipOne(noble.shake256(...a), 111) }) },
    'SHA3-256 gives another hash': {
        family: 'kem-hybrid', library: lyingLibrary({ sha3_256: (...a) => flipOne(noble.sha3_256(...a), 0) }) },
    'ML-KEM makes another public key': {
        family: 'kem-hybrid', library: lyingKem({ keygen: (seed) => {
            const pair = noble.ml_kem1024.keygen(seed);
            return { publicKey: flipOne(pair.publicKey, 1567), secretKey: pair.secretKey };
        } }) },
    'ML-KEM sends another ciphertext': {
        family: 'kem-hybrid', library: lyingKem({ encapsulate: (...a) => {
            const sent = noble.ml_kem1024.encapsulate(...a);
            return { cipherText: flipOne(sent.cipherText, 9), sharedSecret: sent.sharedSecret };
        } }) },
    'ML-KEM sends another secret': {
        family: 'kem-hybrid', library: lyingKem({ encapsulate: (...a) => {
            const sent = noble.ml_kem1024.encapsulate(...a);
            return { cipherText: sent.cipherText, sharedSecret: flipOne(sent.sharedSecret, 9) };
        } }) },
    // The known answer is right, and what a writer seals with a fresh pair of its own opens for nobody.
    'a fresh key pair gives another point than its own': {
        family: 'kem-hybrid', change: { generateKey: async (f, algorithm, ...rest) => {
            const pair = await f(algorithm, ...rest);
            return { privateKey: pair.privateKey, publicKey: (await f(algorithm, ...rest)).publicKey };
        } } },
    'ML-KEM receives another secret': {
        family: 'kem-hybrid',
        library: lyingKem({ decapsulate: (...a) => flipOne(noble.ml_kem1024.decapsulate(...a), 9) }) },
    'ML-KEM does not look at the ciphertext': {
        family: 'kem-hybrid', library: lyingKem({ decapsulate: (ct, sk) => {
            const right = Uint8Array.from(ct);
            // The self-test changes the first byte of what it was sent.
            right[0] = hex(HYBRID_CASE.kem_output[0])[0];
            return noble.ml_kem1024.decapsulate(right, sk);
        } }) },
    'PBKDF2 gives other bits': {
        family: 'kdf',
        change: { deriveBits: flipWhen('PBKDF2') } },
    'PBKDF2 gives another key': {
        family: 'kdf',
        change: { deriveKey: changeWhen('PBKDF2', { iterations: 2 }) } },
    'ECDH gives another secret': {
        family: 'kem', also: ['kem-hybrid'],
        change: { deriveBits: flipWhen('ECDH') } },
    'a private key gives another public key': {
        family: 'kem',
        change: { exportKey: async (f, fmt, key) => (fmt === 'pkcs8'
            ? f(fmt, (await real.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits'])).privateKey)
            : f(fmt, key)) } },
    // Only the self-test's one key that has another key's point beside its scalar shows it.
    "a private key beside another key's point is taken for a third": {
        family: 'kem',
        change: { importKey: async (f, fmt, data, ...rest) => {
            const mixed = fmt === 'pkcs8' && toHex(data).endsWith(toHex(peer));
            return f(fmt, mixed ? await real.exportKey('pkcs8', (await real.generateKey(
                { name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits'])).privateKey) : data, ...rest);
        } } },
    'ECDSA verifies a signature under any key': {
        family: 'kem', also: ['kem-hybrid'], change: { verify: async () => true } },
    'SPKI carries another key': {
        family: 'kem',
        change: { exportKey: async (f, fmt, key) => {
            if (fmt !== 'spki') return f(fmt, key);
            return f('spki', await real.importKey('raw', peer, { name: 'ECDH', namedCurve: 'P-384' }, true, []));
        } } },
    'AES-GCM seals to other bytes': {
        family: 'aead', change: { encrypt: async (f, p, key, data) => flip(await f(p, key, data)) } },
    'AES-GCM opens a changed tag': {
        family: 'aead', change: { decrypt: (f, p, key, data) => f(p, key, data).catch(() => new ArrayBuffer(16)) } },
    'AES-GCM opens a changed tag when there is no associated data': {
        family: 'aead',
        change: { decrypt: (f, p, key, data) => f(p, key, data).catch((err) => {
            if (p.additionalData === undefined) return new ArrayBuffer(16);
            throw err;
        }) } },
    'AES key wrap wraps to other bytes': {
        family: 'key-wrap', change: { wrapKey: async (f, ...args) => flip(await f(...args)) } },
    'AES key wrap opens a changed wrap': {
        family: 'key-wrap',
        change: { unwrapKey: (f, ...args) => f(...args).catch(() => real.importKey(
            'raw', hex(K.aes256KeyWrap.keyData), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt'])) } },
    'AES-GCM binds no associated data': {
        family: 'aead',
        change: {
            encrypt: (f, p, key, data) => f(Object.assign({}, p, { additionalData: undefined }), key, data),
            decrypt: (f, p, key, data) => f(Object.assign({}, p, { additionalData: undefined }), key, data),
        } },
    'AES-GCM opens under other associated data': {
        family: 'aead',
        change: { decrypt: (f, p, key, data) => f(p, key, data).catch(
            () => f(Object.assign({}, p, { additionalData: hex(K.aes256GcmAad.aad) }), key, data)) } },
    'PBKDF2 runs one iteration': {
        family: 'kdf',
        change: { deriveBits: changeWhen('PBKDF2', { iterations: 1 }) } },
    'HKDF is not there': {
        family: 'kdf', also: ['kdf-sha384', 'kem-hybrid'], change: { importKey: missing('HKDF') } },
    'AES key wrap is not there': {
        family: 'key-wrap', change: { importKey: missing('AES-KW') } },
};

// Each way an engine may refuse a changed ciphertext that is still a refusal: the AEAD self-test passes. (A changed
// ciphertext that is opened, under a changed tag or other associated data, is among LIES.)
const REFUSALS = {
    'AES-GCM refuses a changed ciphertext with a plain Error': {
        decrypt: (f, p, key, data) => f(p, key, data).catch(() => { throw new Error('the tag did not match'); }) },
    'AES-GCM refuses a changed ciphertext with a TypeError': {
        decrypt: (f, p, key, data) => f(p, key, data).catch(() => { throw new TypeError('x'); }) },
    'AES-GCM refuses a changed ciphertext with a value that is not an Error': {
        decrypt: (f, p, key, data) => f(p, key, data).catch(() => { throw 'refused'; }) },
};

async function refusals() {
    const out = {};
    for (const [name, change] of Object.entries(REFUSALS)) {
        const set = makeSet({ subtle: () => lying(change) });
        out[name] = { families: results(await set.report()), used: await settle(() => useOf(set, 'aead')) };
    }
    return out;
}

// One operation of each family through a use, with inputs the real platform accepts.
async function useOf(set, family) {
    const raw = new Uint8Array(32).fill(7);
    if (family === 'kem') return set.kem('key').publicFromRaw(peer);
    if (family === 'kdf') return set.kdf('content').derive(raw, { salt: raw, info: raw }, 32);
    if (family === 'mac') return set.mac('check.dek').importRaw(raw);
    if (family === 'aead') return set.aead('name').importRaw(raw, true, ['encrypt']);
    if (family === 'hash') return set.hash('fingerprint').digest(raw);
    if (family === 'kdf-sha384') return set.kdf('wrap.direct.v3').derive(raw, { salt: raw, info: raw }, 32);
    if (family === 'mac-sha384') return set.mac('wrap.direct.v3').importRaw(raw);
    if (family === 'hash-sha384') return set.hash('wrap.direct.v3').digest(raw);
    if (family === 'kem-hybrid') return set.hybridKem('key.hybrid').keyFromSeed(raw);
    const kek = await real.importKey('raw', raw, { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey']);
    const key = await real.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt']);
    const wrapped = await real.wrapKey('raw', key, kek, { name: 'AES-KW' });
    return set.keyWrap('wrap.direct.legacy').unwrap(wrapped, kek, 'AES-256-GCM', true, ['encrypt']);
}
// The providers, each under the place it has in the set, and how that place is reached: a family with a second
// provider has a second place.
const PLACES = {
    'webcrypto-ecdh': 'kem', 'webcrypto-kdf': 'kdf', 'webcrypto-hmac': 'mac', 'webcrypto-aead': 'aead',
    'webcrypto-aes-kw': 'key-wrap', 'webcrypto-sha': 'hash', 'webcrypto-hkdf-sha384': 'kdf-sha384',
    'webcrypto-hmac-sha384': 'mac-sha384', 'webcrypto-sha384': 'hash-sha384', 'noble-webcrypto-hybrid': 'kem-hybrid',
};
const FAMILIES = Object.values(PLACES);
const READY = {
    kem: ['kem', 'key'], kdf: ['kdf', 'content'], mac: ['mac', 'check.dek'], aead: ['aead', 'name'],
    'key-wrap': ['keyWrap', 'wrap.direct.legacy'], hash: ['hash', 'fingerprint'],
    'kdf-sha384': ['kdf', 'wrap.direct.v3'], 'mac-sha384': ['mac', 'wrap.direct.v3'],
    'hash-sha384': ['hash', 'wrap.direct.v3'], 'kem-hybrid': ['hybridKem', 'key.hybrid'],
};

function results(report) {
    const out = {};
    for (const r of report) out[PLACES[r.name]] = r.result;
    return out;
}

async function lies() {
    const out = {};
    for (const [name, lie] of Object.entries(LIES)) {
        const set = makeSet({ subtle: () => lying(lie.change || {}), pq: async () => lie.library || noble });
        const families = results(await set.report());
        const others = {};
        for (const family of FAMILIES) {
            if (family !== lie.family) others[family] = await settle(() => useOf(set, family));
        }
        const [method, use] = READY[lie.family];
        out[name] = {
            family: lie.family,
            also: lie.also || [],
            families,
            refused: await settle(() => useOf(set, lie.family)),
            refused_again: await settle(() => useOf(set, lie.family)),
            ready: await settle(() => set[method](use).ready()),
            others,
        };
    }
    return out;
}

// Points that are not public keys, in each form a public key comes in. `x is the prime` and `y is one above the
// prime` are on the curve once reduced ((0, root of b), and a point whose y is 1), so only the bounds refuse them.
const FIELD = (1n << 384n) - (1n << 128n) - (1n << 96n) + (1n << 32n) - 1n;
const B = BigInt('0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef');
const power = (base, exponent) => {
    let out = 1n;
    for (let b = base % FIELD, e = exponent; e > 0n; e >>= 1n, b = (b * b) % FIELD) if (e & 1n) out = (out * b) % FIELD;
    return out;
};
const wide = n => hex(n.toString(16).padStart(96, '0'));
const joined = (...parts) => Uint8Array.from(parts.flatMap(p => Array.from(p)));
const rootOfB = power(B, (FIELD + 1n) / 4n);
const SPKI_HEAD = hex('3076301006072a8648ce3d020106052b81040022036200');
const yIsOne = hex('2261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78');
const compressed = joined([2 + (peer[96] & 1)], peer.subarray(1, 49));
const BAD_POINTS = {
    'off the curve': new Uint8Array(flip(peer)),
    'x is the prime': joined([4], wide(FIELD), wide(rootOfB)),
    'y is one above the prime': joined([4], yIsOne, wide(FIELD + 1n)),
    'both coordinates all ones': joined([4], new Uint8Array(96).fill(255)),
    'both coordinates zero': joined([4], new Uint8Array(96)),
    'the point at infinity': new Uint8Array(1),
    'compressed': compressed,
    'compressed and filled': joined(compressed, new Uint8Array(48)),
    'one byte short': peer.slice(0, 96),
    'one byte long': joined(peer, [0]),
    'a hybrid encoding': joined([6 + (peer[96] & 1)], peer.subarray(1)),
    'no bytes': new Uint8Array(0),
};

// A P-384 private key's PKCS#8 form without its public point.
const pkcs8Alone = scalar => joined(
    hex('304e020100301006072a8648ce3d020106052b81040022043730350201010430'), scalar).buffer;

// An engine that takes any point, as some do: a point it would refuse becomes one it knows. No bad point may get
// as far as the engine, so what it was asked to import is counted.
async function points() {
    const imports = [];
    const alg = { name: 'ECDH', namedCurve: 'P-384' };
    const exports = [];
    let privateAs = null;
    const lax = new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            if (prop === 'exportKey') {
                return async (fmt, key) => {
                    if (key.type !== 'private') return real.exportKey(fmt, key);
                    exports.push(fmt);
                    return privateAs || real.exportKey(fmt, key);
                };
            }
            if (prop !== 'importKey') return value.bind(target);
            return (fmt, data, a, ...rest) => {
                if (named(a) === 'ECDH' && fmt !== 'pkcs8') imports.push(fmt);
                return real.importKey(fmt, data, a, ...rest).catch((err) => {
                    if (named(a) !== 'ECDH' || fmt === 'pkcs8') throw err;
                    return real.importKey('raw', peer, alg, true, []);
                });
            };
        },
    });
    const set = makeSet({ subtle: () => lax });
    const out = { families: results(await set.report()), raw: {}, spki: {}, good: {} };
    const kem = await set.kem('key').ready();
    const pair = await real.generateKey(alg, true, ['deriveBits']);
    const tried = async (fn) => {
        const before = imports.length;
        return { answer: await settle(fn), imports: imports.length - before };
    };
    for (const [name, point] of Object.entries(BAD_POINTS)) {
        out.raw[name] = await tried(() => kem.publicFromRaw(point));
        // The lengths in the head are the uncompressed point's; a bad length is also tried with a head of its own.
        const own = Uint8Array.from(SPKI_HEAD);
        own[1] = 0x15 + point.length;
        own[21] = point.length + 1;
        out.spki[name] = await tried(() => kem.publicFromSpki(joined(point.length === 97 ? SPKI_HEAD : own, point)));
    }
    // A good point under another head: another curve's name, and a bit string said to have an unused bit.
    for (const [name, at] of [['named as another curve', 19], ['with an unused bit', 22]]) {
        const other = joined(SPKI_HEAD, peer);
        other[at] ^= 1;
        out.spki[name] = await tried(() => kem.publicFromSpki(other));
    }
    out.good.raw_with_y_of_one = await tried(() => kem.publicFromRaw(joined([4], yIsOne, wide(1n))));
    out.good.raw_with_x_of_zero = await tried(() => kem.publicFromRaw(joined([4], wide(0n), wide(rootOfB))));
    out.good.raw = await tried(() => kem.publicFromRaw(peer));
    out.good.raw_as_a_buffer = await tried(() => kem.publicFromRaw(peer.slice().buffer));
    out.good.raw_inside_a_buffer = await tried(() => kem.publicFromRaw(joined([9, 9], peer, [9]).subarray(2, 99)));
    out.good.spki = await tried(() => kem.publicFromSpki(joined(SPKI_HEAD, peer)));
    // The public half of a private key is the point of its scalar. The engine hands the key out with another key's
    // point, with one off the curve, and with none; what comes back is the scalar's point each time.
    const own = toHex(await real.exportKey('raw', pair.publicKey));
    const whole = new Uint8Array(await real.exportKey('pkcs8', pair.privateKey));
    const at = toHex(whole).indexOf(own) / 2;
    const beside = (point) => { const der = whole.slice(); der.set(point, at); return der.buffer; };
    out.half = {};
    exports.length = 0;
    // The copies of the scalar the module makes for itself, which nothing else shows.
    const { slice, set: fill } = Uint8Array.prototype;
    const scalars = [];
    for (const [name, der] of [['its own point', null], ["another key's point", beside(peer)],
        ['a point off the curve', beside(new Uint8Array(flip(peer)))], ['no point', pkcs8Alone(whole.slice(35, 83))]]) {
        privateAs = der;
        out.half[name] = await tried(async () => {
            Uint8Array.prototype.slice = function kept(...args) {
                const part = slice.apply(this, args);
                if (part.length === 48) scalars.push(part);
                return part;
            };
            Uint8Array.prototype.set = function filled(...args) {
                if (this.length === 48) scalars.push(this);
                return fill.apply(this, args);
            };
            let half;
            try {
                half = await kem.publicOfPrivate(pair.privateKey);
            } finally {
                Uint8Array.prototype.slice = slice;
                Uint8Array.prototype.set = fill;
            }
            if (toHex(await kem.publicToRaw(half)) !== own) throw new Error('other');
        });
    }
    out.scalars = [scalars.length > 0, scalars.filter(raw => raw.some(byte => byte)).length];
    out.exports = Array.from(new Set(exports));
    // What the platform wrote is wiped, and a key whose scalar is no scalar of the curve is refused.
    out.wiped = toHex(privateAs) === '00'.repeat(privateAs.byteLength);
    privateAs = pkcs8Alone(new Uint8Array(48).fill(255));
    out.half['a scalar that is too large'] = await tried(() => kem.publicOfPrivate(pair.privateKey));
    privateAs = null;
    // The platform writes the one form the check takes.
    out.head = toHex((await real.exportKey('spki', pair.publicKey)).slice(0, 23)) === toHex(SPKI_HEAD);
    return out;
}

async function effects() {
    const seen = { generateKey: 0, getRandomValues: 0, calls: {} };
    const counting = new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            return (...args) => {
                seen.calls[prop] = (seen.calls[prop] || 0) + 1;
                if (prop === 'generateKey') seen.generateKey += 1;
                return value.apply(target, args);
            };
        },
    });
    const original = webcrypto.getRandomValues;
    globalThis.crypto.getRandomValues = function (view) {
        seen.getRandomValues += 1;
        return original.call(webcrypto, view);
    };
    try {
        const set = makeSet({ subtle: () => counting });
        seen.report = results(await set.report());
        seen.again = results(await set.report());
        const before = Object.values(seen.calls).reduce((a, b) => a + b, 0);
        await set.report();
        seen.calls_on_a_later_report = Object.values(seen.calls).reduce((a, b) => a + b, 0) - before;
    } finally {
        globalThis.crypto.getRandomValues = original;
    }
    return seen;
}

async function platform() {
    let present = false;
    const gone = { code: 'CRYPTO_UNAVAILABLE', operation: 'subtle', name: 'CryptoError' };
    let thrown = null;
    const set = makeSet({
        subtle: () => {
            if (!present) {
                thrown = gone;
                throw gone;
            }
            return real;
        },
    });
    const out = {};
    let caught = null;
    try {
        await useOf(set, 'aead');
    } catch (err) {
        caught = err;
    }
    out.without = refusal(caught);
    out.the_accessors_own_error = caught === thrown && thrown === gone;
    out.report_without = results(await set.report());
    present = true;
    out.with = await settle(() => useOf(set, 'aead'));
    out.report_with = results(await set.report());
    present = false;
    out.without_again = await settle(() => useOf(set, 'aead'));

    // The platform's crypto goes away in the middle of a family's first check, and comes back.
    let calls = 0;
    let gives = 3;
    const midway = CryptoProviders.createSet({ pq: async () => noble, subtle: () => {
        calls += 1;
        if (calls > gives) throw gone;
        return real;
    } });
    out.midway = [await settle(() => useOf(midway, 'kem-hybrid'))];
    gives = Infinity;
    out.midway.push(await settle(() => useOf(midway, 'kem-hybrid')));
    return out;
}

async function selection() {
    const set = makeSet({ subtle: () => real });
    const uses = {};
    const methods = METHODS;
    for (const use of Object.keys(CryptoProviders.USES)) {
        uses[use] = {};
        for (const [family, method] of Object.entries(methods)) {
            try {
                uses[use][family] = set[method](use).algorithm;
            } catch (err) {
                uses[use][family] = refusal(err);
            }
        }
    }
    return {
        uses,
        table: CryptoProviders.USES,
        unknown_use: await settle(() => set.aead('no such use')),
        kem_output_length: set.kem('wrap.direct').kemOutputLength(),
        hybrid_lengths: [set.hybridKem('wrap.direct.v3').kemOutputLength(),
            set.hybridKem('key.hybrid').publicLength()],
        frozen: frozenUses(),
    };
}

// Whether the exported table, its entries and their unlisted algorithms can be changed, tried on a copy
// of the module so a change that takes cannot reach the other sections.
function frozenUses() {
    const table = CryptoProviders.USES;
    const entries = Object.values(table);
    const copy = loadWith(CryptoSuites).USES;
    const attempt = (target, key, value) => {
        try {
            target[key] = value;
        } catch (err) {
            // A frozen object refuses the assignment; what is read back below says whether it took.
        }
        return target[key];
    };
    return {
        table: Object.isFrozen(table),
        entries: entries.every(entry => Object.isFrozen(entry)),
        unlisted: entries.filter(entry => entry.unlisted).every(entry => Object.isFrozen(entry.unlisted)),
        with_unlisted: entries.filter(entry => entry.unlisted).length,
        suite_after_assignment: attempt(copy['wrap.direct'], 'suite', 'changed'),
        unlisted_after_assignment: attempt(copy['wrap.proofkey'].unlisted, 'hash', 'changed'),
        added_refused: attempt(copy['wrap.direct'], 'added', 'changed') === undefined,
    };
}

// The module evaluated as a page would, with `CryptoSuites` set to what the case gives.
function loadWith(suites) {
    const sandbox = { CryptoSuites: suites, TextEncoder, btoa, console };
    if (suites === undefined) delete sandbox.CryptoSuites;
    const source = fs.readFileSync(MODULE, 'utf8') + '\nthis.loaded = CryptoProviders;\n';
    vm.runInNewContext(source, sandbox, { filename: 'crypto_providers.js' });
    return sandbox.loaded;
}

function tweaked(tweak) {
    const registry = CryptoSuites.registry;
    const t = suite => tweak(Object.assign({}, suite));
    return { registry: { byName: n => t(registry.byName(n)), ofKind: k => Array.from(registry.ofKind(k), t) } };
}

async function registryCases() {
    const out = {};
    const pick = (set, method, use) => {
        try {
            return set[method](use).algorithm;
        } catch (err) {
            return refusal(err);
        }
    };
    const reserve = name => tweaked(s => (s.name === name
        ? Object.assign(s, { status: 'reserved', usable: false }) : s));
    const v2 = CryptoProviders.USES['wrap.direct'].suite;
    const key = CryptoProviders.USES.key.suite;

    let P = loadWith(reserve(v2));
    let set = P.createSet({ subtle: () => real });
    out.reserved_suite = {
        aead: pick(set, 'aead', 'wrap.direct'), kem: pick(set, 'kem', 'wrap.direct'),
        kdf: pick(set, 'kdf', 'wrap.direct'), other_use: pick(set, 'aead', 'wrap.team'),
    };

    P = loadWith(reserve(key));
    set = P.createSet({ subtle: () => real });
    out.reserved_key_suite = {
        kem_of_a_wrap: pick(set, 'kem', 'wrap.direct'), kem_of_the_key: pick(set, 'kem', 'key'),
        aead_of_a_wrap: pick(set, 'aead', 'wrap.direct'),
    };

    P = loadWith(tweaked(s => (s.name === v2
        ? Object.assign(s, { components: s.components.concat([{ role: 'aead', alg: 'AES-256-GCM' }]) }) : s)));
    set = P.createSet({ subtle: () => real });
    out.two_components = { aead: pick(set, 'aead', 'wrap.direct'), kdf: pick(set, 'kdf', 'wrap.direct') };

    P = loadWith(tweaked(s => (s.name === v2
        ? Object.assign(s, { components: s.components.filter(c => c.role !== 'aead') }) : s)));
    set = P.createSet({ subtle: () => real });
    out.no_component = { aead: pick(set, 'aead', 'wrap.direct'), hash: pick(set, 'hash', 'wrap.direct') };

    P = loadWith(undefined);
    out.no_registry = await settle(() => P.createSet({ subtle: () => real }));
    return out;
}

async function keys() {
    const set = makeSet({ subtle: () => real });
    const raw = new Uint8Array(32).fill(9);
    const params = { salt: raw, info: raw };
    const pbkdf2 = { salt: raw, iterations: 2 };
    const out = {};
    const aead = set.aead('name');
    out.aead_import_secret = describe(await aead.importRaw(raw, false, ['decrypt']));
    out.aead_import_two = describe(await aead.importRaw(raw, true, ['encrypt', 'decrypt']));
    out.aead_import_two_reversed = describe(await aead.importRaw(raw, true, ['decrypt', 'encrypt']));
    out.aead_generate = describe(await aead.generate(true, ['encrypt', 'decrypt']));
    const hkdf = set.kdf('content');
    out.hkdf_to_aead = describe(await hkdf.deriveKey(raw, params, 'AES-256-GCM', false, ['encrypt']));
    out.hkdf_to_key_wrap = describe(await hkdf.deriveKey(raw, params, 'AES-256 key wrap', false, ['unwrapKey']));
    out.hkdf_to_mac = describe(await hkdf.deriveKey(raw, params, 'HMAC-SHA256', false, ['sign']));
    out.pbkdf2_to_aead = describe(await set.kdf('envelope').deriveKey(raw, pbkdf2, 'AES-256-GCM', false,
        ['encrypt', 'decrypt']));
    out.mac_import = describe(await set.mac('check.dek').importRaw(raw));
    const kem = set.kem('key');
    const pair = await kem.generate(true, ['deriveKey', 'deriveBits']);
    out.kem_generate_private = describe(pair.privateKey);
    out.kem_generate_public = describe(pair.publicKey);
    const pkcs8 = await kem.privateToPkcs8(pair.privateKey);
    out.kem_private_not_extractable = describe(await kem.privateFromPkcs8(pkcs8, false, ['deriveBits']));
    out.kem_private_extractable = describe(await kem.privateFromPkcs8(pkcs8, true, ['deriveKey', 'deriveBits']));
    out.kem_public_raw = describe(await kem.publicFromRaw(peer));
    out.kem_public_spki = describe(await kem.publicFromSpki(await kem.publicToSpki(pair.publicKey)));
    out.kem_public_of_private = describe(await kem.publicOfPrivate(pair.privateKey));
    const enc = await kem.encapsulate(pair.publicKey);
    out.kem_encapsulate = {
        kem_output_length: enc.kemOutput.length, kem_output_is_bytes: enc.kemOutput instanceof Uint8Array,
        shared_length: enc.shared.byteLength,
        agrees: toHex(enc.shared)
            === toHex(await kem.decapsulate(pair.privateKey, await kem.publicFromRaw(enc.kemOutput))),
    };
    const wrap = set.keyWrap('wrap.direct.legacy');
    const kek = await hkdf.deriveKey(raw, params, 'AES-256 key wrap', false, ['wrapKey', 'unwrapKey']);
    const dek = await aead.importRaw(raw, true, ['encrypt', 'decrypt']);
    // Wrapped by the platform: the provider writes under no suite that is only read.
    const wrapped = await real.wrapKey('raw', dek, kek, { name: 'AES-KW' });
    out.key_unwrap = describe(await wrap.unwrap(wrapped, kek, 'AES-256-GCM', true,
        ['encrypt', 'decrypt']));
    return out;
}

async function interfaces() {
    const out = {};
    const providers = CryptoProviders.webCrypto(() => real);
    const lacking = Object.assign({}, providers, { mac: Object.assign({}, providers.mac, { compute: undefined }) });
    out.lacking_a_method = await settle(() => makeSet({ subtle: () => real, providers: lacking }));
    const without = Object.assign({}, providers);
    delete without.hash;
    const set = makeSet({ subtle: () => real, providers: without });
    out.without_a_family = await settle(() => set.hash('fingerprint').digest(new Uint8Array(1)));
    out.without_a_family_report = results(await set.report());
    out.no_accessor = await settle(() => CryptoProviders.createSet({}));
    out.interfaces = CryptoProviders.INTERFACES;
    out.webcrypto = {};
    providers['kem-hybrid'] = CryptoProviders.hybrid(() => real, async () => noble);
    for (const [family, p] of Object.entries(providers)) {
        out.webcrypto[family] = { name: p.name, family: p.family, library: p.library(),
            claims: (p.suites || p.algorithms)() };
    }
    return out;
}

// One operation of each family, from its inputs, through the bound provider. Keys go in as the platform's
// key handles; a wrapping key, which no provider reads in, is read in by the platform.
const METHODS = { kem: 'kem', 'kem-hybrid': 'hybridKem', kdf: 'kdf', mac: 'mac', aead: 'aead', 'key-wrap': 'keyWrap',
    hash: 'hash' };
// What a write gave, in hex, or how it was refused: the reads of the same operation go on either way.
async function written(write) {
    try {
        return toHex(await write());
    } catch (err) {
        return refusal(err);
    }
}
const OPERATIONS = {
    async kem(b, i) {
        const own = await b.privateFromPkcs8(hex(i.pkcs8), true, ['deriveBits']);
        const peerKey = await b.publicFromRaw(hex(i.peer));
        return {
            public: toHex(await b.publicToRaw(await b.publicOfPrivate(own))),
            shared: toHex(await b.decapsulate(own, peerKey)),
        };
    },
    async 'kem-hybrid'(b, i) {
        const own = await b.keyFromSeed(hex(i.seed));
        return { public: toHex(await b.publicOf(own)), shared: toHex(await b.decapsulate(own, hex(i.kem_output))) };
    },
    async kdf(b, i) {
        const params = { salt: hex(i.salt) };
        if (i.info !== undefined) params.info = hex(i.info);
        if (i.iterations !== undefined) params.iterations = i.iterations;
        return { output: toHex(await b.derive(hex(i.ikm), params, i.length)) };
    },
    async mac(b, i) {
        return { output: toHex(await b.compute(await b.importRaw(hex(i.key)), hex(i.message))) };
    },
    async aead(b, i) {
        const key = await b.importRaw(hex(i.key), false, ['encrypt', 'decrypt']);
        return {
            sealed: await written(() => b.seal(key, hex(i.nonce), hex(i.plaintext), hex(i.aad))),
            opened: toHex(await b.open(key, hex(i.nonce), hex(i.sealed), hex(i.aad))),
        };
    },
    async 'key-wrap'(b, i) {
        const kek = await real.importKey('raw', hex(i.kek), { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey']);
        const key = await real.importKey('raw', hex(i.key), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
        const back = await b.unwrap(hex(i.wrapped), kek, 'AES-256-GCM', true, ['encrypt', 'decrypt']);
        return { wrapped: await written(() => b.wrap(key, kek)), unwrapped: toHex(await real.exportKey('raw', back)) };
    },
    async hash(b, i) {
        return { output: toHex(await b.digest(hex(i.message))) };
    },
};

async function conformance(file) {
    const { operations } = JSON.parse(fs.readFileSync(file, 'utf8'));
    const set = makeSet({ subtle: () => real });
    const results = [];
    for (const op of operations) {
        let bound = null;
        try {
            const b = set[METHODS[op.family]](op.use);
            bound = b.algorithm;
            results.push({ bound, answer: await OPERATIONS[op.family](b, op.inputs) });
        } catch (err) {
            results.push({ bound, refused: refusal(err) });
        }
    }
    const providers = {};
    const all = Object.assign(CryptoProviders.webCrypto(() => real),
        { 'kem-hybrid': CryptoProviders.hybrid(() => real, async () => noble) });
    for (const [place, p] of Object.entries(all)) {
        providers[place] = { name: p.name, family: p.family, claims: (p.suites || p.algorithms)() };
    }
    return { table: CryptoProviders.USES, providers, results };
}

// For every use whose suite has an AES-GCM component: a seal and an open under a nonce of each length.
// Every write of every use, called with nothing: a refused one answers before it looks at what it was given.
async function writesOf(P) {
    const calls = [];
    const counting = new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            return (...args) => { calls.push(prop); return value.apply(target, args); };
        },
    });
    const refusedAt = 'CRYPTO_UNAVAILABLE @ provider.readOnly';
    const uses = {};
    let askedByRefused = 0;
    for (const use of Object.keys(P.USES)) {
        for (const [family, methods] of Object.entries(P.WRITES)) {
            // A set of its own, so a refusal that came after the family's self-test would be seen.
            const set = P.createSet({ subtle: () => counting, pq: async () => { calls.push('pq'); return noble; } });
            let bound;
            try {
                bound = set[METHODS[family]](use);
            } catch (err) {
                continue;
            }
            for (const method of methods) {
                const before = calls.length;
                const answer = await settle(() => bound[method]());
                if (answer === refusedAt) askedByRefused += calls.length - before;
                (uses[use] = uses[use] || {})[`${family}.${method}`] = answer === refusedAt ? 'refused' : 'let through';
            }
        }
    }
    return { uses, askedByRefused };
}

async function direction() {
    const status = (name, value) => loadWith(tweaked(s => (s.name === name ? Object.assign(s, { status: value }) : s)));
    const direct = CryptoProviders.USES['wrap.direct'].suite;
    const out = { writes: CryptoProviders.WRITES, statuses: CryptoProviders.READ_ONLY_STATUSES,
        shipped: await writesOf(CryptoProviders) };
    for (const value of ['legacy-read-only', 'disabled', 'deprecated', 'allowed']) {
        out[value] = (await writesOf(status(direct, value))).uses['wrap.direct'];
    }
    const reach = (name, value) => settle(async () => {
        const set = status(name, value).createSet({ subtle: () => real });
        return [set.kem('wrap.direct'), set.aead('wrap.direct')];
    });
    out.experimental = { 'its own': await reach(direct, 'experimental'),
        'its key suite': await reach(CryptoProviders.USES.key.suite, 'experimental'),
        allowed: await reach(direct, 'allowed') };
    // The key suite alone: the wrap's KEM and AEAD both write under it.
    out.key_suite = (await writesOf(status(CryptoProviders.USES.key.suite, 'legacy-read-only'))).uses['wrap.direct'];
    return out;
}

async function nonces() {
    const out = {};
    const raw = new Uint8Array(32).fill(5);
    for (const use of Object.keys(CryptoProviders.USES)) {
        const set = makeSet({ subtle: () => real });
        let aead;
        try {
            aead = set.aead(use);
        } catch (err) {
            continue;
        }
        const key = await real.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        const sealed = await real.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, new Uint8Array(4));
        const row = {};
        for (const length of [0, 1, 8, 11, 12, 13, 16, 32]) {
            const nonce = new Uint8Array(length);
            row[`seal ${length}`] = await settle(() => aead.seal(key, nonce, new Uint8Array(4)));
            row[`open ${length}`] = await settle(() => aead.open(key, nonce, sealed));
            row[`open ${length} as a buffer`] = await settle(() => aead.open(key, nonce.buffer, sealed));
        }
        out[use] = row;
    }
    return out;
}

async function library() {
    const out = {};
    const late = { asked: 0 };
    const arrives = async () => {
        late.asked += 1;
        if (late.asked === 1) throw new Error('the page is offline');
        return noble;
    };
    const cases = {
        none: undefined,
        'an empty one': async () => ({}),
        'one without ML-KEM': async () => lyingLibrary({ ml_kem1024: undefined }),
        'one without SHA-3': async () => lyingLibrary({ sha3_256: undefined }),
    };
    for (const [name, pq] of Object.entries(cases)) {
        const set = CryptoProviders.createSet({ subtle: () => real, pq });
        out[name] = { used: await settle(() => useOf(set, 'kem-hybrid')), families: results(await set.report()) };
    }
    // Nothing but the hybrid key type asks for the library.
    const counted = { asked: 0 };
    const quiet = CryptoProviders.createSet({
        subtle: () => real, pq: async () => { counted.asked += 1; return noble; } });
    for (const place of FAMILIES) if (place !== 'kem-hybrid') await useOf(quiet, place);
    out.asked_by_the_others = counted.asked;
    await Promise.all([useOf(quiet, 'kem-hybrid'), useOf(quiet, 'kem-hybrid')]);
    await useOf(quiet, 'kem-hybrid');
    out.asked_once_used = counted.asked;
    const set = CryptoProviders.createSet({ subtle: () => real, pq: arrives });
    out.late = [await settle(() => useOf(set, 'kem-hybrid')), await settle(() => useOf(set, 'kem-hybrid')), late.asked];
    return out;
}

// Engines that refuse or answer wrongly one step of working out a scalar's public point.
async function scalarPoints() {
    const seed = drawn(32);
    const reference = makeSet({ subtle: () => real }).hybridKem('key.hybrid');
    const wanted = toHex(await reference.publicOf(await reference.keyFromSeed(seed)));
    // A P-384 private key as PKCS#8: 80 bytes without its public point, 185 with it.
    const bare = (fmt, data) => fmt === 'pkcs8' && toHex(data).length === 160;
    const beside = (fmt, data) => fmt === 'pkcs8' && toHex(data).endsWith(GENERATOR);
    const alone = data => hex('304e020100301006072a8648ce3d020106052b81040022043730350201010430'
        + toHex(data).slice(70, 166));
    let placeholders = [];
    const engines = {
        'takes every step': {},
        // Apple's: no private key without its point, but any point of the curve will do, and the scalar is used.
        'takes no private key without a point': {
            importKey: (f, fmt, data, algorithm, extractable, usages) => {
                if (bare(fmt, data)) return notSupported();
                if (!beside(fmt, data)) return f(fmt, data, algorithm, extractable, usages);
                placeholders.push([algorithm.name, extractable, usages.join()]);
                return f(fmt, alone(data), algorithm, extractable, usages);
            } },
        'has no ECDSA': { importKey: missing('ECDSA') },
        'takes no private key without its own point': {
            importKey: (f, fmt, data, ...rest) => (bare(fmt, data) || beside(fmt, data)
                ? notSupported() : f(fmt, data, ...rest)) },
        'verifies nothing': { verify: async () => false },
        'verifies everything': { verify: async () => true },
    };
    const out = {};
    for (const [engine, change] of Object.entries(engines)) {
        const set = makeSet({ subtle: () => lying(change) });
        const row = { result: (await set.report()).find(r => r.family === 'kem-hybrid').result };
        if (row.result === 'passed') {
            const kem = set.hybridKem('key.hybrid');
            placeholders = [];
            const key = await kem.keyFromSeed(seed);
            row.placeholders = placeholders.slice();
            row.same_key = toHex(await kem.publicOf(key)) === wanted;
            const sent = await reference.encapsulate(hex(wanted), drawn);
            row.opens = toHex(await kem.decapsulate(key, sent.kemOutput)) === toHex(sent.shared);
        }
        out[engine] = row;
    }
    return out;
}

// A hybrid public key and a KEM output in every form that is not one. No bad one may reach the platform or the library.
async function hybridKeys() {
    const asked = [];
    const counting = new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            return (...args) => { asked.push(prop); return value.apply(target, args); };
        },
    });
    const heard = name => (...a) => { asked.push(name); return noble.ml_kem1024[name](...a); };
    const wrapped = lyingKem({ encapsulate: heard('encapsulate'), decapsulate: heard('decapsulate') });
    const set = makeSet({ subtle: () => counting, pq: async () => wrapped });
    const kem = await set.hybridKem('key.hybrid').ready();
    const own = await kem.generate(drawn);
    const publicKey = await kem.publicOf(own);
    const sent = await kem.encapsulate(publicKey, drawn);
    const ek = publicKey.subarray(0, 1568);
    // Coefficient `index` of the 1,024 in the key, made `value`.
    const coefficient = (index, value) => {
        const out = Uint8Array.from(publicKey);
        const at = Math.floor(index / 2) * 3;
        if (index % 2 === 0) {
            out[at] = value & 0xff;
            out[at + 1] = (out[at + 1] & 0xf0) | (value >> 8);
        } else {
            out[at + 1] = (out[at + 1] & 0x0f) | ((value & 0x0f) << 4);
            out[at + 2] = value >> 4;
        }
        return out;
    };
    const keys = {
        'one byte short': publicKey.slice(0, 1664), 'one byte long': joined(publicKey, [0]),
        'no bytes': new Uint8Array(0),
        'the ML-KEM half alone': ek.slice(), 'the P-384 half alone': publicKey.slice(1568),
        'the halves the other way round': joined(publicKey.subarray(1568), ek),
    };
    for (const index of [0, 1, 511, 1022, 1023]) {
        for (const value of [3329, 4095]) keys[`coefficient ${index} is ${value}`] = coefficient(index, value);
    }
    const outputs = {
        'one byte short': sent.kemOutput.slice(0, 1664), 'one byte long': joined(sent.kemOutput, [0]),
        'no bytes': new Uint8Array(0),
    };
    for (const [name, point] of Object.entries(BAD_POINTS)) {
        keys[`the point: ${name}`] = joined(ek, point);
        outputs[`the point: ${name}`] = joined(sent.kemOutput.subarray(0, 1568), point);
    }
    const tried = async (fn) => {
        const before = asked.length;
        return { answer: await settle(fn), asked: asked.length - before };
    };
    const out = { key: {}, sealing: {}, output: {}, opening: {}, good: {} };
    for (const [name, bytes] of Object.entries(keys)) {
        out.key[name] = await tried(() => kem.checkPublic(bytes));
        out.sealing[name] = await tried(() => kem.encapsulate(bytes, () => { asked.push('draw'); return drawn(32); }));
    }
    for (const [name, bytes] of Object.entries(outputs)) {
        out.output[name] = await tried(() => kem.checkKemOutput(bytes));
        out.opening[name] = await tried(() => kem.decapsulate(own, bytes));
    }
    for (const index of [0, 1, 1023]) {
        out.good[`coefficient ${index} is 3328`] = await tried(() => kem.checkPublic(coefficient(index, 3328)));
    }
    out.good['its own key'] = await tried(() => kem.checkPublic(publicKey));
    out.good['its own output'] = await tried(() => kem.checkKemOutput(sent.kemOutput));
    // What the check returns is a copy: the caller's bytes may change after it.
    const given = publicKey.slice();
    const checked = await kem.checkPublic(given);
    given.fill(0);
    out.a_copy = toHex(checked) === toHex(publicKey);
    // Two seals to one key share nothing, and a changed output gives another secret, never an error.
    const again = await kem.encapsulate(publicKey, drawn);
    out.fresh = toHex(again.kemOutput) !== toHex(sent.kemOutput) && toHex(again.shared) !== toHex(sent.shared)
        && toHex(again.kemOutput.subarray(1568)) !== toHex(sent.kemOutput.subarray(1568));
    const changed = await kem.decapsulate(own, flipOne(sent.kemOutput, 700));
    out.implicit = changed.length === 32 && toHex(changed) !== toHex(sent.shared);
    out.right = toHex(await kem.decapsulate(own, sent.kemOutput)) === toHex(sent.shared);
    const other = await kem.generate(drawn);
    out.another_key = toHex(await kem.decapsulate(other, sent.kemOutput)) !== toHex(sent.shared);
    return out;
}

// The library with SHAKE256 answering a chosen scalar for the seeds that begin with 0xee, and as it is for others.
const ORDER = BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffff'
    + 'c7634d81f4372ddf581a0db248b0a77aecec196accc52973');
const SCALARS = {
    'zero': [0n, false], 'the order': [ORDER, false], 'one above the order': [ORDER + 1n, false],
    'all ones': [(1n << 384n) - 1n, false], 'one': [1n, true], 'one below the order': [ORDER - 1n, true],
    'below the order in the last byte alone': [ORDER - 0x73n, true],
    'above the order in its first low byte': [ORDER + (1n << 184n), false],
};
const chosen = Object.values(SCALARS).map(([n]) => wide(n));
const choosing = lyingLibrary({ shake256(seed, options) {
    const out = noble.shake256(seed, options);
    if (seed[0] === 0xee && options.dkLen === 112) out.set(chosen[seed[1]], 64);
    return out;
} });
const marked = n => { const seed = drawn(32); seed[0] = 0xee; seed[1] = n; return seed; };

async function seeds() {
    const kem = makeSet({ subtle: () => real, pq: async () => choosing }).hybridKem('key.hybrid');
    const out = { scalars: {}, lengths: {} };
    for (const [i, [name, [n, good]]] of Object.entries(SCALARS).entries()) {
        const key = await kem.keyFromSeed(marked(i));
        out.scalars[name] = { expected: good, key: key !== null };
        if (key) out.scalars[name].point = toHex((await kem.publicOf(key)).subarray(1568));
        if (key) out.scalars[name].scalar = n.toString(16).padStart(96, '0');
    }
    for (const length of [0, 31, 33, 64]) out.lengths[length] = await settle(() => kem.keyFromSeed(drawn(length)));
    // A new key draws again while the seed gives none, and stops asking a source that never gives one.
    const seeing = (bad) => {
        const draws = [];
        return { draws, draw: (n) => {
            const seed = draws.length < bad ? marked(draws.length % 4) : drawn(n);
            if (draws.length >= bad) seed[0] = 1;
            draws.push(seed);
            return seed;
        } };
    };
    const twice = seeing(2);
    const key = await kem.generate(twice.draw);
    out.redrawn = { draws: twice.draws.length, a_key: typeof key,
        seeds_left: twice.draws.filter(seed => seed.some(b => b)).length,
        first_byte: (await kem.seedOf(key))[0] };
    const never = seeing(1000);
    out.never = { answer: await settle(() => kem.generate(never.draw)), draws: never.draws.length };
    return out;
}

// Every array that held a secret, gathered as the library gives and takes them: what is left in each at the end.
async function secrets() {
    const held = {};
    const keep = (name, bytes) => { (held[name] = held[name] || []).push(bytes); return bytes; };
    const watched = Object.assign({}, noble, {
        shake256: (seed, options) => keep('expansion', noble.shake256(seed, options)),
        sha3_256: input => { keep('combiner input', input); return noble.sha3_256(input); },
        ml_kem1024: Object.assign({}, noble.ml_kem1024, {
            keygen: (seed) => {
                const pair = noble.ml_kem1024.keygen(seed);
                keep('ML-KEM key', pair.secretKey);
                return pair;
            },
            encapsulate: (key, message) => {
                const sent = noble.ml_kem1024.encapsulate(key, keep('message', message));
                keep('ML-KEM secret', sent.sharedSecret);
                return sent;
            },
            decapsulate: (...a) => keep('ML-KEM secret', noble.ml_kem1024.decapsulate(...a)),
        }),
    });
    const imported = lying({
        importKey: (f, fmt, data, ...rest) => {
            if (fmt === 'pkcs8') keep('PKCS#8', new Uint8Array(data.buffer || data));
            return f(fmt, data, ...rest);
        },
    });
    const kem = await makeSet({ subtle: () => imported, pq: async () => watched }).hybridKem('key.hybrid').ready();
    // What the self-test held is a published vector; what follows is not.
    for (const name of Object.keys(held)) held[name] = [];
    const draw = n => keep('draw', drawn(n));
    const key = await kem.generate(draw);
    const sent = await kem.encapsulate(await kem.publicOf(key), draw);
    await kem.decapsulate(key, sent.kemOutput);
    await kem.decapsulate(key, flipOne(sent.kemOutput, 3));
    const pair = await real.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const der = new Uint8Array(await real.exportKey('pkcs8', pair.privateKey));
    await kem.classicalFromPkcs8(der);
    const out = { arrays: {}, left: {} };
    for (const [name, arrays] of Object.entries(held)) {
        out.arrays[name] = arrays.length;
        out.left[name] = arrays.filter(bytes => bytes.some(b => b)).length;
    }
    const seed = await kem.seedOf(key);
    const shown = [JSON.stringify(key), String(key), Object.getOwnPropertyNames(key).join(),
        Reflect.ownKeys(key).length, require('util').inspect(key, { showHidden: true, depth: 5 })].join(' ');
    out.handle = { frozen: Object.isFrozen(key), shows_the_seed: shown.includes(toHex(seed)) || /\d{4}/.test(shown) };
    const answer = fn => settle(fn);
    out.a_copy = await answer(() => kem.seedOf(structuredClone(key)));
    out.another_page = await answer(() => makeSet({ subtle: () => real }).hybridKem('key.hybrid').seedOf(key));
    out.made_up = await answer(() => kem.decapsulate({}, sent.kemOutput));
    seed.fill(0);
    out.a_returned_seed_is_a_copy = (await kem.seedOf(key)).some(b => b);
    await kem.forget(key);
    out.forgotten = [await answer(() => kem.seedOf(key)), await answer(() => kem.decapsulate(key, sent.kemOutput))];
    return out;
}

// The one form of a classical P-384 private key kept beside a hybrid seed, and other encodings of the same key.
async function classical() {
    const kem = await makeSet({ subtle: () => real }).hybridKem('key.hybrid').ready();
    const alg = { name: 'ECDH', namedCurve: 'P-384' };
    const pair = await real.generateKey(alg, true, ['deriveBits']);
    const der = new Uint8Array(await real.exportKey('pkcs8', pair.privateKey));
    const point = new Uint8Array(await real.exportKey('raw', pair.publicKey));
    const scalar = der.slice(35, 83);
    const without = joined(hex('304e020100301006072a8648ce3d020106052b81040022043730350201010430'), scalar);
    const sec1 = joined(hex('3081a40201010430'), scalar, hex('a00706052b81040022a164036200'), point);
    const head = '3081bf020100301006072a8648ce3d020106052b810400220481a73081a40201010430';
    const parameters = joined(hex(head), scalar,
        hex('a00706052b81040022a164036200'), point);
    const forms = {
        'without its public point': without, 'as SEC1': sec1, 'with curve parameters': parameters,
        'with another point': joined(der.subarray(0, 88), peer), 'with one bit of its point changed': flipOne(der, 184),
        'with one bit of its scalar changed': flipOne(der, 82), 'one byte short': der.slice(0, 184),
        'one byte long': joined(der, [0]), 'no bytes': new Uint8Array(0),
        'a scalar of zero': joined(der.subarray(0, 35), new Uint8Array(48), der.subarray(83)),
        'a scalar of the order': joined(der.subarray(0, 35), wide(ORDER), der.subarray(83)),
    };
    const out = { refused: {}, written: {} };
    for (const [name, bytes] of Object.entries(forms)) {
        out.refused[name] = await settle(() => kem.classicalFromPkcs8(bytes));
    }
    const read = await kem.classicalFromPkcs8(der);
    out.read = { point: toHex(read.publicKey) === toHex(point), key: describe(read.privateKey), length: der.length };
    // A writer makes the one form from what any engine exports.
    for (const [name, bytes] of Object.entries({ 'the one form': der, 'without its public point': without,
        'with curve parameters': parameters })) {
        out.written[name] = toHex(await kem.classicalToPkcs8(bytes)) === toHex(der);
    }
    out.not_written = {};
    // A scalar that begins with a zero, from an engine that leaves it out, and one with a zero too many: the same key.
    const small = joined([0], scalar.subarray(1));
    const full = await kem.classicalToPkcs8(joined(hex(head), small, hex('a00706052b81040022a164036200'), point));
    const bare = (secret) => {
        const n = secret.length;
        return joined([0x30, 0x1e + n, 2, 1, 0], hex('301006072a8648ce3d020106052b81040022'),
            [4, 7 + n, 0x30, 5 + n, 2, 1, 1, 4, n], secret);
    };
    for (const [name, secret] of Object.entries({ 'without its first zero': small.subarray(1), 'in full': small,
        'with a zero more': joined([0], small) })) {
        out.written[name] = toHex(await kem.classicalToPkcs8(bare(secret))) === toHex(full);
        if (name !== 'in full') out.refused[name] = await settle(() => kem.classicalFromPkcs8(bare(secret)));
    }
    forms['with a one in front'] = bare(joined([1], scalar));
    forms['a scalar of no bytes'] = bare(new Uint8Array(0));
    for (const name of ['with a one in front', 'a scalar of no bytes',
        'as SEC1', 'one byte short', 'a scalar of zero', 'a scalar of the order', 'no bytes']) {
        out.not_written[name] = await settle(() => kem.classicalToPkcs8(forms[name]));
    }
    return out;
}

// A section that throws is recorded as what it threw, so one broken section fails its own tests only.
async function section(fn) {
    try {
        return await fn();
    } catch (err) {
        return { threw: refusal(err) };
    }
}

(async () => {
    if (process.argv[2]) {
        process.stdout.write(JSON.stringify(await conformance(process.argv[2])));
        return;
    }
    const set = makeSet({ subtle: () => real });
    const out = {
        known_answers: K,
        report: await section(() => set.report()),
        effects: await section(effects),
        lies: await section(lies),
        points: await section(points),
        refusals: await section(refusals),
        platform: await section(platform),
        selection: await section(selection),
        registry: await section(registryCases),
        keys: await section(keys),
        interfaces: await section(interfaces),
        nonces: await section(nonces),
        direction: await section(direction),
        library: await section(library),
        scalar_points: await section(scalarPoints),
        hybrid_keys: await section(hybridKeys),
        seeds: await section(seeds),
        secrets: await section(secrets),
        classical: await section(classical),
    };
    process.stdout.write(JSON.stringify(out));
})().catch(err => {
    process.stderr.write(String(err && err.stack || err));
    process.exit(1);
});
