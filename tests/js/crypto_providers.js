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

const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
const toHex = buf => Buffer.from(new Uint8Array(buf)).toString('hex');
const flip = buf => {
    const out = new Uint8Array(buf.slice(0));
    out[out.length - 1] ^= 0x01;
    return out.buffer;
};
const b64url = bytes => Buffer.from(bytes).toString('base64url');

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
const peerJwk = { x: b64url(peer.subarray(1, 49)), y: b64url(peer.subarray(49, 97)) };
const named = params => (typeof params === 'string' ? params : params.name);
const notSupported = () => {
    const err = new Error('not supported here');
    err.name = 'NotSupportedError';
    throw err;
};
// The platform's answer for one algorithm, with its last byte changed; others as they are.
const flipWhen = name => async (f, p, key, len) => (named(p) === name ? flip(await f(p, key, len)) : f(p, key, len));
// A key derived for one algorithm with one parameter changed; others as they are.
const changeWhen = (name, change) => (f, p, ...rest) =>
    f(named(p) === name ? Object.assign({}, p, change) : p, ...rest);
// An import of one algorithm refused as unsupported; others as they are.
const missing = name => (f, fmt, data, alg, ...rest) =>
    (named(alg) === name ? notSupported() : f(fmt, data, alg, ...rest));

// Each way the platform answers wrongly, and the family that must notice.
const LIES = {
    'digest gives another hash': {
        family: 'hash', change: { digest: async (f, alg, data) => flip(await f(alg, data)) } },
    'HMAC gives another tag': {
        family: 'mac', change: { sign: async (f, alg, key, data) => flip(await f(alg, key, data)) } },
    'HKDF gives other bits': {
        family: 'kdf',
        change: { deriveBits: flipWhen('HKDF') } },
    'HKDF gives another key': {
        family: 'kdf',
        change: { deriveKey: changeWhen('HKDF', { info: new Uint8Array(1) }) } },
    'PBKDF2 gives other bits': {
        family: 'kdf',
        change: { deriveBits: flipWhen('PBKDF2') } },
    'PBKDF2 gives another key': {
        family: 'kdf',
        change: { deriveKey: changeWhen('PBKDF2', { iterations: 2 }) } },
    'ECDH gives another secret': {
        family: 'kem',
        change: { deriveBits: flipWhen('ECDH') } },
    'a private key gives another public key': {
        family: 'kem',
        change: { exportKey: async (f, fmt, key) => (fmt === 'jwk'
            ? Object.assign(await f(fmt, key), peerJwk) : f(fmt, key)) } },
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
        family: 'kdf', change: { importKey: missing('HKDF') } },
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
        const set = CryptoProviders.createSet({ subtle: () => lying(change) });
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
    const kek = await real.importKey('raw', raw, { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey']);
    const key = await real.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt']);
    const wrapped = await real.wrapKey('raw', key, kek, { name: 'AES-KW' });
    return set.keyWrap('wrap.direct.legacy').unwrap(wrapped, kek, 'AES-256-GCM', true, ['encrypt']);
}
const FAMILIES = ['kem', 'kdf', 'mac', 'aead', 'key-wrap', 'hash'];

function results(report) {
    const out = {};
    for (const r of report) out[r.family] = r.result;
    return out;
}

async function lies() {
    const out = {};
    for (const [name, lie] of Object.entries(LIES)) {
        const set = CryptoProviders.createSet({ subtle: () => lying(lie.change) });
        const families = results(await set.report());
        const others = {};
        for (const family of FAMILIES) {
            if (family !== lie.family) others[family] = await settle(() => useOf(set, family));
        }
        out[name] = {
            family: lie.family,
            families,
            refused: await settle(() => useOf(set, lie.family)),
            refused_again: await settle(() => useOf(set, lie.family)),
            ready: await settle(() => set[lie.family === 'key-wrap' ? 'keyWrap' : lie.family](
                { kem: 'key', kdf: 'content', mac: 'check.dek', aead: 'name', 'key-wrap': 'wrap.direct.legacy',
                  hash: 'fingerprint' }[lie.family]).ready()),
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

// An engine that takes any point, as some do: a point it would refuse becomes one it knows. No bad point may get
// as far as the engine, so what it was asked to import is counted.
async function points() {
    const imports = [];
    const alg = { name: 'ECDH', namedCurve: 'P-384' };
    let jwkOf = null;
    const lax = new Proxy(real, {
        get(target, prop) {
            const value = target[prop];
            if (typeof value !== 'function') return value;
            if (prop === 'exportKey') {
                return async (fmt, key) => (fmt === 'jwk' && jwkOf
                    ? Object.assign(await real.exportKey(fmt, key), jwkOf) : real.exportKey(fmt, key));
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
    const set = CryptoProviders.createSet({ subtle: () => lax });
    const out = { families: results(await set.report()), raw: {}, spki: {}, jwk: {}, good: {} };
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
        if (point.length !== 97 || point[0] !== 4) continue;
        jwkOf = { x: b64url(point.subarray(1, 49)), y: b64url(point.subarray(49, 97)) };
        out.jwk[name] = await tried(() => kem.publicOfPrivate(pair.privateKey));
        jwkOf = null;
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
    out.good.jwk = await tried(() => kem.publicOfPrivate(pair.privateKey));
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
        const set = CryptoProviders.createSet({ subtle: () => counting });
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
    const set = CryptoProviders.createSet({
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
    return out;
}

async function selection() {
    const set = CryptoProviders.createSet({ subtle: () => real });
    const uses = {};
    const methods = { kem: 'kem', kdf: 'kdf', mac: 'mac', aead: 'aead', 'key-wrap': 'keyWrap', hash: 'hash' };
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
    const set = CryptoProviders.createSet({ subtle: () => real });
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
    out.lacking_a_method = await settle(() => CryptoProviders.createSet({ subtle: () => real, providers: lacking }));
    const without = Object.assign({}, providers);
    delete without.hash;
    const set = CryptoProviders.createSet({ subtle: () => real, providers: without });
    out.without_a_family = await settle(() => set.hash('fingerprint').digest(new Uint8Array(1)));
    out.without_a_family_report = results(await set.report());
    out.no_accessor = await settle(() => CryptoProviders.createSet({}));
    out.interfaces = CryptoProviders.INTERFACES;
    out.webcrypto = {};
    for (const [family, p] of Object.entries(providers)) {
        out.webcrypto[family] = { name: p.name, family: p.family, library: p.library(),
            claims: (p.suites || p.algorithms)() };
    }
    return out;
}

// One operation of each family, from its inputs, through the bound provider. Keys go in as the platform's
// key handles; a wrapping key, which no provider reads in, is read in by the platform.
const METHODS = { kem: 'kem', kdf: 'kdf', mac: 'mac', aead: 'aead', 'key-wrap': 'keyWrap', hash: 'hash' };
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
    const set = CryptoProviders.createSet({ subtle: () => real });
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
    for (const [family, p] of Object.entries(CryptoProviders.webCrypto(() => real))) {
        providers[family] = { name: p.name, claims: (p.suites || p.algorithms)() };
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
            const set = P.createSet({ subtle: () => counting });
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
    // The key suite alone: the wrap's KEM and AEAD both write under it.
    out.key_suite = (await writesOf(status(CryptoProviders.USES.key.suite, 'legacy-read-only'))).uses['wrap.direct'];
    return out;
}

async function nonces() {
    const out = {};
    const raw = new Uint8Array(32).fill(5);
    for (const use of Object.keys(CryptoProviders.USES)) {
        const set = CryptoProviders.createSet({ subtle: () => real });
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
    const set = CryptoProviders.createSet({ subtle: () => real });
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
    };
    process.stdout.write(JSON.stringify(out));
})().catch(err => {
    process.stderr.write(String(err && err.stack || err));
    process.exit(1);
});
