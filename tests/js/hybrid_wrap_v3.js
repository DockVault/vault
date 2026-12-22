#!/usr/bin/env node
'use strict';

// Harness for the page's reader of version-3 key wraps (openWrapV3 of static/js/ecc_crypto.js, with its providers and
// the vendored library). It prints one JSON object; tests/hybrid_wrap_v3_answers.py says what it must be.
//
//   opened    every wrap of tests/fixtures/crypto/hybrid-wrap-v3/, and what the page got from it
//   refused   every refusal vector: the code, and the step of the design's section 11 that gave it
//   forms     what the vectors do not hold: a wrap that is no base64, a row that names no suite, sizes
//   keys      one's own key from a seed; the two keys of one epoch; a key the page is done with
//   fingerprints  a key's fingerprint and a person's (tests/fixtures/crypto/fingerprint-sha384-v1), and what has none
//   no_library    the reader where the library is not there and cannot be asked for
//   without   the reader in a page without the platform's crypto, or whose library does not arrive or answers wrongly
//
// Most keys of the vectors are given as their two halves, and the page takes a seed only. So the library's SHAKE256
// is wrapped here: a marked seed expands to the halves of one of those keys. The page's code is never changed.
// The same code runs in Node, as this file's own command, and in a page (tests/js/crypto_engines.js).

const hybridWrapV3 = async ({ Library, noble, vectors: VECTORS, refusals: REFUSALS, fingerprints: PRINTS, subtle }) => {
    const hex = value => Uint8Array.from((Array.isArray(value) ? value.join('') : value).match(/../g) || [],
        pair => parseInt(pair, 16));
    const toHex = value => Array.from(new Uint8Array(value), byte => byte.toString(16).padStart(2, '0')).join('');
    const b64 = (bytes) => {
        let text = '';
        for (let i = 0; i < bytes.length; i += 4096) text += String.fromCharCode(...bytes.subarray(i, i + 4096));
        return btoa(text);
    };
    const concat = (...parts) => Uint8Array.from(parts.flatMap(part => Array.from(part)));

    const KEYS = VECTORS.keys;
    const HALVES = KEYS.map(k => concat(hex(k.mlkem1024_seed), hex(k.p384_scalar)));
    const marked = (i) => {
        const seed = new Uint8Array(32);
        seed.set([0xee, 0xee, 0xee, i]);
        return seed;
    };
    const isMarked = seed => seed.length === 32 && !seed.some((byte, i) => (i < 3 ? byte !== 0xee : i > 3 && byte));
    const halved = Object.freeze({ ...noble, shake256(seed, options) {
        const out = noble.shake256(seed, options);
        if (isMarked(seed)) {
            out.set(HALVES[seed[3]].subarray(0, options.dkLen));
        }
        return out;
    } });

    const lib = new Library();
    lib.pqLoader = async () => halved;

    const indexOf = name => KEYS.findIndex(k => k.name === name);
    const publicKey = name => hex(KEYS[indexOf(name)].public_key);
    const classicalKey = name => hex(VECTORS.classical_keys.find(k => k.name === name).public_key);
    const handles = new Map();
    async function own(name) {
        if (!handles.has(name)) handles.set(name, await lib.hybridKeyFromSeed(marked(indexOf(name)), publicKey(name)));
        return handles.get(name);
    }

    const contextOf = c => ({
        subjectType: c.subject_type, subjectId: c.subject_id, recipientType: c.recipient_type,
        recipientId: c.recipient_id, recipientKeySuite: c.recipient_key_suite,
        recipientGeneration: c.recipient_generation, epoch: c.epoch,
    });

    async function call(vector, change = {}) {
        const team = change.team_key !== undefined ? change.team_key : vector.team_key;
        const classical = change.classical_key !== undefined ? change.classical_key : vector.classical_key;
        const options = {
            suiteId: change.expected_suite || vector.suite,
            context: contextOf({ ...vector.context, ...(change.context || {}) }),
            privateKey: await own(change.key || vector.recipient_key),
        };
        if (change.stored_public_key) options.storedPublicKey = publicKey(change.stored_public_key);
        if (team || classical) {
            options.teamKeys = {};
            if (classical) options.teamKeys.classical = classicalKey(classical);
            if (team) options.teamKeys.hybrid = publicKey(team);
        }
        return { kind: change.read_as || vector.kind, options };
    }

    function edited(vector, wire) {
        let blob = hex(vector.wrap);
        for (const op of wire || []) {
            if (op.op === 'set') blob.set(hex(op.hex), op.at < 0 ? blob.length + op.at : op.at);
            else if (op.op === 'flip') blob[op.at < 0 ? blob.length + op.at : op.at] ^= 0x01;
            else if (op.op === 'truncate') blob = blob.subarray(0, op.to);
            else if (op.op === 'append') blob = concat(blob, hex(op.hex));
            else throw new Error(`unknown edit ${op.op}`);
        }
        return blob;
    }

    async function settle(fn) {
        try {
            await fn();
            return 'accepted';
        } catch (error) {
            return error && error.code ? `${error.code} @ ${error.operation}` : `uncoded ${error && error.stack}`;
        }
    }

    const exported = async key => toHex(await subtle.exportKey('raw', key));

    async function opened() {
        const out = {};
        for (const c of VECTORS.cases) {
            const { kind, options } = await call(c);
            const got = await lib.openWrapV3(kind, b64(hex(c.wrap)), options);
            if (kind === 'linktoken') out[c.name] = { token: toHex(new TextEncoder().encode(got)) };
            else if (kind === 'teampriv') {
                const { classicalPrivateKey: key, hybridPrivateKey } = got;
                out[c.name] = {
                    fields: Object.keys(got), hybrid: toHex(await lib.hybridPublicKey(hybridPrivateKey)),
                    classical: { extractable: key.extractable, usages: key.usages, algorithm: key.algorithm.name },
                    agrees: await agrees(key, classicalKey(c.classical_key)),
                };
            } else {
                const usages = [...got.usages].sort();
                out[c.name] = { key: await exported(got), algorithm: got.algorithm.name, usages };
            }
        }
        return out;
    }

    // Whether a private key is the one of this public key: both sides of one exchange agree.
    async function agrees(key, point) {
        const ecdh = { name: 'ECDH', namedCurve: 'P-384' };
        const pair = await subtle.generateKey(ecdh, false, ['deriveBits']);
        const theirs = await subtle.importKey('raw', point, ecdh, false, []);
        const [a, b] = [await subtle.deriveBits({ name: 'ECDH', public: pair.publicKey }, key, 384),
            await subtle.deriveBits({ name: 'ECDH', public: theirs }, pair.privateKey, 384)];
        return toHex(a) === toHex(b);
    }

    async function refused() {
        const out = {};
        for (const r of REFUSALS.cases) {
            const vector = VECTORS.cases.find(c => c.name === r.case);
            const { kind, options } = await call(vector, r.edit);
            const blob = r.wrap ? hex(r.wrap) : edited(vector, r.edit.wire);
            out[r.name] = await settle(() => lib.openWrapV3(kind, b64(blob), options));
        }
        return out;
    }

    async function forms() {
        const direct = VECTORS.cases.find(c => c.kind === 'direct');
        const { options } = await call(direct);
        const good = b64(hex(direct.wrap));
        const open = (wrapped, change) => settle(() => lib.openWrapV3('direct', wrapped, { ...options, ...change }));
        const longest = new Uint8Array(3 << 20);
        longest.set(hex(direct.wrap).subarray(0, 8));
        let decoded = 0;
        const { atob } = globalThis;
        globalThis.atob = (text) => {
            decoded = Math.max(decoded, text.length);
            return atob.call(globalThis, text);
        };
        const out = {
            'the vector itself': await open(good),
            'nothing': await open(undefined),
            'an empty wrap': await open(''),
            'not base64 after its header': await open(good.slice(0, 40) + '*' + good.slice(41)),
            'a line break after it': await open(good + '\n'),
            'a line break in it': await open(good.slice(0, 76) + '\n' + good.slice(76)),
            'base64url': await open(good.replace(/\+/g, '-').replace(/\//g, '_')),
            'a row with no suite': await open(good, { suiteId: undefined }),
            'a row with a number for a suite': await open(good, { suiteId: 0x0204 }),
            'a row with a suite in capitals': await open(good, { suiteId: '0X0204' }),
            'a key that is no hybrid key': await open(good, { privateKey: {} }),
        };
        decoded = 0;
        out['three megabytes'] = await open(b64(longest));
        out.decoded_of_it = decoded;
        globalThis.atob = atob;
        for (const kind of ['wrap-direct', 'toString', undefined]) {
            out[`the kind ${kind}`] = await settle(() => lib.openWrapV3(kind, good, options));
        }
        out['no options'] = await settle(() => lib.openWrapV3('direct', good));
        return out;
    }

    async function keys() {
        const team = KEYS.find(k => k.seed);
        const aes = bytes => subtle.importKey('raw', bytes, 'AES-GCM', true, ['encrypt', 'decrypt']);
        const [one, same, other] = [await aes(new Uint8Array(32)), await aes(new Uint8Array(32)),
            await aes(new Uint8Array(32).fill(1))];
        const mine = await lib.hybridKeyFromSeed(hex(team.seed), hex(team.public_key));
        const changed = hex(team.public_key);
        changed[1664] ^= 1;
        const out = {
            public_key: toHex(await lib.hybridPublicKey(mine)) === toHex(hex(team.public_key)),
            shows: [Object.keys(mine), JSON.stringify(mine)],
            'not stored yet': await settle(() => lib.hybridKeyFromSeed(hex(team.seed), null)),
            'another stored key': await settle(() => lib.hybridKeyFromSeed(hex(team.seed), changed)),
            'a stored key left out': await settle(() => lib.hybridKeyFromSeed(hex(team.seed))),
            'a short seed': await settle(() => lib.hybridKeyFromSeed(hex(team.seed).subarray(1), hex(team.public_key))),
            'a seed as text': await settle(() => lib.hybridKeyFromSeed('00'.repeat(32), hex(team.public_key))),
            'one key twice': await settle(() => lib.sameVaultKey(one, same)),
            'gives the first': (await lib.sameVaultKey(one, same)) === one,
            'two keys': await settle(() => lib.sameVaultKey(one, other)),
            'no second key': await settle(() => lib.sameVaultKey(one, null)),
        };
        await lib.forgetHybridKey(mine);
        out['a forgotten key'] = await settle(() => lib.hybridPublicKey(mine));
        return out;
    }

    async function fingerprints() {
        const component = (name, drop = 0) => {
            const { key_suite_id: keySuiteId, public_key: key } = PRINTS.components.find(c => c.name === name);
            const bytes = hex(key);
            return { keySuiteId, publicKey: bytes.subarray(0, bytes.length - drop) };
        };
        const one = c => lib.componentFingerprint(c.keySuiteId, c.publicKey);
        const out = {};
        for (const c of PRINTS.components) out[c.name] = await one(component(c.name));
        for (const p of PRINTS.persons) {
            out[`person: ${p.name}`] = await lib.personFingerprint(p.components.map(name => component(name)));
            out[`person, the other way round: ${p.name}`] = await lib.personFingerprint(
                p.components.map(name => component(name)).reverse());
        }
        for (const r of PRINTS.refusals) {
            out[r.name] = await settle(() => (r.kind === 'person'
                ? lib.personFingerprint(r.components.map(name => component(name)))
                : one({ ...(r.public_key ? { publicKey: hex(r.public_key) } : component(r.key, r.drop_last)),
                    keySuiteId: r.key_suite_id })));
        }
        return out;
    }

    // The same reader where a part it needs is missing or wrong. Nothing here may be called a damaged wrap.
    async function without(alone) {
        const direct = VECTORS.cases.find(c => c.kind === 'direct');
        const { options } = await call(direct);
        const wrapped = b64(hex(direct.wrap));
        const open = async (loader, platform) => {
            const broken = new Library();
            broken.pqLoader = loader;
            if (platform) broken._subtle = platform;
            return settle(() => broken.openWrapV3('direct', wrapped, options));
        };
        if (alone) {
            // A page that loaded the library has it as a global, which is read where there is no loader.
            const loaded = globalThis.DockVaultNoble;
            if (loaded) globalThis.DockVaultNoble = undefined;
            const none = await open(null);
            if (loaded) globalThis.DockVaultNoble = loaded;
            return none;
        }
        return {
            'a library that does not arrive': await open(async () => { throw new Error('offline'); }),
            'a library that answers wrongly': await open(
                async () => ({ ...noble, sha3_256: () => new Uint8Array(32) })),
            'no platform crypto': await open(async () => noble, () => {
                throw Object.assign(new Error('none'),
                    { code: 'CRYPTO_UNAVAILABLE', operation: 'subtle', isCryptoError: true });
            }),
        };
    }

    return { opened: await opened(), refused: await refused(), forms: await forms(), keys: await keys(),
        fingerprints: await fingerprints(),        without: await without(),
        no_library: await without(true) };
};

if (typeof require === 'function') {
    const fs = require('fs');
    const path = require('path');
    const vm = require('vm');
    const { webcrypto } = require('crypto');
    const text = file => fs.readFileSync(path.resolve(__dirname, '../..', file), 'utf8');
    const read = file => JSON.parse(text(`tests/fixtures/crypto/${file}`));
    global.window = { crypto: webcrypto };
    console.error = console.warn = () => {};
    const page = { TextEncoder, crypto: { getRandomValues() { throw new Error('the library drew randomness'); } } };
    vm.runInNewContext(text('static/js/vendor/noble/noble-pq.js') + '\nthis.loaded = DockVaultNoble;\n', page,
        { filename: 'noble-pq.js' });
    hybridWrapV3({
        Library: require('../../static/js/ecc_crypto.js'), noble: page.loaded, subtle: webcrypto.subtle,
        vectors: read('hybrid-wrap-v3/hybrid-wrap-v3.json'),
        refusals: read('hybrid-wrap-v3/hybrid-wrap-v3-refusals.json'),
        fingerprints: read('fingerprint-sha384-v1/fingerprint-sha384-v1.json'),
    }).then(out => process.stdout.write(JSON.stringify(out)), (error) => {
        process.stderr.write(String(error && error.stack));
        process.exit(1);
    });
}
