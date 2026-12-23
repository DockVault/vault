#!/usr/bin/env node
'use strict';

// Harness for the page's reader and writer of version-3 key wraps (static/js/ecc_crypto.js, with its providers and the
// vendored library). It prints one JSON object; tests/hybrid_wrap_v3_answers.py says what it must be.
//
//   opened    every wrap of tests/fixtures/crypto/hybrid-wrap-v3/, and what the page got from it
//   refused   every refusal vector: the code, and the step of the design's section 11 that gave it
//   forms     what the vectors do not hold: a wrap that is no base64, a row that names no suite, sizes
//   keys      one's own key from a seed; the two keys of one epoch; a key the page is done with
//   fingerprints  a key's fingerprint and a person's (tests/fixtures/crypto/fingerprint-sha384-v1), and what has none
//   no_library    the reader where the library is not there and cannot be asked for
//   written   a wrap of every kind written and read again, what the writer refuses, and what it leaves in memory
//   possession  the answer to a challenge sealed to a new key, from the vectors and from another implementation, and
//             what is no challenge for it (tests/fixtures/crypto/pq-registration-v1)
//   meanwhile what a caller changes while a call runs, and what a step that fails leaves in memory
//   sealed    the wraps it wrote, for another implementation to open: new ones each time
//   without   the reader in a page without the platform's crypto, or whose library does not arrive or answers wrongly
//
// Most keys of the vectors are given as their two halves, and the page takes a seed only. So the library's SHAKE256
// is wrapped here: a marked seed expands to the halves of one of those keys. The page's code is never changed.
// The same code runs in Node, as this file's own command, and in a page (tests/js/crypto_engines.js).

const hybridWrapV3 = async ({ Library, noble, vectors: VECTORS, refusals: REFUSALS, fingerprints: PRINTS,
    registration: REGISTRATION, subtle }) => {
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
    // What the library gave that is secret, while a list is kept here; and the seeds themselves that it was given.
    let secrets = null;
    let seeds = null;
    const kept = (value) => {
        if (secrets) secrets.push(value);
        return value;
    };
    const halved = Object.freeze({ ...noble,
        shake256(seed, options) {
            const out = noble.shake256(seed, options);
            if (seeds) seeds.push(seed);
            if (isMarked(seed)) {
                out.set(HALVES[seed[3]].subarray(0, options.dkLen));
            }
            return kept(out);
        },
        sha3_256: input => kept(noble.sha3_256(input)),
        ml_kem1024: Object.freeze({ ...noble.ml_kem1024,
            keygen(seed) {
                const pair = noble.ml_kem1024.keygen(seed);
                kept(pair.secretKey);
                return pair;
            },
            encapsulate(...args) {
                const sealed = noble.ml_kem1024.encapsulate(...args);
                kept(sealed.sharedSecret);
                return sealed;
            },
            decapsulate: (...args) => kept(noble.ml_kem1024.decapsulate(...args)) }),
    });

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

    async function reserving(reserved, open, ...args) {
        const real = lib._suiteOfNumber;
        lib._suiteOfNumber = (id, where) => (id === reserved
            ? { ...real.call(lib, id, where), usable: false } : real.call(lib, id, where));
        try {
            return await open(...args);
        } finally {
            delete lib._suiteOfNumber;
        }
    }

    async function forms() {
        const direct = VECTORS.cases.find(c => c.kind === 'direct');
        const { options } = await call(direct);
        const good = b64(hex(direct.wrap));
        const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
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
            'a bit set that no byte holds': await open(
                good.replace(/.=$/, last => ALPHABET[ALPHABET.indexOf(last[0]) + 1] + '=')),
            'a row with no suite': await open(good, { suiteId: undefined }),
            'a row with a number for a suite': await open(good, { suiteId: 0x0204 }),
            'a row with a suite in capitals': await open(good, { suiteId: '0X0204' }),
            'a key that is no hybrid key': await open(good, { privateKey: {} }),
            // A suite the registry only reserves: the call site's own is not read, and a row that names one is of a
            // later build.
            'its own suite only reserved': await reserving(0x0204, open, good, {}),
            'a row with a suite that is only reserved': await reserving(
                0x0213, open, b64(edited(direct, [{ op: 'set', at: 6, hex: '0213' }])), { suiteId: '0x0213' }),
        };
        decoded = 0;
        out['three megabytes'] = await open(b64(longest));
        out.decoded_of_it = decoded;
        globalThis.atob = atob;
        for (const kind of ['wrap-direct', 'toString', undefined]) {
            out[`the kind ${kind}`] = await settle(() => lib.openWrapV3(kind, good, options));
        }
        out['no options'] = await settle(() => lib.openWrapV3('direct', good));
        // The team a vault's key is sealed to is that vault's own.
        const shared = VECTORS.cases.find(c => c.kind === 'team');
        const { options: team } = await call(shared);
        out['a team that is another vault\'s'] = await settle(() => lib.openWrapV3('team', b64(hex(shared.wrap)),
            { ...team, context: { ...team.context, recipientId: '6f1b2c3d-0000-4000-8000-000000000001' } }));
        const list = VECTORS.cases.find(c => c.kind === 'teampriv');
        const { options: listed } = await call(list);
        const { classical, hybrid } = listed.teamKeys;
        for (const [name, teamKeys] of Object.entries({
            'no classical team key': { classical: new Uint8Array(0), hybrid },
            'a compressed classical team key': { classical: classical.subarray(0, 49), hybrid },
            'a hybrid team key a byte short': { classical, hybrid: hybrid.subarray(1) },
            'another classical team key': { classical: classicalKey('not the team'), hybrid },
        })) out[name] = await settle(() => lib.openWrapV3('teampriv', b64(hex(list.wrap)), { ...listed, teamKeys }));
        return out;
    }

    async function keys() {
        const team = KEYS.find(k => k.seed);
        const aes = bytes => subtle.importKey('raw', bytes, 'AES-GCM', true, ['encrypt', 'decrypt']);
        // No key of zeros: what is left of one looks like bytes that were overwritten.
        const [one, same, other] = [await aes(new Uint8Array(32).fill(2)), await aes(new Uint8Array(32).fill(2)),
            await aes(new Uint8Array(32).fill(1))];
        const mine = await lib.hybridKeyFromSeed(hex(team.seed), hex(team.public_key));
        const changed = hex(team.public_key);
        changed[1664] ^= 1;
        const vault = { vaultId: '6f1b2c3d-0000-4000-8000-000000000001', epoch: 3 };
        vault.check = await lib.dekCheck(one, vault.vaultId, vault.epoch);
        const out = {
            public_key: toHex(await lib.hybridPublicKey(mine)) === toHex(hex(team.public_key)),
            shows: [Object.keys(mine), JSON.stringify(mine)],
            'not stored yet': await settle(() => lib.hybridKeyFromSeed(hex(team.seed), null)),
            'another stored key': await settle(() => lib.hybridKeyFromSeed(hex(team.seed), changed)),
            'a stored key left out': await settle(() => lib.hybridKeyFromSeed(hex(team.seed))),
            'a short seed': await settle(() => lib.hybridKeyFromSeed(hex(team.seed).subarray(1), hex(team.public_key))),
            'a seed as text': await settle(() => lib.hybridKeyFromSeed('00'.repeat(32), hex(team.public_key))),
            'one key twice': await settle(() => lib.sameVaultKey(one, same, vault)),
            'gives the first': (await lib.sameVaultKey(one, same, vault)) === one,
            'a vault without a check': await settle(() => lib.sameVaultKey(one, same, { ...vault, check: null })),
            'two keys': await settle(() => lib.sameVaultKey(one, other, vault)),
            'two keys, and no check': await settle(() => lib.sameVaultKey(one, other, { ...vault, check: null })),
            "one key twice, and not the vault's": await settle(
                () => lib.sameVaultKey(other, other, vault)),
            'the check of another epoch': await settle(() => lib.sameVaultKey(one, same, { ...vault, epoch: 4 })),
            'the check of another vault': await settle(() => lib.sameVaultKey(one, same,
                { ...vault, vaultId: '6f1b2c3d-0000-4000-8000-000000000002' })),
            'a check left out': await settle(
                () => lib.sameVaultKey(one, same, { vaultId: vault.vaultId, epoch: vault.epoch })),
            'an empty check': await settle(() => lib.sameVaultKey(one, same, { ...vault, check: '' })),
            'no vault': await settle(() => lib.sameVaultKey(one, same)),
            'no second key': await settle(() => lib.sameVaultKey(one, null, vault)),
            'compared, and overwritten': await leavesNothing(() => lib.sameVaultKey(one, same, vault)),
            'different, and overwritten': await leavesNothing(() => settle(() => lib.sameVaultKey(one, other, vault))),
        };
        // What the page is given is its own: writing into it does not change the key.
        (await lib.hybridPublicKey(mine)).fill(0);
        out['a public key written into'] = toHex(await lib.hybridPublicKey(mine)) === toHex(hex(team.public_key));
        await lib.forgetHybridKey(mine);
        out['a forgotten key'] = await settle(() => lib.hybridPublicKey(mine));
        // The seed itself, wherever the page kept it: there while the key is in use, and gone with it.
        const seedsOf = async (fn) => {
            seeds = [];
            try {
                await fn();
                return [seeds.length > 0, seeds.filter(bytes => bytes.some(byte => byte)).length];
            } finally {
                seeds = null;
            }
        };
        let used;
        out['seeds left by a key in use'] = await seedsOf(async () => {
            used = await lib.hybridKeyFromSeed(hex(team.seed), null);
        });
        out['seeds left by a forgotten key'] = await seedsOf(async () => {
            used = await lib.hybridKeyFromSeed(hex(team.seed), null);
            await lib.forgetHybridKey(used);
        });
        out['seeds left by a refused key'] = await seedsOf(
            () => settle(() => lib.hybridKeyFromSeed(hex(team.seed), changed)));
        // The team's seed in a list whose hybrid key is not the one listed. The reader's own seed stays.
        const list = VECTORS.cases.find(c => c.kind === 'teampriv');
        const { options } = await call(list);
        const wrong = { ...options, teamKeys: { ...options.teamKeys, hybrid: publicKey('owner') } };
        const reader = marked(indexOf(list.recipient_key));
        const others = fn => seedsOf(async () => {
            await fn();
            seeds = seeds.filter(bytes => toHex(bytes) !== toHex(reader));
        });
        out['seeds left by a refused list'] = await others(
            () => settle(() => lib.openWrapV3('teampriv', b64(hex(list.wrap)), wrong)));
        out['seeds left by a shared list'] = await others(() => lib.shareTeamKeysV3(b64(hex(list.wrap)), options,
            { publicKey: publicKey('other member'), id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', generation: 4 }));
        return out;
    }

    // What the page seals for one of the vectors, from the vector's own keys.
    async function payloadOf(c) {
        const plain = hex(c.plaintext);
        if (c.kind === 'linktoken') return new TextDecoder().decode(plain);
        if (c.kind !== 'teampriv') return subtle.importKey('raw', plain, 'AES-GCM', true, ['encrypt', 'decrypt']);
        const secret = suite => hex(c.records.find(r => r.key_suite_id === suite).secret);
        return {
            classicalPrivateKey: await subtle.importKey('pkcs8', secret('0x0101'),
                { name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']),
            hybridPrivateKey: await lib.hybridKeyFromSeed(secret('0x0102'), publicKey(c.team_key)),
        };
    }

    async function holds(kind, got) {
        if (kind === 'linktoken') return toHex(new TextEncoder().encode(got));
        return kind === 'teampriv' ? toHex(await lib.hybridPublicKey(got.hybridPrivateKey)) : exported(got);
    }

    // Whether everything secret a call made on its way was overwritten by its end: what the library gave, what was
    // drawn, and what the platform wrote out or opened.
    async function leavesNothing(fn) {
        const platform = lib._subtle;
        const draw = lib._randomBytes;
        const wrote = [];
        lib._randomBytes = n => kept(draw.call(lib, n));
        lib._subtle = () => new Proxy(platform.call(lib), {
            get(target, name) {
                const value = target[name];
                if (typeof value !== 'function') return value;
                return async (...args) => {
                    const out = await value.apply(target, args);
                    if (name === 'exportKey' && args[0] !== 'raw') wrote.push(new Uint8Array(out));
                    if (name === 'exportKey' && args[0] === 'raw' && args[1].type === 'secret') {
                        wrote.push(new Uint8Array(out));
                    }
                    if (name === 'decrypt') wrote.push(new Uint8Array(out));
                    return out;
                };
            },
        });
        secrets = [];
        try {
            await fn();
            const all = [...secrets, ...wrote];
            return [all.length > 0, all.filter(bytes => bytes.some(byte => byte !== 0)).length];
        } finally {
            secrets = null;
            lib._subtle = platform;
            lib._randomBytes = draw;
        }
    }

    const sealed = {};
    async function written() {
        const out = { seals: {}, refused: {}, erased: {} };
        const named = name => VECTORS.cases.find(c => c.name === name);
        for (const c of VECTORS.cases) {
            const { kind, options } = await call(c);
            const payload = await payloadOf(c);
            const recipientPublicKey = publicKey(c.recipient_key);
            const first = await lib.sealWrapV3(kind, payload, { ...options, recipientPublicKey });
            const second = await lib.sealAndOpenWrapV3(kind, payload,
                { ...options, storedPublicKey: recipientPublicKey });
            sealed[c.name] = [first.wrapped, second.wrapped];
            const read = [];
            for (const one of [first, second]) {
                const got = await lib.openWrapV3(kind, one.wrapped, { ...options, suiteId: one.suiteId });
                read.push(await holds(kind, got) === await holds(kind,
                    kind === 'teampriv' ? { hybridPrivateKey: payload.hybridPrivateKey } : payload));
            }
            out.seals[c.name] = { suite: [first.suiteId, second.suiteId], read, new_each_time:
                [[8, 1576], [1576, 1673], [1673]].every(([from, to]) => {
                    // The ML-KEM message, the P-384 point, and what they seal: a wrap still opens where one stays.
                    const [a, b] = [first, second].map(one => atob(one.wrapped).slice(from, to));
                    return a.length > 0 && a !== b;
                }) };
            out.erased[`sealed: ${c.name}`] = await leavesNothing(
                () => lib.sealWrapV3(kind, payload, { ...options, recipientPublicKey }));
            out.erased[`opened: ${c.name}`] = await leavesNothing(
                () => lib.openWrapV3(kind, b64(hex(c.wrap)), options));
            out.erased[`sealed and opened: ${c.name}`] = await leavesNothing(
                () => lib.sealAndOpenWrapV3(kind, payload, options));
        }

        // The team's keys given to one more person, from one's own wrap.
        const to = { publicKey: publicKey('other member'), id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', generation: 4 };
        out.shared = {};
        for (const c of VECTORS.cases.filter(v => v.kind === 'teampriv')) {
            const { options } = await call(c);
            const wrapped = b64(hex(c.wrap));
            const given = await lib.shareTeamKeysV3(wrapped, options, to);
            const context = { ...options.context, recipientId: to.id, recipientGeneration: 4 };
            const theirs = { ...options, suiteId: given.suiteId, context, privateKey: await own('other member') };
            const got = await lib.openWrapV3('teampriv', given.wrapped, theirs);
            sealed[`shared: ${c.name}`] = [given.wrapped];
            out.shared[c.name] = {
                length: atob(given.wrapped).length, extractable: got.classicalPrivateKey.extractable,
                hybrid: toHex(await lib.hybridPublicKey(got.hybridPrivateKey)) === toHex(publicKey(c.team_key)),
                agrees: await agrees(got.classicalPrivateKey, classicalKey(c.classical_key)),
            };
            out.erased[`shared: ${c.name}`] = await leavesNothing(() => lib.shareTeamKeysV3(wrapped, options, to));
        }

        // What the writer refuses. Nothing is sealed, and the answer is about what it was given.
        const direct = named('direct');
        const { options: right } = await call(direct);
        const key = await payloadOf(direct);
        const recipientPublicKey = publicKey('member');
        const refuse = async (name, change, payload = key, kind = 'direct') => {
            out.refused[name] = await settle(() => lib.sealWrapV3(kind, payload,
                { ...right, recipientPublicKey, ...change }));
        };
        const recipient = (at, value) => {
            const bytes = recipientPublicKey.slice();
            bytes.set(value, at);
            return bytes;
        };
        await refuse('nothing wrong', {});
        await refuse('no recipient', { recipientPublicKey: undefined });
        await refuse('a recipient a byte short', { recipientPublicKey: recipientPublicKey.subarray(1) });
        await refuse('a number of the recipient at the modulus', { recipientPublicKey: recipient(0, [0x01, 0x0d]) });
        await refuse('a recipient off the curve', {
            recipientPublicKey: recipient(1664, [recipientPublicKey[1664] ^ 1]) });
        const changes = {
            subjectType: ['note-link', undefined, 'toString'], subjectId: ['x', null], recipientType: ['team', 'room'],
            recipientId: ['', 7], recipientKeySuite: ['0x0101', undefined], recipientGeneration: [0, 1.5, '1', 2 ** 31],
            epoch: [0, -1, 2 ** 31, undefined],
        };
        for (const [field, values] of Object.entries(changes)) {
            for (const value of values) {
                await refuse(`${field} ${value}`, { context: { ...right.context, [field]: value } });
            }
        }
        await refuse('no context', { context: undefined });
        const aes = (length, readable) => subtle.importKey(
            'raw', new Uint8Array(length), 'AES-GCM', readable, ['encrypt']);
        await refuse('a key of 16 bytes', {}, await aes(16, true));
        await refuse('a key that cannot be read out', {}, await aes(32, false));
        await refuse('no key', {}, null);
        await refuse('a kind there is not', {}, key, 'wrap-direct');
        const link = await call(named('note link token'));
        const token = async (name, text) => refuse(`a token: ${name}`, link.options, text, 'linktoken');
        await token('empty', '');
        await token('no text', 7);
        await token('half of a pair', 'a\ud800b');
        await token('a byte-order mark first', '\ufeffabc');
        await token('the longest', 'a'.repeat(6503));
        await token('one longer', 'a'.repeat(6504));
        const team = named('team private key, with the classical key');
        const { options: teams } = await call(team);
        const pair = await payloadOf(team);
        const list = async (name, change, payload = {}) => refuse(`a team's keys: ${name}`,
            { ...teams, ...change }, { ...pair, ...payload }, 'teampriv');
        await list('right', {});
        await list('no public keys', { teamKeys: undefined });
        await list('another classical key listed', {
            teamKeys: { ...teams.teamKeys, classical: classicalKey('not the team') } });
        await list('another hybrid key listed', { teamKeys: { ...teams.teamKeys, hybrid: publicKey('owner') } });
        await list('no classical key', {}, { classicalPrivateKey: undefined });
        await list('no hybrid key', {}, { hybridPrivateKey: {} });
        await list('a classical key that cannot be read out', {}, { classicalPrivateKey: (await lib.openWrapV3(
            'teampriv', b64(hex(team.wrap)), teams)).classicalPrivateKey });

        const mine = async (name, change) => {
            out.refused[`one's own: ${name}`] = await settle(
                () => lib.sealAndOpenWrapV3('direct', key, { ...right, ...change }));
        };
        await mine('right', { storedPublicKey: recipientPublicKey });
        await mine('another stored key', { storedPublicKey: publicKey('owner') });
        await mine('no key', { privateKey: undefined });
        const share = async (name, wrapped, change, who) => {
            out.refused[`shared: ${name}`] = await settle(
                () => lib.shareTeamKeysV3(wrapped, { ...teams, ...change }, who));
        };
        const good = b64(hex(team.wrap));
        await share('right', good, {}, to);
        await share('nobody', good, {}, undefined);
        await share('no generation', good, {}, { ...to, generation: undefined });
        await share('another person\'s wrap', good, { privateKey: await own('other member') }, to);
        await share('a wrap with a changed byte', b64(edited(team, [{ op: 'flip', at: -1 }])), {}, to);
        await share('another team', good, { teamKeys: { ...teams.teamKeys, hybrid: publicKey('owner') } }, to);

        // A library that seals wrongly once its checks have passed: the wrap for one's own key does not leave.
        let wrong = false;
        const failing = new Library();
        failing.pqLoader = async () => ({ ...halved, ml_kem1024: { ...halved.ml_kem1024, encapsulate(...args) {
            const got = noble.ml_kem1024.encapsulate(...args);
            if (wrong) got.sharedSecret[0] ^= 1;
            return got;
        } } });
        // One that gives another point than the pair's own, for a wrap that its writer never opens.
        const strange = new Library();
        let astray = false;
        strange.pqLoader = async () => halved;
        strange._subtle = () => new Proxy(subtle, { get: (target, name) => (typeof target[name] !== 'function'
            ? target[name] : async (...args) => {
                const got = await target[name](...args);
                if (astray && name === 'exportKey' && args[0] === 'raw') new Uint8Array(got)[96] ^= 1;
                return got;
            }) });
        await strange.sealWrapV3('direct', key, { ...right, recipientPublicKey });
        astray = true;
        out.refused['a platform that gives a point off the curve'] = await settle(
            () => strange.sealWrapV3('direct', key, { ...right, recipientPublicKey }));

        const self = await failing.hybridKeyFromSeed(marked(indexOf('member')), recipientPublicKey);
        const attempt = () => settle(() => failing.sealAndOpenWrapV3('direct', key, { ...right, privateKey: self }));
        out.refused['a library that seals rightly'] = await attempt();
        wrong = true;
        out.refused['a library that seals wrongly'] = await attempt();

        // One step of the way changed, on a library of its own: what its result must not become.
        const altered = async (step, instead, run) => {
            const one = new Library();
            one.pqLoader = lib.pqLoader;
            const mine = await one.hybridKeyFromSeed(marked(indexOf('member')), recipientPublicKey);
            const real = one[step];
            one[step] = (...args) => instead(one, (...now) => real.apply(one, now), ...args);
            return settle(() => run(one, mine));
        };
        out.refused['a wrap that holds another key'] = await altered('_sealV3',
            (one, real, wrap, plain, ...rest) => real(wrap, plain.map(byte => byte ^ 1), ...rest),
            (one, mine) => one.sealAndOpenWrapV3('direct', key, { ...right, privateKey: mine }));
        out.refused['a platform gone before the key is used'] = await altered('_hpkeSchedule',
            one => one._fail('CRYPTO_UNAVAILABLE', 'platform'),
            (one, mine) => one.openWrapV3('direct', b64(hex(named('direct').wrap)),
                { ...right, suiteId: named('direct').suite, privateKey: mine }));
        // One's own wrap is read back with a key that a lock may have taken meanwhile.
        out.refused["one's own: a key forgotten before it is read back"] = await altered('_unsealV3',
            async (one, real, kind, wrapped, options, ...rest) => {
                await one.forgetHybridKey(options.privateKey);
                return real(kind, wrapped, options, ...rest);
            }, (one, mine) => one.sealAndOpenWrapV3('direct', key, { ...right, privateKey: mine }));
        let shared = null;
        await altered('_teamKeyList', (one, real, ...args) => {
            shared = real(...args);
            return shared;
        }, (one, mine) => one.shareTeamKeysV3(good, { ...teams, privateKey: mine }, to));
        out.erased['the list that was shared'] = [shared !== null, shared.filter(byte => byte !== 0).length];

        const seed = await lib._newHybridSeed();
        const again = await lib._newHybridSeed();
        out.seed = [seed.length, toHex(seed) !== toHex(again), await settle(() => lib.hybridKeyFromSeed(seed, null)),
            (await lib.checkHybridPublicKey(recipientPublicKey)).length,
            await settle(() => lib.checkHybridPublicKey(recipientPublicKey.subarray(1)))];
        return out;
    }

    async function meanwhile() {
        const out = {};
        const named = name => VECTORS.cases.find(c => c.name === name);
        const direct = named('direct');
        const { options: right } = await call(direct);
        const key = await payloadOf(direct);
        const recipientPublicKey = publicKey('member');
        const opens = (kind, sealing, options) => settle(async () => {
            const wrap = await sealing;
            await lib.openWrapV3(kind, wrap.wrapped, { ...options, suiteId: wrap.suiteId });
        });

        // A caller that is done with its own copy of a seed as soon as it has called.
        const seed = new Uint8Array(32).fill(7);
        const expected = await lib.hybridPublicKey(await lib.hybridKeyFromSeed(seed.slice(), null));
        const pending = lib.hybridKeyFromSeed(seed, null);
        seed.fill(0);
        out['a seed overwritten after the call'] = toHex(await lib.hybridPublicKey(await pending)) === toHex(expected);

        // One context object, gone over for each person in turn while the seals run.
        const people = [right.context.recipientId, 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'];
        const context = { ...right.context };
        const seals = await Promise.all(people.map((id) => {
            context.recipientId = id;
            return lib.sealWrapV3('direct', key, { context, recipientPublicKey });
        }));
        out['one context for two people'] = [];
        for (const [i, id] of people.entries()) {
            out['one context for two people'].push(await opens('direct', seals[i],
                { ...right, context: { ...right.context, recipientId: id } }));
        }

        const buffer = recipientPublicKey.slice();
        const toBuffer = lib.sealWrapV3('direct', key, { context: right.context, recipientPublicKey: buffer });
        buffer.set(publicKey('owner'));
        out["a recipient's key changed after the call"] = await opens('direct', toBuffer, right);

        const team = named('team private key, with the classical key');
        const { options: teams } = await call(team);
        const changing = () => ({ ...teams, context: { ...teams.context }, teamKeys: {
            classical: teams.teamKeys.classical.slice(), hybrid: teams.teamKeys.hybrid.slice() } });
        const spoil = (options) => {
            options.context.epoch += 1;
            options.teamKeys.classical.fill(0);
            options.teamKeys.hybrid.fill(0);
        };
        let options = changing();
        const payload = { ...await payloadOf(team) };
        const sealing = lib.sealAndOpenWrapV3('teampriv', payload, options);
        spoil(options);
        payload.hybridPrivateKey = null;
        out["a team's list, its generation and its keys changed after the call"] =
            await opens('teampriv', sealing, teams);
        options = changing();
        const to = { publicKey: publicKey('other member'), id: people[1], generation: 4 };
        const sharing = lib.shareTeamKeysV3(b64(hex(team.wrap)), options, to);
        spoil(options);
        to.publicKey.fill(0);
        out["a team's list shared, everything changed after the call"] = await opens('teampriv', sharing, {
            ...teams, privateKey: await own('other member'),
            context: { ...teams.context, recipientId: people[1], recipientGeneration: 4 } });

        // Something happens at each call an opening makes to the platform, one call at a time: the key is forgotten, or
        // the call fails. The wrap opens, or the answer says what happened. Only the seal's own refusal is an answer
        // about the wrap.
        const wrap = await lib.sealWrapV3('direct', key, { ...right, recipientPublicKey });
        const slow = lib._subtle();
        const atEach = async (kind, wrapped, given, from, happens) => {
            const holder = new Library();
            holder.pqLoader = async () => halved;
            let mine = null;
            let calls = 0;
            let when = -1;
            holder._subtle = () => new Proxy(slow, { get: (target, name) => (typeof target[name] !== 'function'
                ? target[name] : async (...args) => {
                    if (calls++ === when) await happens(holder, mine, name);
                    return target[name](...args);
                }) });
            const fresh = () => holder.hybridKeyFromSeed(marked(indexOf(from)), publicKey(from));
            const run = () => holder.openWrapV3(kind, wrapped, { ...given, privateKey: mine });
            mine = await fresh();
            await run();                // the families check themselves first
            calls = 0;
            await run();
            const all = calls;
            const seen = new Set();
            for (let i = 0; i < all; i++) {
                mine = await fresh();
                calls = 0;
                when = i;
                const answer = await settle(run);
                when = -1;
                seen.add(answer);
            }
            return [all > 10, ...[...seen].sort()];
        };
        const forget = (holder, mine) => holder.forgetHybridKey(mine).catch(() => {});
        const failing = error => (holder, mine, name) => {
            throw Object.assign(new Error('out of order'), { name: error, during: name });
        };
        const read = { ...right, suiteId: wrap.suiteId };
        out['a key forgotten while a wrap is opened'] = await atEach('direct', wrap.wrapped, read, 'member', forget);
        out['a call that fails while a wrap is opened'] = await atEach(
            'direct', wrap.wrapped, read, 'member', failing('OperationError'));
        out['a call that fails in another way'] = await atEach(
            'direct', wrap.wrapped, read, 'member', failing('UnknownError'));
        // A list's classical key has a second way in where an engine refuses the first, so there a failure may be none.
        out["a call that fails while a team's list is opened"] = (await atEach('teampriv', b64(hex(team.wrap)), teams,
            team.recipient_key, failing('OperationError'))).filter(answer => answer !== 'accepted');

        // A platform that takes any signature leaves two points for one scalar: its fault, and no word on the list.
        const credulous = new Library();
        credulous.pqLoader = async () => halved;
        let anything = false;
        credulous._subtle = () => new Proxy(slow, { get: (target, name) => (typeof target[name] !== 'function'
            ? target[name] : async (...args) => (anything && name === 'verify' ? true : target[name](...args))) });
        const reader = await credulous.hybridKeyFromSeed(marked(indexOf(team.recipient_key)),
            publicKey(team.recipient_key));
        await credulous.openWrapV3('teampriv', b64(hex(team.wrap)), { ...teams, privateKey: reader });
        anything = true;
        out["a team's list on a platform that takes any signature"] = await settle(
            () => credulous.openWrapV3('teampriv', b64(hex(team.wrap)), { ...teams, privateKey: reader }));

        const mac = await subtle.importKey(
            'raw', new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);
        out['a key of another algorithm'] = await settle(
            () => lib.sealWrapV3('direct', mac, { ...right, recipientPublicKey }));
        out['a recipient as a plain list'] = await settle(
            () => lib.sealWrapV3('direct', key, { ...right, recipientPublicKey: Array.from(recipientPublicKey) }));
        out['a suite as a list'] = await settle(
            () => lib.openWrapV3('direct', wrap.wrapped, { ...right, suiteId: [wrap.suiteId] }));

        // A platform or a library that fails at one step, once every check has passed.
        const broken = async (use, { at, inLibrary, seedToo, count = 1 }) => {
            let left = -1;
            const trips = name => name === at && left > 0 && (left -= 1) === 0;
            const boom = () => { throw Object.assign(new Error('out of order'), { name: 'OperationError' }); };
            const one = new Library();
            const kem = halved.ml_kem1024;
            const orBoom = name => (...a) => (trips(inLibrary && name) ? boom() : kem[name](...a));
            one.pqLoader = async () => ({ ...halved,
                shake256: (from, o) => halved.shake256(seedToo ? kept(from) : from, o),
                ml_kem1024: { ...kem, encapsulate: orBoom('encapsulate'), decapsulate: orBoom('decapsulate') } });
            one._subtle = () => new Proxy(slow, { get: (target, name) => (typeof target[name] !== 'function'
                ? target[name] : async (...args) => {
                    if (!inLibrary && trips(name)) boom();
                    const got = await target[name](...args);
                    if (name === 'deriveBits') kept(new Uint8Array(got));
                    return got;
                }) });
            const mine = await one.hybridKeyFromSeed(marked(indexOf('member')), recipientPublicKey);
            const run = () => use(one, mine);
            await run();
            secrets = [];
            left = count;
            const answer = await settle(run);
            const seen = secrets;
            secrets = null;
            return [answer, seen.length > 0,
                seen.filter(bytes => bytes.some(byte => byte !== 0)).length];
        };
        const opening = (one, mine) => one.openWrapV3('direct', wrap.wrapped,
            { ...right, suiteId: wrap.suiteId, privateKey: mine });
        // A seed's key fails at its exchange: where an engine refuses a key without its point the page has a second
        // way to load one, so a failure there is no failure in every engine.
        out['left by a failed step'] = {
            "a seed's P-384 half": await broken(one => one.hybridKeyFromSeed(marked(indexOf('member')), null),
                { at: 'deriveBits', seedToo: true }),
            "an opening's agreement": await broken(opening, { at: 'importKey' }),
            "an opening's ML-KEM": await broken(opening, { at: 'decapsulate', inLibrary: true }),
            "a seal's ML-KEM": await broken(one => one.sealWrapV3('direct', key, { ...right, recipientPublicKey }),
                { at: 'encapsulate', inLibrary: true }),
        };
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
        // Bytes of the right length that are no key of their type.
        const point = c => c.publicKey.length - 97;
        const spoilt = {
            'its first byte another': (c, bytes) => { bytes[point(c)] = 0x06; },
            'its point off the curve': (c, bytes) => { bytes[bytes.length - 1] ^= 1; },
            'every byte zero': (c, bytes) => { bytes.fill(0); },
        };
        const names = { 'a P-384 key': '0x0101', 'a hybrid key': '0x0102' };
        for (const [name, suite] of Object.entries(names)) {
            const good = component(PRINTS.components.find(c => c.key_suite_id === suite).name);
            for (const [how, spoil] of Object.entries(spoilt)) {
                const bytes = good.publicKey.slice();
                spoil(good, bytes);
                out[`${name}, ${how}`] = await settle(() => one({ ...good, publicKey: bytes }));
            }
        }
        const high = component(PRINTS.components.find(c => c.key_suite_id === '0x0102').name);
        const above = high.publicKey.slice();
        above.set([0x01, 0x0d]);
        out['a hybrid key, a number of it at the modulus'] = await settle(() => one({ ...high, publicKey: above }));
        return out;
    }

    // The suite of this proof may still be reserved in the registry; the caller gives a page whose registry has it.
    async function possession() {
        const pop = REGISTRATION.accepted.cases.find(c => c.kind === 'pop');
        const holders = {};
        for (const k of REGISTRATION.accepted.keys) {
            const seed = marked(HALVES.push(concat(hex(k.mlkem1024_seed), hex(k.p384_scalar))) - 1);
            holders[k.name] = await lib.hybridKeyFromSeed(seed, hex(k.public_key));
        }
        const good = { sealedChallenge: b64(hex(pop.sealed_challenge)), challengeId: pop.challenge_id,
            expiry: pop.expiry, personId: pop.person_id, componentId: pop.component_id, generation: pop.generation,
            privateKey: holders[pop.recipient_key] };
        const answer = change => settle(() => lib.answerPossession({ ...good, ...change }));
        const flipped = (at) => {
            const bytes = hex(pop.sealed_challenge);
            bytes[at] ^= 0x01;
            return b64(bytes);
        };
        const out = { answer: null, refused: {}, changed: {} };
        secrets = [];
        lib._v3Open = async (...args) => {
            const opened = await Library.prototype._v3Open.apply(lib, args);
            secrets.push(opened);           // the challenge itself: whoever has it answers for this key
            return opened;
        };
        const text = await lib.answerPossession(good);
        delete lib._v3Open;
        out.answer = toHex(Uint8Array.from(atob(text), c => c.charCodeAt(0)));
        out.secrets_seen = secrets.length > 0;
        out.secrets_left = secrets.filter(bytes => bytes.some(byte => byte !== 0)).length;
        secrets = null;
        for (const r of REGISTRATION.refusals.cases.filter(c => c.kind === 'pop-open')) {
            const c = r.context;
            out.refused[r.name] = await answer({ privateKey: holders[r.opened_with], personId: c.person_id,
                componentId: c.component_id, generation: c.generation, challengeId: c.challenge_id, expiry: c.expiry,
                sealedChallenge: r.flip_byte_at === undefined ? good.sealedChallenge : flipped(r.flip_byte_at) });
        }
        const other = '00000000-0000-4000-8000-000000000001';
        const changes = {
            'another person': { personId: other }, 'another component': { componentId: other },
            'another challenge': { challengeId: other }, 'another generation': { generation: pop.generation + 1 },
            'another expiry': { expiry: pop.expiry + 1 }, 'an expiry as text': { expiry: String(pop.expiry) },
            'an expiry below zero': { expiry: -1 }, 'an expiry that is no whole number': { expiry: 1.5 },
            'a generation of zero': { generation: 0 }, 'a generation as text': { generation: '1' },
            'no person': { personId: undefined }, 'an id that is none': { componentId: 'component' },
            'no key': { privateKey: undefined }, 'no challenge': { sealedChallenge: undefined },
            'a challenge a byte short': { sealedChallenge: b64(hex(pop.sealed_challenge).subarray(1)) },
            // As long as the right one in base64, and shorter once it is decoded.
            'a challenge two bytes short': { sealedChallenge: b64(hex(pop.sealed_challenge).subarray(2)) },
            'a challenge with three bytes behind it': {
                sealedChallenge: b64(concat(hex(pop.sealed_challenge), [0, 0, 0])) },
            'a one-time point off the curve': { sealedChallenge: flipped(1664) },
        };
        for (const [name, change] of Object.entries(changes)) out.changed[name] = await answer(change);
        if (REGISTRATION.fresh) {
            const f = REGISTRATION.fresh;
            out.fresh = toHex(Uint8Array.from(atob(await lib.answerPossession({ ...f,
                privateKey: await lib.hybridKeyFromSeed(hex(f.seed), null) })), c => c.charCodeAt(0)));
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
            'no BigInt': await (async () => {
                const kept = globalThis.BigInt;
                globalThis.BigInt = undefined;
                try {
                    return await open(async () => noble);
                } finally {
                    globalThis.BigInt = kept;
                }
            })(),
            'no platform crypto': await open(async () => noble, () => {
                throw Object.assign(new Error('none'),
                    { code: 'CRYPTO_UNAVAILABLE', operation: 'subtle', isCryptoError: true });
            }),
        };
    }

    return { opened: await opened(), refused: await refused(), forms: await forms(), keys: await keys(),
        fingerprints: await fingerprints(), written: await written(), sealed,
        meanwhile: await meanwhile(),
        ...(REGISTRATION ? { possession: await possession() } : {}), without: await without(),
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
    // The suite of the proof of possession is reserved until the server has its route. Here the page's registry says
    // that it is in use, and nothing else of it is changed.
    // A built package holds the registry inside it, so there nothing of the proof is asked but in the page's own run.
    const packaged = Boolean(process.env.DV_BUILT_PACKAGE);
    const suites = require('../../static/js/crypto_suites.js');
    const inUse = s => (s && s.id === '0x0705' && s.status === 'reserved'
        ? Object.freeze({ ...s, status: 'allowed', usable: true }) : s);
    if (!packaged) {
        require.cache[require.resolve('../../static/js/crypto_suites.js')].exports = { ...suites,
            registry: { ...suites.registry, byName: name => inUse(suites.registry.byName(name)) } };
    }
    hybridWrapV3({
        Library: require('../../static/js/ecc_crypto.js'), noble: page.loaded, subtle: webcrypto.subtle,
        vectors: read('hybrid-wrap-v3/hybrid-wrap-v3.json'),
        refusals: read('hybrid-wrap-v3/hybrid-wrap-v3-refusals.json'),
        fingerprints: read('fingerprint-sha384-v1/fingerprint-sha384-v1.json'),
        registration: packaged ? null : { accepted: read('pq-registration-v1/pq-registration-v1.json'),
            refusals: read('pq-registration-v1/pq-registration-v1-refusals.json'),
            fresh: process.argv[2] ? JSON.parse(process.argv[2]) : null },
    }).then(out => process.stdout.write(JSON.stringify(out)), (error) => {
        process.stderr.write(String(error && error.stack));
        process.exit(1);
    });
}
