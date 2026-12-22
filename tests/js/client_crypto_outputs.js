#!/usr/bin/env node
'use strict';

// Frozen outputs of the browser crypto client, for every public operation that touches a primitive.
//
// The client's bytes are its wire format: a wrap, an envelope, a content file, a name token or a proof
// that a later build writes differently is a file an earlier build cannot read, or a proof the server
// refuses. This harness runs the shipped module with its randomness fixed HERE, and nowhere else: the
// page's getRandomValues and the platform's key generation are replaced inside this process, so the
// production code has no deterministic path of its own.
//
// Two directions:
//   writers  - what each writing operation produces from fixed inputs and fixed randomness, plus the
//              sizes of the random draws it made, in order (a reordered draw changes which bytes land
//              where, and the list says so directly);
//   readers  - what each reading operation returns for the FROZEN writer outputs, when a frozen file
//              is given: bytes this module wrote before must open the same way after any change;
//   refusals - the code and the guard each hostile or wrong input is refused with;
//   unavailable - the code an operation answers when the platform has no usable crypto.
//
// Usage: node client_crypto_outputs.js [frozen.json]
// With no argument the readers read this run's own writer outputs (how the frozen file was made).
//
// Every value here is a public test value derived from a fixed label. It protects nothing.

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

const realSubtle = nodeCrypto.webcrypto.subtle;
const out = process.stdout;
global.console = { ...console, log() {}, error() {}, warn() {}, info() {}, debug() {} };
const ECCCryptoLibrary = require(path.resolve(__dirname, '../../static/js/ecc_crypto.js'));
// The first-generation formats the client no longer writes. Their frozen bytes hold this writer, so the readers'
// tests everywhere read what the client did write.
const LegacyWriters = require(path.resolve(__dirname, 'legacy_writers.js'));

const b64 = bytes => Buffer.from(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes)
    .toString('base64');
const fromB64 = value => new Uint8Array(Buffer.from(value, 'base64'));
const hex = bytes => Buffer.from(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes)
    .toString('hex');
const sha256 = bytes => nodeCrypto.createHash('sha256')
    .update(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes).digest('hex');
const sha256Text = text => nodeCrypto.createHash('sha256').update(String(text), 'utf8').digest('hex');

// A labelled byte stream: the same label always yields the same bytes.
function labelledStream(label) {
    let counter = 0;
    let pending = Buffer.alloc(0);
    return n => {
        while (pending.length < n) {
            const block = nodeCrypto.createHash('sha256').update(`${label}|${counter}`).digest();
            counter += 1;
            pending = Buffer.concat([pending, block]);
        }
        const value = pending.subarray(0, n);
        pending = pending.subarray(n);
        return new Uint8Array(value);
    };
}

const fixedBytes = (label, n) => labelledStream(`fixed|${label}`)(n);

// A P-384 scalar below the group order: 48 bytes with the top bit cleared.
function scalarFor(label) {
    const s = labelledStream(`scalar|${label}`)(48);
    s[0] &= 0x7f;
    s[0] |= 0x01;
    return s;
}

const b64url = bytes => Buffer.from(bytes).toString('base64url');

async function p384Pair(scalar, extractable = true, usages = ['deriveBits', 'deriveKey']) {
    const ecdh = nodeCrypto.createECDH('secp384r1');
    ecdh.setPrivateKey(Buffer.from(scalar));
    const point = ecdh.getPublicKey(undefined, 'uncompressed');
    const x = b64url(point.subarray(1, 49));
    const y = b64url(point.subarray(49, 97));
    const privateKey = await realSubtle.importKey(
        'jwk', { kty: 'EC', crv: 'P-384', x, y, d: b64url(scalar), ext: true },
        { name: 'ECDH', namedCurve: 'P-384' }, extractable, usages);
    const publicKey = await realSubtle.importKey(
        'jwk', { kty: 'EC', crv: 'P-384', x, y, ext: true },
        { name: 'ECDH', namedCurve: 'P-384' }, true, []);
    return { privateKey, publicKey, point: new Uint8Array(point) };
}

function pemOf(der, label) {
    const body = Buffer.from(der).toString('base64').match(/.{1,64}/g).join('\n');
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

async function identity(label) {
    const pair = await p384Pair(scalarFor(label));
    return {
        ...pair,
        publicPem: pemOf(new Uint8Array(await realSubtle.exportKey('spki', pair.publicKey)), 'PUBLIC KEY'),
        privatePem: pemOf(new Uint8Array(await realSubtle.exportKey('pkcs8', pair.privateKey)), 'PRIVATE KEY'),
        pkcs8: new Uint8Array(await realSubtle.exportKey('pkcs8', pair.privateKey)),
    };
}

const aesKey = (bytes, extractable = true, usages = ['encrypt', 'decrypt']) =>
    realSubtle.importKey('raw', bytes, { name: 'AES-GCM' }, extractable, usages);

// The determinism, installed per scenario. Random draws come from a stream named after the scenario;
// ECDH and AES key generation return keys made from scalars and bytes named the same way, with the
// extractability and usages the caller asked for, exactly as the platform would set them.
let trace = null;

function installDeterministic(label) {
    const draw = labelledStream(`random|${label}`);
    let pairs = 0;
    let secrets = 0;
    trace = { draws: [], ecdh_generated: 0, aes_generated: 0 };
    const subtle = new Proxy(realSubtle, {
        get(target, property) {
            if (property === 'generateKey') {
                return async (algorithm, extractable, usages) => {
                    if (algorithm && algorithm.name === 'ECDH') {
                        trace.ecdh_generated += 1;
                        const scalar = scalarFor(`${label}|generated|${pairs++}`);
                        const privateUsages = usages.filter(u => u === 'deriveBits' || u === 'deriveKey');
                        const pair = await p384Pair(scalar, extractable, privateUsages);
                        return { privateKey: pair.privateKey, publicKey: pair.publicKey };
                    }
                    if (algorithm && algorithm.name === 'AES-GCM') {
                        trace.aes_generated += 1;
                        const bytes = fixedBytes(`${label}|secret|${secrets++}`, algorithm.length / 8);
                        return target.importKey('raw', bytes, { name: 'AES-GCM' }, extractable, usages);
                    }
                    throw new Error(`no deterministic key generation for ${algorithm && algorithm.name}`);
                };
            }
            const value = target[property];
            return typeof value === 'function' ? value.bind(target) : value;
        },
    });
    global.window = {
        crypto: {
            subtle,
            getRandomValues(view) {
                trace.draws.push(view.byteLength);
                new Uint8Array(view.buffer, view.byteOffset, view.byteLength).set(draw(view.byteLength));
                return view;
            },
        },
    };
}

function describe(key) {
    const a = key.algorithm || {};
    const algorithm = { name: a.name };
    if (a.namedCurve !== undefined) algorithm.namedCurve = a.namedCurve;
    if (a.length !== undefined) algorithm.length = a.length;
    if (a.hash !== undefined) algorithm.hash = a.hash.name;
    return { type: key.type, extractable: key.extractable, algorithm, usages: [...key.usages] };
}

// Shows WHICH secret a returned key holds, without needing it to be extractable.
async function secretOf(key, peer) {
    const d = describe(key);
    if (key.algorithm.name === 'AES-GCM') {
        if (key.extractable) return { ...d, raw_hex: hex(await realSubtle.exportKey('raw', key)) };
        const probe = await realSubtle.encrypt(
            { name: 'AES-GCM', iv: new Uint8Array(12) }, key, fixedBytes('probe', 16));
        return { ...d, probe_hex: hex(probe) };
    }
    if (key.algorithm.name === 'ECDH' && key.type === 'private') {
        const agreed = await realSubtle.deriveBits({ name: 'ECDH', public: peer }, key, 384);
        const shown = { ...d, agreed_sha256: sha256(agreed) };
        if (key.extractable) shown.pkcs8_sha256 = sha256(await realSubtle.exportKey('pkcs8', key));
        return shown;
    }
    if (key.algorithm.name === 'ECDH' && key.type === 'public') {
        return { ...d, raw_b64: b64(await realSubtle.exportKey('raw', key)) };
    }
    return d;
}

function refusalText(err) {
    if (err && err.code) return err.operation ? `${err.code} @ ${err.operation}` : err.code;
    return `uncoded ${(err && err.name) || typeof err}`;
}

async function refusal(operation) {
    try {
        await operation();
        return 'accepted';
    } catch (err) {
        return refusalText(err);
    }
}

// A writer or reader that now refuses is a difference to show, not a reason to stop the run.
async function settled(operation) {
    try {
        return await operation();
    } catch (err) {
        return { refused: refusalText(err) };
    }
}

const IDS = {
    vault: '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
    user: '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
    other: '1c6c4b6e-8f0a-4d4e-9a8e-6a8f2b9d0c11',
    object: '22222222-2222-4222-8222-222222222222',
    link: '6f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f',
    challenge: 'a7d3c1e2-5b4f-4a69-8e7d-1c2b3a4f5e6d',
};
const PASSWORD = 'correct horse battery staple, test only';
const WRONG_PASSWORD = 'not the password, test only';
const NAME = 'Quarterly report (final).pdf';
const LINK_TOKEN = 'dvl_test-only-link-token-0123456789';
const CHUNK = 4096;
const CONTENT_CTX = { vaultId: IDS.vault, objectId: IDS.object, dekEpoch: 3 };

async function material() {
    const m = {
        alice: await identity('identity alice'),
        bob: await identity('identity bob'),
        team: await identity('identity team'),
        server: await identity('server ephemeral'),
        dek1Bytes: fixedBytes('dek epoch 3', 32),
        dek2Bytes: fixedBytes('dek epoch 4', 32),
        indexBytes: fixedBytes('name index key', 32),
        plain: fixedBytes('file content', CHUNK * 2 + 5),
        small: fixedBytes('small file content', 300),
        nonce32: b64(fixedBytes('challenge nonce', 32)),
        offCurve: (() => {
            const p = new Uint8Array(97);
            p[0] = 0x04;
            p[96] = 0x01;
            return b64(p);
        })(),
    };
    m.dek1 = await aesKey(m.dek1Bytes);
    m.dek2 = await aesKey(m.dek2Bytes);
    m.indexKey = await aesKey(m.indexBytes);
    return m;
}

function blobOf(bytes) {
    return new Blob([bytes]);
}

function streamOf(bytes, piece) {
    let at = 0;
    return new ReadableStream({
        pull(controller) {
            if (at >= bytes.length) { controller.close(); return; }
            const end = Math.min(at + piece, bytes.length);
            controller.enqueue(bytes.slice(at, end));
            at = end;
        },
    });
}

function joined(parts) {
    const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { all.set(p, at); at += p.length; }
    return all;
}

// ---------------------------------------------------------------------------------------------------
// Writers
// ---------------------------------------------------------------------------------------------------

function writers(m) {
    const lib = () => new ECCCryptoLibrary();
    return {
        generateKeypair: async () => {
            const kp = await lib().generateKeypair();
            return { public: await secretOf(kp.publicKey), private: await secretOf(kp.privateKey, m.bob.publicKey) };
        },
        exportPublicKeyPEM: async () => ({ pem: await lib().exportPublicKeyPEM(m.alice.publicKey) }),
        exportPrivateKeyPEM: async () => ({
            pem_sha256: sha256Text(await lib().exportPrivateKeyPEM(m.alice.privateKey)),
            matches_input: (await lib().exportPrivateKeyPEM(m.alice.privateKey)).includes(
                Buffer.from(m.alice.pkcs8).toString('base64').slice(0, 60)),
        }),
        importPublicKeyPEM: async () => ({ key: await secretOf(await lib().importPublicKeyPEM(m.alice.publicPem)) }),
        importPrivateKeyPEM: async () => ({
            extractable: await secretOf(await lib().importPrivateKeyPEM(m.alice.privatePem), m.bob.publicKey),
            not_extractable: await secretOf(
                await lib().importPrivateKeyPEM(m.alice.privatePem, false), m.bob.publicKey),
        }),
        derivePublicKeyPEMFromPrivatePEM: async () => ({
            pem: await lib().derivePublicKeyPEMFromPrivatePEM(m.alice.privatePem),
        }),
        encryptPrivateKey: async () => lib().encryptPrivateKey(m.alice.privatePem, PASSWORD),
        encryptPrivateKeyV1: async () => lib().encryptPrivateKeyV1(m.alice.privatePem, PASSWORD),
        wrapVaultDEK: async () => LegacyWriters.wrapVaultDEK(m.dek1, m.alice.publicKey),
        wrapVaultDEKV2: async () => lib().wrapVaultDEKV2(
            m.dek1, m.alice.publicKey, { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 }),
        wrapTeamDEKV2: async () => lib().wrapTeamDEKV2(
            m.dek1, m.team.publicKey, { vaultId: IDS.vault, dekEpoch: 3 }),
        wrapTeamPrivateKeyV2: async () => lib().wrapTeamPrivateKeyV2(
            m.team.privateKey, m.alice.publicKey, { vaultId: IDS.vault, recipientUserId: IDS.user }),
        wrapPrivateKeyToPublic: async () => LegacyWriters.wrapPrivateKeyToPublic(m.team.privateKey, m.alice.publicKey),
        wrapNameIndexKeyV2: async () => lib().wrapNameIndexKeyV2(
            m.indexKey, m.alice.publicKey, { vaultId: IDS.vault, recipientUserId: IDS.user }),
        wrapLinkTokenV2: async () => ({
            container: await lib().wrapLinkTokenV2(
                LINK_TOKEN, m.alice.publicKey, { linkId: IDS.link, ownerId: IDS.user }),
        }),
        computeRegistrationPoP: async () => ({
            pop: await lib().computeRegistrationPoP(
                m.server.publicPem, m.nonce32, m.alice.publicPem, m.alice.privateKey),
        }),
        computeKeyUpdatePoP: async () => ({
            pop: await lib().computeKeyUpdatePoP(
                m.server.publicPem, m.nonce32, IDS.challenge.toUpperCase(), IDS.user,
                m.alice.publicPem, '{"v":1,"test":"only"}', m.alice.privateKey),
        }),
        sealKeyProofKey: async () => {
            const sealed = await lib().sealKeyProofKey(m.dek1, IDS.vault, 3);
            return {
                publicKeyPem: sealed.publicKeyPem,
                sealedKey: sealed.sealedKey,
                dekCheck: sealed.dekCheck,
                privateKey: await secretOf(sealed.privateKey, m.bob.publicKey),
            };
        },
        dekCheck: async () => ({ check: await lib().dekCheck(m.dek1, IDS.vault, 3) }),
        keyLineageTag: async () => {
            const l = lib();
            const direct = {
                vaultId: IDS.vault, prevEpoch: 3, mode: 'direct', nextTeamEpoch: 1,
                nextVerifierPem: m.bob.publicPem, nextDekCheck: await l.dekCheck(m.dek2, IDS.vault, 4),
            };
            const hierarchical = {
                vaultId: IDS.vault, prevEpoch: 3, mode: 'hierarchical', nextTeamEpoch: 2,
                nextVerifierPem: m.team.publicPem, nextTeamWrap: b64(fixedBytes('next team wrap', 68)),
            };
            const directTag = await l.keyLineageTag(m.dek1, direct);
            const hierarchicalTag = await l.keyLineageTag(m.dek1, hierarchical);
            const flipped = fromB64(directTag);
            flipped[0] ^= 0x01;
            return {
                direct: directTag,
                hierarchical: hierarchicalTag,
                verifies: await l.verifyKeyLineageTag(m.dek1, direct, directTag),
                verifies_flipped: await l.verifyKeyLineageTag(m.dek1, direct, b64(flipped)),
                verifies_other_dek: await l.verifyKeyLineageTag(m.dek2, direct, directTag),
            };
        },
        keyProofTranscript: async () => ({
            transcript_hex: hex(await lib().keyProofTranscript({
                op: 'rekey', challengeId: IDS.challenge, nonce: m.nonce32, userId: IDS.user,
                vaultId: IDS.vault, mode: 'direct', dekEpoch: 3, teamEpoch: 1,
                identityPem: m.alice.publicPem, currentPem: m.bob.publicPem, newPem: m.team.publicPem,
                bodyString: '{"test":"only"}',
            })),
        }),
        computeKeyProof: async () => {
            const challenge = {
                challenge_id: IDS.challenge, nonce: m.nonce32, server_ephemeral_public_key: m.server.publicPem,
            };
            const base = {
                challenge, userId: IDS.user, vaultId: IDS.vault, mode: 'direct', dekEpoch: 3, teamEpoch: 1,
                identityPem: m.alice.publicPem, currentPem: m.bob.publicPem, newPem: m.team.publicPem,
                bodyString: '{"test":"only"}',
            };
            const keys = {
                identityKey: m.alice.privateKey, currentKey: m.bob.privateKey, newKey: m.team.privateKey,
            };
            return {
                rekey: await lib().computeKeyProof({ ...base, op: 'rekey' }, keys),
                bootstrap: await lib().computeKeyProof({ ...base, op: 'bootstrap' }, keys),
                identity_only: await lib().computeKeyProof(
                    { ...base, op: 'share', newPem: null }, { identityKey: m.alice.privateKey }),
            };
        },
        compareTeamPrivateKeyToPublic: async () => ({
            same: await lib().compareTeamPrivateKeyToPublic(m.team.pkcs8, m.team.publicPem),
            other: await lib().compareTeamPrivateKeyToPublic(m.team.pkcs8, m.bob.publicPem),
            unreadable: await lib().compareTeamPrivateKeyToPublic(m.team.pkcs8, 'not a key'),
            matches_same: await lib().teamPrivateKeyMatchesPublic(m.team.pkcs8, m.team.publicPem),
            matches_other: await lib().teamPrivateKeyMatchesPublic(m.team.pkcs8, m.bob.publicPem),
            matches_unreadable: await lib().teamPrivateKeyMatchesPublic(m.team.pkcs8, 'not a key'),
        }),
        privateKeyMatchesRegisteredPublicKey: async () => ({
            same: await lib().privateKeyMatchesRegisteredPublicKey(m.alice.privatePem, m.alice.publicPem),
            other: await lib().privateKeyMatchesRegisteredPublicKey(m.alice.privatePem, m.bob.publicPem),
            unreadable: await lib().privateKeyMatchesRegisteredPublicKey('not a key', m.alice.publicPem),
        }),
        encryptFile: async () => ({ bytes: b64(await LegacyWriters.encryptFile(m.small, m.dek1)) }),
        encryptFileV2: async () => {
            const w = await lib().encryptFileV2(m.plain, m.dek1, CONTENT_CTX, { chunkSize: CHUNK });
            return { bytes: b64(w.bytes), blobId: w.blobId };
        },
        encryptFileV2DefaultChunk: async () => {
            const w = await lib().encryptFileV2(m.small, m.dek1, CONTENT_CTX);
            return { bytes: b64(w.bytes), blobId: w.blobId };
        },
        encryptBlobV2: async () => {
            const w = await lib().encryptBlobV2(blobOf(m.plain), m.dek1, CONTENT_CTX, { chunkSize: CHUNK });
            const bytes = new Uint8Array(await w.blob.arrayBuffer());
            return { length: bytes.length, sha256: sha256(bytes), blobId: w.blobId };
        },
        contentSession: async () => {
            const l = lib();
            const s = await l.startContentV2Encryption(blobOf(m.plain), m.dek1, CONTENT_CTX, { chunkSize: CHUNK });
            const frames = [];
            for (let i = 0; i < s.totalChunks; i++) {
                const f = await s.sealFrame(i);
                frames.push({
                    length: s.frameLength(i), frame_sha256: sha256(f.frame), mac: f.mac,
                    frame_mac: await s.frameMac(i),
                });
            }
            const state = { ...s.resumeState(), frameMacs: Array.from(frames, f => f.mac) };
            const resumed = await l.resumeContentV2Encryption(blobOf(m.plain), m.dek1, CONTENT_CTX, state);
            const again = await resumed.sealFrame(1);
            const changed = new Uint8Array(m.plain);
            changed[CHUNK + 3] ^= 0x01;
            const moved = await l.resumeContentV2Encryption(blobOf(changed), m.dek1, CONTENT_CTX, state);
            return {
                blobId: s.blobId, chunkSize: s.chunkSize, totalChunks: s.totalChunks,
                totalPlaintext: s.totalPlaintext, ciphertextLength: s.ciphertextLength,
                header: b64(s.header()), frames, resumeState: s.resumeState(),
                resumed_frame_sha256: sha256(again.frame), resumed_mac: again.mac,
                resumed_changed_frame: await refusal(() => moved.sealFrame(1)),
            };
        },
        encryptName: async () => ({
            token: await lib().encryptName(NAME, m.dek1, IDS.vault, 'name', 3, IDS.object),
        }),
        nameBlindIndex: async () => ({ index: await lib().nameBlindIndex(NAME, m.dek1, IDS.vault, 3) }),
        nameBlindIndexCandidates: async () => ({
            candidates: await lib().nameBlindIndexCandidates(NAME, IDS.vault, [
                { dek: m.dek1, epoch: 3 }, { dek: m.dek2, epoch: 4 }, { dek: m.dek1, epoch: 3 },
            ]),
        }),
        nameIndexKeyBlindIndex: async () => ({
            index: await lib().nameIndexKeyBlindIndex(NAME, m.indexKey, IDS.vault),
        }),
        calculateFingerprint: async () => ({ fingerprint: await lib().calculateFingerprint(m.alice.publicKey) }),
        generateVaultDEK: async () => ({ key: await secretOf(await lib().generateVaultDEK()) }),
    };
}

// ---------------------------------------------------------------------------------------------------
// Readers: they read the frozen writer outputs, never this run's.
// ---------------------------------------------------------------------------------------------------

// A version-1 name token, which this module only reads: made here from the published grammar.
async function legacyNameToken(m) {
    const iv = fixedBytes('legacy name iv', 12);
    const aad = new TextEncoder().encode(`dv-zk-name-v1|${IDS.vault}|name|3`);
    const ct = await realSubtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, m.dek1, new TextEncoder().encode(NAME));
    return 'zk1:' + b64(joined([iv, new Uint8Array(ct)]));
}

function readers(m, w) {
    const lib = () => new ECCCryptoLibrary();
    const checked = async pending => {
        const value = await pending;
        return { privateKey: await secretOf(value.privateKey, m.bob.publicKey), matchesPublic: value.matchesPublic };
    };
    const directCtx = { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 };
    const teamCtx = { vaultId: IDS.vault, dekEpoch: 3, teamMode: true };
    const privCtx = { vaultId: IDS.vault, recipientUserId: IDS.user };
    const v2 = () => fromB64(w.encryptFileV2.bytes);
    return {
        decryptPrivateKey: async () => ({
            pem_sha256: sha256Text(await lib().decryptPrivateKey(
                w.encryptPrivateKey.encrypted, PASSWORD, w.encryptPrivateKey.salt, w.encryptPrivateKey.iterations)),
        }),
        decryptPrivateEnvelope: async () => ({
            legacy_sha256: sha256Text(await lib().decryptPrivateEnvelope(w.encryptPrivateKey, PASSWORD)),
            v1_sha256: sha256Text(await lib().decryptPrivateEnvelope(w.encryptPrivateKeyV1, PASSWORD)),
            v1_text_sha256: sha256Text(
                await lib().decryptPrivateEnvelope(JSON.stringify(w.encryptPrivateKeyV1), PASSWORD)),
        }),
        unwrapVaultDEK: async () => ({
            legacy: await secretOf(await lib().unwrapVaultDEK(
                w.wrapVaultDEK.wrappedDEK, w.wrapVaultDEK.ephemeralPublicKey, m.alice.privateKey)),
            // The legacy team wrap is the same bytes as the direct one; the caller says it reads a team wrap.
            legacy_team: await secretOf(await lib().unwrapVaultDEK(
                w.wrapVaultDEK.wrappedDEK, w.wrapVaultDEK.ephemeralPublicKey, m.alice.privateKey, teamCtx)),
            v2_direct: await secretOf(await lib().unwrapVaultDEK(
                w.wrapVaultDEKV2.wrappedDEK, w.wrapVaultDEKV2.ephemeralPublicKey, m.alice.privateKey, directCtx)),
            v2_team: await secretOf(await lib().unwrapVaultDEK(
                w.wrapTeamDEKV2.wrappedDEK, w.wrapTeamDEKV2.ephemeralPublicKey, m.team.privateKey, teamCtx)),
        }),
        unwrapPrivateKeyFromWrapped: async () => ({
            legacy_extractable: await secretOf(await lib().unwrapPrivateKeyFromWrapped(
                w.wrapPrivateKeyToPublic.wrappedKey, w.wrapPrivateKeyToPublic.ephemeralPublicKey,
                m.alice.privateKey, true), m.bob.publicKey),
            legacy: await secretOf(await lib().unwrapPrivateKeyFromWrapped(
                w.wrapPrivateKeyToPublic.wrappedKey, w.wrapPrivateKeyToPublic.ephemeralPublicKey,
                m.alice.privateKey), m.bob.publicKey),
            v2: await secretOf(await lib().unwrapPrivateKeyFromWrapped(
                w.wrapTeamPrivateKeyV2.wrappedKey, w.wrapTeamPrivateKeyV2.ephemeralPublicKey,
                m.alice.privateKey, false, privCtx), m.bob.publicKey),
            v2_checked: await checked(lib().unwrapTeamPrivateKeyWithCheck(
                w.wrapTeamPrivateKeyV2.wrappedKey, w.wrapTeamPrivateKeyV2.ephemeralPublicKey,
                m.alice.privateKey, privCtx, m.team.publicPem)),
            v2_checked_other_public: await checked(lib().unwrapTeamPrivateKeyWithCheck(
                w.wrapTeamPrivateKeyV2.wrappedKey, w.wrapTeamPrivateKeyV2.ephemeralPublicKey,
                m.alice.privateKey, privCtx, m.bob.publicPem)),
            v2_checked_unreadable_public: await checked(lib().unwrapTeamPrivateKeyWithCheck(
                w.wrapTeamPrivateKeyV2.wrappedKey, w.wrapTeamPrivateKeyV2.ephemeralPublicKey,
                m.alice.privateKey, privCtx, 'not a key')),
            legacy_checked: await checked(lib().unwrapTeamPrivateKeyWithCheck(
                w.wrapPrivateKeyToPublic.wrappedKey, w.wrapPrivateKeyToPublic.ephemeralPublicKey,
                m.alice.privateKey, privCtx, m.team.publicPem)),
        }),
        unwrapNameIndexKeyV2: async () => ({
            key: await secretOf(await lib().unwrapNameIndexKeyV2(
                w.wrapNameIndexKeyV2.wrappedKey, w.wrapNameIndexKeyV2.ephemeralPublicKey,
                m.alice.privateKey, privCtx)),
        }),
        unwrapLinkTokenV2: async () => ({
            token: await lib().unwrapLinkTokenV2(
                w.wrapLinkTokenV2.container, m.alice.privateKey, { linkId: IDS.link, ownerId: IDS.user }),
        }),
        openKeyProofKey: async () => ({
            key: await secretOf(await lib().openKeyProofKey(
                w.sealKeyProofKey.sealedKey, w.sealKeyProofKey.publicKeyPem, m.dek1, IDS.vault, 3), m.bob.publicKey),
        }),
        decryptFile: async () => ({
            legacy_sha256: sha256(await lib().decryptFile(fromB64(w.encryptFile.bytes).buffer, m.dek1)),
            v2_sha256: sha256(await lib().decryptFile(v2(), m.dek1, CONTENT_CTX)),
            v2_default_chunk_sha256: sha256(
                await lib().decryptFile(fromB64(w.encryptFileV2DefaultChunk.bytes), m.dek1, CONTENT_CTX)),
        }),
        decryptFileV2: async () => ({
            sha256: sha256(await lib().decryptFileV2(v2(), m.dek1, CONTENT_CTX)),
        }),
        decryptBlobV2: async () => {
            const parts = [];
            const result = await lib().decryptBlobV2(blobOf(v2()), m.dek1, CONTENT_CTX, p => parts.push(p));
            return { result, sha256: sha256(joined(parts)), writes: parts.length };
        },
        decryptStreamV2: async () => {
            const bytes = v2();
            const whole = [];
            const result = await lib().decryptStreamV2(
                streamOf(bytes, 777), bytes.length, m.dek1, CONTENT_CTX, p => whole.push(p));
            const tail = [];
            const header = bytes.slice(0, 28);
            await lib().decryptStreamV2(streamOf(bytes.slice(28 + CHUNK + 28), 512), bytes.length,
                m.dek1, CONTENT_CTX, p => tail.push(p), { startRecord: 1, header });
            return {
                result, sha256: sha256(joined(whole)), resumed_sha256: sha256(joined(tail)),
                resume_offset: lib().v2ContentResumeOffset(header, bytes.length, 1),
            };
        },
        decryptName: async () => ({
            v2: await lib().decryptName(w.encryptName.token, m.dek1, IDS.vault, 'name', 3, IDS.object),
            v1: await lib().decryptName(await legacyNameToken(m), m.dek1, IDS.vault, 'name', 3, IDS.object),
        }),
    };
}

// ---------------------------------------------------------------------------------------------------
// Refusals, over the frozen writer outputs.
// ---------------------------------------------------------------------------------------------------

function flipped(value, index) {
    const bytes = fromB64(value);
    bytes[index] ^= 0x01;
    return b64(bytes);
}

function refusals(m, w) {
    const lib = () => new ECCCryptoLibrary();
    const directCtx = { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 };
    const teamCtx = { vaultId: IDS.vault, dekEpoch: 3, teamMode: true };
    const privCtx = { vaultId: IDS.vault, recipientUserId: IDS.user };
    const v2 = () => fromB64(w.encryptFileV2.bytes);
    const tampered = () => {
        const bytes = v2();
        bytes[28 + 40] ^= 0x01;
        return bytes;
    };
    const L = w.wrapVaultDEK;
    const D = w.wrapVaultDEKV2;
    const T = w.wrapTeamDEKV2;
    const P = w.wrapPrivateKeyToPublic;
    const P2 = w.wrapTeamPrivateKeyV2;
    const I = w.wrapNameIndexKeyV2;
    return {
        decryptPrivateKey_wrong_password: () => lib().decryptPrivateKey(
            w.encryptPrivateKey.encrypted, WRONG_PASSWORD, w.encryptPrivateKey.salt, w.encryptPrivateKey.iterations),
        decryptPrivateEnvelope_legacy_wrong_password: () => lib().decryptPrivateEnvelope(
            w.encryptPrivateKey, WRONG_PASSWORD),
        decryptPrivateEnvelope_v1_wrong_password: () => lib().decryptPrivateEnvelope(
            w.encryptPrivateKeyV1, WRONG_PASSWORD),
        decryptPrivateEnvelope_v1_tampered: () => lib().decryptPrivateEnvelope(
            { ...w.encryptPrivateKeyV1, ct: flipped(w.encryptPrivateKeyV1.ct, 3) }, PASSWORD),
        unwrapVaultDEK_legacy_wrong_key: () => lib().unwrapVaultDEK(
            L.wrappedDEK, L.ephemeralPublicKey, m.bob.privateKey),
        unwrapVaultDEK_legacy_tampered: () => lib().unwrapVaultDEK(
            flipped(L.wrappedDEK, 5), L.ephemeralPublicKey, m.alice.privateKey),
        unwrapVaultDEK_legacy_off_curve: () => lib().unwrapVaultDEK(
            L.wrappedDEK, m.offCurve, m.alice.privateKey),
        unwrapVaultDEK_legacy_team_wrong_key: () => lib().unwrapVaultDEK(
            L.wrappedDEK, L.ephemeralPublicKey, m.team.privateKey, teamCtx),
        unwrapVaultDEK_legacy_team_tampered: () => lib().unwrapVaultDEK(
            flipped(L.wrappedDEK, 5), L.ephemeralPublicKey, m.alice.privateKey, teamCtx),
        unwrapVaultDEK_v2_wrong_key: () => lib().unwrapVaultDEK(
            D.wrappedDEK, D.ephemeralPublicKey, m.bob.privateKey, directCtx),
        unwrapVaultDEK_v2_wrong_epoch: () => lib().unwrapVaultDEK(
            D.wrappedDEK, D.ephemeralPublicKey, m.alice.privateKey, { ...directCtx, dekEpoch: 4 }),
        unwrapVaultDEK_v2_tampered: () => lib().unwrapVaultDEK(
            flipped(D.wrappedDEK, 30), D.ephemeralPublicKey, m.alice.privateKey, directCtx),
        unwrapVaultDEK_v2_off_curve: () => lib().unwrapVaultDEK(
            D.wrappedDEK, m.offCurve, m.alice.privateKey, directCtx),
        unwrapVaultDEK_v2_team_wrong_key: () => lib().unwrapVaultDEK(
            T.wrappedDEK, T.ephemeralPublicKey, m.alice.privateKey, teamCtx),
        unwrapVaultDEK_v2_team_off_curve: () => lib().unwrapVaultDEK(
            T.wrappedDEK, m.offCurve, m.team.privateKey, teamCtx),
        unwrapPrivateKeyFromWrapped_legacy_wrong_key: () => lib().unwrapPrivateKeyFromWrapped(
            P.wrappedKey, P.ephemeralPublicKey, m.bob.privateKey),
        unwrapPrivateKeyFromWrapped_legacy_off_curve: () => lib().unwrapPrivateKeyFromWrapped(
            P.wrappedKey, m.offCurve, m.alice.privateKey),
        unwrapPrivateKeyFromWrapped_v2_wrong_context: () => lib().unwrapPrivateKeyFromWrapped(
            P2.wrappedKey, P2.ephemeralPublicKey, m.alice.privateKey, false,
            { ...privCtx, recipientUserId: IDS.other }),
        unwrapPrivateKeyFromWrapped_v2_off_curve: () => lib().unwrapPrivateKeyFromWrapped(
            P2.wrappedKey, m.offCurve, m.alice.privateKey, false, privCtx),
        unwrapTeamPrivateKeyWithCheck_no_public: () => lib().unwrapTeamPrivateKeyWithCheck(
            P2.wrappedKey, P2.ephemeralPublicKey, m.alice.privateKey, privCtx, ''),
        unwrapNameIndexKeyV2_wrong_key: () => lib().unwrapNameIndexKeyV2(
            I.wrappedKey, I.ephemeralPublicKey, m.bob.privateKey, privCtx),
        unwrapNameIndexKeyV2_off_curve: () => lib().unwrapNameIndexKeyV2(
            I.wrappedKey, m.offCurve, m.alice.privateKey, privCtx),
        unwrapLinkTokenV2_other_owner: () => lib().unwrapLinkTokenV2(
            w.wrapLinkTokenV2.container, m.alice.privateKey, { linkId: IDS.link, ownerId: IDS.other }),
        unwrapLinkTokenV2_wrong_key: () => lib().unwrapLinkTokenV2(
            w.wrapLinkTokenV2.container, m.bob.privateKey, { linkId: IDS.link, ownerId: IDS.user }),
        openKeyProofKey_other_dek: () => lib().openKeyProofKey(
            w.sealKeyProofKey.sealedKey, w.sealKeyProofKey.publicKeyPem, m.dek2, IDS.vault, 3),
        openKeyProofKey_other_public: () => lib().openKeyProofKey(
            w.sealKeyProofKey.sealedKey, m.bob.publicPem, m.dek1, IDS.vault, 3),
        openKeyProofKey_other_epoch: () => lib().openKeyProofKey(
            w.sealKeyProofKey.sealedKey, w.sealKeyProofKey.publicKeyPem, m.dek1, IDS.vault, 4),
        decryptFile_legacy_wrong_dek: () => lib().decryptFile(fromB64(w.encryptFile.bytes).buffer, m.dek2),
        decryptFile_v2_tampered: () => lib().decryptFile(tampered(), m.dek1, CONTENT_CTX),
        decryptFileV2_other_object: () => lib().decryptFileV2(
            v2(), m.dek1, { ...CONTENT_CTX, objectId: IDS.other }),
        decryptFileV2_wrong_dek: () => lib().decryptFileV2(v2(), m.dek2, CONTENT_CTX),
        decryptBlobV2_tampered: () => lib().decryptBlobV2(blobOf(tampered()), m.dek1, CONTENT_CTX, () => {}),
        decryptStreamV2_tampered: () => {
            const bytes = tampered();
            return lib().decryptStreamV2(streamOf(bytes, 1000), bytes.length, m.dek1, CONTENT_CTX, () => {});
        },
        decryptName_other_object: () => lib().decryptName(
            w.encryptName.token, m.dek1, IDS.vault, 'name', 3, IDS.other),
        decryptName_wrong_dek: () => lib().decryptName(
            w.encryptName.token, m.dek2, IDS.vault, 'name', 3, IDS.object),
        importPublicKeyPEM_garbage: () => lib().importPublicKeyPEM('-----BEGIN PUBLIC KEY-----\nAAAA\n'),
        importPrivateKeyPEM_garbage: () => lib().importPrivateKeyPEM('-----BEGIN PRIVATE KEY-----\nAAAA\n'),
        computeRegistrationPoP_bad_server_key: () => lib().computeRegistrationPoP(
            'not a key', m.nonce32, m.alice.publicPem, m.alice.privateKey),
        computeKeyProof_no_identity: () => lib().computeKeyProof({
            op: 'share', challenge: {
                challenge_id: IDS.challenge, nonce: m.nonce32, server_ephemeral_public_key: m.server.publicPem,
            }, userId: IDS.user, vaultId: IDS.vault, mode: 'direct', dekEpoch: 3, teamEpoch: 1,
            identityPem: m.alice.publicPem, bodyString: '{}',
        }, {}),
        encryptFileV2_not_an_aes_key: async () => lib().encryptFileV2(
            m.small, await realSubtle.importKey('raw', m.dek1Bytes, { name: 'HMAC', hash: 'SHA-256' }, true,
                ['sign']), CONTENT_CTX),
        wrapVaultDEKV2_private_as_public: () => lib().wrapVaultDEKV2(m.dek1, m.alice.privateKey, directCtx),
        sealKeyProofKey_bad_vault: () => lib().sealKeyProofKey(m.dek1, 'not-a-uuid', 3),
        dekCheck_bad_epoch: () => lib().dekCheck(m.dek1, IDS.vault, 0),
    };
}

// With no usable platform crypto, every operation says so, and none says anything else.
function unavailable(m, w) {
    const lib = () => new ECCCryptoLibrary();
    return {
        generateKeypair: () => lib().generateKeypair(),
        generateVaultDEK: () => lib().generateVaultDEK(),
        encryptPrivateKey: () => lib().encryptPrivateKey(m.alice.privatePem, PASSWORD),
        decryptPrivateEnvelope: () => lib().decryptPrivateEnvelope(w.encryptPrivateKeyV1, PASSWORD),
        unwrapVaultDEK: () => lib().unwrapVaultDEK(
            w.wrapVaultDEKV2.wrappedDEK, w.wrapVaultDEKV2.ephemeralPublicKey, m.alice.privateKey,
            { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 }),
        unwrapVaultDEK_legacy: () => lib().unwrapVaultDEK(
            w.wrapVaultDEK.wrappedDEK, w.wrapVaultDEK.ephemeralPublicKey, m.alice.privateKey),
        wrapVaultDEKV2: () => lib().wrapVaultDEKV2(
            m.dek1, m.alice.publicKey, { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 }),
        encryptFileV2: () => lib().encryptFileV2(m.small, m.dek1, CONTENT_CTX),
        decryptFileV2: () => lib().decryptFileV2(fromB64(w.encryptFileV2.bytes), m.dek1, CONTENT_CTX),
        encryptName: () => lib().encryptName(NAME, m.dek1, IDS.vault, 'name', 3, IDS.object),
        nameBlindIndex: () => lib().nameBlindIndex(NAME, m.dek1, IDS.vault, 3),
        calculateFingerprint: () => lib().calculateFingerprint(m.alice.publicKey),
        importPublicKeyPEM: () => lib().importPublicKeyPEM(m.alice.publicPem),
        dekCheck: () => lib().dekCheck(m.dek1, IDS.vault, 3),
    };
}

async function main() {
    const frozenPath = process.argv[2];
    const frozen = frozenPath ? JSON.parse(fs.readFileSync(frozenPath, 'utf8')).outputs : null;
    const m = await material();
    const result = { writers: {}, readers: {}, refusals: {}, unavailable: {} };

    for (const [name, run] of Object.entries(writers(m))) {
        installDeterministic(`writer|${name}`);
        const value = await settled(run);
        result.writers[name] = { output: value, ...trace };
    }

    const frozenWriters = {};
    const source = frozen ? frozen.writers : result.writers;
    for (const [name, entry] of Object.entries(source)) frozenWriters[name] = entry.output;

    for (const [name, run] of Object.entries(readers(m, frozenWriters))) {
        installDeterministic(`reader|${name}`);
        const value = await settled(run);
        result.readers[name] = { output: value, ...trace };
    }
    for (const [name, run] of Object.entries(refusals(m, frozenWriters))) {
        installDeterministic(`refusal|${name}`);
        result.refusals[name] = await refusal(run);
    }

    const noCrypto = unavailable(m, frozenWriters);
    for (const [name, run] of Object.entries(noCrypto)) {
        global.window = {};
        result.unavailable[name] = await refusal(run);
    }
    // The random source alone missing: the operations that draw say which gate refused them.
    global.window = { crypto: { subtle: realSubtle } };
    result.unavailable.encryptName_without_random = await refusal(
        () => new ECCCryptoLibrary().encryptName(NAME, m.dek1, IDS.vault, 'name', 3, IDS.object));
    result.unavailable.wrapVaultDEKV2_without_random = await refusal(
        () => new ECCCryptoLibrary().wrapVaultDEKV2(
            m.dek1, m.alice.publicKey, { vaultId: IDS.vault, recipientUserId: IDS.user, dekEpoch: 3 }));

    out.write(JSON.stringify(result, null, 2) + '\n');
}

main().catch(err => {
    process.stderr.write(`${(err && err.stack) || err}\n`);
    process.exit(1);
});
