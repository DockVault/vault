#!/usr/bin/env node
'use strict';

// The account private-key envelope of version 2 (docs/design/vault-private-key-envelope-v2.md), on the browser's
// own platform. Reads one JSON request on stdin and writes one JSON answer on stdout.
//
//   {"mode": "open", "items": [{"name", "text", "passphrase"}]}
//     A second opener of the format, written from the document and sharing nothing with the Python reference:
//     it frames the bytes, derives the slot key with WebCrypto's PBKDF2, opens the slot and the body with
//     WebCrypto's AES-GCM, and answers {"ok": true, "plaintext": hex} or {"ok": false, "at": where it stopped}.
//     It checks only what it needs to open: the reading order and its answers are the reference's to pin.
//
//   {"mode": "read", "registered": {name: PEM}, "items": [{"name", "text", "kind": "envelope" | "kit",
//                                                           "passphrase", "registered", "records"}]}
//     What the shipped static/js/ecc_crypto.js answers for each text: it parses it (an envelope, or a kit and the
//     envelope inside), and with a passphrase reads it with decryptPrivateEnvelope, given the registered public
//     key named. The answer is {"format", "key": the account key's PKCS#8 as hex} or {"code", "operation"}, with
//     "derivations": the PBKDF2 derivations the read ran. With "records", a version-2 read also reports every key
//     record and every outer record it keeps, as the reader holds them for a later rewrite.
//
//   {"mode": "constants"}
//     The version-2 constants of the shipped module, and the suites of the uses they stand for.
//
//   {"mode": "kdf-uses", "text", "passphrase", "registered": PEM}
//     Which use the shipped reader derives a version-2 slot with: its table of key derivations is replaced by
//     one naming a use of its own for the slot's id, served by the real envelope.kdf, and each use asked for is
//     recorded. Answers {"uses": [...], "key": hex or null, "error": the failure or null}.

const path = require('path');
const { webcrypto } = require('crypto');

const subtle = webcrypto.subtle;
const MAGIC = Buffer.from('DVPK', 'ascii');
const HASHES = { 0x0511: 'SHA-256', 0x0512: 'SHA-512' };

function frame(text) {
    const obj = JSON.parse(text);
    if (obj.v !== 2 || typeof obj.env !== 'string') return { at: 'json' };
    const bin = Buffer.from(obj.env, 'base64');
    if (bin.length < 6 || !bin.subarray(0, 4).equals(MAGIC) || bin[4] !== 2) return { at: 'header' };
    let pos = 6;
    const outer = [];
    for (let i = 0; i < bin[5]; i++) {
        if (pos + 4 > bin.length) return { at: 'outer' };
        const type = bin.readUInt16BE(pos);
        const length = bin.readUInt16BE(pos + 2);
        if (pos + 4 + length > bin.length) return { at: 'outer' };
        outer.push({ type, head: bin.subarray(pos, pos + 4), value: bin.subarray(pos + 4, pos + 4 + length) });
        pos += 4 + length;
    }
    const slots = outer.filter(o => o.type === 0x0001);
    if (slots.length !== 1) return { at: 'outer' };
    return { bin, slot: slots[0], bodyAt: pos };
}

async function open(item) {
    const f = frame(item.text);
    if (f.at) return { ok: false, at: f.at };
    const { bin, slot, bodyAt } = f;
    const v = slot.value;
    const kdf = v.readUInt16BE(0);
    const costLength = v[2];
    if (!HASHES[kdf] || costLength !== 4 || v.length !== 95 + costLength) return { ok: false, at: 'slot-frame' };
    const iterations = v.readUInt32BE(3);
    const salt = v.subarray(7, 39);
    const nonce = v.subarray(39, 51);
    const wrapped = v.subarray(51, 99);
    const aad = Buffer.concat([bin.subarray(0, 5), slot.head, v.subarray(0, 39)]);

    const base = await subtle.importKey('raw', new TextEncoder().encode(item.passphrase), 'PBKDF2', false,
                                        ['deriveKey']);
    const slotKey = await subtle.deriveKey({ name: 'PBKDF2', hash: HASHES[kdf], salt, iterations }, base,
                                           { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    let envelopeKey;
    try {
        envelopeKey = Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad },
                                                       slotKey, wrapped));
    } catch (e) {
        return { ok: false, at: 'slot' };
    }
    const bodyKey = await subtle.importKey('raw', envelopeKey, 'AES-GCM', false, ['decrypt']);
    try {
        const plaintext = await subtle.decrypt(
            { name: 'AES-GCM', iv: bin.subarray(bodyAt, bodyAt + 12), additionalData: bin.subarray(0, bodyAt) },
            bodyKey, bin.subarray(bodyAt + 12));
        return { ok: true, plaintext: Buffer.from(plaintext).toString('hex') };
    } catch (e) {
        return { ok: false, at: 'body' };
    }
}

function shipped() {
    // Every PBKDF2 derivation the module asks the platform for is counted, after the providers' own checks.
    const counted = { derivations: 0, on: false };
    const real = webcrypto.subtle;
    const subtleSeen = new Proxy(real, {
        get(target, name) {
            const value = target[name];
            if (typeof value !== 'function') return value;
            return (...args) => {
                const algorithm = args[0];
                if (counted.on && (name === 'deriveKey' || name === 'deriveBits') && algorithm &&
                    algorithm.name === 'PBKDF2') counted.derivations += 1;
                return value.apply(target, args);
            };
        },
    });
    global.window = { crypto: { subtle: subtleSeen, getRandomValues: a => webcrypto.getRandomValues(a) } };
    global.btoa = s => Buffer.from(s, 'binary').toString('base64');
    global.atob = s => Buffer.from(s, 'base64').toString('binary');
    console.error = () => {};
    console.warn = () => {};
    const ECCCryptoLibrary = require(path.resolve(__dirname, '../../static/js/ecc_crypto.js'));
    return { lib: new ECCCryptoLibrary(), counted };
}

const hex = bytes => Buffer.from(bytes).toString('hex');
const id = n => '0x' + n.toString(16).padStart(4, '0');

async function read(request) {
    const { lib, counted } = shipped();
    await lib._crypto().report();
    counted.on = true;
    const out = {};
    for (const item of request.items) {
        counted.derivations = 0;
        const registered = item.registered ? request.registered[item.registered] : null;
        let answer;
        try {
            let envelope = item.text;
            let format;
            if (item.kind === 'kit') {
                const kit = lib.parseRecoveryKitFile(item.text);
                envelope = kit.envelope;
                format = kit.format;
            } else {
                format = lib.parsePrivateEnvelope(item.text).format;
            }
            answer = { format };
            if (item.passphrase !== null && item.passphrase !== undefined) {
                const pem = await lib.decryptPrivateEnvelope(envelope, item.passphrase, registered);
                answer.key = hex(Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64'));
            }
        } catch (e) {
            answer = e && e.isCryptoError ? { code: e.code, operation: e.operation } : { code: 'THROWN' };
        }
        answer.derivations = counted.derivations;
        if (item.records && answer.key && answer.format === 'v2') {
            const envelope = item.kind === 'kit' ? lib.parseRecoveryKitFile(item.text).envelope : item.text;
            const opened = await lib._openPrivateEnvelopeV2(lib.parsePrivateEnvelope(envelope), item.passphrase,
                                                            await lib._rawPointFromPublicPEM(registered));
            answer.generation = opened.generation;
            answer.records = Array.from(opened.records, r => ({ suite: id(r.suite), generation: r.generation,
                                                                secret: hex(r.secret) }));
            answer.kept = Array.from(opened.kept, o => ({ type: id(o.type), value: hex(o.value) }));
        }
        out[item.name] = answer;
    }
    return out;
}

function constants() {
    const { lib } = shipped();
    const providers = require(path.resolve(__dirname, '../../static/js/crypto_providers.js'));
    const names = ['PRIV_ENVELOPE_V2', 'PRIV_ENVELOPE_V2_FLOOR', 'PRIV_ENVELOPE_V2_CEILING',
                   'PRIV_ENVELOPE_V2_MAX_BINARY', 'PRIV_ENVELOPE_V2_MAX_OUTER', 'PRIV_ENVELOPE_V2_MAX_OUTER_VALUE',
                   'PRIV_ENVELOPE_V2_MAX_PRF', 'PRIV_ENVELOPE_V2_MAX_CREDENTIAL', 'PRIV_ENVELOPE_V2_PRF_INPUT',
                   'PRIV_ENVELOPE_V2_WRAPPED', 'PRIV_ENVELOPE_V2_MIN_BODY', 'PRIV_ENVELOPE_V2_MAX_BODY',
                   'PRIV_ENVELOPE_V2_MAX_RECORDS', 'PRIV_ENVELOPE_V2_MAX_SECRET', 'PRIV_ENVELOPE_V2_MAX_GENERATION',
                   'PRIV_ENVELOPE_V2_PASSPHRASE_SLOT', 'PRIV_ENVELOPE_V2_PRF_SLOT', 'PRIV_ENVELOPE_V2_ACCOUNT_KEY',
                   'PRIV_ENVELOPE_MAX_SERIALIZED', 'RECOVERY_KIT_MAX_FILE', 'RECOVERY_KIT_MAX_FIELD'];
    const out = {};
    for (const name of names) out[name] = lib[name];
    out.PRIV_ENVELOPE_V2_MAGIC = Buffer.from(lib.PRIV_ENVELOPE_V2_MAGIC).toString('ascii');
    out.PRIV_ENVELOPE_V2_KDFS = Array.from(lib.PRIV_ENVELOPE_V2_KDFS, id);
    out.PRIV_ENVELOPE_V2_KDF_USES = Object.fromEntries(
        Object.entries(lib.PRIV_ENVELOPE_V2_KDF_USES).map(([k, use]) => [id(Number(k)), use]));
    out.PRIV_ENVELOPE_V2_ACCOUNT_KEY = id(lib.PRIV_ENVELOPE_V2_ACCOUNT_KEY);
    out.PRIV_ENVELOPE_V2_RECORD_KINDS = lib.PRIV_ENVELOPE_V2_RECORD_KINDS.slice();
    out.RECOVERY_KIT_VERSIONS = lib.RECOVERY_KIT_VERSIONS.slice();
    out.uses = {};
    for (const use of ['envelope.kdf', 'envelope.v2', 'key']) out.uses[use] = providers.USES[use].suite;
    return out;
}

async function kdfUses(request) {
    const { lib } = shipped();
    const real = lib._crypto();
    const uses = [];
    const slotKdf = lib.parsePrivateEnvelope(request.text).slot.kdf;
    lib.PRIV_ENVELOPE_V2_KDF_USES = Object.freeze({ [slotKdf]: 'the slot\'s own derivation' });
    // The provider set is a frozen object, so a copy of it stands in, with its kdf recorded.
    const recorded = Object.freeze(Object.assign({}, real, {
        kdf: use => {
            uses.push(use);
            return real.kdf(use === 'the slot\'s own derivation' ? 'envelope.kdf' : use);
        },
    }));
    lib._crypto = () => recorded;
    let key = null;
    let error = null;
    try {
        const pem = await lib.decryptPrivateEnvelope(request.text, request.passphrase, request.registered);
        key = hex(Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64'));
    } catch (e) {
        error = e && e.isCryptoError ? `${e.code} ${e.operation}` : String(e);
    }
    return { uses, key, error };
}

async function main() {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    let out;
    if (request.mode === 'open') {
        out = {};
        for (const item of request.items) out[item.name] = await open(item);
    } else if (request.mode === 'read') {
        out = await read(request);
    } else if (request.mode === 'constants') {
        out = constants();
    } else if (request.mode === 'kdf-uses') {
        out = await kdfUses(request);
    } else {
        throw new Error('unknown mode');
    }
    process.stdout.write(JSON.stringify(out));
}

main().catch(e => { process.stderr.write(String(e && e.stack)); process.exit(1); });
