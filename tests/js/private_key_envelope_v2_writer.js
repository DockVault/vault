#!/usr/bin/env node
'use strict';

// The version-2 envelopes and recovery kits that static/js/ecc_crypto.js writes. Reads one JSON request on stdin,
//   {"registered": PEM, "items": [{"name", "make": "envelope" | "kit", "source", "password", "change",
//                                  "recoveryPassword", "account", "spoil"}]}
// and writes, for each item, what the writer answered or {"code", "operation"}, with
//   derivations   the PBKDF2 derivations it ran
//   secretsLeft   of the records, envelope keys and seeds it held, how many were not overwritten when it ended
//   secretsSeen   how many of them there were
//   keysMade, keysLeft   after a refusal, the hybrid keys it had made and how many of them still work
// "spoil" changes one step on its way, so that only the read-back can notice: "body", "record", "dropped record",
// "another kind", "another seed", "kept", "another unlock", "one more unlock" or "slot". "sourceOf" takes what an
// earlier item wrote as the source, a kit's envelope for a kit. "overwrite" gives the source as an object and changes
// it while the call runs. "trouble" has the platform fail at the account key once its checks are passed: "import", or
// "verify", which says yes to all.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = require('crypto');

let derivations = 0;
let trouble = null;
const isKey = (name, args) => name === 'importKey' && args[0] === 'pkcs8';
const subtle = new Proxy(webcrypto.subtle, {
    get(target, name) {
        const value = target[name];
        if (typeof value !== 'function') return value;
        return (...args) => {
            if (name === 'deriveKey' && args[0].name === 'PBKDF2') derivations += 1;
            if (trouble === 'verify' && name === 'verify') return Promise.resolve(true);
            if (trouble === 'import' && isKey(name, args))
                return Promise.reject(Object.assign(new Error('out of order'), { name: 'OperationError' }));
            return value.apply(target, args);
        };
    },
});
global.window = { crypto: { subtle, getRandomValues: a => webcrypto.getRandomValues(a) } };
console.error = () => {};
const js = path.resolve(__dirname, '../../static/js');
const ECCCryptoLibrary = require(path.join(js, 'ecc_crypto.js'));
const hex = bytes => Buffer.from(bytes).toString('hex');
// The library's file sets a global, as in the page: run in this realm, so that its arrays are this one's.
const noble = vm.runInThisContext('(() => {' + fs.readFileSync(path.join(js, 'vendor/noble/noble-pq.js'), 'utf8')
    + '\nreturn DockVaultNoble; })()', { filename: 'noble-pq.js' });

/** Notes every secret one call holds: what the envelope gave it, and what it drew that is not public in its text. */
function watched(lib, spoil) {
    const secrets = [];
    const drawn = [];
    const open = lib._openPrivateEnvelopeV2;
    let opening = 0;
    lib._openPrivateEnvelopeV2 = async (...args) => {
        const got = await open.apply(lib, args);
        opening += 1;
        secrets.push(...got.records.map(r => r.secret));
        if (got.rawKey) secrets.push(got.rawKey);
        return got;
    };
    // What was read before the envelope was refused, too.
    const read = lib._v2Records;
    lib._v2Records = (plain, records) => {
        secrets.push(plain);
        try {
            return read.call(lib, plain, records);
        } finally {
            secrets.push(...records.map(r => r.secret));
        }
    };
    const forget = lib._forgetOpened;
    lib._forgetOpened = (held) => {
        if (held.rawKey) secrets.push(held.rawKey);
        return forget.call(lib, held);
    };
    const join = lib._concatBytes;
    lib._concatBytes = (parts) => {
        const bytes = join.call(lib, parts);
        if (parts.some(part => secrets.includes(part))) secrets.push(bytes);     // what is about to be sealed
        return bytes;
    };
    const draw = lib._randomBytes;
    lib._randomBytes = (n) => {
        const bytes = draw.call(lib, n);
        if (n === 32) drawn.push(bytes);
        return bytes;
    };
    const seed = lib._newHybridSeed;
    lib._newHybridSeed = async () => {
        const got = await seed.call(lib);
        secrets.push(got);
        return got;
    };
    const made = [];
    const fromSeed = lib.hybridKeyFromSeed;
    lib.hybridKeyFromSeed = async (...args) => {
        const key = await fromSeed.apply(lib, args);
        made.push(key);
        return key;
    };
    const seal = lib._sealEnvelopeV2;
    lib._sealEnvelopeV2 = async (records, password, iterations, kept, rawKey) => {
        const given = records.slice();
        let others = kept;
        if (spoil === 'record') given[0] = { ...given[0], generation: 2 };
        if (spoil === 'dropped record') given.pop();
        if (spoil === 'another seed') {
            const at = given.findIndex(r => r.suite === lib.V3_HYBRID_KEY);
            given[at] = { ...given[at], secret: new Uint8Array(32).fill(7) };
        }
        if (spoil === 'another kind') {
            const at = given.findIndex(r => ![lib.V3_HYBRID_KEY, given[0].suite].includes(r.suite));
            given[at] = { ...given[at], suite: given[at].suite + 1 };
        }
        if (spoil === 'kept') others = kept.slice(0, -1);
        if (spoil === 'another unlock') {
            const value = Uint8Array.from(kept[kept.length - 1].value);
            value[value.length - 1] ^= 1;
            others = [...kept.slice(0, -1), { ...kept[kept.length - 1], value }];
        }
        if (spoil === 'one more unlock') others = [...kept, { type: 0x7001, value: new Uint8Array(8) }];
        const text = await seal.call(lib, given, spoil === 'slot' ? password + ' ' : password, iterations,
            others, rawKey);
        if (spoil !== 'body') return text;
        const { v, env } = JSON.parse(text);
        const bytes = Buffer.from(env, 'base64');
        bytes[bytes.length - 1] ^= 1;
        return JSON.stringify({ v, env: bytes.toString('base64') });
    };
    return { secrets, drawn, made, openings: () => opening };
}

async function one(item, registered, earlier) {
    const lib = new ECCCryptoLibrary();
    lib.pqLoader = async () => (item.library === false
        ? lib._fail('CRYPTO_UNAVAILABLE', 'provider.library') : noble);
    await lib._crypto().report();
    const seen = watched(lib, item.spoil);
    derivations = 0;
    let out;
    let text = '';
    let { source } = item;
    if (item.sourceOf) {
        source = earlier[item.sourceOf].text;
        if (JSON.parse(source).recovery) source = JSON.stringify(JSON.parse(source).recovery);
    }
    if (item.overwrite) {
        source = JSON.parse(source);
        Promise.resolve().then(() => { source.env = 'AAAA'; });
    }
    trouble = item.trouble || null;
    try {
        if (item.make === 'kit') {
            const got = await lib.writeRecoveryKit(source, item.password, registered, item.recoveryPassword,
                                                   item.account, item.iterations);
            ({ text } = got);
            out = got;
        } else {
            const got = await lib.writePrivateEnvelope(source, item.password, registered, item.change);
            ({ text } = got);
            const { newKey } = got;
            out = { ...got, newKey: newKey && {
                generation: newKey.generation, publicKey: hex(newKey.publicKey),
                opens: hex(await lib.hybridPublicKey(newKey.privateKey)) === hex(newKey.publicKey),
            } };
        }
    } catch (e) {
        out = e && e.isCryptoError ? { code: e.code, operation: e.operation } : { code: 'THROWN', said: String(e) };
    }
    trouble = null;
    out.derivations = derivations;
    if (out.code) {
        out.keysLeft = 0;
        for (const key of seen.made) {
            await lib.hybridPublicKey(key).then(() => { out.keysLeft += 1; }, () => {});
        }
        out.keysMade = seen.made.length;
    }
    // The salts among what was drawn stand in the text; the envelope keys and nothing else must be gone.
    const env = text && (item.make === 'kit' ? JSON.parse(text).recovery.env : JSON.parse(text).env);
    const written = hex(Buffer.from(env || '', 'base64'));
    const held = [...seen.secrets, ...seen.drawn.filter(bytes => out.code || !written.includes(hex(bytes)))];
    const left = held.filter(bytes => bytes.some(byte => byte !== 0));
    out.secretsSeen = held.length;
    // Where nothing was written, a salt that was drawn cannot be told from a key by the text: it is counted apart.
    out.secretsLeft = out.code ? seen.secrets.filter(bytes => bytes.some(byte => byte !== 0)).length : left.length;
    return out;
}

/** What an opened envelope gives: the hybrid keys by handle, each used once and then gone. */
async function opened({ text, password, registered, publicKey, other }) {
    const lib = new ECCCryptoLibrary();
    const records = [];
    const read = lib._v2Records;
    lib._v2Records = (plain, into) => { read.call(lib, plain, into); records.push(...into); };
    const settle = async (run) => {
        try {
            return await run();
        } catch (e) {
            return e && e.isCryptoError ? `${e.code} @ ${e.operation}` : String(e);
        }
    };
    const stored = Uint8Array.from(Buffer.from(publicKey, 'hex'));
    const open = () => lib.openPrivateEnvelope(text, password, registered);
    const out = {};
    let got = await open();
    out.format = got.format;
    out.left = records.map(r => [r.suite === lib.V3_HYBRID_KEY, r.secret.some(byte => byte !== 0)]);
    out.handles = got.hybridKeys.map(held => JSON.stringify(held));
    const [held] = got.hybridKeys;
    lib.pqLoader = async () => lib._fail('CRYPTO_UNAVAILABLE', 'provider.library');
    out.withoutLibrary = await settle(() => lib.hybridKeyOfEnvelope(held, stored));
    lib.pqLoader = async () => noble;
    out.afterwards = await settle(async () => hex(await lib.hybridPublicKey(
        await lib.hybridKeyOfEnvelope(held, stored))) === publicKey);
    out.twice = await settle(() => lib.hybridKeyOfEnvelope(held, stored));
    got = await open();
    out.another = await settle(() => lib.hybridKeyOfEnvelope(
        got.hybridKeys[0], Uint8Array.from(Buffer.from(other, 'hex'))));
    out.afterAnother = await settle(() => lib.hybridKeyOfEnvelope(got.hybridKeys[0], stored));
    got = await open();
    out.nothingToCompare = await settle(() => lib.hybridKeyOfEnvelope(got.hybridKeys[0]));
    out.unregistered = await settle(() => lib.hybridKeyOfEnvelope(got.hybridKeys[0], null));
    got = await open();
    lib.forgetEnvelopeKeys(got.hybridKeys);
    out.forgotten = await settle(() => lib.hybridKeyOfEnvelope(got.hybridKeys[0], stored));
    out.digest = await lib.envelopeDigest(text);
    return out;
}

async function main() {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const out = {};
    for (const item of request.items || []) {
        out[item.name] = await one(item, item.registered || request.registered, out);
    }
    if (request.opened) out.opened = await opened(request.opened);
    process.stdout.write(JSON.stringify(out));
}

main().catch(e => { process.stderr.write(String(e && e.stack)); process.exit(1); });
