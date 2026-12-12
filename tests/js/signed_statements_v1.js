#!/usr/bin/env node
'use strict';

// The signature of the signed statements of version 1 (docs/design/vault-signed-statements-v1.md), on the browser's
// own platform. Reads one JSON request on stdin and writes one JSON answer on stdout.
//
//   {"items": [{"name", "type", "unsigned", "signature", "point", "hash", "prefix"}]}
//     For each item, builds the message of section 4 from the type's prefix, one zero byte and the unsigned bytes
//     (the prefix of "prefix" instead when it is given, or none at all for "none"), imports the 97-byte point as a
//     WebCrypto ECDSA P-384 key and verifies the 96-byte r || s signature with the hash named ("SHA-384" unless
//     "hash" says otherwise). Answers {"results": {name: true | false}}.
//
//   {"items": [...], "served": [{"name", "key_suite", "key"}]}
//     With "served", also hashes each key as a caller that was served it does (section 2): a P-384 key (0x0101,
//     0x0c01) must be 97 bytes, 0x04 first, both coordinates below p and on the curve; a hybrid key (0x0102)
//     1,665 bytes whose last 97 keep the same rule. Answers {"served": {name: SHA-384 hex | null}} beside the
//     results, null for a key the rule refuses: a compressed point is never decompressed and hashed.
//
// Written from the document's sections 2 and 4 and sharing nothing with the Python reference. It checks the
// signature and the served keys only: the reading steps and their answers are the reference's to pin.

const { webcrypto } = require('crypto');

const subtle = webcrypto.subtle;
const PREFIXES = {
    'key epoch': 'dockvault-key-epoch v1',
    'reset': 'dockvault-key-reset v1',
    'key bundle': 'dockvault-key-bundle v1',
    'vault suite': 'dockvault-vault-suite v1',
};

function message(type, prefixName, unsigned) {
    const name = prefixName === undefined ? type : prefixName;
    if (name === 'none') return unsigned;
    const prefix = PREFIXES[name];
    if (prefix === undefined) throw new Error('unknown type ' + name);
    return Buffer.concat([Buffer.from(prefix, 'ascii'), Buffer.from([0]), unsigned]);
}

async function verify(item) {
    const point = Buffer.from(item.point, 'hex');
    const signature = Buffer.from(item.signature, 'hex');
    const key = await subtle.importKey('raw', point, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
    const msg = message(item.type, item.prefix, Buffer.from(item.unsigned, 'hex'));
    return subtle.verify({ name: 'ECDSA', hash: item.hash || 'SHA-384' }, key, signature, msg);
}

// FIPS 186-5 and SP 800-186: P-384's field prime and the constant b of y^2 = x^3 - 3x + b.
const P384_P = (1n << 384n) - (1n << 128n) - (1n << 96n) + (1n << 32n) - 1n;
const P384_B = BigInt('0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a'
                      + 'c656398d8a2ed19d2a85c8edd3ec2aef');

function isUncompressedP384(point) {
    if (point.length !== 97 || point[0] !== 0x04) return false;
    const x = BigInt('0x' + point.subarray(1, 49).toString('hex'));
    const y = BigInt('0x' + point.subarray(49).toString('hex'));
    if (x >= P384_P || y >= P384_P) return false;
    const mod = v => ((v % P384_P) + P384_P) % P384_P;
    return mod(y * y - (x * x * x - 3n * x + P384_B)) === 0n;
}

async function servedHash(entry) {
    const key = Buffer.from(entry.key, 'hex');
    const suite = parseInt(entry.key_suite, 16);
    let ok;
    if (suite === 0x0101 || suite === 0x0c01) ok = isUncompressedP384(key);
    else if (suite === 0x0102) ok = key.length === 1665 && isUncompressedP384(key.subarray(1665 - 97));
    else throw new Error('a key type this harness does not check: ' + entry.key_suite);
    if (!ok) return null;
    return Buffer.from(await subtle.digest('SHA-384', key)).toString('hex');
}

async function main() {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const results = {};
    for (const item of request.items) {
        if (Object.prototype.hasOwnProperty.call(results, item.name)) throw new Error('duplicate ' + item.name);
        results[item.name] = await verify(item);
    }
    const out = { results };
    if (request.served) {
        out.served = {};
        for (const entry of request.served) out.served[entry.name] = await servedHash(entry);
    }
    process.stdout.write(JSON.stringify(out));
}

main().catch((err) => {
    process.stderr.write(String(err && err.stack ? err.stack : err));
    process.exit(1);
});
