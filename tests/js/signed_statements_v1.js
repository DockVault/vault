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
// Written from the document's section 4 and sharing nothing with the Python reference. It checks the signature
// only: the reading steps and their answers are the reference's to pin.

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

async function main() {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const results = {};
    for (const item of request.items) {
        if (Object.prototype.hasOwnProperty.call(results, item.name)) throw new Error('duplicate ' + item.name);
        results[item.name] = await verify(item);
    }
    process.stdout.write(JSON.stringify({ results }));
}

main().catch((err) => {
    process.stderr.write(String(err && err.stack ? err.stack : err));
    process.exit(1);
});
