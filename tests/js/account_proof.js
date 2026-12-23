#!/usr/bin/env node
'use strict';

// The proof static/js/ecc_crypto.js sends with a request about the account's own keys. Reads one JSON request on
// stdin, {"items": [{"name", "privateKey": PEM, "params", "publicKeyHex"}]}, and writes for each item the header
// value or {"code", "operation"}, and how many 32- or 48-byte secrets the platform gave that were not overwritten.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto } = require('crypto');

const secrets = [];
const subtle = new Proxy(webcrypto.subtle, {
    get(target, name) {
        const value = target[name];
        if (typeof value !== 'function') return value;
        return async (...args) => {
            const got = await value.apply(target, args);
            if (name === 'deriveBits') secrets.push(new Uint8Array(got));
            return got;
        };
    },
});
global.window = { crypto: { subtle, getRandomValues: a => webcrypto.getRandomValues(a) } };
console.error = () => {};
const js = path.resolve(__dirname, '../../static/js');
const ECCCryptoLibrary = require(path.join(js, 'ecc_crypto.js'));
const noble = vm.runInThisContext('(() => {' + fs.readFileSync(path.join(js, 'vendor/noble/noble-pq.js'), 'utf8')
    + '\nreturn DockVaultNoble; })()', { filename: 'noble-pq.js' });

(async () => {
    const { items } = JSON.parse(fs.readFileSync(0, 'utf8'));
    const lib = new ECCCryptoLibrary();
    lib.pqLoader = async () => noble;
    const out = {};
    // The providers check themselves first, with secrets of public vectors: not counted.
    await lib._crypto().report();
    await lib.computeAccountProof(items[1].params, await lib.importPrivateKeyPEM(items[1].privateKey, false));
    for (const { name, privateKey, params, publicKeyHex } of items) {
        const key = privateKey && await lib.importPrivateKeyPEM(privateKey, false);
        if (publicKeyHex && params.component) {
            params.component.publicKey = Uint8Array.from(Buffer.from(publicKeyHex, 'hex'));
        }
        secrets.length = 0;
        let answer;
        try {
            const proof = lib.computeAccountProof(params, key);
            // The caller goes on with its own buffer while the proof is made: the header is of the key it gave.
            if (params.component && params.component.publicKey) params.component.publicKey.fill(0);
            answer = await proof;
        } catch (e) {
            answer = { code: e.code, operation: e.operation || null };
        }
        out[name] = { answer, seen: secrets.length, left: secrets.filter(s => s.some(b => b !== 0)).length };
    }
    process.stdout.write(JSON.stringify(out));
})().catch((e) => {
    process.stderr.write(String(e && e.stack));
    process.exit(1);
});
