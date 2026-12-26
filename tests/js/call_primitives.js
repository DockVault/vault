// The functions a call computes with, written a second time for the tests alone: noble's hybrid KEM
// (tests/js/vendor/noble-hybrid-test.js, loaded before this) with the platform's own hashes and AES. What the page's
// own (static/js/call_primitives.js) seal, these open, and the other way round (tests/js/call_primitives_check.js).
//
// HPKE, base mode: RFC 9180, sections 4 and 5.1, with KEM 0x0051, HKDF-SHA384 and AES-256-GCM.
(() => {
    'use strict';
    const kem = DockVaultNobleTest.ml_kem1024_p384;
    const { subtle } = crypto;
    const cat = (...parts) => {
        const out = new Uint8Array(parts.reduce((sum, one) => sum + one.length, 0));
        let at = 0;
        for (const one of parts) { out.set(one, at); at += one.length; }
        return out;
    };
    const ascii = value => new TextEncoder().encode(value);
    const SUITE = cat(ascii('HPKE'), [0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
    const NONE = new Uint8Array(0);
    const hmac = async (key, data) => new Uint8Array(await subtle.sign('HMAC',
        await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']), data));
    const extract = (salt, label, value) => hmac(salt.length ? salt : new Uint8Array(48),
        cat(ascii('HPKE-v1'), SUITE, ascii(label), value));
    // One block of SHA-384 is enough for a key and for a nonce.
    const expand = async (secret, label, info, length) => (await hmac(secret,
        cat([0, length], ascii('HPKE-v1'), SUITE, ascii(label), info, [1]))).slice(0, length);

    async function schedule(shared, info) {
        const context = cat([0], await extract(NONE, 'psk_id_hash', NONE), await extract(NONE, 'info_hash', info));
        const secret = await extract(shared, 'secret', NONE);
        return [await expand(secret, 'key', context, 32), await expand(secret, 'base_nonce', context, 12)];
    }
    async function aes(how, key, nonce, bytes) {
        const secret = await subtle.importKey('raw', key, 'AES-GCM', false, [how]);
        return new Uint8Array(await subtle[how]({ name: 'AES-GCM', iv: nonce }, secret, bytes));
    }
    const random = length => crypto.getRandomValues(new Uint8Array(length));

    window.CallPrimitives = {
        random,
        sha384: async bytes => new Uint8Array(await subtle.digest('SHA-384', bytes)),
        async hkdfSha384(secret, salt, info, length) {
            const how = { name: 'HKDF', hash: 'SHA-384', salt, info };
            const key = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
            return new Uint8Array(await subtle.deriveBits(how, key, length * 8));
        },
        aesGcmSeal: (key, nonce, bytes) => aes('encrypt', key, nonce, bytes),
        aesGcmOpen: (key, nonce, sealed) => aes('decrypt', key, nonce, sealed),
        newKeyPair() {
            const privateKey = random(32);
            return { publicKey: Uint8Array.from(kem.keygen(privateKey).publicKey), privateKey };
        },
        // What is sealed is copied first: the caller may wipe it while this waits.
        async sealTo(publicKey, info, bytes) {
            const plain = bytes.slice();
            const { cipherText, sharedSecret } = kem.encapsulate(publicKey, random(80));
            return cat(cipherText, await aes('encrypt', ...await schedule(sharedSecret, info), plain));
        },
        async openFrom(privateKey, info, sealed) {
            const shared = kem.decapsulate(sealed.slice(0, 1665), privateKey);
            return aes('decrypt', ...await schedule(shared, info), sealed.slice(1665));
        },
        forget: async privateKey => { privateKey.fill(0); },
        ready: async () => {},
    };
})();
