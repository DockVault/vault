// The writers of the first-generation formats, for tests alone. Nothing served to a browser has them.
//
// The web app reads these formats for good and writes none of them: a wrapped vault key under AES key wrap, a team
// private key without a header, and a file encrypted whole. A test of a reader still needs something to read, and
// takes it from here.
//
// They call the platform themselves, not the client's providers, which refuse to write under a suite that is read and
// never written. tests/test_client_crypto_outputs.py holds their bytes to those the client wrote while it had them.
//
// A browser test evaluates this file in the page, which defines LegacyWriters there; Node requires it.
'use strict';

const LegacyWriters = (() => {
    const platform = () => (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;
    const b64 = (buffer) => {
        const bytes = new Uint8Array(buffer);
        let text = '';
        for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
        return btoa(text);
    };

    // A one-time key pair, the exchange with the recipient's key, and the key both sides derive from it.
    async function agree(recipientPublicKey, info, algorithm, usages) {
        const { subtle } = platform();
        const oneTime = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
        const shared = await subtle.deriveBits({ name: 'ECDH', public: recipientPublicKey }, oneTime.privateKey, 384);
        const point = await subtle.exportKey('raw', oneTime.publicKey);
        const base = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
        const key = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(),
            info: new TextEncoder().encode(info) }, base, algorithm, false, usages);
        return { key, point };
    }

    // A 12-byte nonce, then the ciphertext and its tag.
    async function sealWhole(key, bytes) {
        const iv = platform().getRandomValues(new Uint8Array(12));
        const params = { name: 'AES-GCM', iv, tagLength: 128 };
        const sealed = new Uint8Array(await platform().subtle.encrypt(params, key, bytes));
        const out = new Uint8Array(iv.length + sealed.length);
        out.set(iv, 0);
        out.set(sealed, iv.length);
        return out.buffer;
    }

    // The direct wrap and the team wrap of a vault key: the same bytes.
    async function wrapVaultDEK(vaultDEK, recipientPublicKey) {
        const { key, point } = await agree(recipientPublicKey, 'vault-key-wrapping',
            { name: 'AES-KW', length: 256 }, ['wrapKey', 'unwrapKey']);
        const wrapped = await platform().subtle.wrapKey('raw', vaultDEK, key, { name: 'AES-KW' });
        return { wrappedDEK: b64(wrapped), ephemeralPublicKey: b64(point) };
    }

    async function wrapPrivateKeyToPublic(teamPrivateKey, recipientPublicKey) {
        const { key, point } = await agree(recipientPublicKey, 'team-privkey-wrapping-v1',
            { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']);
        const pkcs8 = await platform().subtle.exportKey('pkcs8', teamPrivateKey);
        return { wrappedKey: b64(await sealWhole(key, pkcs8)), ephemeralPublicKey: b64(point) };
    }

    const encryptFile = (fileContent, vaultDEK) => sealWhole(vaultDEK, fileContent);

    return Object.freeze({ wrapVaultDEK, wrapPrivateKeyToPublic, encryptFile });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = LegacyWriters;
} else {
    globalThis.LegacyWriters = LegacyWriters;
}
