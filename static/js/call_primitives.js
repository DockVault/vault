/**
 * The cryptography of a call: window.CallPrimitives, the functions that static/js/call_keys.js describes at its top.
 *
 * Nothing is computed here. Each function asks the page's providers (static/js/crypto_providers.js) under one of the
 * three uses of a call, and HPKE's key schedule and opening are those of static/js/ecc_crypto.js, which the vaults' keys
 * are sealed with too.
 *
 * What this file adds is what a call asks of them:
 *
 * - A provider reads what it is given only after it has checked itself, so after a wait. Every function here copies
 *   its bytes before it waits for anything, and overwrites the copies it made of a secret.
 * - The providers of the calls are a set of their own, held in here. The private key of a call is a handle that says
 *   nothing, and only this set knows the seed behind it: whoever else in the page holds the handle cannot use it, and
 *   forget() overwrites the seed.
 * - Nothing is fetched or checked before the first call. ready() does both: it fetches the library with ML-KEM, and has
 *   every provider a call uses check itself against published answers. A call begins only once it has answered. A
 *   library that did not arrive is asked for again at the next call; a provider that failed its check never comes back.
 */
(function () {
    'use strict';

    // A page where one of these is missing sets nothing: static/js/call_crypto.js then makes no call, and says so.
    if (typeof ECCCryptoLibrary !== 'function' || typeof loadPqLibrary !== 'function') return;
    const Library = ECCCryptoLibrary;
    const load = loadPqLibrary;

    // The uses of a call, each with every kind of provider it asks for.
    const STEPS = Object.freeze({
        'call.half': Object.freeze(['hybridKem', 'kdf', 'aead', 'mac']),
        'call.secret': Object.freeze(['kdf', 'aead']),
        'call.check': Object.freeze(['hash']),
    });
    const NOTHING = new Uint8Array(0);

    let library = null;
    /** The page's crypto module, one of the calls' own. It throws where the browser has no cryptography to give. */
    function own() {
        if (!library) {
            const made = new Library();
            made._subtle();
            made.pqLoader = load;
            library = made;
        }
        return library;
    }

    const draw = length => own()._randomBytes(length);
    const bytesOf = answer => new Uint8Array(answer);

    /** Runs ``work`` with copies of these bytes, made before anything is waited for, and overwrites them after it. */
    async function withCopies(given, work) {
        // Anything else would be read as nothing, as zeros or cut short, without a word.
        if (!given.every(bytes => bytes instanceof Uint8Array)) throw new TypeError('A call computes with bytes only.');
        const copies = given.map(bytes => Uint8Array.from(bytes));
        try {
            return await work(...copies);
        } finally {
            copies.forEach(copy => copy.fill(0));
        }
    }

    const functions = {
        /** Resolves once everything a call computes with is here and has passed its check. Rejects with the coded
         *  error of static/js/ecc_crypto.js. */
        async ready() {
            const crypto = own()._crypto();
            for (const [use, families] of Object.entries(STEPS)) {
                if (!crypto.writable(use)) own()._fail('CRYPTO_UNAVAILABLE', 'provider.readOnly');
                await Promise.all(families.map(family => crypto[family](use).ready()));
            }
        },

        random: length => draw(length),

        // One function for the names, for what the secrets are bound to, and for the check, which has nothing else.
        sha384: bytes => withCopies([bytes], async copy => bytesOf(await own()._crypto().hash('call.check').digest(copy))),

        hkdfSha384: (secret, salt, info, length) => withCopies([secret, salt, info], async (ikm, saltOf, infoOf) => (
            bytesOf(await own()._crypto().kdf('call.secret').derive(ikm, { salt: saltOf, info: infoOf }, length)))),

        aesGcmSeal: (key, nonce, bytes) => withCopies([key, nonce, bytes], async (raw, iv, plain) => {
            const aead = own()._crypto().aead('call.secret');
            return bytesOf(await aead.seal(await aead.importRaw(raw, false, ['encrypt']), iv, plain));
        }),

        aesGcmOpen: (key, nonce, sealed) => withCopies([key, nonce, sealed], async (raw, iv, closed) => {
            const aead = own()._crypto().aead('call.secret');
            return bytesOf(await aead.open(await aead.importRaw(raw, false, ['decrypt']), iv, closed));
        }),

        async newKeyPair() {
            const kem = own()._crypto().hybridKem('call.half');
            const privateKey = await kem.generate(draw);
            return { publicKey: await kem.publicOf(privateKey), privateKey };
        },

        // HPKE seals to a public key that the provider has checked, and an output it would not open is not sent.
        sealTo: (publicKey, info, bytes) => withCopies([publicKey, info, bytes], async (recipient, about, plain) => {
            const page = own();
            const kem = page._crypto().hybridKem('call.half');
            const { kemOutput, shared } = await kem.encapsulate(recipient, draw);
            try {
                await kem.checkKemOutput(kemOutput);
                const { key, nonce } = await page._hpkeSchedule('call.half', shared, about);
                return page._concatBytes([kemOutput,
                    bytesOf(await page._crypto().aead('call.half').seal(key, nonce, plain, NOTHING))]);
            } finally {
                shared.fill(0);
            }
        }),

        openFrom: (privateKey, info, sealed) => withCopies([info, sealed], async (about, copy) => {
            const page = own();
            const cut = page._crypto().hybridKem('call.half').kemOutputLength();
            return page._v3Open('call.half', privateKey, copy.subarray(0, cut), copy.subarray(cut), about, 'openHalf');
        }),

        /** The call is over: the seed behind the handle is overwritten, and it opens nothing more. */
        forget: async (privateKey) => { await own()._crypto().hybridKem('call.half').forget(privateKey); },
    };

    // As fixed as a global of a script can be: no script that runs later puts another object in its place.
    Object.defineProperty(window, 'CallPrimitives',
        { value: Object.freeze(functions), enumerable: true, writable: false, configurable: false });
})();
