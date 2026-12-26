/**
 * The crypto providers of the browser: the one place the browser's crypto module reaches the platform.
 *
 * static/js/ecc_crypto.js asks this module for a provider for one of its uses, and calls what comes
 * back; it never calls the platform's crypto itself. A use names its suite once, in USES below, and
 * the provider is chosen from that suite's entry in the registry (static/js/crypto_suites.js, which
 * carries docs/crypto-suites.json): the key suite of a key operation, the one component of a role
 * for the other families. A reserved suite is refused, and so is a use whose suite has no component
 * of the role asked for, except the few algorithms a use lists as UNLISTED, each with its reason.
 *
 * There are two kinds of provider: WebCrypto's, and one for the hybrid key type, which takes ML-KEM and
 * SHA-3 from a library in the page and P-384 from WebCrypto. Each provider checks itself against published
 * known answers the first time it is used; one that gives a wrong answer, or throws, is dropped, and from
 * then on every operation that needs it fails closed, with CRYPTO_UNAVAILABLE. Nothing falls back to
 * something else. What the version-3 formats alone need is in providers of its own, so a page where one of
 * those fails still opens everything it opened before. The checks draw nothing from the page's random source,
 * so a page that fixes it in a test sees the same draws it saw before. The check of the hybrid key type alone
 * lets the platform make one key pair: a wrap for somebody else is never opened here, so what the platform says
 * of a fresh pair is looked at before the first one is sealed.
 *
 * Keys cross this interface as handles, never as bytes, so a key that should not leave the page never
 * does: every platform handle keeps the extractability and the usages its caller asked for, and a hybrid
 * key's handle holds nothing that can be read off it. Bytes cross it where the caller had bytes already:
 * key-agreement secrets, derivation input, plaintext, ciphertext and public points. The one key that is
 * bytes by its nature is a hybrid key's 32-byte seed, which `seedOf` gives to the caller that stores it.
 *
 * Nothing here fixes what is random. The one random source a page has stays the module's own gate: the
 * hybrid provider is handed that gate as a function when it needs bytes, and the library in the page never
 * draws any. A test replaces the platform's sources from outside.
 *
 * The design is docs/design/vault-crypto-providers.md, section 12.
 */
'use strict';

const CryptoProviders = (() => {
    const Suites = (typeof CryptoSuites !== 'undefined')
        ? CryptoSuites
        : (typeof require === 'function' ? require('./crypto_suites.js') : null);

    // What each family's provider offers beyond `name`, `family`, `library()` and `selfTest()`. A
    // provider is bound to an algorithm (or, for a KEM, a key suite) when it is chosen, and the
    // bound object takes the same arguments less that first one.
    const INTERFACES = Object.freeze({
        kem: Object.freeze([
            'suites', 'generate', 'encapsulate', 'decapsulate', 'kemOutputLength', 'publicFromRaw',
            'publicToRaw', 'publicFromSpki', 'publicToSpki', 'privateFromPkcs8', 'privateToPkcs8',
            'publicOfPrivate', 'pointOfPkcs8', 'oneFormOfPkcs8',
        ]),
        // The hybrid key type. A public key is its 1,665 bytes, checked wherever it comes in. A private key is a
        // handle made from its 32-byte seed; `keyFromSeed` answers null for a seed that gives no key.
        'kem-hybrid': Object.freeze([
            'suites', 'generate', 'keyFromSeed', 'seedOf', 'publicOf', 'forget', 'checkPublic', 'checkKemOutput',
            'encapsulate', 'decapsulate', 'kemOutputLength', 'publicLength', 'classicalFromPkcs8',
            'classicalToPkcs8', 'pskOf',
        ]),
        kdf: Object.freeze(['algorithms', 'derive', 'deriveKey']),
        mac: Object.freeze(['algorithms', 'importRaw', 'compute']),
        aead: Object.freeze(['algorithms', 'generate', 'importRaw', 'exportRaw', 'seal', 'open']),
        'key-wrap': Object.freeze(['algorithms', 'wrap', 'unwrap']),
        hash: Object.freeze(['algorithms', 'digest']),
    });
    // Methods that answer a fixed fact about the algorithm, without the platform: not awaited.
    const CONSTANTS = Object.freeze(['kemOutputLength', 'publicLength']);
    // Methods that make something new under a suite. All others read what is already there.
    const WRITES = Object.freeze({
        kem: Object.freeze(['generate', 'encapsulate']),
        'kem-hybrid': Object.freeze(['generate', 'encapsulate']),
        aead: Object.freeze(['generate', 'seal']),
        'key-wrap': Object.freeze(['wrap']),
    });
    // The registry statuses under which this build reads a suite and writes nothing under it. A deprecated suite is
    // written only where a setting selects it, and no setting selects a suite of the browser's.
    const READ_ONLY_STATUSES = Object.freeze(['legacy-read-only', 'disabled', 'deprecated']);

    // The suite of each place the browser's crypto module uses a provider. A use names its suite
    // here, once; the module names uses, never suites.
    //
    // UNLISTED names an algorithm a use runs that its suite's entry does not list as a component.
    // Each is what the code did before any provider existed; the entry is not changed here, because
    // a suite in use never changes meaning.
    const HPKE_PARTS = Object.freeze({ mac: 'HMAC-SHA384', hash: 'SHA-384' });
    const USES = Object.freeze({
        // Every key pair, and every import and export of a public or private key.
        key: { suite: 'dv-key-p384' },
        // The first generation of the direct and the team wrap: one construction, made by one writer
        // that is not told which it makes, so the writer names the direct suite. The reader is told.
        'wrap.direct.legacy': { suite: 'dv-wrap-direct-p384-aeskw-v1' },
        'wrap.team.legacy': { suite: 'dv-wrap-team-p384-aeskw-v1' },
        'wrap.direct': { suite: 'dv-wrap-direct-p384-gcm-v2' },
        'wrap.team': { suite: 'dv-wrap-team-p384-gcm-v2' },
        'wrap.teampriv.legacy': { suite: 'dv-wrap-teampriv-p384-gcm-v1' },
        'wrap.teampriv': { suite: 'dv-wrap-teampriv-p384-gcm-v2' },
        'wrap.index': { suite: 'dv-wrap-index-p384-gcm-v2' },
        'wrap.linktoken': { suite: 'dv-wrap-linktoken-p384-gcm-v2' },
        // The hybrid key type, and the version-3 wraps sealed to it. HPKE's key schedule runs two HMACs of its
        // own beside HKDF, and the info it takes holds a digest of the context.
        'key.hybrid': { suite: 'dv-key-mlkem1024-p384-cg' },
        'wrap.direct.v3': { suite: 'dv-wrap-direct-mlkem1024-p384-v3', unlisted: HPKE_PARTS },
        'wrap.team.v3': { suite: 'dv-wrap-team-mlkem1024-p384-v3', unlisted: HPKE_PARTS },
        'wrap.teampriv.v3': { suite: 'dv-wrap-teampriv-mlkem1024-p384-v3', unlisted: HPKE_PARTS },
        'wrap.index.v3': { suite: 'dv-wrap-index-mlkem1024-p384-v3', unlisted: HPKE_PARTS },
        'wrap.linktoken.v3': { suite: 'dv-wrap-linktoken-mlkem1024-p384-v3', unlisted: HPKE_PARTS },
        // The key of a note, and of a public link to one, for its owner. Each is bound to a digest of its text.
        'wrap.note': { suite: 'dv-wrap-note-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        'wrap.notelink': { suite: 'dv-wrap-notelink-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        'wrap.note.hybrid': { suite: 'dv-wrap-note-mlkem1024-p384-v4', unlisted: HPKE_PARTS },
        'wrap.notelink.hybrid': { suite: 'dv-wrap-notelink-mlkem1024-p384-v4', unlisted: HPKE_PARTS },
        // The key of a copy of a note, from the person who sends it to the person who gets it.
        'wrap.notecopy': { suite: 'dv-wrap-notecopy-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        // The keys of what the calendar seals: an event, an answer, a person's own calendar, an event's people.
        'wrap.event': { suite: 'dv-wrap-event-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        'wrap.answer': { suite: 'dv-wrap-answer-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        'wrap.book': { suite: 'dv-wrap-book-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        'wrap.roster': { suite: 'dv-wrap-roster-p384-gcm-v4', unlisted: { hash: 'SHA-384' } },
        // The sealed proof key binds a digest of its public point.
        'wrap.proofkey': { suite: 'dv-wrap-proofkey-gcm-v2', unlisted: { hash: 'SHA-256' } },
        'content.legacy': { suite: 'dv-content-zk-gcm-legacy' },
        content: { suite: 'dv-content-zk-gcm-v2' },
        'content.frame-mac': { suite: 'dv-resume-frame-mac-v1' },
        'name.legacy': { suite: 'dv-name-zk-gcm-v1' },
        // The vault key is this suite's key, used as is: it is made, read in and read out through
        // this use wherever it goes, into a wrap or a derivation.
        name: { suite: 'dv-name-zk-gcm-v2' },
        'name-index.dek': { suite: 'dv-name-index-zk-dek-v1' },
        'name-index.index-key': { suite: 'dv-name-index-zk-idxkey-v1' },
        'envelope.kdf': { suite: 'dv-envkdf-pbkdf2-sha256' },
        'envelope.legacy': { suite: 'dv-envelope-legacy' },
        envelope: { suite: 'dv-envelope-v1' },
        // Its AES-256-GCM only. Its passphrase slot names the suite it derives with, and that suite's
        // own use derives: the kdf component of this suite names no algorithm, and resolves to none.
        'envelope.v2': { suite: 'dv-envelope-v2' },
        'proof.registration': { suite: 'dv-proof-registration-v1' },
        'proof.key-update': { suite: 'dv-proof-key-update-v1' },
        'proof.key-change': { suite: 'dv-proof-key-change-v1' },
        // A challenge sealed to a hybrid key, and the MAC that answers it. HPKE's own HMACs are the same algorithm.
        'proof.possession': { suite: 'dv-proof-registration-hybrid-v1', unlisted: { hash: 'SHA-384' } },
        // A call (static/js/call_primitives.js): half of a secret sealed to the key the other browser made for it, with
        // HPKE's own HMACs; the secrets themselves; and every hash of a call, those of the check by voice among them.
        // The frames are the worker's own (static/js/call_frames.worker.js).
        'call.half': { suite: 'dv-call-half-mlkem1024-p384-v1', unlisted: { mac: 'HMAC-SHA384' } },
        'call.secret': { suite: 'dv-call-secret-sha384-gcm-v1' },
        'call.check': { suite: 'dv-call-check-sha384-v1' },
        'check.dek': { suite: 'dv-keycheck-dek-v1' },
        // The tag is a MAC over a digest of what the rotation installs.
        'check.lineage': { suite: 'dv-keycheck-lineage-v1', unlisted: { hash: 'SHA-256' } },
        fingerprint: { suite: 'dv-fingerprint-p384-raw-sha256' },
        'fingerprint.sha384': { suite: 'dv-fingerprint-sha384' },
    });
    // The table is exported, so each entry, and what it lists as unlisted, is as fixed as the table.
    for (const entry of Object.values(USES)) {
        if (entry.unlisted) Object.freeze(entry.unlisted);
        Object.freeze(entry);
    }

    const hex = value => {
        const out = new Uint8Array(value.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(value.substr(i * 2, 2), 16);
        return out;
    };
    const ascii = value => new TextEncoder().encode(value);
    const b64url = bytes => {
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    };
    const same = (a, b) => {
        const x = new Uint8Array(a);
        const y = new Uint8Array(b);
        if (x.length !== y.length) return false;
        let diff = 0;
        for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
        return diff === 0;
    };

    // The published answers each family checks itself against, with their sources.
    const KNOWN_ANSWERS = Object.freeze({
        // NIST CAVP, ECC CDH primitive test vectors (KAS_ECC_CDH_PrimitiveTest.txt), [P-384], COUNT = 0.
        p384: Object.freeze({
            peerPoint: '04'
                + 'a7c76b970c3b5fe8b05d2838ae04ab47697b9eaf52e764592efda27fe7513272734466b400091adbf2d68c58e0c50066'
                + 'ac68f19f2e1cb879aed43a9969b91a0839c4c38a49749b661efedf243451915ed0905a32b060992b468c64766fc8437a',
            scalar: '3cc3122a68f0d95027ad38c067916ba0eb8c38894d22e1b15618b6818a661774ad463b205da88cf699ab4d43c9cf98a1',
            point: '04'
                + '9803807f2f6d2fd966cdd0290bd410c0190352fbec7ff6247de1302df86f25d34fe4a97bef60cff548355c015dbb3e5f'
                + 'ba26ca69ec2f5b5d9dad20cc9da711383a9dbe34ea3fa5a2af75b46502629ad54dd8b7d73a8abb06a3a3be47d650cc99',
            shared: '5f9d29dc5e31a163060356213669c8ce132e22f57c9a04f40ba7fcead493b457e5621e766c40a2e3d4d6a04b25e533f1',
        }),
        // RFC 5869, Appendix A.1 (Test Case 1).
        hkdfSha256: Object.freeze({
            ikm: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
            salt: '000102030405060708090a0b0c',
            info: 'f0f1f2f3f4f5f6f7f8f9',
            okm: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
        }),
        // RFC 7914, section 11, the first PBKDF2-HMAC-SHA256 vector (P "passwd", S "salt", c = 1, dkLen 64).
        pbkdf2Sha256: Object.freeze({
            password: 'passwd',
            salt: 'salt',
            iterations: 1,
            dk: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc'
                + '49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
        }),
        // RFC 7914, section 11, the second PBKDF2-HMAC-SHA256 vector (P "Password", S "NaCl", c = 80000,
        // dkLen 64): more than one iteration, so a platform that ignores the count is caught.
        pbkdf2Sha256Iterated: Object.freeze({
            password: 'Password',
            salt: 'NaCl',
            iterations: 80000,
            dk: '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56'
                + 'a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
        }),
        // RFC 4231, section 4.3 (Test Case 2).
        hmacSha256: Object.freeze({
            key: 'Jefe',
            message: 'what do ya want for nothing?',
            tag: '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
        }),
        // Wycheproof, testvectors_v1/hkdf_sha384_test.json, tcId 58: more than one block of output.
        hkdfSha384: Object.freeze({
            ikm: '62dc1cecc7f444d924e20e9e3cdef183b5120b1f5bf863519826fad284c883d9',
            salt: '1956ce69bc08e45ce86f5dca57d0723a',
            info: '0cf3a7823b830f3542ed7e66b47be87c47e6da99',
            okm: 'b829a0d3f4ef7a297e297c1b1411ce3cb25b765d136902623433e46d3b45e178'
                + '3591019561f11ed7779d5d4e9f9e932dc6eb4e11b791c6ee613ee8b93196999b',
        }),
        // RFC 4231, section 4.3 (Test Case 2).
        hmacSha384: Object.freeze({
            key: 'Jefe',
            message: 'what do ya want for nothing?',
            tag: 'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649',
        }),
        // McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", Test Case 14.
        aes256Gcm: Object.freeze({
            key: '00'.repeat(32),
            nonce: '00'.repeat(12),
            plaintext: '00'.repeat(16),
            sealed: 'cea7403d4d606b6e074ec5d3baf39d18' + 'd0d1c8a799996bf0265b98b5d48ab919',
        }),
        // The same source, Test Case 16: with associated data.
        aes256GcmAad: Object.freeze({
            key: 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
            nonce: 'cafebabefacedbaddecaf888',
            aad: 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
            plaintext: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
                + '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
            sealed: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
                + '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
                + '76fc6ece0f4e1768cddf8853bb2d551b',
        }),
        // RFC 3394, section 4.6 (wrap 256 bits of key data with a 256-bit key).
        aes256KeyWrap: Object.freeze({
            kek: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
            keyData: '00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f',
            wrapped: '28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21',
        }),
        // FIPS 180-2, Appendix B.1 ("abc").
        sha256: Object.freeze({
            message: 'abc',
            digest: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
        }),
        // NIST, "SHA-384 examples" (FIPS 180-4), one-block message ("abc").
        sha384: Object.freeze({
            message: 'abc',
            digest: 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
                + '8086072ba1e7cc2358baeca134c825a7',
        }),
        // draft-irtf-cfrg-concrete-hybrid-kems-04, test-vectors.json, the first mlkem1024_p384 entry. The seed's
        // expansion is SHAKE256's answer, the public key and the KEM output ML-KEM-1024's, the shared secret
        // SHA3-256's. The two long values are held as their SHA-384.
        mlkem1024P384: Object.freeze({
            seed: '00'.repeat(32),
            scalar: 'e00b3f9d338de90488973787b0916a4a9ae8bebf4e2bc07a7bc18f1a6221518238c5c4b1760c4ea8a9e47beb174f12d2',
            publicKeySha384: '44b2ceed58d227b0826116cb193e959a08f4c450ac84082373bcdc01bbc4bf22'
                + '81686d99c19efc265fae3d9866d4b5d8',
            message: '64'.repeat(32),
            oneTimeScalar: '64'.repeat(48),
            kemOutputSha384: 'a0f8f398f5b5c216c5b6d350eb74c5d5a81de0dfac369482e58e811e2e5e5046'
                + '892958e3a219f8ce774ed3933bee5843',
            shared: '8c028c6ea72a1c59408e2b15dd8fed8008517e861cd2329b159bda1919ea656c',
            // Made for this file with OpenSSL's SHAKE256 and SHA3-256: the secret when bit 0 of the output is changed.
            rejected: 'ecf232bd4e677e33c590f1f32f7adfef9e5fe5306c2ad5d51730ae9ec2e85491',
            // Made with Python's hmac: HKDF-SHA384 of the seed, with no salt, under this label.
            pskLabel: 'dockvault-zk-self-psk-v4',
            psk: 'a601284091e62d519bf840449b160bc016ffd57ef148480e7a34fe6d88919835'
                + 'd8589c7b6b04e5add322de8a6d33ebdf',
        }),
    });

    class SelfTestFailed extends Error {
        constructor(message) {
            super(message);
            this.name = 'SelfTestFailed';
        }
    }

    const expect = (ok, what) => {
        if (!ok) throw new SelfTestFailed(what);
    };

    // The algorithms the WebCrypto provider implements, as the registry names them. `p` and `b` are the curve's
    // field and coefficient (FIPS 186-4, D.1.2.4; the other coefficient is -3): y^2 = x^3 - 3x + b.
    const CURVES = Object.freeze({
        'ECDH P-384': Object.freeze({
            namedCurve: 'P-384', bits: 384, point: 97, coordinate: 48,
            spki: '3076301006072a8648ce3d020106052b81040022036200',
            p: 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe'
                + 'ffffffff0000000000000000ffffffff',
            b: 'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a'
                + 'c656398d8a2ed19d2a85c8edd3ec2aef',
            order: 'ffffffffffffffffffffffffffffffffffffffffffffffff'
                + 'c7634d81f4372ddf581a0db248b0a77aecec196accc52973',
            generator: '04'
                + 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'
                + '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
            // A private key as PKCS#8: without its public point, then the one form with it, in two parts.
            pkcs8Scalar: '304e020100301006072a8648ce3d020106052b81040022043730350201010430',
            pkcs8: '3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430',
            pkcs8Point: 'a164036200',
        }),
    });
    // The hybrid KEM of draft-irtf-cfrg-concrete-hybrid-kems, ML-KEM-1024 with P-384: a 32-byte seed expands to
    // ML-KEM's 64-byte seed and the P-384 scalar. The ML-KEM half comes first in a public key and a KEM output.
    const HYBRID_KEMS = Object.freeze({
        'MLKEM1024-P384': Object.freeze({
            curve: 'ECDH P-384', kem: 'ml_kem1024', seed: 32, kemSeed: 64, publicKey: 1568, ciphertext: 1568,
            message: 32, modulus: 3329, coefficients: 1536, label: 'MLKEM1024-P384',
        }),
    });
    const KDFS = Object.freeze({
        'HKDF-SHA256': Object.freeze({ name: 'HKDF', hash: 'SHA-256' }),
        'PBKDF2-HMAC-SHA256': Object.freeze({ name: 'PBKDF2', hash: 'SHA-256' }),
        'HKDF-SHA384': Object.freeze({ name: 'HKDF', hash: 'SHA-384' }),
    });
    const MACS = Object.freeze({
        'HMAC-SHA256': Object.freeze({ name: 'HMAC', hash: 'SHA-256' }),
        'HMAC-SHA384': Object.freeze({ name: 'HMAC', hash: 'SHA-384' }),
    });
    const AEADS = Object.freeze({
        'AES-256-GCM': Object.freeze({ name: 'AES-GCM', length: 256, tagLength: 128, nonce: 12 }),
    });
    const KEY_WRAPS = Object.freeze({ 'AES-256 key wrap': Object.freeze({ name: 'AES-KW', length: 256 }) });
    const HASHES = Object.freeze({ 'SHA-256': 'SHA-256', 'SHA-384': 'SHA-384' });

    // What a derived or unwrapped key is made as: an algorithm of one of the families above.
    function keyAlgorithm(as) {
        if (AEADS[as]) return { name: AEADS[as].name, length: AEADS[as].length };
        if (KEY_WRAPS[as]) return { name: KEY_WRAPS[as].name, length: KEY_WRAPS[as].length };
        if (MACS[as]) return { name: MACS[as].name, hash: MACS[as].hash, length: 256 };
        throw new TypeError(`no key algorithm ${as}`);
    }

    const octets = value => (ArrayBuffer.isView(value)
        ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value));

    // Every public point is checked here before the platform is given it: 0x04, then two whole coordinates below
    // the field's prime that satisfy the curve's equation. Not every engine checks this at import: one takes a
    // point off the curve and agrees a key with it, which can give away the private key it is used with. The
    // point at infinity has no such encoding, and a compressed point is refused. The curve's cofactor is 1, so a
    // point on it is in the group. Points are public, so arithmetic whose time depends on them gives nothing away.
    function checkPoint(curve, bytes) {
        if (bytes.length !== curve.point || bytes[0] !== 0x04) {
            throw new TypeError(`a ${curve.namedCurve} point is ${curve.point} bytes, uncompressed`);
        }
        // BigInt is called here, never written as a literal: a browser without it can still read this file, and its
        // person is told that the browser is too old (_subtle() in ecc_crypto.js) instead of finding a broken page.
        const number = digits => BigInt(`0x${digits}`);
        const coordinate = from => number(Array.from(bytes.subarray(from, from + curve.coordinate),
            byte => byte.toString(16).padStart(2, '0')).join(''));
        const p = number(curve.p);
        const x = coordinate(1);
        const y = coordinate(1 + curve.coordinate);
        if (x >= p || y >= p || (y * y - (x * x - BigInt(3)) * x - number(curve.b)) % p !== BigInt(0)) {
            throw new TypeError(`this point is not on ${curve.namedCurve}`);
        }
    }

    // A SubjectPublicKeyInfo of a named curve and an uncompressed point has one encoding: these bytes, then the
    // point. Every other form is refused, so that the point checked is the point the platform reads.
    function checkSpki(curve, bytes) {
        const head = hex(curve.spki);
        if (bytes.length !== head.length + curve.point || !same(bytes.subarray(0, head.length), head)) {
            throw new TypeError(`not a ${curve.namedCurve} public key with an uncompressed point`);
        }
        checkPoint(curve, bytes.subarray(head.length));
    }

    function known(table, alg) {
        if (!Object.prototype.hasOwnProperty.call(table, alg)) throw new TypeError(`not implemented: ${alg}`);
        return table[alg];
    }

    // The WebCrypto providers: one for each family, and one more for each algorithm the version-3 formats alone
    // need, with a self-test of its own. `subtle` is the page's accessor: it returns the platform's SubtleCrypto,
    // or throws when the page has none.
    function webCrypto(subtle) {
        const library = () => ['WebCrypto', 'platform'];
        const { pointOf } = scalars(subtle);
        const curveOf = suite => known(CURVES, kemAlgorithmOf(suite));
        const ecdh = suite => ({ name: 'ECDH', namedCurve: curveOf(suite).namedCurve });

        const kem = {
            name: 'webcrypto-ecdh', family: 'kem', library,
            suites: () => Array.from(
                keySuites().filter(s => Object.prototype.hasOwnProperty.call(CURVES, kemAlgorithmOf(s))), s => s.name),
            generate: (suite, extractable, usages) => subtle().generateKey(ecdh(suite), extractable, usages),
            // The KEM output is the sender's one-time public point; the shared secret is the
            // x-coordinate the exchange yields.
            async encapsulate(suite, recipientPublicKey) {
                const ephemeral = await subtle().generateKey(ecdh(suite), true, ['deriveBits']);
                const shared = await subtle().deriveBits(
                    { name: 'ECDH', public: recipientPublicKey }, ephemeral.privateKey, curveOf(suite).bits);
                const kemOutput = new Uint8Array(await subtle().exportKey('raw', ephemeral.publicKey));
                return { kemOutput, shared };
            },
            // Takes the KEM output as a key handle (publicFromRaw), so a caller can tell a point that is
            // not a key from an exchange that does not authenticate later.
            decapsulate: (suite, privateKey, kemOutputKey) => subtle().deriveBits(
                { name: 'ECDH', public: kemOutputKey }, privateKey, curveOf(suite).bits),
            kemOutputLength: suite => curveOf(suite).point,
            // The two ways a public key comes in from outside. Each is checked, then handed over as a copy.
            async publicFromRaw(suite, raw) {
                const bytes = octets(raw).slice();
                checkPoint(curveOf(suite), bytes);
                return subtle().importKey('raw', bytes, ecdh(suite), true, []);
            },
            publicToRaw: (suite, key) => subtle().exportKey('raw', key),
            async publicFromSpki(suite, der) {
                const bytes = octets(der).slice();
                checkSpki(curveOf(suite), bytes);
                return subtle().importKey('spki', bytes, ecdh(suite), true, []);
            },
            publicToSpki: (suite, key) => subtle().exportKey('spki', key),
            // An engine may hand over a key of another curve than it was asked for, and not say so.
            async privateFromPkcs8(suite, der, extractable, usages) {
                const key = await subtle().importKey('pkcs8', der, ecdh(suite), extractable, usages);
                const { namedCurve } = curveOf(suite);
                if (key.algorithm.namedCurve !== namedCurve) throw new TypeError(`not a ${namedCurve} private key`);
                return key;
            },
            privateToPkcs8: (suite, key) => subtle().exportKey('pkcs8', key),
            // The point of the scalar, whatever point the platform keeps beside it: the private key must be
            // extractable.
            async publicOfPrivate(suite, privateKey) {
                const der = new Uint8Array(await subtle().exportKey('pkcs8', privateKey));
                try {
                    return await kem.publicFromRaw(suite, await kem.pointOfPkcs8(suite, der));
                } finally {
                    der.fill(0);
                }
            },
            // The same of a private key as bytes, which no engine is given: whoever wrote them chose their form, and
            // engines differ on what they take.
            pointOfPkcs8: (suite, der) => withScalar(curveOf(suite), octets(der),
                scalar => pointOf(curveOf(suite), scalar)),
            // The one form of such a key: the scalar that was checked, with its own point. The engine is then given
            // the key that was looked at, and no other reading of the same bytes.
            oneFormOfPkcs8: (suite, der) => withScalar(curveOf(suite), octets(der),
                async scalar => pkcs8Of(curveOf(suite), scalar, await pointOf(curveOf(suite), scalar))),
            async selfTest() {
                const k = KNOWN_ANSWERS.p384;
                const suite = kem.suites()[0];
                const point = hex(k.point);
                const jwk = {
                    kty: 'EC', crv: 'P-384', x: b64url(point.subarray(1, 49)), y: b64url(point.subarray(49, 97)),
                    d: b64url(hex(k.scalar)), ext: true,
                };
                const fromJwk = await subtle().importKey('jwk', jwk, ecdh(suite), true, ['deriveBits']);
                const pkcs8 = await kem.privateToPkcs8(suite, fromJwk);
                const secret = await kem.privateFromPkcs8(suite, pkcs8, false, ['deriveBits']);
                const peer = await kem.publicFromRaw(suite, hex(k.peerPoint));
                expect(same(await kem.decapsulate(suite, secret, peer), hex(k.shared)), 'P-384 shared secret');
                const own = await kem.publicOfPrivate(suite, fromJwk);
                expect(same(await kem.publicToRaw(suite, own), point), 'P-384 public point');
                // The same scalar beside another key's point: an engine refuses it, or the scalar's point comes back.
                let mixed = null;
                try {
                    mixed = await kem.privateFromPkcs8(suite,
                        pkcs8Of(curveOf(suite), hex(k.scalar), hex(k.peerPoint)), true, ['deriveBits']);
                } catch (error) {
                    // Refused.
                }
                expect(!mixed || same(await kem.publicToRaw(suite, await kem.publicOfPrivate(suite, mixed)), point),
                    'the public point of a P-384 scalar beside another');
                const viaSpki = await kem.publicFromSpki(suite, await kem.publicToSpki(suite, own));
                expect(same(await kem.publicToRaw(suite, viaSpki), point), 'P-384 SPKI round trip');
                // What the uses rely on is this provider's own check, not the engine's: some engines have none.
                const offCurve = hex(k.peerPoint);
                offCurve[96] ^= 0x01;
                const offCurveSpki = new Uint8Array([...hex(curveOf(suite).spki), ...offCurve]);
                for (const take of [() => kem.publicFromRaw(suite, offCurve),
                    () => kem.publicFromSpki(suite, offCurveSpki)]) {
                    let refused = false;
                    try {
                        await take();
                    } catch (error) {
                        refused = true;
                    }
                    expect(refused, 'a point off the P-384 curve');
                }
            },
        };

        const kdf = {
            name: 'webcrypto-kdf', family: 'kdf', library,
            algorithms: () => ['HKDF-SHA256', 'PBKDF2-HMAC-SHA256'],
            async derive(alg, ikm, params, length) {
                const k = known(KDFS, alg);
                const base = await subtle().importKey('raw', ikm, k.name, false, ['deriveBits']);
                return subtle().deriveBits(kdfParams(k, params), base, length * 8);
            },
            async deriveKey(alg, ikm, params, as, extractable, usages) {
                const k = known(KDFS, alg);
                const base = await subtle().importKey('raw', ikm, k.name, false, ['deriveKey']);
                return subtle().deriveKey(kdfParams(k, params), base, keyAlgorithm(as), extractable, usages);
            },
            async selfTest() {
                const h = KNOWN_ANSWERS.hkdfSha256;
                const hkdf = { salt: hex(h.salt), info: hex(h.info) };
                expect(same(await kdf.derive('HKDF-SHA256', hex(h.ikm), hkdf, 42), hex(h.okm)), 'HKDF-SHA256');
                const hkdfKey = await kdf.deriveKey('HKDF-SHA256', hex(h.ikm), hkdf, 'AES-256-GCM', true,
                    ['encrypt', 'decrypt']);
                expect(same(await subtle().exportKey('raw', hkdfKey), hex(h.okm).subarray(0, 32)),
                    'HKDF-SHA256 to a key');
                const p = KNOWN_ANSWERS.pbkdf2Sha256;
                const pbkdf2 = { salt: ascii(p.salt), iterations: p.iterations };
                expect(same(await kdf.derive('PBKDF2-HMAC-SHA256', ascii(p.password), pbkdf2, 64), hex(p.dk)),
                    'PBKDF2-HMAC-SHA256');
                const pbkdf2Key = await kdf.deriveKey('PBKDF2-HMAC-SHA256', ascii(p.password), pbkdf2,
                    'AES-256-GCM', true, ['encrypt', 'decrypt']);
                expect(same(await subtle().exportKey('raw', pbkdf2Key), hex(p.dk).subarray(0, 32)),
                    'PBKDF2-HMAC-SHA256 to a key');
                const q = KNOWN_ANSWERS.pbkdf2Sha256Iterated;
                expect(same(await kdf.derive('PBKDF2-HMAC-SHA256', ascii(q.password),
                    { salt: ascii(q.salt), iterations: q.iterations }, 64), hex(q.dk)),
                'PBKDF2-HMAC-SHA256 over many iterations');
            },
        };
        const kdf384 = Object.assign({}, kdf, {
            name: 'webcrypto-hkdf-sha384',
            algorithms: () => ['HKDF-SHA384'],
            async selfTest() {
                const h = KNOWN_ANSWERS.hkdfSha384;
                const params = { salt: hex(h.salt), info: hex(h.info) };
                expect(same(await kdf384.derive('HKDF-SHA384', hex(h.ikm), params, 64), hex(h.okm)), 'HKDF-SHA384');
                const key = await kdf384.deriveKey('HKDF-SHA384', hex(h.ikm), params, 'AES-256-GCM', true,
                    ['encrypt', 'decrypt']);
                expect(same(await subtle().exportKey('raw', key), hex(h.okm).subarray(0, 32)),
                    'HKDF-SHA384 to a key');
            },
        });

        const mac = {
            name: 'webcrypto-hmac', family: 'mac', library,
            algorithms: () => ['HMAC-SHA256'],
            importRaw: (alg, raw) => {
                const m = known(MACS, alg);
                return subtle().importKey('raw', raw, { name: m.name, hash: m.hash }, false, ['sign']);
            },
            compute: (alg, key, message) => subtle().sign(known(MACS, alg).name, key, message),
            async selfTest() {
                const h = KNOWN_ANSWERS.hmacSha256;
                const key = await mac.importRaw('HMAC-SHA256', ascii(h.key));
                expect(same(await mac.compute('HMAC-SHA256', key, ascii(h.message)), hex(h.tag)), 'HMAC-SHA256');
            },
        };
        const mac384 = Object.assign({}, mac, {
            name: 'webcrypto-hmac-sha384',
            algorithms: () => ['HMAC-SHA384'],
            async selfTest() {
                const h = KNOWN_ANSWERS.hmacSha384;
                const key = await mac384.importRaw('HMAC-SHA384', ascii(h.key));
                expect(same(await mac384.compute('HMAC-SHA384', key, ascii(h.message)), hex(h.tag)), 'HMAC-SHA384');
            },
        });

        const gcm = (a, nonce, aad) => {
            // The platform takes any non-empty IV; every AES-GCM format of the vault uses 12 bytes, and a
            // nonce of another length is refused for every use, as the server's provider refuses it.
            if (!nonce || nonce.byteLength !== a.nonce) {
                throw new TypeError(`AES-256-GCM takes a ${a.nonce}-byte nonce`);
            }
            const params = { name: a.name, iv: nonce, tagLength: a.tagLength };
            if (aad !== undefined && aad !== null) params.additionalData = aad;
            return params;
        };
        const aead = {
            name: 'webcrypto-aead', family: 'aead', library,
            algorithms: () => Object.keys(AEADS),
            generate: (alg, extractable, usages) => {
                const a = known(AEADS, alg);
                return subtle().generateKey({ name: a.name, length: a.length }, extractable, usages);
            },
            importRaw: (alg, raw, extractable, usages) => {
                const a = known(AEADS, alg);
                return subtle().importKey('raw', raw, { name: a.name, length: a.length }, extractable, usages);
            },
            exportRaw: (alg, key) => {
                known(AEADS, alg);
                return subtle().exportKey('raw', key);
            },
            // Ciphertext then tag. Associated data is bound when given, and absent when not.
            seal: (alg, key, nonce, plaintext, aad) => subtle().encrypt(gcm(known(AEADS, alg), nonce, aad), key,
                plaintext),
            open: (alg, key, nonce, sealed, aad) => subtle().decrypt(gcm(known(AEADS, alg), nonce, aad), key, sealed),
            async selfTest() {
                const g = KNOWN_ANSWERS.aes256Gcm;
                const key = await aead.importRaw('AES-256-GCM', hex(g.key), true, ['encrypt', 'decrypt']);
                expect(same(await aead.exportRaw('AES-256-GCM', key), hex(g.key)), 'AES-256-GCM key round trip');
                const sealed = await aead.seal('AES-256-GCM', key, hex(g.nonce), hex(g.plaintext));
                expect(same(sealed, hex(g.sealed)), 'AES-256-GCM seal');
                expect(same(await aead.open('AES-256-GCM', key, hex(g.nonce), hex(g.sealed)), hex(g.plaintext)),
                    'AES-256-GCM open');
                const flipped = hex(g.sealed);
                flipped[flipped.length - 1] ^= 0x01;
                // Any rejection counts as refused, as in the key-wrap self-test: the known answers above prove the
                // engine right, and an engine that named a failed tag otherwise must not lock every vault.
                let refused = false;
                try {
                    await aead.open('AES-256-GCM', key, hex(g.nonce), flipped);
                } catch (error) {
                    refused = true;
                }
                expect(refused, 'AES-256-GCM with a flipped tag');
                const d = KNOWN_ANSWERS.aes256GcmAad;
                const aadKey = await aead.importRaw('AES-256-GCM', hex(d.key), false, ['encrypt', 'decrypt']);
                expect(same(await aead.seal('AES-256-GCM', aadKey, hex(d.nonce), hex(d.plaintext), hex(d.aad)),
                    hex(d.sealed)), 'AES-256-GCM seal with associated data');
                expect(same(await aead.open('AES-256-GCM', aadKey, hex(d.nonce), hex(d.sealed), hex(d.aad)),
                    hex(d.plaintext)), 'AES-256-GCM open with associated data');
                const otherAad = hex(d.aad);
                otherAad[otherAad.length - 1] ^= 0x01;
                let aadRefused = false;
                try {
                    await aead.open('AES-256-GCM', aadKey, hex(d.nonce), hex(d.sealed), otherAad);
                } catch (error) {
                    aadRefused = true;
                }
                expect(aadRefused, 'AES-256-GCM under changed associated data');
            },
        };

        const keyWrap = {
            name: 'webcrypto-aes-kw', family: 'key-wrap', library,
            algorithms: () => Object.keys(KEY_WRAPS),
            wrap: (alg, key, wrappingKey) => subtle().wrapKey(
                'raw', key, wrappingKey, { name: known(KEY_WRAPS, alg).name }),
            unwrap: (alg, wrapped, wrappingKey, as, extractable, usages) => subtle().unwrapKey(
                'raw', wrapped, wrappingKey, { name: known(KEY_WRAPS, alg).name }, keyAlgorithm(as), extractable,
                usages),
            async selfTest() {
                const w = KNOWN_ANSWERS.aes256KeyWrap;
                const kek = await subtle().importKey('raw', hex(w.kek), { name: 'AES-KW' }, false,
                    ['wrapKey', 'unwrapKey']);
                const data = await subtle().importKey('raw', hex(w.keyData), { name: 'AES-GCM' }, true,
                    ['encrypt', 'decrypt']);
                expect(same(await keyWrap.wrap('AES-256 key wrap', data, kek), hex(w.wrapped)), 'AES-256 key wrap');
                const back = await keyWrap.unwrap('AES-256 key wrap', hex(w.wrapped), kek, 'AES-256-GCM', true,
                    ['encrypt', 'decrypt']);
                expect(same(await subtle().exportKey('raw', back), hex(w.keyData)), 'AES-256 key unwrap');
                const flipped = hex(w.wrapped);
                flipped[3] ^= 0x01;
                let refused = false;
                try {
                    await keyWrap.unwrap('AES-256 key wrap', flipped, kek, 'AES-256-GCM', true, ['encrypt']);
                } catch (error) {
                    refused = true;
                }
                expect(refused, 'AES-256 key unwrap of a changed wrap');
            },
        };

        const hash = {
            name: 'webcrypto-sha', family: 'hash', library,
            algorithms: () => ['SHA-256'],
            digest: (alg, bytes) => subtle().digest(known(HASHES, alg), bytes),
            async selfTest() {
                const s = KNOWN_ANSWERS.sha256;
                expect(same(await hash.digest('SHA-256', ascii(s.message)), hex(s.digest)), 'SHA-256');
            },
        };
        const hash384 = Object.assign({}, hash, {
            name: 'webcrypto-sha384',
            algorithms: () => ['SHA-384'],
            async selfTest() {
                const s = KNOWN_ANSWERS.sha384;
                expect(same(await hash384.digest('SHA-384', ascii(s.message)), hex(s.digest)), 'SHA-384');
            },
        });

        return {
            kem, kdf, mac, aead, 'key-wrap': keyWrap, hash,
            'kdf-sha384': kdf384, 'mac-sha384': mac384, 'hash-sha384': hash384,
        };
    }

    function concat(...parts) {
        const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
        let at = 0;
        for (const part of parts) {
            out.set(part, at);
            at += part.length;
        }
        return out;
    }

    // Whether 1 <= scalar < order, both big-endian and of one length. The scalar is secret: every byte is read
    // whatever the others are, and nothing about it leaves but the answer.
    function scalarInRange(scalar, order) {
        let borrow = 0;
        let any = 0;
        for (let i = scalar.length - 1; i >= 0; i--) {
            borrow = (scalar[i] - order[i] - borrow) >>> 31;
            any |= scalar[i];
        }
        return borrow === 1 && any !== 0;
    }

    // The two y of the curve's points at x. The point is a public key, so its arithmetic may take its time.
    function rootsAt(curve, x) {
        const number = digits => BigInt(`0x${digits}`);
        const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
        const p = number(curve.p);
        const at = number(toHex(x));
        const square = ((at * at - BigInt(3)) * at + number(curve.b)) % p;
        // p is 3 modulo 4, so a root is square^((p + 1) / 4).
        let y = BigInt(1);
        for (const bit of ((p + BigInt(1)) / BigInt(4)).toString(2)) {
            y = (y * y) % p;
            if (bit === '1') y = (y * square) % p;
        }
        return [y, p - y].map(root => hex(root.toString(16).padStart(2 * curve.coordinate, '0')));
    }

    // One P-384 private key's one PKCS#8 form: with its public point, and with no curve parameters.
    const pkcs8Of = (curve, scalar, point) => concat(hex(curve.pkcs8), scalar, hex(curve.pkcs8Point), point);

    // The public half of a P-384 private key, worked out from its scalar. Some engines take a private key with a point
    // that is another key's and hand that point back, so nothing here asks the platform for it.
    function scalars(subtle) {
        const ecdh = curve => ({ name: 'ECDH', namedCurve: curve.namedCurve });

        // A private key for the two steps below, from the scalar alone. One engine refuses a key without its public
        // point; it takes the scalar beside another key's point, and uses the scalar. There the generator stands in
        // for the point that is not known yet. Such a key does those two steps and leaves this function's caller
        // with nothing: its public half is wrong, and the engine would hand that out.
        async function scalarAlone(curve, scalar, algorithm, usage) {
            const load = async (der) => {
                try {
                    return await subtle().importKey('pkcs8', der, algorithm, false, [usage]);
                } finally {
                    der.fill(0);
                }
            };
            try {
                return await load(concat(hex(curve.pkcs8Scalar), scalar));
            } catch (error) {
                return load(pkcs8Of(curve, scalar, hex(curve.generator)));
            }
        }

        // The platform gives no public point for a scalar: engines differ on a private key without one, and some
        // take a private key with a point that is another key's. So the point is worked out in steps they agree
        // on. The scalar's exchange with the generator is the point's x; of the two points at x, the right one
        // verifies a signature the scalar makes.
        async function pointOf(curve, scalar) {
            const ecdsa = { name: 'ECDSA', namedCurve: curve.namedCurve };
            const signing = { name: 'ECDSA', hash: 'SHA-384' };
            const message = ascii('which of two points');
            const agreeing = await scalarAlone(curve, scalar, ecdh(curve), 'deriveBits');
            const signer = await scalarAlone(curve, scalar, ecdsa, 'sign');
            const generator = await subtle().importKey('raw', hex(curve.generator), ecdh(curve), false, []);
            const x = new Uint8Array(await subtle().deriveBits(
                { name: 'ECDH', public: generator }, agreeing, curve.bits));
            const signature = await subtle().sign(signing, signer, message);
            const verified = [];
            for (const y of rootsAt(curve, x)) {
                const point = concat([0x04], x, y);
                const key = await subtle().importKey('raw', point, ecdsa, false, ['verify']);
                if (await subtle().verify(signing, key, signature, message)) verified.push(point);
            }
            // Every scalar in range has one point, so this is the platform's fault and says nothing about the key.
            if (verified.length !== 1) throw new Error('the platform gives no single point for a scalar');
            return verified[0];
        }

        // A P-384 pair from its scalar alone. The platform's key always comes with the point worked out here.
        async function pairOf(curve, scalar) {
            const point = await pointOf(curve, scalar);
            const der = pkcs8Of(curve, scalar, point);
            try {
                return { point, key: await subtle().importKey('pkcs8', der, ecdh(curve), false, ['deriveBits']) };
            } finally {
                der.fill(0);
            }
        }

        return { pointOf, pairOf };
    }

    // What was given is no P-384 private key. A caller tells it from an engine that fails by `notAKey`.
    const notAKey = why => Object.assign(new TypeError(why), { notAKey: true });

    // The private scalar inside a P-384 private key the platform wrote out as PKCS#8 (RFC 5958, RFC 5915), as a number
    // of 48 bytes. The standard asks a writer for all 48, and some have dropped the zeros in front or put one more
    // there, so one key in 256 of theirs is of another length; it is the same key. What comes after the scalar differs
    // from engine to engine, and is not read.
    function scalarOfPkcs8(curve, der) {
        let at = 0;
        const enter = tag => {
            const found = der[at];
            let length = der[at + 1];
            at += 2;
            if (length > 0x80) {
                const bytes = length - 0x80;
                length = 0;
                for (let i = 0; i < bytes; i++) length = length * 256 + der[at + i];
                at += bytes;
            }
            if (found !== tag || !(at + length <= der.length)) throw notAKey('not a PKCS#8 private key');
            return length;
        };
        const pass = tag => {
            const length = enter(tag);
            at += length;
        };
        enter(0x30);
        pass(0x02);
        pass(0x30);
        enter(0x04);
        enter(0x30);
        pass(0x02);
        const length = enter(0x04);
        const more = length - curve.coordinate;
        if (more > 0 && der.subarray(at, at + more).some(byte => byte !== 0)) {
            throw notAKey('not a P-384 private key');
        }
        const scalar = new Uint8Array(curve.coordinate);
        scalar.set(der.subarray(at + Math.max(more, 0), at + length), Math.max(-more, 0));
        return scalar;
    }

    // What `use` makes of the scalar inside a private key written as PKCS#8, once it is one of this curve.
    async function withScalar(curve, der, use) {
        const scalar = scalarOfPkcs8(curve, der);
        try {
            if (!scalarInRange(scalar, hex(curve.order))) throw notAKey('not a P-384 private key');
            return await use(scalar);
        } finally {
            scalar.fill(0);
        }
    }

    // A hybrid private key as the page holds it: a handle with nothing on it. Its seed is in the provider that
    // made it, so a handle that is printed, copied, stored or sent somewhere carries no secret.
    class HybridPrivateKey {
        constructor() {
            Object.freeze(this);
        }
    }

    // The provider of the hybrid key type. `pq` gives a promise of the library that has ML-KEM, SHAKE256 and
    // SHA3-256, which WebCrypto does not; P-384 is WebCrypto's. The library is never left to draw randomness, and
    // what it returns that is secret is overwritten here once it has been used. (JavaScript cannot promise that no
    // copy of a value stays somewhere in memory; no copy is kept on purpose.)
    function hybrid(subtle, pq) {
        const secrets = new WeakMap();
        const { pointOf, pairOf } = scalars(subtle);
        let lib = null;

        const kemOf = suite => known(HYBRID_KEMS, kemAlgorithmOf(suite));
        const curveOf = k => CURVES[k.curve];
        const ecdh = curve => ({ name: 'ECDH', namedCurve: curve.namedCurve });
        const publicLength = k => k.publicKey + curveOf(k).point;
        const outputLength = k => k.ciphertext + curveOf(k).point;

        function secretOf(key) {
            const secret = secrets.get(key);
            if (!secret) {
                throw Object.assign(new TypeError('not a hybrid private key of this page'),
                    { noSuchKey: true });
            }
            return secret;
        }

        async function agree(curve, privateKey, point) {
            checkPoint(curve, point);
            const publicKey = await subtle().importKey('raw', point, ecdh(curve), false, []);
            return new Uint8Array(await subtle().deriveBits(
                { name: 'ECDH', public: publicKey }, privateKey, curve.bits));
        }

        // The key a seed gives, or null: one seed in 2^192 gives a P-384 scalar that is none.
        async function fromSeed(k, given) {
            const seed = octets(given).slice();
            if (seed.length !== k.seed) throw new TypeError(`a hybrid seed is ${k.seed} bytes`);
            const curve = curveOf(k);
            const wide = lib.shake256(seed, { dkLen: k.kemSeed + curve.coordinate });
            let handle = null;
            try {
                const scalar = wide.subarray(k.kemSeed);
                if (!scalarInRange(scalar, hex(curve.order))) return null;
                const pair = lib[k.kem].keygen(wide.subarray(0, k.kemSeed));
                pair.secretKey.fill(0);
                const { point, key } = await pairOf(curve, scalar);
                handle = new HybridPrivateKey();
                secrets.set(handle, { k, seed, agreement: key, publicKey: concat(pair.publicKey, point) });
                return handle;
            } finally {
                wide.fill(0);
                if (!handle) seed.fill(0);
            }
        }

        // A recipient's public key, as a checked copy. ML-KEM's half is twelve-bit numbers, each below the modulus
        // (FIPS 203, section 7.2); P-384's is a point on the curve.
        function publicKey(k, given) {
            const bytes = octets(given).slice();
            if (bytes.length !== publicLength(k)) {
                throw new TypeError(`a hybrid public key is ${publicLength(k)} bytes`);
            }
            for (let i = 0; i < k.coefficients; i += 3) {
                const low = bytes[i] | ((bytes[i + 1] & 0x0f) << 8);
                const high = (bytes[i + 1] >> 4) | (bytes[i + 2] << 4);
                if (low >= k.modulus || high >= k.modulus) throw new TypeError('not an ML-KEM public key');
            }
            checkPoint(curveOf(k), bytes.subarray(k.publicKey));
            return bytes;
        }

        function kemOutput(k, given) {
            const bytes = octets(given).slice();
            if (bytes.length !== outputLength(k)) {
                throw new TypeError(`a hybrid KEM output is ${outputLength(k)} bytes`);
            }
            checkPoint(curveOf(k), bytes.subarray(k.ciphertext));
            return bytes;
        }

        // The draft's combiner: both secrets, the sender's one-time point, the recipient's point, the KEM's label.
        // Its callers overwrite the two secrets, which they also hold where a step before this one fails.
        function combine(k, kemSecret, agreed, oneTimePoint, recipientPoint) {
            const input = concat(kemSecret, agreed, oneTimePoint, recipientPoint, ascii(k.label));
            try {
                return lib.sha3_256(input);
            } finally {
                input.fill(0);
            }
        }

        async function encapsulateWith(k, recipient, message, oneTime) {
            const recipientPoint = recipient.subarray(k.publicKey);
            const held = [await agree(curveOf(k), oneTime.key, recipientPoint)];
            try {
                const sealed = lib[k.kem].encapsulate(recipient.subarray(0, k.publicKey), message);
                held.push(sealed.sharedSecret);
                return {
                    kemOutput: concat(sealed.cipherText, oneTime.point),
                    shared: combine(k, sealed.sharedSecret, held[0], oneTime.point, recipientPoint),
                };
            } finally {
                for (const secret of held) secret.fill(0);
            }
        }

        const provider = {
            name: 'noble-webcrypto-hybrid', family: 'kem-hybrid',
            library: () => ['noble (ML-KEM, SHA-3) with', 'WebCrypto P-384'],
            suites: hybridKeySuites,
            async load() {
                if (lib) return;
                if (typeof pq !== 'function') throw new TypeError('no library with ML-KEM');
                const found = await pq();
                const { ml_kem1024, shake256, sha3_256 } = found || {};
                if (!ml_kem1024 || typeof shake256 !== 'function' || typeof sha3_256 !== 'function') {
                    throw new TypeError('the library has no ML-KEM or no SHA-3');
                }
                lib = Object.freeze({ ml_kem1024, shake256, sha3_256 });
            },
            publicLength: suite => publicLength(kemOf(suite)),
            kemOutputLength: suite => outputLength(kemOf(suite)),
            // A new key. `draw(n)` is the page's one random source. A seed that gives no key is drawn again; a source
            // that keeps giving such seeds is broken, and is not asked for ever.
            async generate(suite, draw) {
                const k = kemOf(suite);
                for (let i = 0; i < 4; i++) {
                    const seed = draw(k.seed);
                    try {
                        const key = await fromSeed(k, seed);
                        if (key) return key;
                    } finally {
                        seed.fill(0);
                    }
                }
                throw new TypeError('the random source gives no hybrid key');
            },
            keyFromSeed: (suite, seed) => fromSeed(kemOf(suite), seed),
            seedOf: (suite, key) => secretOf(key).seed.slice(),
            publicOf: (suite, key) => secretOf(key).publicKey.slice(),
            // The page is done with this key: its seed is overwritten, and the handle opens nothing more.
            forget(suite, key) {
                secretOf(key).seed.fill(0);
                secrets.delete(key);
            },
            checkPublic: (suite, bytes) => publicKey(kemOf(suite), bytes),
            checkKemOutput: (suite, bytes) => kemOutput(kemOf(suite), bytes),
            async encapsulate(suite, recipient, draw) {
                const k = kemOf(suite);
                const curve = curveOf(k);
                const checked = publicKey(k, recipient);
                const pair = await subtle().generateKey(ecdh(curve), false, ['deriveBits']);
                const point = new Uint8Array(await subtle().exportKey('raw', pair.publicKey));
                const message = draw(k.message);
                try {
                    return await encapsulateWith(k, checked, message, { key: pair.privateKey, point });
                } finally {
                    message.fill(0);
                }
            },
            // Both halves are opened whatever they hold: ML-KEM answers a changed ciphertext with another secret,
            // never with an error, so what is wrong shows only where the sealed bytes do not open. The seed is expanded
            // before anything is awaited: a page that forgets the key meanwhile does not make a good wrap look bad.
            async decapsulate(suite, key, output) {
                const { k, seed, agreement, publicKey: own } = secretOf(key);
                const sent = kemOutput(k, output);
                const oneTimePoint = sent.subarray(k.ciphertext);
                const held = [lib.shake256(seed, { dkLen: k.kemSeed })];
                try {
                    const { secretKey } = lib[k.kem].keygen(held[0]);
                    held.push(secretKey);
                    const agreed = await agree(curveOf(k), agreement, oneTimePoint);
                    held.push(agreed);
                    const kemSecret = lib[k.kem].decapsulate(sent.subarray(0, k.ciphertext), secretKey);
                    held.push(kemSecret);
                    return combine(k, kemSecret, agreed, oneTimePoint, own.subarray(k.publicKey));
                } finally {
                    for (const secret of held) secret.fill(0);
                }
            },
            // What only the holder of this key can work out, for a wrap to oneself in HPKE's mode with a pre-shared
            // key: HKDF-SHA384 of the seed, 48 bytes. The seed also feeds the key pair, by SHAKE-256: no other
            // derivation may take it, so no other label is taken here. The seed is copied before any wait.
            async pskOf(suite, key, label) {
                if (label !== KNOWN_ANSWERS.mlkem1024P384.pskLabel) throw new TypeError('no label of this derivation');
                const seed = secretOf(key).seed.slice();
                try {
                    const base = await subtle().importKey('raw', seed, 'HKDF', false, ['deriveBits']);
                    return new Uint8Array(await subtle().deriveBits(
                        { name: 'HKDF', hash: 'SHA-384', salt: new Uint8Array(0), info: ascii(label) }, base, 384));
                } finally {
                    seed.fill(0);
                }
            },
            // A classical P-384 private key that is stored beside a hybrid seed has one form, so that two readers
            // never take two keys from the same bytes. Reading works the point out from the scalar and compares the
            // whole encoding; writing makes that encoding from a key the platform wrote out in its own way.
            async classicalFromPkcs8(suite, given) {
                const curve = curveOf(kemOf(suite));
                const der = octets(given);
                const from = hex(curve.pkcs8).length;
                const scalar = der.slice(from, from + curve.coordinate);
                let form = null;
                try {
                    if (scalar.length !== curve.coordinate || !scalarInRange(scalar, hex(curve.order))) {
                        throw notAKey('not a P-384 private key');
                    }
                    const { point, key } = await pairOf(curve, scalar);
                    form = pkcs8Of(curve, scalar, point);
                    if (!same(form, der)) throw notAKey('not the one form of this key');
                    return { publicKey: point, privateKey: key };
                } finally {
                    scalar.fill(0);
                    if (form) form.fill(0);
                }
            },
            async classicalToPkcs8(suite, given) {
                const curve = curveOf(kemOf(suite));
                return withScalar(curve, octets(given),
                    async scalar => pkcs8Of(curve, scalar, (await pairOf(curve, scalar)).point));
            },
            async selfTest() {
                const a = KNOWN_ANSWERS.mlkem1024P384;
                const p = KNOWN_ANSWERS.p384;
                const suite = provider.suites()[0];
                const k = kemOf(suite);
                const curve = curveOf(k);
                const digest = bytes => subtle().digest('SHA-384', bytes);
                expect(same(await pointOf(curve, hex(p.scalar)), hex(p.point)), 'the P-384 point of a scalar');
                const wide = lib.shake256(hex(a.seed), { dkLen: k.kemSeed + curve.coordinate });
                expect(same(wide.subarray(k.kemSeed), hex(a.scalar)), 'SHAKE256');
                const key = await fromSeed(k, hex(a.seed));
                const recipient = provider.publicOf(suite, key);
                expect(same(await digest(recipient), hex(a.publicKeySha384)), 'the hybrid public key of a seed');
                const oneTime = await pairOf(curve, hex(a.oneTimeScalar));
                const sent = await encapsulateWith(k, publicKey(k, recipient), hex(a.message), oneTime);
                expect(same(await digest(sent.kemOutput), hex(a.kemOutputSha384)), 'the hybrid KEM output');
                expect(same(sent.shared, hex(a.shared)), 'the hybrid KEM sending');
                expect(same(await provider.decapsulate(suite, key, sent.kemOutput), hex(a.shared)),
                    'the hybrid KEM receiving');
                const changed = sent.kemOutput.slice();
                changed[0] ^= 0x01;
                expect(same(await provider.decapsulate(suite, key, changed), hex(a.rejected)),
                    'the hybrid KEM receiving a changed output');
                const fresh = await provider.encapsulate(suite, recipient, () => hex(a.message));
                expect(same(await provider.decapsulate(suite, key, fresh.kemOutput), fresh.shared),
                    'a hybrid KEM output with a fresh pair');
                expect(same(await provider.pskOf(suite, key, a.pskLabel), hex(a.psk)), 'the pre-shared key of a seed');
                provider.forget(suite, key);
            },
        };
        return provider;
    }

    function kdfParams(k, params) {
        const p = params || {};
        if (k.name === 'HKDF') return { name: 'HKDF', hash: k.hash, salt: p.salt, info: p.info };
        return { name: 'PBKDF2', hash: k.hash, salt: p.salt, iterations: p.iterations };
    }

    function registry() {
        if (!Suites || !Suites.registry) throw new TypeError('the suite registry is not loaded');
        return Suites.registry;
    }

    function keySuites() {
        return registry().ofKind('key').filter(s => s.usable);
    }

    function componentsOf(suite, role) {
        return Array.from(suite.components.filter(c => c.role === role), c => c.alg);
    }

    function hybridKeySuites() {
        return Array.from(
            keySuites().filter(s => Object.prototype.hasOwnProperty.call(HYBRID_KEMS, kemAlgorithmOf(s))), s => s.name);
    }

    function kemAlgorithmOf(suiteName) {
        const suite = typeof suiteName === 'string' ? registry().byName(suiteName) : suiteName;
        const algs = componentsOf(suite, 'kem');
        if (algs.length !== 1) throw new TypeError(`${suite.name} has no single kem component`);
        return algs[0];
    }

    function defaultUnavailable(operation, cause) {
        const error = new Error(`CryptoError(CRYPTO_UNAVAILABLE@${operation})`);
        error.name = 'CryptoError';
        error.code = 'CRYPTO_UNAVAILABLE';
        error.operation = operation;
        error.isCryptoError = true;
        if (cause !== undefined) error.cause = cause;
        return error;
    }

    /**
     * The provider set one crypto module instance uses.
     *
     * options.subtle       the accessor for the platform's SubtleCrypto; it throws when there is none,
     *                      and that error reaches the caller unchanged.
     * options.pq           () => a promise of the library with ML-KEM and SHA-3 (static/js/vendor/noble), asked
     *                      for when the hybrid key type is first used. Without it that key type is unavailable
     *                      and everything else works.
     * options.unavailable  (operation, cause) => the error to throw when a provider is missing, failed
     *                      its self-test, or the use asks for something its suite does not have.
     * options.providers    the providers by name, each with its `family`; the ones above when not given. Tests
     *                      pass one that answers wrongly, to see it dropped.
     */
    // The library where it was loaded beside this file, as in the package. A page that fetches it later passes `pq`.
    const besideThis = () => (typeof DockVaultNoble === 'undefined' ? null : DockVaultNoble);

    function createSet(options) {
        const o = options || {};
        if (typeof o.subtle !== 'function') throw new TypeError('a provider set needs a subtle accessor');
        const unavailable = typeof o.unavailable === 'function' ? o.unavailable : defaultUnavailable;
        // Without the registry no use can be resolved: a page that did not load it fails closed.
        if (!Suites || !Suites.registry) throw unavailable('provider.registry');
        const providers = o.providers || Object.assign(webCrypto(o.subtle),
            { 'kem-hybrid': hybrid(o.subtle, o.pq || besideThis) });
        const state = {};

        for (const p of Object.values(providers)) {
            if (!p) continue;
            for (const method of ['selfTest', 'library'].concat(INTERFACES[p.family])) {
                if (typeof p[method] !== 'function') throw new TypeError(`${p.name} has no ${method}`);
            }
        }

        // A provider checks itself once, the first time it is used. A platform with no crypto at all is
        // not a failed check: the accessor's error goes to the caller, and the check runs again later. Nor is a
        // library that did not arrive: the page may have been offline, and it is asked for again.
        function ready(slot) {
            const p = providers[slot];
            let s = state[slot];
            if (!s) {
                s = { promise: null, failed: null };
                state[slot] = s;
            }
            if (s.failed) return Promise.reject(unavailable('provider.selfTest', s.failed));
            if (s.passed) return Promise.resolve(p);
            if (!s.promise) {
                s.promise = (async () => {
                    o.subtle();
                    if (typeof p.load === 'function') {
                        try {
                            await p.load();
                        } catch (error) {
                            throw unavailable('provider.load', error);
                        }
                    }
                    try {
                        await p.selfTest();
                    } catch (error) {
                        o.subtle();     // a page whose platform crypto went away meanwhile has failed no check
                        s.failed = error;
                        throw unavailable('provider.selfTest', error);
                    }
                    s.passed = true;
                    return p;
                })();
                s.promise.catch(() => {
                    if (!s.failed) s.promise = null;
                });
            }
            return s.promise;
        }

        // A reserved suite has nothing behind it. An experimental one is for a person who chose it, and this build
        // has nowhere to choose: it neither reads nor writes one.
        function inUse(suite) {
            if (!suite.usable) throw unavailable('provider.reserved');
            if (suite.status === 'experimental') throw unavailable('provider.experimental');
            return suite;
        }

        function useOf(name) {
            if (!Object.prototype.hasOwnProperty.call(USES, name)) throw unavailable('provider.use');
            const entry = USES[name];
            let suite;
            try {
                suite = registry().byName(entry.suite);
            } catch (error) {
                throw unavailable('provider.suite', error);
            }
            return { entry, suite: inUse(suite) };
        }

        function algorithmFor(name, role) {
            const { entry, suite } = useOf(name);
            const algs = componentsOf(suite, role);
            if (algs.length === 1) return algs[0];
            if (algs.length === 0 && entry.unlisted && Object.prototype.hasOwnProperty.call(entry.unlisted, role)) {
                return entry.unlisted[role];
            }
            throw unavailable('provider.component');
        }

        function keySuiteFor(name) {
            const { suite } = useOf(name);
            let keySuite = suite;
            if (suite.kind !== 'key') {
                if (!suite.key_suite) throw unavailable('provider.keySuite');
                try {
                    keySuite = registry().byName(suite.key_suite);
                } catch (error) {
                    throw unavailable('provider.keySuite', error);
                }
            }
            return inUse(keySuite).name;
        }

        // A use is written under when neither its suite nor the key suite it names is one this build
        // only reads. The server refuses the same writes (app/core/crypto_providers/provider_set.py).
        function writable(name) {
            const { suite } = useOf(name);
            const named = suite.kind !== 'key' && suite.key_suite ? [registry().byName(suite.key_suite)] : [];
            return ![suite, ...named].some(s => READ_ONLY_STATUSES.includes(s.status));
        }

        // A provider bound to one algorithm or key suite: the same methods, less their first argument.
        // Each waits for the provider's self-test; ready() waits for it alone, so a caller can learn
        // that a provider is missing before it starts anything whose failure means something else.
        // A method that writes is refused, before anything runs, for a use this build only reads.
        function bound(use, family, first, claims) {
            const slot = Object.keys(providers).find((name) => {
                const p = providers[name];
                return p && p.family === family && claims(p).includes(first);
            });
            if (slot === undefined) throw unavailable('provider.' + family);
            const p = providers[slot];
            const out = { algorithm: first };
            for (const method of INTERFACES[family]) {
                if (method === 'suites' || method === 'algorithms') continue;
                if (CONSTANTS.includes(method)) {
                    out[method] = () => p[method](first);
                    continue;
                }
                const writes = (WRITES[family] || []).includes(method);
                out[method] = async (...args) => {
                    if (writes && !writable(use)) throw unavailable('provider.readOnly');
                    await ready(slot);
                    return p[method](first, ...args);
                };
            }
            out.ready = async () => {
                await ready(slot);
                return out;
            };
            return Object.freeze(out);
        }

        const set = {
            // The name of the suite a use has, for a digest whose label is that name.
            suiteName: use => useOf(use).suite.name,
            // Whether this build writes under a use, for a caller that must know before it begins something.
            writable: use => writable(use),
            kem: use => bound(use, 'kem', keySuiteFor(use), p => p.suites()),
            hybridKem: use => bound(use, 'kem-hybrid', keySuiteFor(use), p => p.suites()),
            kdf: use => bound(use, 'kdf', algorithmFor(use, 'kdf'), p => p.algorithms()),
            mac: use => bound(use, 'mac', algorithmFor(use, 'mac'), p => p.algorithms()),
            aead: use => bound(use, 'aead', algorithmFor(use, 'aead'), p => p.algorithms()),
            keyWrap: use => bound(use, 'key-wrap', algorithmFor(use, 'key-wrap'), p => p.algorithms()),
            hash: use => bound(use, 'hash', algorithmFor(use, 'hash'), p => p.algorithms()),
            // Run every provider's self-test now, and say how each went. Never throws.
            async report() {
                const out = [];
                for (const slot of Object.keys(providers)) {
                    const p = providers[slot];
                    if (!p) continue;
                    let result = 'passed';
                    try {
                        await ready(slot);
                    } catch (error) {
                        result = state[slot] && state[slot].failed ? 'failed' : 'unavailable';
                    }
                    out.push({ family: p.family, name: p.name, library: p.library().join(' '), result });
                }
                return out;
            },
        };
        return Object.freeze(set);
    }

    return Object.freeze({
        INTERFACES, WRITES, READ_ONLY_STATUSES, USES, KNOWN_ANSWERS, SelfTestFailed, webCrypto, hybrid, createSet,
    });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = CryptoProviders;
}
