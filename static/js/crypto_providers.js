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
 * The WebCrypto provider is the only provider. Each of its families checks itself against published
 * known answers the first time it is used; a family that gives a wrong answer, or throws, is dropped,
 * and from then on every operation that needs it fails closed, with CRYPTO_UNAVAILABLE. Nothing falls
 * back to something else. The checks use no randomness and generate no key, so a page that fixes its
 * random source in a test sees the same draws it saw before.
 *
 * Keys cross this interface as the platform's key handles, never as bytes, so a key that should not
 * leave the page never does: every handle keeps the extractability and the usages its caller asked
 * for. Bytes cross it where the caller had bytes already: key-agreement secrets, derivation input,
 * plaintext, ciphertext and public points.
 *
 * Nothing here fixes what is random. The one random source a page has stays the module's own gate,
 * and a test replaces the platform's sources from outside; there is no hook to pass one in.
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
            'publicOfPrivate',
        ]),
        kdf: Object.freeze(['algorithms', 'derive', 'deriveKey']),
        mac: Object.freeze(['algorithms', 'importRaw', 'compute']),
        aead: Object.freeze(['algorithms', 'generate', 'importRaw', 'exportRaw', 'seal', 'open']),
        'key-wrap': Object.freeze(['algorithms', 'wrap', 'unwrap']),
        hash: Object.freeze(['algorithms', 'digest']),
    });
    // Methods that answer a fixed fact about the algorithm, without the platform: not awaited.
    const CONSTANTS = Object.freeze(['kemOutputLength']);
    // Methods that make something new under a suite. All others read what is already there.
    const WRITES = Object.freeze({
        kem: Object.freeze(['generate', 'encapsulate']),
        aead: Object.freeze(['generate', 'seal']),
        'key-wrap': Object.freeze(['wrap']),
    });
    // The registry statuses under which this build reads a suite and writes nothing under it.
    const READ_ONLY_STATUSES = Object.freeze(['legacy-read-only', 'disabled']);

    // The suite of each place the browser's crypto module uses a provider. A use names its suite
    // here, once; the module names uses, never suites.
    //
    // UNLISTED names an algorithm a use runs that its suite's entry does not list as a component.
    // Each is what the code did before any provider existed; the entry is not changed here, because
    // a suite in use never changes meaning.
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
        'check.dek': { suite: 'dv-keycheck-dek-v1' },
        // The tag is a MAC over a digest of what the rotation installs.
        'check.lineage': { suite: 'dv-keycheck-lineage-v1', unlisted: { hash: 'SHA-256' } },
        fingerprint: { suite: 'dv-fingerprint-p384-raw-sha256' },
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
        }),
    });
    const KDFS = Object.freeze({
        'HKDF-SHA256': Object.freeze({ name: 'HKDF', hash: 'SHA-256' }),
        'PBKDF2-HMAC-SHA256': Object.freeze({ name: 'PBKDF2', hash: 'SHA-256' }),
    });
    const MACS = Object.freeze({ 'HMAC-SHA256': Object.freeze({ name: 'HMAC', hash: 'SHA-256' }) });
    const AEADS = Object.freeze({
        'AES-256-GCM': Object.freeze({ name: 'AES-GCM', length: 256, tagLength: 128, nonce: 12 }),
    });
    const KEY_WRAPS = Object.freeze({ 'AES-256 key wrap': Object.freeze({ name: 'AES-KW', length: 256 }) });
    const HASHES = Object.freeze({ 'SHA-256': 'SHA-256' });

    // What a derived or unwrapped key is made as: an algorithm of one of the families above.
    function keyAlgorithm(as) {
        if (AEADS[as]) return { name: AEADS[as].name, length: AEADS[as].length };
        if (KEY_WRAPS[as]) return { name: KEY_WRAPS[as].name, length: KEY_WRAPS[as].length };
        if (MACS[as]) return { name: MACS[as].name, hash: MACS[as].hash, length: 256 };
        throw new TypeError(`no key algorithm ${as}`);
    }

    const octets = value => (ArrayBuffer.isView(value)
        ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value));
    const unb64url = value => Uint8Array.from(
        atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

    // Every public point is checked here before the platform is given it: 0x04, then two whole coordinates below
    // the field's prime that satisfy the curve's equation. Not every engine checks this at import: one takes a
    // point off the curve and agrees a key with it, which can give away the private key it is used with. The
    // point at infinity has no such encoding, and a compressed point is refused. The curve's cofactor is 1, so a
    // point on it is in the group. Points are public, so arithmetic whose time depends on them gives nothing away.
    function checkPoint(curve, bytes) {
        if (bytes.length !== curve.point || bytes[0] !== 0x04) {
            throw new TypeError(`a ${curve.namedCurve} point is ${curve.point} bytes, uncompressed`);
        }
        // BigInt is called here, never written as a literal: a browser without it then loses this family alone, and
        // does not fail to read the file.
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

    // The public half of a private key, as the platform writes it out: the point the key came with, which an
    // engine may have taken from the key's encoding without a check.
    function checkJwk(curve, jwk) {
        const point = new Uint8Array(curve.point);
        point[0] = 0x04;
        [jwk.x, jwk.y].forEach((value, i) => {
            const raw = unb64url(value);
            if (raw.length > curve.coordinate) throw new TypeError('a coordinate is too long');
            point.set(raw, 1 + (i + 1) * curve.coordinate - raw.length);
        });
        checkPoint(curve, point);
    }

    function known(table, alg) {
        if (!Object.prototype.hasOwnProperty.call(table, alg)) throw new TypeError(`not implemented: ${alg}`);
        return table[alg];
    }

    // The WebCrypto provider, one object per family. `subtle` is the page's accessor: it returns the
    // platform's SubtleCrypto, or throws when the page has none.
    function webCrypto(subtle) {
        const library = () => ['WebCrypto', 'platform'];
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
            privateFromPkcs8: (suite, der, extractable, usages) =>
                subtle().importKey('pkcs8', der, ecdh(suite), extractable, usages),
            privateToPkcs8: (suite, key) => subtle().exportKey('pkcs8', key),
            // The platform cannot read a public key off a private one directly: the private key must
            // be extractable, and its public half is carried over as a JWK.
            async publicOfPrivate(suite, privateKey) {
                const jwk = await subtle().exportKey('jwk', privateKey);
                checkJwk(curveOf(suite), jwk);
                return subtle().importKey(
                    'jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, ecdh(suite), true, []);
            },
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
            algorithms: () => Object.keys(KDFS),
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

        const mac = {
            name: 'webcrypto-hmac', family: 'mac', library,
            algorithms: () => Object.keys(MACS),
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
            algorithms: () => Object.keys(HASHES),
            digest: (alg, bytes) => subtle().digest(known(HASHES, alg), bytes),
            async selfTest() {
                const s = KNOWN_ANSWERS.sha256;
                expect(same(await hash.digest('SHA-256', ascii(s.message)), hex(s.digest)), 'SHA-256');
            },
        };

        return { kem, kdf, mac, aead, 'key-wrap': keyWrap, hash };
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
     * options.unavailable  (operation, cause) => the error to throw when a provider is missing, failed
     *                      its self-test, or the use asks for something its suite does not have.
     * options.providers    the providers by family; the WebCrypto provider when not given. Tests pass
     *                      one that answers wrongly, to see it dropped.
     */
    function createSet(options) {
        const o = options || {};
        if (typeof o.subtle !== 'function') throw new TypeError('a provider set needs a subtle accessor');
        const unavailable = typeof o.unavailable === 'function' ? o.unavailable : defaultUnavailable;
        // Without the registry no use can be resolved: a page that did not load it fails closed.
        if (!Suites || !Suites.registry) throw unavailable('provider.registry');
        const providers = o.providers || webCrypto(o.subtle);
        const state = {};

        for (const family of Object.keys(INTERFACES)) {
            const p = providers[family];
            if (!p) continue;
            for (const method of ['selfTest', 'library'].concat(INTERFACES[family])) {
                if (typeof p[method] !== 'function') throw new TypeError(`${p.name} has no ${method}`);
            }
        }

        // A family checks itself once, the first time it is used. A platform with no crypto at all is
        // not a failed check: the accessor's error goes to the caller, and the check runs again later.
        function ready(family) {
            const p = providers[family];
            if (!p) return Promise.reject(unavailable('provider.' + family));
            let s = state[family];
            if (!s) {
                s = { promise: null, failed: null };
                state[family] = s;
            }
            if (s.failed) return Promise.reject(unavailable('provider.selfTest', s.failed));
            if (s.passed) return Promise.resolve(p);
            if (!s.promise) {
                s.promise = (async () => {
                    o.subtle();
                    try {
                        await p.selfTest();
                    } catch (error) {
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

        function useOf(name) {
            if (!Object.prototype.hasOwnProperty.call(USES, name)) throw unavailable('provider.use');
            const entry = USES[name];
            let suite;
            try {
                suite = registry().byName(entry.suite);
            } catch (error) {
                throw unavailable('provider.suite', error);
            }
            if (!suite.usable) throw unavailable('provider.reserved');
            return { entry, suite };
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
            if (!keySuite.usable) throw unavailable('provider.reserved');
            return keySuite.name;
        }

        // A use is written under when neither its suite nor the key suite it names is one this build
        // only reads. The server refuses the same writes (app/core/crypto_providers/provider_set.py).
        function writable(name) {
            const { suite } = useOf(name);
            const named = suite.kind !== 'key' && suite.key_suite ? [registry().byName(suite.key_suite)] : [];
            return ![suite, ...named].some(s => READ_ONLY_STATUSES.includes(s.status));
        }

        // A provider bound to one algorithm or key suite: the same methods, less their first argument.
        // Each waits for the family's self-test; ready() waits for it alone, so a caller can learn
        // that a provider is missing before it starts anything whose failure means something else.
        // A method that writes is refused, before anything runs, for a use this build only reads.
        function bound(use, family, first, claims) {
            const p = providers[family];
            if (!p || !claims(p).includes(first)) throw unavailable('provider.' + family);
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
                    await ready(family);
                    return p[method](first, ...args);
                };
            }
            out.ready = async () => {
                await ready(family);
                return out;
            };
            return Object.freeze(out);
        }

        const set = {
            kem: use => bound(use, 'kem', keySuiteFor(use), p => p.suites()),
            kdf: use => bound(use, 'kdf', algorithmFor(use, 'kdf'), p => p.algorithms()),
            mac: use => bound(use, 'mac', algorithmFor(use, 'mac'), p => p.algorithms()),
            aead: use => bound(use, 'aead', algorithmFor(use, 'aead'), p => p.algorithms()),
            keyWrap: use => bound(use, 'key-wrap', algorithmFor(use, 'key-wrap'), p => p.algorithms()),
            hash: use => bound(use, 'hash', algorithmFor(use, 'hash'), p => p.algorithms()),
            // Run every family's self-test now, and say how each went. Never throws.
            async report() {
                const out = [];
                for (const family of Object.keys(INTERFACES)) {
                    const p = providers[family];
                    if (!p) continue;
                    let result = 'passed';
                    try {
                        await ready(family);
                    } catch (error) {
                        result = state[family] && state[family].failed ? 'failed' : 'unavailable';
                    }
                    out.push({ family, name: p.name, library: p.library().join(' '), result });
                }
                return out;
            },
        };
        return Object.freeze(set);
    }

    return Object.freeze({
        INTERFACES, WRITES, READ_ONLY_STATUSES, USES, KNOWN_ANSWERS, SelfTestFailed, webCrypto, createSet,
    });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = CryptoProviders;
}
