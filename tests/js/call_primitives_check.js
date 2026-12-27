#!/usr/bin/env node
'use strict';

// What static/js/call_primitives.js promises, asked of the page's own files (call_page_functions.js). It prints one
// JSON object; tests/test_call_primitives.py reads it. Its answers:
//
//   shape        the names of the functions, and what a later script of the page can change of them
//   published    the published answers of HKDF-SHA384, SHA-384 and AES-256-GCM, asked through the functions
//   between      what one page sealed opened by another page, and by the tests' own functions, both ways
//   refused      what is no public key; what does not open; a key of another page, and one that was forgotten
//   handle       what a private key shows
//   copies       each function with every input overwritten the moment it was called
//   kinds        what each function says to something that is no Uint8Array
//   answers      whether two answers share memory, or one stays in the page after its caller overwrites it
//   wiped        of the copies that hold a secret: how many were made, and how many still hold it afterwards
//   loading      when the library is asked for: before ready(), by two at once, after one that failed
//   lies         a platform or a library that computes wrongly, one step at a time: what ready() says, and says again
//   late         what sealTo says to a library whose text has another length once ready() found it right
//   registry     what ready() says with one suite of a call, or the type of its key, taken out of use
//   parts        what the page has where one of the files this one stands on did not load
const path = require('path');
const nodeCrypto = require('crypto');
const { pageFunctions, noble } = require('./call_page_functions.js');

const { subtle } = nodeCrypto.webcrypto;
const ROOT = path.resolve(__dirname, '../..');
const raw = (value) => Uint8Array.from(Buffer.from(value, 'hex'));
const hex = (value) => Buffer.from(value).toString('hex');
const ascii = (value) => new TextEncoder().encode(value);
const some = (length) => Uint8Array.from(nodeCrypto.randomBytes(length));
const flipped = (value, at) => { const out = value.slice(); out[at] ^= 1; return out; };
const why = (work) => Promise.resolve().then(work).then(() => 'done', (e) => (e.code ? `${e.code} @${e.operation}` : e.name));

const out = {};

// The tests' own functions, as the browser tests had them.
const own = (() => {
    const fs = require('fs');
    const vm = require('vm');
    const page = { crypto: nodeCrypto.webcrypto, TextEncoder, Uint8Array, ArrayBuffer };
    page.window = page;
    vm.createContext(page);
    for (const file of ['vendor/noble-hybrid-test.js', 'call_primitives.js']) {
        vm.runInContext(fs.readFileSync(path.join(ROOT, 'tests/js', file), 'utf8'), page, { filename: file });
    }
    return page.CallPrimitives;
})();

async function shape() {
    const { window, functions } = pageFunctions();
    const described = Object.getOwnPropertyDescriptor(window, 'CallPrimitives');
    const vm = require('vm');
    const change = (code) => {
        try { vm.runInContext(`'use strict'; ${code}`, window); return 'changed'; } catch (e) { return e.name; }
    };
    return {
        names: Object.keys(functions).sort(),
        frozen: Object.isFrozen(functions), writable: described.writable, configurable: described.configurable,
        another: change('window.CallPrimitives = {}'), again: change(
            "Object.defineProperty(window, 'CallPrimitives', { value: {} })"),
        one: change('window.CallPrimitives.sealTo = () => null'),
    };
}

async function published() {
    const { functions } = pageFunctions();
    const kat = require(path.join(ROOT, 'static/js/crypto_providers.js')).KNOWN_ANSWERS;
    const h = kat.hkdfSha384;
    const g = kat.aes256Gcm;
    const hkdf = hex(await functions.hkdfSha384(raw(h.ikm), raw(h.salt), raw(h.info), h.okm.length / 2));
    // The published AES case has no associated data, and so has a call.
    const sealed = hex(await functions.aesGcmSeal(raw(g.key), raw(g.nonce), raw(g.plaintext)));
    const opened = hex(await functions.aesGcmOpen(raw(g.key), raw(g.nonce), raw(g.sealed)));
    return {
        hkdf: hkdf === h.okm, sealed: sealed === g.sealed, opened: opened === g.plaintext,
        sha384: hex(await functions.sha384(ascii('abc'))),
        lengths: [1, 12, 32, 48].map((n) => functions.random(n).length),
        different: hex(functions.random(32)) !== hex(functions.random(32)),
    };
}

async function between() {
    const sides = { page: pageFunctions().functions, other: pageFunctions().functions, tests: own };
    const got = {};
    for (const [from, a] of Object.entries(sides)) {
        for (const [to, b] of Object.entries(sides)) {
            const { publicKey, privateKey } = await b.newKeyPair();
            const half = some(32);
            const info = some(61);
            const sealed = await a.sealTo(publicKey, info, half);
            got[`${from} to ${to}`] = [sealed.length, hex(await b.openFrom(privateKey, info, sealed)) === hex(half)];
        }
    }
    return got;
}

async function refused() {
    const { functions } = pageFunctions();
    const other = pageFunctions().functions;
    const { publicKey, privateKey } = await functions.newKeyPair();
    const info = some(61);
    const half = some(32);
    const seal = (key) => why(() => functions.sealTo(key, info, half));
    // A coefficient of ML-KEM that is not below the modulus, a point that is not on the curve.
    const tooLarge = publicKey.slice();
    tooLarge[0] = 0xff; tooLarge[1] |= 0x0f;
    const compressed = publicKey.slice();
    compressed[1568] = 2;
    const sealed = await functions.sealTo(publicKey, info, half);
    const open = (key, about, value) => why(() => functions.openFrom(key, about, value));
    const got = {
        keys: {
            good: await seal(publicKey), short: await seal(publicKey.slice(0, 1664)), nothing: await seal(new Uint8Array(0)),
            long: await seal(Uint8Array.from([...publicKey, 0])), coefficient: await seal(tooLarge),
            offTheCurve: await seal(flipped(publicKey, 1664)), compressed: await seal(compressed),
        },
        opens: {
            good: await open(privateKey, info, sealed), otherInfo: await open(privateKey, flipped(info, 60), sealed),
            mlkem: await open(privateKey, info, flipped(sealed, 3)), point: await open(privateKey, info, flipped(sealed, 1660)),
            value: await open(privateKey, info, flipped(sealed, 1666)), tag: await open(privateKey, info, flipped(sealed, 1712)),
            short: await open(privateKey, info, sealed.slice(0, 100)), nothing: await open(privateKey, info, new Uint8Array(0)),
            otherKey: await open((await functions.newKeyPair()).privateKey, info, sealed),
            aes: await why(() => functions.aesGcmOpen(some(32), some(12), some(48))),
            nonce: await why(() => functions.aesGcmSeal(some(32), some(16), some(48))),
        },
        elsewhere: await why(() => other.openFrom(privateKey, info, sealed)),
    };
    // Asked for while the key is still in use elsewhere: what was begun ends well.
    const underWay = functions.openFrom(privateKey, info, sealed);
    await functions.forget(privateKey);
    got.underWay = await why(() => underWay);
    got.forgotten = await open(privateKey, info, sealed);
    got.twice = await why(() => functions.forget(privateKey));
    return got;
}

async function handle() {
    const { functions } = pageFunctions();
    const { publicKey, privateKey } = await functions.newKeyPair();
    let cloned;
    try { cloned = Object.keys(structuredClone(privateKey)); } catch (e) { cloned = e.name; }
    return {
        type: typeof privateKey, own: Reflect.ownKeys(privateKey).length, json: JSON.stringify(privateKey), cloned,
        frozen: Object.isFrozen(privateKey), publicKey: publicKey.length,
    };
}

// Each function is called and then, before anything else runs, everything it was given is overwritten.
async function copies() {
    const { functions } = pageFunctions();
    await functions.ready();
    const { publicKey, privateKey } = await functions.newKeyPair();
    const calls = {
        sha384: [some(200)], hkdfSha384: [some(64), some(48), some(20), 32], aesGcmSeal: [some(32), some(12), some(32)],
    };
    const got = {};
    const later = async (name, given, args) => {
        const asked = functions[name](...args);
        given.forEach((one) => one.fill(0xee));
        return asked;
    };
    for (const [name, args] of Object.entries(calls)) {
        const good = await functions[name](...args.map((one) => (one.slice ? one.slice() : one)));
        const mine = args.map((one) => (one.slice ? one.slice() : one));
        got[name] = hex(await later(name, mine.filter((one) => one.slice), mine)) === hex(good);
    }
    const [key, nonce, plain] = [some(32), some(12), some(32)];
    const sealed = await functions.aesGcmSeal(key, nonce, plain);
    const given = [key.slice(), nonce.slice(), sealed.slice()];
    got.aesGcmOpen = hex(await later('aesGcmOpen', given, given)) === hex(plain);
    const info = some(61);
    const half = some(32);
    const to = [publicKey.slice(), info.slice(), half.slice()];
    const box = await later('sealTo', to, to);
    got.sealTo = hex(await functions.openFrom(privateKey, info, box)) === hex(half);
    const from = [info.slice(), box.slice()];
    got.openFrom = hex(await later('openFrom', from, [privateKey, ...from])) === hex(half);
    // And they change nothing that was given to them.
    const kept = [publicKey.slice(), info.slice(), half.slice()];
    await functions.sealTo(...kept);
    got.leaves = hex(kept[0]) === hex(publicKey) && hex(kept[1]) === hex(info) && hex(kept[2]) === hex(half);
    return got;
}

// What is no Uint8Array would be read as nothing, as zeros or cut short, and a secret of zeros opens to everybody.
async function kinds() {
    const { functions } = pageFunctions();
    const { publicKey, privateKey } = await functions.newKeyPair();
    const sealed = await functions.sealTo(publicKey, some(61), some(32));
    const wrong = [some(32).buffer, new DataView(new ArrayBuffer(32)), 'a'.repeat(32), 32, { length: 32 }, null,
        undefined, new Uint16Array(32), Array(32).fill(7)];
    const asks = [
        (x) => functions.sha384(x),
        (x) => functions.hkdfSha384(x, some(48), some(20), 32), (x) => functions.hkdfSha384(some(64), x, some(20), 32),
        (x) => functions.hkdfSha384(some(64), some(48), x, 32),
        (x) => functions.aesGcmSeal(x, some(12), some(32)), (x) => functions.aesGcmSeal(some(32), x, some(32)),
        (x) => functions.aesGcmSeal(some(32), some(12), x),
        (x) => functions.aesGcmOpen(x, some(12), some(48)), (x) => functions.aesGcmOpen(some(32), x, some(48)),
        (x) => functions.aesGcmOpen(some(32), some(12), x),
        (x) => functions.sealTo(x, some(61), some(32)), (x) => functions.sealTo(publicKey, x, some(32)),
        (x) => functions.sealTo(publicKey, some(61), x),
        (x) => functions.openFrom(privateKey, x, sealed), (x) => functions.openFrom(privateKey, some(61), x),
    ];
    const got = [];
    for (const [n, ask] of asks.entries()) {
        for (const [m, x] of wrong.entries()) {
            const said = await why(() => ask(x));
            if (said !== 'TypeError') got.push([n, m, said]);
        }
    }
    return { asked: asks.length * wrong.length, taken: got };
}

async function answers() {
    const { functions } = pageFunctions();
    const { publicKey, privateKey } = await functions.newKeyPair();
    const info = some(61);
    const half = some(32);
    const sealed = await functions.sealTo(publicKey, info, half);
    const first = await functions.openFrom(privateKey, info, sealed);
    first.fill(0);
    const pairs = {
        random: [functions.random(32), functions.random(32)],
        sha384: [await functions.sha384(half), await functions.sha384(half)],
        openFrom: [first, await functions.openFrom(privateKey, info, sealed)],
    };
    publicKey.fill(0);
    return {
        apart: Object.values(pairs).every(([a, b]) => a.buffer !== b.buffer && a.byteOffset === 0
            && a.buffer.byteLength === a.length),
        again: hex(pairs.openFrom[1]) === hex(half), whole: hex(await functions.sha384(half)) === hex(pairs.sha384[1]),
    };
}

// The platform is handed the copies: each that holds one of these secrets is looked at once the work is done. So is the
// secret HPKE seals and opens with, which it is handed as the salt of a derivation.
async function wiped() {
    const secrets = new Set();
    const seen = [];
    const salts = [];
    const keep = (value) => {
        const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : value;
        if (bytes && ArrayBuffer.isView(bytes) && secrets.has(hex(bytes))) seen.push(bytes);
    };
    const watched = new Proxy(subtle, {
        get(target, name) {
            const value = target[name];
            if (typeof value !== 'function') return value;
            return (...args) => {
                args.forEach(keep);
                if (args[0] && args[0].salt) salts.push(args[0].salt);
                return value.apply(target, args);
            };
        },
    });
    const { functions } = pageFunctions({ subtle: watched });
    await functions.ready();
    const mine = [some(64), some(32), some(32), some(32)];
    mine.forEach((one) => secrets.add(hex(one)));
    const [ikm, key, plain, half] = mine;
    await functions.hkdfSha384(ikm, some(48), some(20), 32);
    await functions.aesGcmSeal(key, some(12), plain);
    const { publicKey, privateKey } = await functions.newKeyPair();
    salts.length = 0;
    const sealed = await functions.sealTo(publicKey, some(61), half);
    await why(() => functions.openFrom(privateKey, some(61), sealed));
    return {
        shared: salts.length, sharedLeft: salts.filter((one) => new Uint8Array(one).some((byte) => byte)).length,
        copies: seen.length, left: seen.filter((one) => secrets.has(hex(one)) && !mine.includes(one)).length,
        given: seen.filter((one) => mine.includes(one)).length,
    };
}

async function loading() {
    const got = {};
    const one = pageFunctions();
    got.before = one.loads;
    await one.functions.sha384(some(10));
    got.hash = one.loads;
    await Promise.all([one.functions.ready(), one.functions.ready()]);
    got.after = one.loads;
    await one.functions.ready();
    got.again = one.loads;

    let there = false;
    const two = pageFunctions({ load: (library) => {
        if (!there) throw new Error('the network is gone');
        return library;
    } });
    got.failed = [await why(() => two.functions.ready()), await why(() => two.functions.newKeyPair())];
    there = true;
    got.later = await why(() => two.functions.ready());
    got.works = await why(() => two.functions.newKeyPair());
    got.none = await why(() => pageFunctions({ load: () => ({}) }).functions.ready());
    return got;
}

// One wrong answer of the platform or of the library: never found by a call, only by the check before it.
async function lies() {
    const spoiled = (name, when) => new Proxy(subtle, {
        get(target, what) {
            const value = target[what];
            if (typeof value !== 'function') return value;
            return async (...args) => {
                const answer = await value.apply(target, args);
                if (what !== name || !(answer instanceof ArrayBuffer) || !when(args)) return answer;
                const bytes = new Uint8Array(answer);
                bytes[0] ^= 1;
                return answer;
            };
        },
    });
    const algorithm = (args) => (typeof args[0] === 'string' ? args[0] : args[0].name);
    const cases = {
        'SHA-384': { subtle: spoiled('digest', (a) => algorithm(a) === 'SHA-384') },
        'HKDF-SHA384': { subtle: spoiled('deriveBits', (a) => algorithm(a) === 'HKDF') },
        'HMAC-SHA384': { subtle: spoiled('sign', () => true) },
        'AES-256-GCM seals': { subtle: spoiled('encrypt', () => true) },
        'AES-256-GCM opens': { subtle: spoiled('decrypt', () => true) },
        'ECDH P-384': { subtle: spoiled('deriveBits', (a) => algorithm(a) === 'ECDH') },
        'ML-KEM-1024': { load: (library) => ({ ...library, ml_kem1024: { ...library.ml_kem1024,
            decapsulate: (...a) => { const k = library.ml_kem1024.decapsulate(...a); k[0] ^= 1; return k; } } }) },
        'SHA3-256': { load: (library) => ({ ...library, sha3_256: (...a) => {
            const h = library.sha3_256(...a); h[0] ^= 1; return h; } }) },
    };
    const got = {};
    for (const [name, wrong] of Object.entries(cases)) {
        const { functions } = pageFunctions(wrong);
        got[name] = [await why(() => functions.ready()), await why(() => functions.ready())];
    }
    return got;
}

// The library answers rightly while it is checked, and wrongly afterwards: such a half is not sent.
async function late() {
    const got = {};
    for (const [name, spoil] of Object.entries({
        right: (text) => text, short: (text) => text.slice(0, -1), long: (text) => Uint8Array.from([...text, 0]),
        none: () => new Uint8Array(0),
    })) {
        let checked = false;
        const { functions } = pageFunctions({ load: (library) => ({ ...library, ml_kem1024: { ...library.ml_kem1024,
            encapsulate: (...a) => {
                const answer = library.ml_kem1024.encapsulate(...a);
                return checked ? { ...answer, cipherText: spoil(answer.cipherText) } : answer;
            } } }) });
        const { publicKey } = await functions.newKeyPair();
        await functions.ready();
        checked = true;
        got[name] = await why(() => functions.sealTo(publicKey, some(61), some(32)));
    }
    return got;
}

async function registry() {
    const all = JSON.parse(require('fs').readFileSync(path.join(ROOT, 'docs/crypto-suites.json'), 'utf8')).suites;
    const mine = all.filter((suite) => suite.kind.startsWith('call-') && suite.kind !== 'call-frame').map((s) => s.name);
    const got = {};
    for (const name of [...mine, 'dv-key-mlkem1024-p384-cg']) {
        for (const status of ['legacy-read-only', 'disabled']) {
            // The entry of the page's registry, with another status.
            const suites = (text) => {
                const entry = new RegExp(`("name": ?"${name}"[^\\n]*?"status": ?")[a-z-]+(")`);
                if (!entry.test(text)) throw new Error(`no entry of ${name}`);
                return text.replace(entry, `$1${status}$2`);
            };
            got[`${name} ${status}`] = await why(() => pageFunctions({ suites }).functions.ready());
        }
    }
    return { names: mine, got };
}

async function parts() {
    const fs = require('fs');
    const vm = require('vm');
    const without = (missing) => {
        const page = { crypto: nodeCrypto.webcrypto, TextEncoder, TextDecoder, console: { log() {}, warn() {}, error() {} } };
        page.window = page;
        if (missing !== 'app.js') page.loadPqLibrary = async () => noble;
        vm.createContext(page);
        for (const file of ['crypto_suites.js', 'crypto_providers.js', 'ecc_crypto.js', 'call_primitives.js']) {
            if (file !== missing) {
                vm.runInContext(fs.readFileSync(path.join(ROOT, 'static/js', file), 'utf8'), page, { filename: file });
            }
        }
        return page.CallPrimitives;
    };
    return {
        none: typeof without(null), app: typeof without('app.js'), module: typeof without('ecc_crypto.js'),
        providers: await why(() => without('crypto_providers.js').ready()),
    };
}

(async () => {
    for (const part of [shape, published, between, refused, handle, copies, kinds, answers, wiped, loading, lies, late,
        registry, parts]) {
        out[part.name] = await part();
    }
    process.stdout.write(JSON.stringify(out));
})().catch((e) => {
    process.stderr.write(String(e && e.stack));
    process.exit(1);
});
