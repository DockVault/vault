#!/usr/bin/env node
'use strict';

// Harness for the keys of a call (static/js/call_keys.js). It reads one step on each line of standard input, as JSON,
// and prints a line for each: { "result": ... }, or { "error": ... } when the step threw. tests/test_call_keys.py
// drives it, and holds as many tabs in one process as it wants.
//
// The page hands the module its cryptography. Here that is, for each tab as it joins, one of two: the page's own
// (static/js/call_primitives.js), or one written for these tests: WebCrypto, noble's hybrid KEM from the test-only
// bundle (tests/js/vendor/noble-hybrid-test.js), and HPKE's key schedule written out below on the platform's HMAC.
//
// Steps; every byte string is hex, every tab has a name of the test's own:
//   {"do": "random", "values": [...]}                 the next random values, in order; real ones after that
//   {"do": "join", "tab", "call", "seed", "with"}     a tab joins; the seed of its key pair, or a random one; with the
//                                                     functions of the "page", or those of the "tests"
//   {"do": "begins", "tab", "call"}                   the id of a call that had none when its tab joined
//   {"do": "offer" | "again" | "close", "tab", "to", "kind", "mine"}
//   {"do": "offered" | "answered", "tab", "to", "kind", "message", "mine"}
//                                                     "mine" is the fingerprint of this tab's certificate
//   {"do": "fingerprints", "texts", "values"}         the one fingerprint of each session text, and of each of these
//   {"do": "meet", "tab", "kind", "key", "name"}      whether that public key is taken
//   {"do": "make" | "take", "tab", "message"} and {"do": "sealFor", "tab", "to"}
//   {"do": "begin", "tab", "round", "people"}, {"do": "promised" | "showed", "tab", "name", "value"}, {"do": "stop"}
//   {"do": "listed", "tab", "people"}, {"do": "heard", "tab", "round", "name", "fits"}, {"do": "state", "tab"}
//   {"do": "leave", "tab"}                            how many pairs still hold something afterwards, and whether the
//                                                     private key was given back to be forgotten
//   {"do": "count", "tab"}    how many connections the tab has counted
//   {"do": "together", "steps": [...]}                started at the same moment
//   {"do": "inTurn", "steps": [...]}                  one after the other, to stand beside others in "together"
//   {"do": "hold"}, {"do": "held"}, {"do": "letGo"}   the next key a call's secret is to be sealed with is only worked
//                                                     on once it is let go, as by a library that reads late; "held"
//                                                     waits until it is asked for
//   {"do": "zeroed"}                                  of the 32-byte values the module drew: how many are zeros now
//   {"do": "openedZeroed"}                            the same of the halves of others that it opened
//   {"do": "keysLeft"}                                how many keys it sealed or opened with, or made such a key of,
//                                                     and did not wipe
//   {"do": "holds", "tab", "to", "kind"}              whether the pair keeps a secret
//   {"do": "pass", "ms"}                              moves the module's clock
//   {"do": "orders", "runs", "seed"}                  plays so many random orders of lists, rounds and presses, and
//                                                     holds what the module says to what was really heard
// "to" is the public key of the other tab as text.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const nodeCrypto = require('crypto');

const ROOT = path.resolve(__dirname, '../..');
const CallKeys = require(path.join(ROOT, 'static/js/call_keys.js'));
const { pageFunctions } = require(path.join(ROOT, 'tests/js/call_page_functions.js'));

function load(file, name) {
    const context = { crypto: nodeCrypto.webcrypto };
    context.globalThis = context;
    vm.createContext(context);
    vm.runInContext(`${fs.readFileSync(file, 'utf8')}\n;globalThis.out = ${name};`, context, { filename: file });
    return context.out;
}
const kem = load(path.join(ROOT, 'tests/js/vendor/noble-hybrid-test.js'), 'DockVaultNobleTest').ml_kem1024_p384;

const hex = bytes => Buffer.from(bytes).toString('hex');
const raw = value => Uint8Array.from(Buffer.from(value, 'hex'));
const cat = (...parts) => Uint8Array.from(Buffer.concat(parts.map(part => Buffer.from(part))));
const ascii = value => Buffer.from(value, 'ascii');

// ---- HPKE, base mode: RFC 9180, sections 4 and 5.1, KEM 0x0051, HKDF-SHA384, AES-256-GCM ---------------------------

const SUITE = cat(ascii('HPKE'), [0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
const hmac = (key, data) => nodeCrypto.createHmac('sha384', key).update(data).digest();
const extract = (salt, label, value) => hmac(salt.length ? salt : Buffer.alloc(48),
    cat(ascii('HPKE-v1'), SUITE, ascii(label), value));
// One block of SHA-384 is enough for a key and for a nonce.
const expand = (secret, label, info, length) => hmac(secret,
    cat([0, length], ascii('HPKE-v1'), SUITE, ascii(label), info, [1])).subarray(0, length);

function schedule(shared, info) {
    const none = new Uint8Array(0);
    const context = cat([0], extract(none, 'psk_id_hash', none), extract(none, 'info_hash', info));
    const secret = extract(shared, 'secret', none);
    return { key: expand(secret, 'key', context, 32), nonce: expand(secret, 'base_nonce', context, 12) };
}
async function aes(how, key, nonce, bytes) {
    const secret = await nodeCrypto.webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, [how]);
    return new Uint8Array(await nodeCrypto.webcrypto.subtle[how]({ name: 'AES-GCM', iv: nonce }, secret, bytes));
}

// Only `pass` moves the clock, so nothing depends on how busy the computer is.
let clock = 1000;
Object.defineProperty(performance, 'now', { value: () => clock, configurable: true });

// ---- What the page hands in --------------------------------------------------------------------------------------

const queue = [];
const drawn = [];
const usedKeys = [];
const openedHalves = [];
const gate = { shut: null };
function shutGate() {
    const shut = {};
    shut.asked = new Promise(done => { shut.ask = done; });
    shut.open = new Promise(done => { shut.letGo = done; });
    gate.shut = shut;
}
function draw(length) {
    const value = queue.length ? raw(queue.shift()) : Uint8Array.from(nodeCrypto.randomBytes(length));
    if (value.length !== length) throw new Error(`the test gave ${value.length} bytes for ${length}`);
    return value;
}
const seeds = [];
const written = {
    random: async length => draw(length),
    sha384: async bytes => new Uint8Array(await nodeCrypto.webcrypto.subtle.digest('SHA-384', bytes)),
    async hkdfSha384(secret, salt, info, length) {
        const key = await nodeCrypto.webcrypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
        const how = { name: 'HKDF', hash: 'SHA-384', salt, info };
        return new Uint8Array(await nodeCrypto.webcrypto.subtle.deriveBits(how, key, length * 8));
    },
    aesGcmSeal: (key, nonce, bytes) => aes('encrypt', key, nonce, bytes),
    aesGcmOpen: (key, nonce, sealed) => aes('decrypt', key, nonce, sealed),
    async newKeyPair() {
        const seed = seeds.shift() || Uint8Array.from(nodeCrypto.randomBytes(32));
        return { publicKey: Uint8Array.from(kem.keygen(seed).publicKey), privateKey: seed };
    },
    async sealTo(publicKey, info, bytes) {
        const { cipherText, sharedSecret } = kem.encapsulate(publicKey, draw(80));
        const { key, nonce } = schedule(sharedSecret, info);
        return cat(cipherText, await aes('encrypt', key, nonce, bytes));
    },
    async openFrom(privateKey, info, sealed) {
        const { key, nonce } = schedule(kem.decapsulate(sealed.slice(0, 1665), privateKey), info);
        return aes('decrypt', key, nonce, sealed.subarray(1665));
    },
    forget: async privateKey => { privateKey.fill(0); },
    ready: async () => {},
};
// In the page a new key pair is a draw of 32 bytes from the browser's random source, which the test may give. What a seal
// draws is one value for the tests' functions, ML-KEM's 32 bytes and a scalar of P-384; the page draws the 32 bytes and
// has the browser make the one-time key of P-384. So the value given for a seal is taken apart here.
const SEAL_DRAW = 80;
const P384 = { name: 'ECDH', namedCurve: 'P-384' };
async function oneTimeKey(scalar) {
    const { subtle } = nodeCrypto.webcrypto, ecdh = nodeCrypto.createECDH('secp384r1');
    ecdh.setPrivateKey(scalar);
    const point = ecdh.getPublicKey(), url = bytes => bytes.toString('base64url');
    const jwk = { kty: 'EC', crv: 'P-384', x: url(point.subarray(1, 49)), y: url(point.subarray(49)) };
    return {
        publicKey: await subtle.importKey('jwk', jwk, P384, true, []),
        privateKey: await subtle.importKey('jwk', { ...jwk, d: url(scalar) }, P384, false, ['deriveBits']),
    };
}
const subtleOfThePage = new Proxy(nodeCrypto.webcrypto.subtle, {
    get(target, name) {
        if (name !== 'generateKey') return typeof target[name] === 'function' ? target[name].bind(target) : target[name];
        return async (...args) => {
            const given = queue.length ? Buffer.from(queue[0], 'hex') : null;
            if (!given || given.length !== SEAL_DRAW || args[0].namedCurve !== 'P-384') return target.generateKey(...args);
            queue[0] = given.subarray(0, 32).toString('hex');
            return oneTimeKey(given.subarray(32));
        };
    },
});
const seedOfThePage = [];
const ofThePage = pageFunctions({
    subtle: subtleOfThePage, random: length => (length === 32 && seedOfThePage.shift()) || draw(length),
}).functions;
const forgotten = [];

/** The functions, and what the tests ask about their use. */
const watched = functions => ({
    ...functions,
    random: async length => {
        const value = await functions.random(length);
        if (length === 32) drawn.push(value);
        return value;
    },
    async hkdfSha384(secret, salt, info, length) {
        if (Buffer.from(info).includes('dv-call-secret')) {
            usedKeys.push(secret);
            if (gate.shut) {
                gate.shut.ask();
                await gate.shut.open;
            }
        }
        return functions.hkdfSha384(secret, salt, info, length);
    },
    aesGcmSeal: (key, nonce, bytes) => { usedKeys.push(key); return functions.aesGcmSeal(key, nonce, bytes); },
    aesGcmOpen: (key, nonce, sealed) => { usedKeys.push(key); return functions.aesGcmOpen(key, nonce, sealed); },
    newKeyPair() {
        if (functions === ofThePage && seeds.length) seedOfThePage.push(seeds.shift());
        return functions.newKeyPair();
    },
    async openFrom(privateKey, info, sealed) {
        const half = await functions.openFrom(privateKey, info, sealed);
        openedHalves.push(half);
        return half;
    },
    async forget(privateKey) { forgotten.push(privateKey); await functions.forget(privateKey); },
});
const primitives = { tests: watched(written), page: watched(ofThePage) };

// ---- Random orders of what happens to a check --------------------------------------------------------------------

/** What is true of a check, worked out each time from everything that happened: the lists as they came (null for one
 *  that was refused), and each press that counts, with who it was for. The module changes a few values as it goes. */
class Truth {
    constructor() {
        this.lists = [];
        this.pressed = [];
    }

    others() {
        return (this.lists[this.lists.length - 1] || []).slice(1);
    }

    press(one, fits, round) {
        const at = this.lists.length - 1, now = { one, fits, round, at, red: this.isRed(one) };
        now.wrong = !fits && this.pressed.some((before, i) => !before.fits && (
            (before.round === round && before.one.name === one.name) || this.isOpen(before, i, one)));
        this.pressed.push(now);
    }

    /** The presses that say a number was another one, when one before had said so and was not taken back since, or was
     *  for the same round. */
    wrong() {
        return this.pressed.filter(({ wrong }) => wrong);
    }

    isRed(one) {
        return this.wrong().some(({ one: was, at }) => (was.person === one.person || was.name === one.name)
            && this.stays(was, this.lists.slice(at)));
    }

    /** Whether that a number was another one, in the press at `i`, still counts for this person or key: nobody who was
     *  not red at the time read the right number since, with both the same, or as this person with another key. */
    isOpen({ one: was }, i, one) {
        const taken = this.pressed.slice(i + 1).filter(({ one: then, fits, red }) => (
            fits && !red && then.person === was.person));
        if (taken.some(({ one: then }) => then.name === was.name)) return false;
        return one.name === was.name || (one.person === was.person && !taken.length);
    }

    /** `round` is the one whose numbers are shown now, or null. */
    stands(one, round) {
        const since = at => this.lists.slice(at);
        if (this.isRed(one)) return 'wrong';
        const same = other => ['person', 'shown', 'name'].every(what => other[what] === one[what]);
        const last = this.pressed.filter(({ one: was, at }) => (
            same(was) && since(at).every(list => list && list.some(same)))).pop();
        if (last && last.fits) return 'right';
        return last && last.round === round ? 'again' : 'not checked';
    }

    /** Whether the one who read a wrong number has been there ever since, with that key or another. */
    stays(was, lists) {
        return lists.every(list => !list || list.some(one => one.person === was.person || one.name === was.name));
    }

    call() {
        if (this.wrong().some(({ one, at }) => this.stays(one, this.lists.slice(at)))) return 'wrong';
        const others = this.others();
        return others.length && others.every(one => this.stands(one) === 'right') ? 'checked' : 'not checked';
    }
}

/** Numbers that look random and are the same for the same seed. */
function chances(seed) {
    let state = seed >>> 0;
    return below => {
        state = state + 0x6d2b79f5 >>> 0;
        let mixed = Math.imul(state ^ state >>> 15, state | 1);
        mixed ^= mixed + Math.imul(mixed ^ mixed >>> 7, mixed | 61);
        return ((mixed ^ mixed >>> 14) >>> 0) % below;
    };
}

/** A list after some change the vault may tell: people come, go, come back, and get another key, id or name. */
function changedList(others, before, make, chance) {
    const list = others.map(one => ({ ...one }));
    const pick = from => from[chance(from.length)];
    const free = (what, all) => all.filter(value => !list.some(one => one[what] === value));
    const what = chance(8);
    if (what === 0 || !list.length) return make();
    if (what === 1) return pick(before);
    const one = pick(list);
    if (what === 2) list.splice(list.indexOf(one), 1);
    if (what === 3) one.name = pick(free('name', make.names));
    if (what === 4) one.person = pick([...free('person', make.persons), one.person]);
    if (what === 5) one.shown = pick(make.shown);
    if (what > 5) {
        // Two change places: their keys, or the names they are shown under.
        const other = pick(list), swapped = what === 6 ? 'name' : 'shown';
        [one[swapped], other[swapped]] = [other[swapped], one[swapped]];
    }
    return list;
}

async function playOrders({ runs, seed }) {
    const sha384 = bytes => Uint8Array.from(nodeCrypto.createHash('sha384').update(bytes).digest());
    const random = length => Uint8Array.from(nodeCrypto.randomBytes(length));
    // No half is sealed here, so any bytes will do for a key.
    const quick = { sha384, random, newKeyPair: () => ({ publicKey: random(1665), privateKey: null }) };
    const url = bytes => Buffer.from(bytes).toString('base64url');
    const seen = {}, wrong = [];
    for (let run = 0; run < runs; run++) {
        const chance = chances(seed + run), happened = [];
        const { name, checks } = await CallKeys.join(quick, '3f2b8c1e-5d47-4a90-8e6b-0c9d1a2b3c4d');
        const self = { person: '1', shown: 'Ada', name };
        const shuffled = all => all.map(one => ({ one, at: chance(2 ** 30) }))
            .sort((a, b) => a.at - b.at).map(({ one }) => one);
        const make = () => {
            const names = shuffled(make.names), persons = shuffled(make.persons);
            return persons.slice(0, 1 + chance(3)).map((person, i) => (
                { person, shown: make.shown[chance(make.shown.length)], name: names[i] }));
        };
        Object.assign(make, {
            names: [1, 2, 3, 4, 5].map(i => url(sha384(Buffer.from(`${seed} ${run} ${i}`)))),
            persons: ['2', '3', '4', '5'], shown: ['Ben', 'Maria', 'Tom'],
        });
        const truth = new Truth(), before = [];
        let round = 0, shows = false;
        const list = async others => {
            const last = truth.lists[truth.lists.length - 1];
            const text = people => JSON.stringify(people && people.map(one => JSON.stringify(one)).sort());
            const now = others && [self, ...others];
            if (!last || text(last) !== text(now)) shows = false;
            truth.lists.push(now);
            if (others) before.push(others);
            await checks.listed(now && shuffled(now));
            happened.push(others ? others.map(one => `${one.person} ${one.shown} ${make.names.indexOf(one.name)}`)
                : 'no list');
        };
        const play = async finishes => {
            const check = await checks.begin(round + 1);
            if (!check) return;
            round += 1;
            shows = false;
            const values = truth.others().map(one => [one.name, random(32)]);
            for (const [other, value] of values) await check.promised(other, await check.promiseOf(other, value));
            if (!finishes) values.pop();
            for (const [other, value] of values) shows = 'codes' in await check.showed(other, url(value));
            happened.push(`round ${round}${shows ? '' : ', not finished'}`);
        };
        const press = async () => {
            const one = truth.others()[chance(truth.others().length)], fits = chance(3) > 0;
            // Now and then for the round before: another one began while this person was listening.
            const meant = chance(4) ? round : round - 1, counts = shows && meant === round;
            const { result } = await checks.heard(meant, one.name, fits);
            if (counts) truth.press(one, fits, round);
            happened.push(`${fits ? 'same' : 'different'} for ${one.person} in ${meant}, ${result}`);
            return result === (counts ? 'new' : 'refused');
        };
        await list(make());
        for (let step = 0; step < 40; step++) {
            const what = chance(20), there = truth.others().length;
            let good = true;
            if (what < 5 || !there) await list(changedList(truth.others(), before, make, chance));
            else if (what === 5) await list(null);
            else if (what < 10) await play(what < 9);
            else good = await press();
            const state = checks.state();
            const says = [state.call, state.round, state.earlier, ...truth.others().map(one => (
                (state.people.find(other => other.name === one.name) || {}).is))];
            const shown = shows ? round : null;
            const is = [truth.call(), shown, truth.wrong().length > 0,
                ...truth.others().map(one => truth.stands(one, shown))];
            for (const value of new Set(is)) if (typeof value === 'string') seen[value] = (seen[value] || 0) + 1;
            if (!good || String(says) !== String(is)) {
                wrong.push({ run, says, is, happened: happened.slice(-8) });
                break;
            }
        }
    }
    return { seen, wrong: wrong.length, first: wrong.slice(0, 3) };
}

// ---- The steps ---------------------------------------------------------------------------------------------------

const tabs = new Map();
const checks = new Map();
const plain = value => {
    if (value instanceof Uint8Array) return hex(value);
    if (Array.isArray(value)) return value.map(plain);
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([name, one]) => [name, plain(one)]));
    }
    return value === undefined ? null : value;
};
const pairOf = async ({ tab, to, kind = 'direct' }) => {
    const pair = await tabs.get(tab).meet(kind, to);
    if (!pair) throw new Error('no such pair');
    return pair;
};

const zeroed = values => [values.filter(value => value.every(byte => byte === 0)).length, values.length];

const steps = {
    random: step => { queue.push(...step.values); return queue.length; },
    async join(step) {
        if (step.seed) seeds.push(raw(step.seed));
        const tab = await CallKeys.join(primitives[step.with], step.call);
        tabs.set(step.tab, tab);
        return { publicKey: tab.publicKey, name: tab.name };
    },
    begins: step => { tabs.get(step.tab).begins(step.call); return true; },
    count: step => tabs.get(step.tab).count,
    meet: async step => {
        const pair = await tabs.get(step.tab).meet(step.kind, step.key, step.name);
        return pair && pair.name;
    },
    offer: async step => (await pairOf(step)).offer(step.mine),
    again: async step => (await pairOf(step)).again(),
    close: async step => (await pairOf(step)).close(),
    offered: async step => (await pairOf(step)).offered(step.message, step.mine),
    answered: async step => (await pairOf(step)).answered(step.message),
    fingerprints: step => ({
        texts: step.texts.map(text => CallKeys.fingerprintIn(text)),
        values: step.values.map(value => CallKeys.fingerprintOf(value)),
    }),
    make: step => tabs.get(step.tab).shared.make(step.message),
    take: step => tabs.get(step.tab).shared.take(step.message),
    sealFor: async step => tabs.get(step.tab).shared.sealFor(await pairOf({ kind: 'server', ...step })),
    async begin(step) {
        const check = await tabs.get(step.tab).checks.begin(step.round, step.people);
        if (check) checks.set(step.tab, check);
        return check && { promise: check.promise };
    },
    promised: step => checks.get(step.tab).promised(step.name, step.value),
    showed: step => checks.get(step.tab).showed(step.name, step.value),
    stop: step => checks.get(step.tab).stop(),
    listed: step => tabs.get(step.tab).checks.listed(step.people),
    heard: step => tabs.get(step.tab).checks.heard(step.round, step.name, step.fits),
    state: step => tabs.get(step.tab).checks.state(),
    suspicious: step => tabs.get(step.tab).checks.suspicious,
    async leave(step) {
        const tab = tabs.get(step.tab), pairs = [...tab.pairs.values()], key = tab.privateKey;
        await tab.leave();
        return { left: pairs.filter(pair => pair.secret || pair.now).length, forgotten: forgotten.includes(key) };
    },
    holds: async step => Boolean((await pairOf(step)).secret),
    keysLeft: () => usedKeys.filter(key => key.some(byte => byte !== 0)).length,
    async inTurn(step) {
        const done = [];
        for (const one of step.steps) done.push(await steps[one.do](one));
        return done;
    },
    hold: () => shutGate(),
    held: () => gate.shut.asked,
    letGo() {
        gate.shut.letGo();
        gate.shut = null;
    },
    together: step => Promise.all(step.steps.map(one => steps[one.do](one))),
    zeroed: () => zeroed(drawn),
    openedZeroed: () => zeroed(openedHalves),
    pass: step => { clock += step.ms; return clock; },
    orders: playOrders,
    hash: async step => CallKeys[step.which](primitives.page, step.people, step.keeper),
};

const lines = require('readline').createInterface({ input: process.stdin });
let last = Promise.resolve();
lines.on('line', line => {
    last = last.then(async () => {
        const step = JSON.parse(line);
        const answer = await Promise.resolve().then(() => steps[step.do](step))
            .then(result => {
                const told = { result: plain(result) };
                // The page gives a secret to its worker, which overwrites it: what the module keeps is its own.
                if (result && result.secret) result.secret.fill(0);
                return told;
            }, error => ({ error: String(error && error.stack || error) }));
        process.stdout.write(`${JSON.stringify(answer)}\n`);
    });
});
lines.on('close', () => last.then(() => process.exit(0)));
