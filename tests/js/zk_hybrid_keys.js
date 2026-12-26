#!/usr/bin/env node
'use strict';

// The page's steps with a post-quantum key (static/js/zk-hybrid-keys.js), run against a server made from what the
// routes promise. Reads one JSON request on stdin, {"run": [names]}, and writes the outcome of each scenario below.
//
// The scenarios of `real` use the page's crypto library as it is. The server checks every proof with its own one-time
// key, seals the possession challenge to the registered key, and compares every body with its exact form. Those of
// `toy` use a library whose envelopes are plain JSON, so that every order in which two tabs' requests can arrive, and
// a break after every request, can be run.

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { webcrypto, createHash, randomUUID } = require('crypto');

global.window = { crypto: { subtle: webcrypto.subtle, getRandomValues: a => webcrypto.getRandomValues(a) } };
console.error = () => {};
const js = path.resolve(__dirname, '../../static/js');
// The suite of the possession answer is reserved until the server has its route. Here the page's registry says that it
// is in use, and nothing else of it is changed. With DV_SUITES_AS_SHIPPED it is left as it is.
const registryFile = require.resolve(path.join(js, 'crypto_suites.js'));
const suites = require(registryFile);
require.cache[registryFile].exports = { ...suites, registry: { ...suites.registry, byName: (name) => {
    const s = suites.registry.byName(name);
    return s && s.id === '0x0705' && s.status === 'reserved' && !process.env.DV_SUITES_AS_SHIPPED
        ? Object.freeze({ ...s, status: 'allowed', usable: true }) : s;
} } };
const ECCCryptoLibrary = require(path.join(js, 'ecc_crypto.js'));
const ZkHybridKeys = require(path.join(js, 'zk-hybrid-keys.js'));

const sha = text => (text === null ? null : createHash('sha256').update(text).digest('hex'));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const bytes = text => Uint8Array.from(Buffer.from(text, 'base64'));
const USER = '0d9c8b7a-1111-4222-8333-444455556666';

function refusal(status, reason, message = reason, extra = {}) {
    return Object.assign(new Error(message), { status, reason, ...extra });
}

/** The routes, by what the page is promised of them. `checks` are the proofs, real or toy. */
class Server {
    constructor(checks, given = {}) {
        Object.assign(this, { checks, text: null, pem: null, rows: [], last: 0, state: 'ready', cost: undefined,
            offered: false, chosen: null, older: false, heldBack: false, loss: { vaults: [], links_lost: 0 },
            challenges: new Map(), log: [], statements: [], fault: () => null, stores: text => text, releases: 0,
            limited: [], reads: 0, onRead: null, wide: null }, given);
    }

    get isNew() { return this.text !== null && JSON.parse(this.text).v === 2; }

    live() { return this.rows.filter(r => r.status === 'active' || r.status === 'pending-pop'); }

    async request(route, options = {}) {
        const method = options.method || 'GET';
        this.log.push(`${method} ${route}`);
        if (options.signal) this.limited.push(route);
        if (this.onLoss && route.includes('/loss?')) this.onLoss(options.signal);
        const fault = this.fault(this.log.length, method, route);
        if (fault === 'before') throw new TypeError('Failed to fetch');
        if (fault === 'page') return undefined;     // something in between answers with a page of its own, in time
        if (fault && !['after', 'page after'].includes(fault)) throw fault;
        const answer = await this.answer(method, route, options.body, (options.headers || {})['X-ZK-Key-Proof']);
        if (fault === 'after') throw this.lost || new TypeError('Failed to fetch');
        if (fault === 'page after') return undefined;       // or in place of what the server had to say
        return JSON.parse(JSON.stringify(answer));
    }

    async answer(method, route, body, proof) {
        const at = `${method} ${route}`;
        const given = body === undefined ? null : JSON.parse(body);
        if (at === 'GET /ecc/keys/public') {
            return { has_keypair: true, public_key: this.pem, user_id: USER, fingerprint: 'ab:cd' };
        }
        if (at === 'GET /ecc/keys/private') {
            this.reads += 1;
            if (this.onRead) this.onRead(this.reads);
            if (this.heldBack) throw refusal(403, 'zk-envelope-hold', 'held', { envelopeSha256: sha(this.text) });
            return { has_keypair: true, encrypted_private_key: this.text, envelope_sha256: sha(this.text) };
        }
        if (at === 'POST /ecc/keys/private/challenge') return this.challenge('update');
        if (at === 'PUT /ecc/keys/private') return this.put(given, body, proof);
        if (this.older) throw refusal(404, undefined, 'Not Found');
        if (at === 'GET /ecc/keys/hybrid') {
            return { next_generation: this.last + 1, components: this.live().slice().reverse().map(r => ({
                component_id: r.id, key_suite: this.wide || '0x0102', generation: r.generation, status: r.status,
                public_key: r.key, created_at: '2026-12-01T12:00:00Z', activated_at: null,
                kit_acknowledged_at: r.kit || null })) };
        }
        if (at === 'GET /ecc/keys/envelope-wait') {
            return { state: this.isNew ? 'converted' : this.state, first_fetch_at: null,
                wait_ends_at: this.ends || null,
                web_only_offered: this.offered && !this.chosen && this.state === 'waiting',
                web_only_chosen_at: this.chosen, clients: [], envelope_kdf_cost: this.cost };
        }
        if (at === 'POST /ecc/account/challenge') return this.challenge(given.op);
        if (at === 'POST /ecc/account/statements') return this.statement(given, body, proof);
        if (at === 'POST /ecc/keys/hybrid') return this.register(given);
        if (at === 'POST /ecc/keys/hybrid/challenge') return this.possession(given);
        if (at === 'POST /ecc/keys/hybrid/pop') return this.possess(given, body, proof);
        if (at === 'GET /ecc/keys/loss?for=restore') return this.loss;
        throw refusal(404, 'component-not-found');
    }

    async challenge(op, more = {}) {
        const made = await this.checks.challenge();
        const id = randomUUID();
        this.challenges.set(id, { op, ...made, ...more });
        return { challenge_id: id, expires_in: 300, nonce: made.nonce, server_ephemeral_public_key: made.publicPem };
    }

    spend(id, op, reason, status = 403) {
        const challenge = this.challenges.get(id);
        this.challenges.delete(id);
        if (!challenge || challenge.op !== op) {
            throw refusal(status, reason, 'Invalid or expired proof-of-possession challenge');
        }
        return challenge;
    }

    /** A signed body is the exact compact text of its keys, in their order. */
    signed(op, body, given, keys, proof, component) {
        if (body !== JSON.stringify(Object.fromEntries(keys.map(k => [k, given[k]])))) {
            throw refusal(400, 'zk-key-proof-malformed');
        }
        if (!proof) throw refusal(428, 'zk-key-proof-required');
        const [v, id, , ...others] = String(proof).split('.');
        if (v !== 'v1' || others.join('.') !== '-.-') throw refusal(400, 'zk-key-proof-malformed');
        const challenge = component ? this.spend(id, 'possession', 'pop-challenge-unavailable', 404)
            : this.spend(id, op, 'zk-key-proof-failed');
        return this.checks.account(op, { ...challenge, id }, this.pem, body, component).then((expected) => {
            if (expected !== proof) throw refusal(403, component ? 'key-check-failed' : 'zk-key-proof-failed');
            return challenge;
        });
    }

    async put(given, body, proof) {
        const retires = given.retires || [];
        this.body = body;
        (this.replaced = this.replaced || []).push('replaces' in given ? given.replaces : 'left out');
        if (retires.length && !this.older) {
            await this.signed('envelope_retire', body, given,
                ['encrypted_private_key', 'replaces', 'keeps', 'retires', 'lost_vaults', 'gives_up'], proof);
        } else {
            if (!given.pop) throw refusal(400, undefined, 'pop required');
            const challenge = this.spend(given.pop.challenge_id, 'update', undefined, 400);
            const mac = await this.checks.update({ ...challenge, id: given.pop.challenge_id }, this.pem,
                given.encrypted_private_key);
            if (mac !== given.pop.mac) throw refusal(400, undefined, 'Proof of possession failed');
        }
        if (this.older) {
            this.text = given.encrypted_private_key;
            return { ok: true, message: 'Private key updated' };
        }
        const format = JSON.parse(given.encrypted_private_key).v;
        // An account whose stored envelope is gone has nothing to name: null in a write that retires, which always has
        // the field, and no field in any other.
        if (!retires.length && given.replaces === null) throw refusal(422, undefined, 'body.replaces');
        if (!('replaces' in given) && this.text !== null) throw refusal(400, 'replaces-required');
        if ((given.replaces || null) !== sha(this.text)) throw refusal(409, 'envelope-changed');
        if (this.isNew && format !== 2) throw refusal(409, 'envelope-form-older');
        if (format === 2 && !this.isNew && this.last === 0 && !retires.length && this.state !== 'ready') {
            throw refusal(409, `pq-key-${this.state === 'off' ? 'writes-off' : 'waiting'}`);
        }
        const gives = given.gives_up || null;
        // A key named both to keep and to retire is malformed: no write of the page names one.
        if ((given.keeps || []).some(id => retires.includes(id))) throw refusal(400, 'zk-key-proof-malformed');
        if (gives !== null && !retires.includes(gives)) throw refusal(422, undefined, 'body.gives_up: not retired');
        const used = this.live().filter(r => r.status === 'active').map(r => r.id);
        if (gives !== null && !used.includes(gives)) throw refusal(409, 'gives-up-not-in-use');
        if (used.some(id => retires.includes(id) && id !== gives)) throw refusal(409, 'key-in-use');
        const kept = new Set(given.keeps || []);
        this.named = this.rows.filter(r => kept.has(r.id)).map(r => `${r.generation} ${r.status}`);
        if (this.live().some(r => !kept.has(r.id) && !retires.includes(r.id))) {
            throw refusal(409, 'components-not-kept');
        }
        const loses = this.live().some(r => r.status === 'active' && retires.includes(r.id))
            ? this.loss.vaults.map(({ vault_id: id, epochs, generations }) => ({ vault_id: id, epochs, generations }))
                .sort((a, b) => (a.vault_id < b.vault_id ? -1 : 1)) : [];
        const named = given.lost_vaults || [];
        this.lostNamed = named;
        if (loses.length && !named.length) throw refusal(409, 'loss-confirmation-required');
        if (JSON.stringify(loses) !== JSON.stringify(named)) throw refusal(409, 'loss-list-differs');
        for (const r of this.live()) if (retires.includes(r.id)) r.status = 'retired';
        this.text = this.stores(given.encrypted_private_key);
        return { ok: true, message: 'Private key updated', envelope_sha256: sha(this.text), retired: retires };
    }

    register(given) {
        if (['off', 'waiting'].includes(this.state) && !this.last) {
            throw refusal(409, `pq-key-${this.state === 'off' ? 'writes-off' : 'waiting'}`);
        }
        if (given.envelope_sha256 !== sha(this.text)) throw refusal(409, 'envelope-differs');
        const same = this.rows.find(r => r.key === given.public_key);
        if (same && !['pending-pop', 'active'].includes(same.status)) throw refusal(409, 'key-retired');
        if (!same) {
            if (this.live().some(r => r.status === 'active')) throw refusal(409, 'active-exists');
            // A registration removes no key: a waiting one goes by name, with the write of an envelope.
            if (this.live().length) throw refusal(409, 'waiting-exists');
            if (given.generation !== this.last + 1) throw refusal(409, 'generation-not-next');
            this.last += 1;
            this.rows.push({ id: randomUUID(), generation: this.last, key: given.public_key, status: 'pending-pop' });
        }
        const row = same || this.rows[this.rows.length - 1];
        return { component_id: row.id, key_suite: '0x0102', generation: row.generation, status: row.status,
            key_sha384: createHash('sha384').update(bytes(row.key)).digest('hex'), created: !same };
    }

    async possession({ component_id: id }) {
        const row = this.live().find(r => r.id === id && r.status === 'pending-pop');
        if (!row) throw refusal(404, 'pop-challenge-unavailable');
        const expiry = 1766400000;
        const base = await this.challenge('possession', { component: id });
        const kept = this.challenges.get(base.challenge_id);
        const { sealed, answer } = await this.checks.seal(row, base.challenge_id, expiry);
        kept.answer = answer;
        return { ...base, expires_at: expiry, sealed_challenge: sealed };
    }

    async possess(given, body, proof) {
        const row = this.rows.find(r => r.id === given.component_id);
        const challenge = await this.signed('hybrid_key', body, given,
            ['component_id', 'challenge_id', 'answer', 'envelope_sha256'], proof, row);
        if (challenge.component !== given.component_id || challenge.answer !== given.answer) {
            throw refusal(403, 'key-check-failed');
        }
        if (given.envelope_sha256 !== sha(this.text)) throw refusal(409, 'envelope-differs');
        const active = this.live().find(r => r.status === 'active');
        if (active && active !== row) {
            row.status = 'retired';
            throw refusal(409, 'active-exists');
        }
        for (const r of this.live()) if (r !== row) r.status = 'retired';
        row.status = 'active';
        return { component_id: row.id, status: 'active', activated_at: '2026-12-22T00:00:00Z' };
    }

    async statement(given, body, proof) {
        const keys = given.statement === 'web-only' ? ['statement'] : ['statement', 'component_ids'];
        await this.signed('account_statement', body, given, keys, proof);
        if (given.statement === 'web-only') {
            if (!this.offered) throw refusal(409, 'web-only-not-offered');
            this.chosen = '2026-12-22T00:00:00Z';
            this.state = 'ready';
        } else {
            const row = this.live().find(r => r.id === given.component_ids[0]);
            if (!row || row.status !== 'active') throw refusal(409, 'component-not-active');
            row.kit = '2026-12-22T00:00:00Z';
        }
        this.statements.push(given);
        return { result: 'accepted' };
    }
}

// --- The toy library: what each answer depends on, without the cryptography ----------------------------------------

let drawn = 0;
const toyKey = seed => ({ seed });
const toyPublic = seed => b64(Buffer.from(`public of ${seed}`));
const coded = (code, operation) => Object.assign(new Error(code), { isCryptoError: true, code, operation });

function toyLibrary() {
    const seeds = new WeakMap();
    const lib = {
        V3_HYBRID_KEY: 0x0102,
        PRIV_ENVELOPE_V2_MAX_RECORDS: 16,
        made: [],
        changes: [],
        // Every seed given out, as bytes that wiping overwrites: { seed, wiped }.
        given: [],
        forgotten: new Set(),
        parsePrivateEnvelope(text) {
            const { v } = JSON.parse(text);
            if (v !== 1 && v !== 2) throw coded(v > 2 ? 'ENVELOPE_UNSUPPORTED' : 'ENVELOPE_INVALID', 'parse');
            return { format: `v${v}` };
        },
        async openPrivateEnvelope(text, pass, pem) {
            const e = JSON.parse(text);
            if (e.pass !== pass) throw coded('AUTH_FAILED', 'open');
            if (e.pem !== pem) throw coded('KEY_MISMATCH', 'open');
            return { format: e.v === 2 ? 'v2' : 'v1', pem: 'private', hybridKeys: (e.records || []).map((r) => {
                const held = { generation: r.generation };
                seeds.set(held, r.seed);
                lib.given.push({ held, seed: r.seed, wiped: false });
                return held;
            }) };
        },
        async hybridKeyOfEnvelope(held, stored) {
            const seed = seeds.get(held);
            lib.forgetEnvelopeKeys([held]);
            if (seed === undefined || !(stored instanceof Uint8Array)) throw coded('INVALID_INPUT', 'held');
            if (seed === 'none' || b64(stored) !== toyPublic(seed)) {
                throw coded('KEY_MISMATCH', 'held');
            }
            return lib.key(seed);
        },
        key(seed) {
            const key = toyKey(seed);
            lib.made.push(key);
            return key;
        },
        forgetEnvelopeKeys: held => held.forEach((h) => {
            seeds.delete(h);
            for (const one of lib.given) if (one.held === h) one.wiped = true;
        }),
        async forgetHybridKey(key) { lib.forgotten.add(key); },
        // What stops this library on the way to a key, or null.
        stops: null,
        async readyForHybridKey() { if (lib.stops) throw lib.stops; },
        async hybridPublicKey(key) { return bytes(toyPublic(key.seed)); },
        async envelopeDigest(text) { return sha(text); },
        async importPrivateKeyPEM(pem) { return pem; },
        async computeKeyUpdatePoP(serverPem, nonce, id, user, pem, text) {
            return sha([id, user, pem, text].join('|'));
        },
        async computeAccountProof({ op, challenge, userId, identityPem, bodyString, component }) {
            const c = component ? [component.id, component.generation, b64(component.publicKey)] : [];
            const mac = sha([op, challenge.challenge_id, userId, identityPem, bodyString, ...c].join('|'));
            return `v1.${challenge.challenge_id}.${mac}.-.-`;
        },
        async answerPossession({ sealedChallenge, componentId, privateKey }) {
            const [key, answer] = JSON.parse(sealedChallenge);
            if (key !== toyPublic(privateKey.seed)) throw coded('WRAP_FAILED', 'answerPossession.open');
            return `${answer} for ${componentId}`;
        },
        async encryptPrivateKey(key, pass) { return { v: 1, n: drawn += 1, pass, pem: PEM, key }; },
        async decryptPrivateEnvelope(text, pass) {
            const e = JSON.parse(text);
            if (e.pass !== pass) throw coded('AUTH_FAILED', 'decryptPrivateEnvelope');
            return lib.spoils ? 'another' : e.key;
        },
        async writePrivateEnvelope(source, pass, pem, change = {}) {
            const e = JSON.parse(source);
            const leave = change.withoutHybridKeys || [];
            const records = (e.records || []).filter(r => !leave.includes(r.generation));
            lib.changes.push(change);
            let newKey = null;
            if (change.newHybridKey) {
                if (records.some(r => r.generation === change.newHybridKey)) throw coded('INVALID_INPUT', 'new');
                const seed = `seed ${drawn += 1}`;
                records.push({ generation: change.newHybridKey, seed });
                newKey = { generation: change.newHybridKey, publicKey: bytes(toyPublic(seed)),
                    privateKey: lib.key(seed) };
            }
            if (records.length + 1 > lib.PRIV_ENVELOPE_V2_MAX_RECORDS) throw coded('CRYPTO_OPERATION_FAILED', 'full');
            const text = JSON.stringify({ v: 2, n: drawn += 1, pass: change.newPassword || pass, pem, records,
                iterations: change.iterations });
            return { text, sha256: sha(text), newKey, droppedUnlocks: false,
                hybridGenerations: records.map(r => r.generation) };
        },
        async writeRecoveryKit(source, pass, pem, recovery, account, iterations) {
            const { text } = await lib.writePrivateEnvelope(source, pass, pem, { newPassword: recovery, iterations });
            return { text, hybridGenerations: [] };
        },
    };
    return lib;
}

const toyChecks = {
    async challenge() { return { nonce: 'nonce', publicPem: 'one-time' }; },
    async update({ id }, pem, text) { return sha([id, USER, pem, text].join('|')); },
    async account(op, { id }, pem, body, row) {
        const c = row ? [row.id, row.generation, row.key] : [];
        return `v1.${id}.${sha([op, id, USER, pem, body, ...c].join('|'))}.-.-`;
    },
    async seal(row, id) {
        return { sealed: JSON.stringify([row.key, `answer ${id}`]), answer: `answer ${id} for ${row.id}` };
    },
};

const PEM = 'registered';
const toyEnvelope = (records = null, pass = 'old') => JSON.stringify(
    { v: records ? 2 : 1, n: drawn += 1, pass, pem: PEM, records: records || undefined });
const toyRow = (generation, seed, status, more = {}) => (
    { id: randomUUID(), generation, key: toyPublic(seed), status, ...more });

function toyServer(given = {}) {
    return new Server(toyChecks, { text: toyEnvelope(), pem: PEM, ...given });
}

/** Yes to every question of a restore and of a new passphrase; the new passphrase is "new". */
const YES = { newerKit: async () => true, knowsPassphrase: async () => false, goOnWithout: async () => true,
    loss: async () => true, newPassphrase: async () => 'new' };
const NO_QUESTION = new Proxy({}, { get: (_, name) => async () => { throw new Error(`asked: ${String(name)}`); } });

function page(server, { lib = toyLibrary(), ask = NO_QUESTION, request, pauses = [], breaths = [],
    breathe = () => {} } = {}) {
    const flows = ZkHybridKeys.create({
        lib, ask,
        request: request || ((route, options) => server.request(route, options)),
        pause: async (ms) => { pauses.push(ms); },
        breathe: async (ms) => { breaths.push(ms); breathe(); },
        release: async () => { server.releases += 1; server.heldBack = false; },
    });
    return Object.assign(Object.create(flows), { lib, pauses, breaths });
}

/** What a run came to: its answer or its refusal, without what differs from run to run. */
async function settle(run) {
    try {
        return await run();
    } catch (e) {
        return { failed: e.problem || e.reason || e.code || e.message, said: e.message };
    }
}

/** What must hold after any run: the key in use is in the stored envelope, under its number. */
function sound(server) {
    const records = JSON.parse(server.text).records || [];
    return server.live().every(r => r.status !== 'active'
        || records.some(e => e.generation === r.generation && toyPublic(e.seed) === r.key));
}

const summary = (server, lib) => ({
    rows: server.rows.map(r => `${r.generation} ${r.status}`), sound: sound(server),
    records: (JSON.parse(server.text).records || []).map(r => r.generation),
    seeds: (JSON.parse(server.text).records || []).map(r => r.seed),
    left: lib ? lib.made.filter(k => !lib.forgotten.has(k)).length + lib.given.filter(g => !g.wiped).length : undefined,
    log: server.log,
});

const idle = () => new Promise((resolve) => { setImmediate(resolve); });

const toy = {
    async setUp() {
        const server = toyServer();
        const p = page(server);
        return { got: await settle(() => p.setUp('old')), ...summary(server, p.lib) };
    },

    /** Two tabs set up at once: one is 0 to 10 requests ahead, then every order of the next ten, then in turn. */
    async twoTabs(given = { orders: 2 ** 10, fails: 0 }) {
        const out = { orders: 0, unsound: [], unfinished: [], twoActive: 0, failed: {}, tries: 0 };
        for (let run = 0; run < 11 * given.orders; run++) {
            const start = Math.floor(run / given.orders);
            const order = run % given.orders;
            const server = toyServer({ last: run % 2 });   // half of them for a person who had a key before
            const gates = [[], []];
            const open = [true, true];
            const tabs = [0, 1].map((t) => {
                const lib = toyLibrary();
                const answer = lib.answerPossession;
                let fails = given.fails;
                lib.answerPossession = async (asked) => {
                    if (fails > 0) { fails -= 1; throw coded('CRYPTO_OPERATION_FAILED', 'answer'); }
                    return answer(asked);
                };
                const p = page(server, { lib, request: async (route, options) => {
                    await new Promise((resolve) => { gates[t].push(resolve); });
                    return server.request(route, options);
                } });
                return settle(() => p.setUp('old')).then((got) => { open[t] = false; return got; });
            });
            for (let turn = 0; open[0] || open[1]; turn++) {
                await idle();
                if (turn > 400) throw new Error('two tabs never end');
                const next = turn - start;
                let t = next < 0 ? 0 : (next < 10 ? (order >> next) & 1 : next & 1);
                if (!gates[t].length) t = 1 - t;
                if (gates[t].length) gates[t].shift()();
            }
            const got = await Promise.all(tabs);
            out.orders += 1;
            out.tries = Math.max(out.tries, server.log.length);
            for (const g of got) if (g.failed) out.failed[g.failed] = (out.failed[g.failed] || 0) + 1;
            if (!sound(server)) out.unsound.push(run);
            const active = server.live().filter(r => r.status === 'active').length;
            if (active > 1) out.twoActive += 1;
            if (!active) out.unfinished.push(run);
        }
        return out;
    },

    /** The same, where the first try of each tab to show the stored key fails in the browser. */
    twoTabsAgain() { return toy.twoTabs({ orders: 2 ** 8, fails: 1 }); },

    /** The page goes away, or its connection does, at every request; then the person sets up again. */
    async broken() {
        const out = {};
        for (const kind of ['before', 'after', 'closed']) {
            for (let at = 1; at <= 11; at++) {
                const server = toyServer();
                let gone = false;
                const first = page(server, { request: async (route, options) => {
                    if (gone) throw new Error('the page is gone');
                    if (kind === 'closed' && server.log.length + 1 === at) {
                        await server.request(route, options);
                        gone = true;
                        throw new Error('the page is gone');
                    }
                    return server.request(route, options);
                } });
                if (kind !== 'closed') server.fault = n => (n === at ? kind : null);
                const got = await settle(() => first.setUp('old'));
                const between = sound(server);
                server.fault = () => null;
                const again = await settle(() => page(server).setUp('old'));
                out[`${kind} ${at}`] = { first: got.failed || got.state, between,
                    again: again.state || again.failed, ...summary(server), log: undefined };
            }
        }
        return out;
    },

    async startingPoints() {
        const out = {};
        const from = async (name, given, how = {}) => {
            const server = toyServer(given);
            const p = page(server, how);
            const got = await settle(() => p.setUp('old'));
            out[name] = { got, ...summary(server, p.lib), pauses: p.pauses, releases: server.releases };
        };
        await from('older server', { older: true });
        await from('waiting', { state: 'waiting' });
        await from('off', { state: 'off' });
        await from('active already', { text: toyEnvelope([{ generation: 1, seed: 'a' }]), last: 1,
            rows: [toyRow(1, 'a', 'active')] });
        await from('waiting key in the envelope', { text: toyEnvelope([{ generation: 1, seed: 'a' }]), last: 1,
            rows: [toyRow(1, 'a', 'pending-pop')] });
        await from('waiting key lost', { text: toyEnvelope([]), last: 1, rows: [toyRow(1, 'a', 'pending-pop')] });
        await from('waiting key under the right number is another', { last: 1,
            text: toyEnvelope([{ generation: 1, seed: 'b' }]), rows: [toyRow(1, 'a', 'pending-pop')] });
        await from('seed stored and never registered', { text: toyEnvelope([{ generation: 1, seed: 'a' }]) });
        await from('several seeds nobody registered', { last: 1, rows: [toyRow(1, 'z', 'retired')], text: toyEnvelope([
            { generation: 1, seed: 'z' }, { generation: 2, seed: 'a' }, { generation: 7, seed: 'b' }]) });
        await from('stored seed gives no key', { text: toyEnvelope([{ generation: 1, seed: 'none' }]) });
        await from('stored seed has a number already used', { last: 2,
            text: toyEnvelope([{ generation: 1, seed: 'a' }]),
            rows: [toyRow(1, 'a', 'retired'), toyRow(2, 'b', 'retired')] });
        const many = n => Array.from({ length: n }, (_, i) => ({ generation: i + 1, seed: `s${i + 1}` }));
        const given = n => many(n).map(r => toyRow(r.generation, r.seed, 'retired'));
        await from('room for one more', { last: 14, text: toyEnvelope(many(14)), rows: given(14) });
        await from('an envelope that is full', { last: 15, text: toyEnvelope(many(15)), rows: given(15) });
        await from('full with a stray seed', { last: 14, rows: given(14),
            text: toyEnvelope([...many(14), { generation: 15, seed: 'q' }]) });
        await from('the answer about the key is lost', { fault: (n, m, r) => (r.endsWith('/pop') ? 'after' : null) });
        await from('active already, with a kit', { text: toyEnvelope([{ generation: 1, seed: 'a' }]), last: 1,
            rows: [toyRow(1, 'a', 'active', { kit: 'a day' })] });
        await from('one of the two routes', { fault: (n, m, r) => (r.endsWith('/envelope-wait')
            ? refusal(404, undefined, 'Not Found') : null) });
        await from('a wait without a time', { fault: n => (n === 5 ? refusal(429, undefined, 'slow') : null) });
        await from('held back from the start', { heldBack: true });
        await from('wrong passphrase', { text: toyEnvelope(null, 'another') });
        // The first envelope of the newer format, stored otherwise than it was sent.
        const spoiled = text => JSON.stringify({ ...JSON.parse(text), spoiled: true });
        let spoil = true;
        await from('stored otherwise than sent', { stores(text) {
            if (!spoil) return text;
            spoil = false;
            return spoiled(text);
        } });
        await from('stored otherwise twice', { stores: spoiled });
        await from('a key type of a later release', { wide: '0x0199', last: 1, rows: [toyRow(1, 'a', 'active')] });
        await from('busy twice', { fault: n => ([5, 6].includes(n)
            ? refusal(503, undefined, 'busy', { retryAfterMs: 1000 }) : null) });
        await from('busy for good', { fault: n => (n >= 5
            ? refusal(503, undefined, 'busy', { retryAfterMs: 1 }) : null) });
        await from('a long wait', { fault: n => (n === 5
            ? refusal(429, undefined, 'slow', { retryAfterMs: 90000 }) : null) });
        await from('busy at the answer', { fault: (n, m, r) => (n === 10 && r.endsWith('/pop')
            ? refusal(503, 'busy', 'busy', { retryAfterMs: 1 }) : null) });
        // The server lost its database as it stored, and cannot tell whether it did: what is stored decides.
        const unsure = refusal(503, 'database-unsure', 'It cannot tell whether it was saved.');
        await from('the database lost at the key', { lost: unsure,
            fault: (n, m, r) => (`${m} ${r}` === 'POST /ecc/keys/hybrid' ? 'after' : null) });
        await from('the database lost at the answer', { lost: unsure,
            fault: (n, m, r) => (n === 10 && r.endsWith('/pop') ? 'after' : null) });
        // The server says that it cannot, or something between says nothing: neither is a wait.
        for (const reason of ['crypto-unavailable', undefined]) {
            for (const [name, at] of [['the envelope', /^PUT/], ['the key', /^POST \/ecc\/keys\/hybrid$/],
                ['the answer', /\/pop$/]]) {
                await from(`${reason || 'no reason'} at ${name}`, { fault: (n, m, r) => (at.test(`${m} ${r}`)
                    ? refusal(503, reason, 'It cannot be done here now.') : null) });
            }
        }
        await from('a proof always refused', { fault: (n, m, r) => (r.endsWith('/pop')
            ? refusal(403, 'key-check-failed') : null) });
        await from('an answer nobody knows', { fault: (n, m, r) => (r.endsWith('/pop')
            ? refusal(409, 'something-new', 'A sentence of the server.') : null) });
        await from('an older page', { fault: (n, m, r) => (r.endsWith('/pop')
            ? refusal(400, 'zk-key-proof-malformed', 'Not understood.') : null) });
        await from('an answer it could not read', { fault: (n, m, r) => (r.endsWith('/pop')
            ? refusal(422, undefined, 'body.answer: field required') : null) });
        await from('a request it could not read', { fault: (n, m) => (m === 'POST'
            ? refusal(422, undefined, 'body.component_id: field required') : null) });
        return out;
    },

    /** Showing the stored key fails without a reason, some times or always: for a new key, and at a later unlock. */
    async shownAgain() {
        const HOW = {
            'the cryptography fails': () => coded('CRYPTO_OPERATION_FAILED', 'answerPossession.decapsulate'),
            'the challenge does not open': () => coded('WRAP_FAILED', 'answerPossession.open'),
            'an error page': () => refusal(403, undefined, 'Server error: 403 Forbidden'),
            'no answer': () => new TypeError('Failed to fetch'),
        };
        const out = {};
        for (const [name, how] of Object.entries(HOW)) {
            for (const [when, given] of Object.entries({
                'a new key': () => ({}),
                'an unlock': () => ({ text: toyEnvelope([{ generation: 1, seed: 'a' }]), last: 1,
                    rows: [toyRow(1, 'a', 'pending-pop')] }),
            })) {
                for (const times of [1, 2, 99]) {
                    let failed = 0;
                    const lib = toyLibrary();
                    const answer = lib.answerPossession;
                    lib.answerPossession = async (asked) => {
                        if (how().isCryptoError && failed < times) { failed += 1; throw how(); }
                        return answer(asked);
                    };
                    const server = toyServer({ ...given(), fault: (n, m, r) => {
                        if (how().isCryptoError || !r.endsWith('/pop') || failed >= times) return null;
                        failed += 1;
                        return how();
                    } });
                    const p = page(server, { lib });
                    let error = null;
                    const got = await settle(() => p.setUp('old').catch((e) => { error = e; throw e; }));
                    out[`${name}, ${when}, ${times}`] = { got, failed, breaths: p.breaths, pauses: p.pauses,
                        code: (error && error.code) || null, operation: (error && error.operation) || null,
                        ...summary(server, lib) };
                }
            }
        }
        // Locked in the wait before the next try.
        const lib = toyLibrary();
        lib.answerPossession = async () => { throw HOW['the cryptography fails'](); };
        const server = toyServer();
        let p = null;
        let asked = 0;
        p = page(server, { lib, breathe: () => { asked = server.log.length; p.forgetAll(); } });
        out.locked = { got: await settle(() => p.setUp('old')), ...summary(server, lib),
            after: server.log.length - asked, breaths: p.breaths };
        // The wait of the module itself, which the page does not name.
        const own = toyServer();
        let once = true;
        const flows = ZkHybridKeys.create({ lib: toyLibrary(), ask: NO_QUESTION, pause: async () => {},
            release: async () => {}, request: async (route, options) => {
                if (route.endsWith('/pop') && once) { once = false; throw HOW['an error page'](); }
                return own.request(route, options);
            } });
        const from = Date.now();
        out.byItself = { got: await settle(() => flows.setUp('old')), waited: Date.now() - from };
        return out;
    },

    /**
     * The write is stored and the page is told otherwise, in every way a server, a proxy or a connection can say it;
     * or it is not stored, and the page is told nothing it can use.
     */
    async answers() {
        const HOW = {
            'delivered twice': null,
            'busy': () => refusal(503, undefined, 'busy', { retryAfterMs: 1 }),
            'busy for long': () => refusal(503, undefined, 'busy', { retryAfterMs: 90000 }),
            'too many requests': () => refusal(429, undefined, 'slow', { retryAfterMs: 1 }),
            'a timeout of a proxy': () => refusal(408, undefined, 'Request Timeout'),
            'a plain 500': () => refusal(500, undefined, 'Internal Server Error'),
            'a proxy refuses': () => refusal(403, undefined, 'Forbidden'),
            'no JSON': () => new SyntaxError('Unexpected end of JSON input'),
            'no answer': () => new TypeError('Failed to fetch'),
        };
        const active = { last: 1, rows: [toyRow(1, 'a', 'active')], text: toyEnvelope([{ generation: 1, seed: 'a' }]) };
        const flows = {
            change: [active, p => p.changePassphrase('old', async () => 'new')],
            giveUp: [{ ...active, text: toyEnvelope([]) }, p => p.changePassphrase('old', async () => 'new')],
            restore: [active, p => p.restore(toyEnvelope(null, 'recovery'), 'recovery')],
            setUp: [{}, p => p.setUp('old')],
        };
        const out = {};
        for (const [flow, [given, work]] of Object.entries(flows)) {
            for (const [name, how] of Object.entries(HOW)) {
                for (const stored of [true, false]) {
                    const server = toyServer({ ...given, rows: (given.rows || []).map(r => ({ ...r })) });
                    let times = 0;
                    const p = page(server, { ask: YES, request: async (route, options = {}) => {
                        if (options.method !== 'PUT' || times++) return server.request(route, options);
                        if (stored) await server.request(route, options);
                        if (name === 'delivered twice') return server.request(route, options);
                        throw how();
                    } });
                    const got = await settle(() => work(p));
                    out[`${flow}: ${name}${stored ? '' : ', not stored'}`] = { done: !got.failed, ...got,
                        opensWith: JSON.parse(server.text).pass, ...summary(server, p.lib), log: undefined };
                }
            }
        }
        return out;
    },

    /** A write that was given up on arrives after the page has looked at what is stored. */
    async late() {
        const out = {};
        const active = { last: 1, rows: [toyRow(1, 'a', 'active')], text: toyEnvelope([{ generation: 1, seed: 'a' }]) };
        const from = async (name, given, work) => {
            const server = toyServer({ ...given, rows: given.rows.map(r => ({ ...r })) });
            let late = null;
            let reads = 0;
            const p = page(server, { ask: YES, request: async (route, options = {}) => {
                if (options.method === 'PUT' && late === null) {
                    late = options;
                    throw refusal(403, 'zk-key-proof-failed');
                }
                if (late && route === '/ecc/keys/public') await server.request('/ecc/keys/private', late);
                if (late) reads += 1;
                return server.request(route, options);
            } });
            const got = await settle(() => work(p));
            out[name] = { got, reads, opensWith: JSON.parse(server.text).pass, ...summary(server, p.lib) };
        };
        await from('change', active, p => p.changePassphrase('old', async () => 'new'));
        await from('restore', active, p => p.restore(toyEnvelope(null, 'recovery'), 'recovery'));
        return out;
    },

    /** Another tab finishes a set-up, or changes the key in use, while this one asks or writes. */
    async meanwhile() {
        const out = {};
        const records = [{ generation: 1, seed: 'a' }];
        const activate = (server) => { server.rows[0].status = 'active'; };
        const another = (server) => {
            if (server.rows.length > 1) return;
            server.rows[0].status = 'retired';
            server.rows.push(toyRow(2, 'b', 'active'));
            server.last = 2;
        };
        const from = async (name, status, flow, when, does, { kit = records, stored = records, vaults = [] } = {}) => {
            const server = toyServer({ last: 1, rows: [toyRow(1, 'a', status)], text: toyEnvelope(stored),
                loss: { vaults, links_lost: 4 } });
            const asked = [];
            const answer = async (question, value) => {
                asked.push(question);
                if (when === 'asked' && question === 'newPassphrase') does(server);
                return value;
            };
            server.fault = (n, m) => {
                if (when === 'written' && m === 'PUT') does(server);
                return null;
            };
            const ask = { newerKit: () => answer('newerKit', true), knowsPassphrase: () => answer('knows', false),
                goOnWithout: () => answer('goOnWithout', true), loss: () => answer('loss', true),
                newPassphrase: () => answer('newPassphrase', 'new') };
            const p = page(server, { ask });
            const got = await settle(() => (flow === 'change' ? p.changePassphrase('old', ask.newPassphrase)
                : p.restore(toyEnvelope(kit, 'recovery'), 'recovery')));
            out[name] = { got, asked, opensWith: JSON.parse(server.text).pass, ...summary(server, p.lib),
                puts: server.log.filter(l => l.startsWith('PUT')).length };
        };
        for (const flow of ['change', 'restore']) {
            for (const when of ['asked', 'written']) {
                await from(`${flow}, ${when}`, 'pending-pop', flow, when, activate);
            }
        }
        await from('restore from an early kit, asked', 'pending-pop', 'restore', 'asked', activate, { kit: null });
        await from('restore from an early kit, written', 'pending-pop', 'restore', 'written', activate, { kit: null });
        await from('another key in use, restore', 'active', 'restore', 'written', another, { kit: null });
        await from('another key in use, change', 'active', 'change', 'written', another, { stored: [] });
        return out;
    },

    /** Another tab makes the key between this one's read of the envelope and its read of the list. */
    async between() {
        const out = {};
        // `at`: the read of the list, counted, before which the key is made.
        const from = async (name, work, at = 1) => {
            const server = toyServer({ text: toyEnvelope([]) });
            let read = 0;
            server.fault = (n, m, r) => {
                if (r === '/ecc/keys/hybrid' && ++read === at) {
                    server.text = toyEnvelope([{ generation: 1, seed: 'a' }]);
                    server.rows.push(toyRow(1, 'a', 'active'));
                    server.last = 1;
                }
                return null;
            };
            const p = page(server);
            const got = await settle(() => work(p, server));
            out[name] = { got: { ...got, pem: undefined, text: undefined }, ...summary(server, p.lib) };
        };
        await from('change', p => p.changePassphrase('old', async () => 'new'));
        await from('kit', p => p.kit('old', async () => 'recovery'));
        await from('kit, after the question', p => p.kit('old', async () => 'recovery'), 2);
        await from('unlock', async (p, server) => {
            await p.unlock(server.text, 'old', PEM);
            return p.afterUnlock();
        });
        await from('unlock, held back', async (p, server) => {
            await p.unlock(server.text, 'old', PEM);
            server.heldBack = true;
            return p.afterUnlock();
        });
        return out;
    },

    /**
     * Another device's key begins to wait between this page's write of the envelope and its registration, so many times
     * in a row: with that device's envelope stored too, or without it.
     */
    async overtaken() {
        const out = {};
        for (const stored of [false, true]) {
            for (const times of [1, 2, 3, 99]) {
                const server = toyServer();
                let left = times;
                server.fault = (n, m, r) => {
                    if (m !== 'POST' || r !== '/ecc/keys/hybrid' || !left) return null;
                    left -= 1;
                    server.last += 1;
                    server.rows.push(toyRow(server.last, `other ${server.last}`, 'pending-pop'));
                    if (stored) server.text = toyEnvelope([{ generation: server.last, seed: `other ${server.last}` }]);
                    return null;
                };
                const p = page(server);
                const got = await settle(() => p.setUp('old'));
                const puts = server.log.filter(l => l.startsWith('PUT')).length;
                const registrations = server.log.filter(l => l === 'POST /ecc/keys/hybrid').length;
                const first = summary(server, p.lib);
                server.fault = () => null;
                const again = await settle(() => page(server).setUp('old'));
                out[`${times}, ${stored ? 'its envelope stored' : 'its envelope lost'}`] = { got, puts, registrations,
                    ...first, log: undefined, again, after: summary(server, p.lib).rows, sound: sound(server) };
            }
        }
        return out;
    },

    /** A write that names what is lost, as long as the server reads and one byte longer. */
    async tooLong() {
        const out = {};
        const work = { restore: p => p.restore(toyEnvelope(null, 'recovery'), 'recovery'),
            change: p => p.changePassphrase('old', async () => 'new') };
        for (const [name, go] of Object.entries(work)) {
            const run = async (more, loss) => {
                drawn = 1000;       // the numbers in the toy envelopes: as long each time
                const server = toyServer({ last: 1, text: toyEnvelope(), rows: [toyRow(1, 'a', 'active')],
                    loss: loss || { vaults: [{ vault_id: `\u00e9${'v'.repeat(more)}`, whole: true, files: 1,
                        epochs: [1] }], links_lost: 0 } });
                const before = server.text;
                const questions = [];
                const p = page(server, { ask: { ...YES, loss: async () => { questions.push('loss'); return true; } } });
                const got = await settle(() => go(p));
                return { gaveUp: got.gaveUp, failed: got.failed, said: got.said, same: server.text === before,
                    questions, bytes: server.body ? Buffer.byteLength(server.body) : null, rows: summary(server).rows,
                    left: summary(server, p.lib).left, asked: server.log.filter(l => l.startsWith('POST')).length };
            };
            const room = 1048576 - (await run(0)).bytes;
            out[name] = { fits: await run(room), over: await run(room + 1), said: await run(0, { too_long: true }),
                both: await run(0, { too_long: true, vaults: [], links_lost: 0 }),
                neither: await run(0, { too_long: false }), another: await run(0, { too_long: 'yes' }) };
        }
        return out;
    },

    /** The frozen losses of tests/fixtures/crypto/pq-registration-v1, answered by the server: what the write names. */
    async frozenLosses() {
        const file = path.resolve(__dirname, '../fixtures/crypto/pq-registration-v1/pq-registration-v1.json');
        const out = {};
        for (const one of JSON.parse(fs.readFileSync(file, 'utf8')).cases.filter(c => c.kind === 'envelope-retire')) {
            const server = toyServer({ last: 1, text: toyEnvelope(), rows: [toyRow(1, 'a', 'active')],
                loss: { links_lost: 0, vaults: one.loss.map(v => ({ ...v, whole: false, files: 0 })) } });
            await page(server, { ask: YES }).restore(toyEnvelope(null, 'recovery'), 'recovery');
            out[one.name] = server.body;
        }
        return out;
    },

    /** The stored envelope lacks the key in use, and the person goes on without it. */
    async without() {
        const out = {};
        const vaults = [{ vault_id: 'v1', whole: false, files: 1, epochs: [1] }];
        const from = async (name, given = {}, says = {}) => {
            const server = toyServer({ last: 2, text: toyEnvelope([{ generation: 1, seed: 'z' }]),
                rows: [toyRow(1, 'z', 'retired'), toyRow(2, 'a', 'active', { kit: '2026-12-02T00:00:00Z' })],
                loss: { vaults, links_lost: 0 }, ...given });
            const before = server.text;
            const asked = [];
            const ask = new Proxy({}, { get: (_, question) => async (about) => {
                asked.push([question, about]);
                const said = question in says ? says[question] : true;
                return typeof said === 'function' ? said(server) : said;
            } });
            const p = page(server, { ask });
            const got = await settle(() => p.changePassphrase('old', async () => {
                asked.push(['new']);
                return 'new';
            }));
            const again = got.gaveUp ? await settle(() => p.setUp('new')) : null;
            out[name] = { got, asked, again, same: server.text === before, ...summary(server, p.lib) };
        };
        await from('goes on');
        await from('has a file', {}, { goOnWithout: false });
        await from('another passphrase meanwhile', {}, { goOnWithout: (server) => {
            server.text = toyEnvelope([{ generation: 2, seed: 'a' }], 'theirs');
            return true;
        } });
        await from('not confirmed', {}, { loss: false });
        await from('nothing is lost', { loss: { vaults: [], links_lost: 0 } });
        await from('nobody can say', { fault: (n, m, r) => (r.includes('/loss?') ? 'before' : null) });
        return out;
    },

    /** Every refusal that says that the page's picture is old, once, and those of a page that is old itself. */
    async reasons() {
        const out = {};
        for (const reason of ['zk-key-proof-failed', 'envelope-differs', 'pop-challenge-unavailable', 'expired',
            'key-check-failed', 'active-exists', 'waiting-exists', 'envelope-changed', 'components-not-kept',
            'key-retired',
            'generation-not-next', 'component-not-found', 'loss-list-differs', 'loss-confirmation-required',
            'key-in-use', 'gives-up-not-in-use', 'zk-key-proof-malformed', 'zk-key-proof-required',
            'zk-envelope-client-too-old', 'replaces-required', 'not-own-component']) {
            const server = toyServer();
            let times = 0;
            server.fault = (n, m, r) => (r === '/ecc/keys/hybrid' && m === 'POST' && !times++
                ? refusal(409, reason, 'Refused.') : null);
            const got = await settle(() => page(server).setUp('old'));
            out[reason] = got.state || got.said;
        }
        return out;
    },

    /** The page is locked, and no request answers any more, at every request and every library call of every flow. */
    async seedsAtTheEnd() {
        const rows = () => [toyRow(1, 'z', 'retired'), toyRow(2, 'a', 'active')];
        const records = [{ generation: 1, seed: 'z' }, { generation: 2, seed: 'a' }, { generation: 3, seed: 'q' }];
        const held = { last: 2, text: toyEnvelope(records) };
        const flows = {
            unlock: [{ ...held, rows: rows() }, async (p, server) => {
                await p.unlock(server.text, 'old', PEM);
                return p.afterUnlock();
            }],
            missing: [{ ...held, rows: [toyRow(1, 'z', 'retired'), toyRow(2, 'b', 'active')] }, async (p, server) => {
                await p.unlock(server.text, 'old', PEM);
                return p.afterUnlock();
            }],
            setUp: [{ ...held, rows: [toyRow(1, 'z', 'retired'), toyRow(2, 'a', 'retired')] },
                p => p.setUp('old')],
            finish: [{ last: 2, text: toyEnvelope(records.slice(0, 2)), rows: [toyRow(2, 'a', 'pending-pop')] },
                p => p.setUp('old')],
            change: [{ ...held, rows: rows() }, p => p.changePassphrase('old', async () => 'new')],
            kit: [{ ...held, rows: rows() }, p => p.kit('old', async () => 'recovery')],
            restore: [{ ...held, rows: rows() },
                p => p.restore(toyEnvelope(records.slice(0, 1), 'recovery'), 'recovery')],
            early: [{ ...held, rows: [], last: 0, state: 'waiting', offered: true }, p => p.chooseEarly('old')],
        };
        const out = { stops: {}, calls: {}, left: [] };
        const left = lib => lib.given.filter(g => !g.wiped).length
            + lib.made.filter(k => !lib.forgotten.has(k)).length;
        for (const [name, [given, work]] of Object.entries(flows)) {
            for (let at = 1; ; at++) {
                const server = toyServer({ ...given, rows: given.rows.map(r => ({ ...r })) });
                let stopped = false;
                const p = page(server, { ask: YES, request: (route, options) => {
                    if (server.log.length + 1 < at) return server.request(route, options);
                    stopped = true;
                    return new Promise(() => {});
                } });
                work(p, server).then(got => got && got.privateKey && p.forget(got.privateKey), () => {});
                for (let turn = 0; turn < 60; turn++) await idle();
                p.forgetAll();
                if (left(p.lib)) out.left.push(`${name} ${at}`);
                if (!stopped) break;
                out.stops[name] = at;
            }
            for (let at = 1; ; at++) {
                const server = toyServer({ ...given, rows: given.rows.map(r => ({ ...r })) });
                let calls = 0;
                const p = page(server, { ask: YES, request: (route, options) => (
                    calls < at ? server.request(route, options) : new Promise(() => {})) });
                for (const call of ['openPrivateEnvelope', 'writePrivateEnvelope', 'hybridKeyOfEnvelope']) {
                    const real = p.lib[call].bind(p.lib);
                    p.lib[call] = async (...args) => {
                        calls += 1;
                        if (calls === at) p.forgetAll();
                        return real(...args);
                    };
                }
                work(p, server).then(got => got && got.privateKey && p.forget(got.privateKey), () => {});
                for (let turn = 0; turn < 60; turn++) await idle();
                if (left(p.lib)) out.left.push(`${name}, library call ${at}`);
                if (calls < at) break;
                out.calls[name] = at;
            }
        }
        return out;
    },

    async cost() {
        const out = {};
        for (const asked of [undefined, null, 1, 600000, 700000, 10000000, 10000001, 0, -5, 1.5, '700000', NaN]) {
            out[String(asked) + (typeof asked === 'string' ? ' as text' : '')] = await settle(
                async () => ZkHybridKeys.iterations({ envelope_kdf_cost: asked }));
        }
        const server = toyServer({ cost: 800000 });
        await page(server).setUp('old');
        out.written = JSON.parse(server.text).iterations;
        const refused = toyServer({ cost: 10000001 });
        const before = refused.text;
        out.refused = (await settle(() => page(refused).setUp('old'))).failed;
        out.untouched = refused.text === before && !refused.log.some(l => l.startsWith('PUT'));
        out.noAnswer = ZkHybridKeys.iterations(null);
        return out;
    },

    async passphrase() {
        const out = {};
        const from = async (name, given, how = {}) => {
            const server = toyServer({ last: 2,
                text: toyEnvelope([{ generation: 1, seed: 'z' }, { generation: 2, seed: 'a' }]),
                rows: [toyRow(1, 'z', 'retired'), toyRow(2, 'a', 'active')], ...given });
            const before = server.text;
            const p = page(server, how);
            let asked = 0;
            const got = await settle(() => p.changePassphrase(how.current || 'old', async () => {
                asked += 1;
                if (how.meanwhile) how.meanwhile(p);
                return 'new';
            }));
            const now = JSON.parse(server.text);
            out[name] = { got, asked, ...summary(server, p.lib), opensWith: now.pass, same: server.text === before,
                named: server.named, releases: server.releases };
        };
        await from('changed', {});
        await from('key in use missing', { text: toyEnvelope([]) });
        await from('a waiting key lost', { last: 3,
            rows: [toyRow(2, 'a', 'active'), toyRow(3, 'c', 'pending-pop')] });
        await from('a waiting key held', { last: 3, rows: [toyRow(2, 'a', 'active'), toyRow(3, 'c', 'pending-pop')],
            text: toyEnvelope([{ generation: 2, seed: 'a' }, { generation: 3, seed: 'c' }]) });
        await from('a seed nobody registered', {
            text: toyEnvelope([{ generation: 1, seed: 'z' }, { generation: 2, seed: 'a' }, { generation: 3, seed: 'c' },
                { generation: 9, seed: 'd' }]) });
        await from('answer lost, stored', { fault: (n, m) => (m === 'PUT' ? 'after' : null) });
        await from('request lost', { fault: (n, m) => (m === 'PUT' ? 'before' : null) });
        const proxy = refusal(502, undefined, 'Bad Gateway');
        await from('error page of a proxy, stored', { lost: proxy, fault: (n, m) => (m === 'PUT' ? 'after' : null) });
        await from('error page of a proxy, not stored', { fault: (n, m) => (m === 'PUT' ? proxy : null) });
        const unsure = refusal(503, 'database-unsure', 'It cannot tell whether it was saved.');
        await from('the database lost, stored', { lost: unsure, fault: (n, m) => (m === 'PUT' ? 'after' : null) });
        await from('the database lost, not stored', { fault: (n, m) => (m === 'PUT' ? unsure : null) });
        await from('wrong passphrase', {}, { current: 'older' });
        const newer = refusal(409, 'something-new');
        await from('locked, and then refused', { fault: (n, m) => (m === 'PUT' ? newer : null) }, {
            meanwhile: p => p.forgetAll() });
        await from('older server', { older: true });
        await from('held back at the read', { heldBack: true });
        await from('held back for good', { onRead() { this.heldBack = true; } });
        await from('held back at the read-back', { onRead(n) { if (n === 3) this.heldBack = true; } });
        await from('changed by another tab first', { onRead(n) {
            if (n === 1) this.later = true;
        }, fault(n, m) {
            if (m === 'PUT' && this.later) {
                this.later = false;
                this.text = toyEnvelope([{ generation: 2, seed: 'a' }]);
            }
            return null;
        } });
        await from('changed by another tab after', { onRead(n) {
            if (n === 3) this.text = toyEnvelope([{ generation: 2, seed: 'a' }], 'theirs');
        } });
        await from('the answer lost, changed by another tab after', { onRead(n) {
            if (n === 3) this.text = toyEnvelope([{ generation: 2, seed: 'a' }], 'theirs');
        }, fault: (n, m) => (m === 'PUT' ? 'after' : null) });
        await from('another passphrase meanwhile', { onRead(n) {
            if (n === 2) this.text = toyEnvelope([{ generation: 2, seed: 'a' }], 'theirs');
        } });
        let spoil = true;
        await from('stored otherwise than sent', { stores(text) {
            if (!spoil) return text;
            spoil = false;
            return JSON.stringify({ ...JSON.parse(text), spoiled: true });
        } });
        let spoilOnce = true;
        await from('stored otherwise than sent, a waiting key given up', { last: 3,
            rows: [toyRow(2, 'a', 'active'), toyRow(3, 'c', 'pending-pop')], stores(text) {
                if (!spoilOnce) return text;
                spoilOnce = false;
                return JSON.stringify({ ...JSON.parse(text), spoiled: true });
            } });
        await from('stored otherwise twice', {
            stores: text => JSON.stringify({ ...JSON.parse(text), spoiled: true }) });
        await from('read-back impossible', { fault: (n, m, r) => (n >= 11 && r === '/ecc/keys/private'
            ? 'before' : null) });
        await from('first proof refused', { fault(n, m) {
            if (m !== 'PUT' || this.once) return null;
            this.once = true;
            return refusal(400, undefined, 'Proof of possession failed');
        } });
        await from('proof always refused', { fault: (n, m) => (m === 'PUT'
            ? refusal(400, undefined, 'Proof of possession failed') : null) });
        return out;
    },

    async restore() {
        const out = {};
        const LOSS = { links_lost: 3,
            vaults: [{ vault_id: 'v2', whole: true, files: 2, epochs: [1, 2, 10] },
                { vault_id: 'v1', whole: false, files: 0, generations: [3] }] };
        const from = async (name, kit, given, answers = {}) => {
            const server = toyServer({ last: 1, text: toyEnvelope([{ generation: 1, seed: 'a' }], 'forgotten'),
                rows: [toyRow(1, 'a', 'active', given.row)], ...given });
            const asked = [];
            const ask = new Proxy({}, { get: (_, question) => async (about) => {
                asked.push(about === undefined ? question : [question, about]);
                if (typeof answers[question] === 'function') return answers[question](server, asked);
                return question in answers ? answers[question] : { newPassphrase: 'new', newerKit: true, loss: true,
                    knowsPassphrase: false }[question];
            } });
            const before = server.text;
            const p = page(server, { ask });
            p.lib.spoils = !!given.spoils;
            const got = await settle(() => p.restore(kit, 'recovery'));
            out[name] = { got, asked, ...summary(server, p.lib), opensWith: JSON.parse(server.text).pass,
                limited: server.limited, lostNamed: JSON.stringify(server.lostNamed), replaced: server.replaced,
                same: before === server.text,
                format: JSON.parse(server.text).v, puts: server.log.filter(l => l.startsWith('PUT')).length,
                fromKit: p.lib.changes.every(c => c.fromKit) };
        };
        const whole = toyEnvelope([{ generation: 1, seed: 'a' }], 'recovery');
        const early = toyEnvelope(null, 'recovery');
        await from('a kit with the key', whole, {});
        await from('while the envelope is held back', whole, { heldBack: true });
        await from('no envelope is stored', whole, { text: null });
        await from('no envelope is stored, an earlier kit', early, { text: null, loss: LOSS });
        // Another tab stores one between the look and the write.
        const meanwhile = () => ({ text: null, fault(n, method) {
            if (method === 'PUT' && this.text === null) {
                this.text = toyEnvelope([{ generation: 1, seed: 'a' }], 'forgotten');
            }
        } });
        await from('an envelope is stored meanwhile', whole, meanwhile());
        await from('an envelope is stored meanwhile, an earlier kit', early, { ...meanwhile(), loss: LOSS });
        await from('an earlier kit', early, { loss: LOSS });
        await from('an earlier kit, a newer one is there', early, { loss: LOSS, row: { kit: '2026-12-01T00:00:00Z' } },
            { newerKit: false });
        await from('an earlier kit, the newer one is gone', early,
            { loss: LOSS, row: { kit: '2026-12-01T00:00:00Z' } });
        await from('an earlier kit, the passphrase is known', early, { loss: LOSS }, { knowsPassphrase: true });
        await from('an earlier kit, not confirmed', early, { loss: LOSS }, { loss: false });
        await from('an earlier kit, nothing is lost', early, {});
        await from('the list changes after it was confirmed', early, { loss: LOSS }, { newPassphrase: (server) => {
            server.loss = { vaults: [...LOSS.vaults, { vault_id: 'v3', whole: true, files: 0, epochs: [1] }],
                links_lost: 3 };
            return 'new';
        } });
        // The first write meets another list, and when the page looks again only the numbers are new.
        const numbers = (name, files) => {
            let writes = 0;
            return from(name, early, { loss: LOSS, fault(n, m) {
                if (m !== 'PUT' || writes++) return null;
                this.loss = { ...LOSS, vaults: LOSS.vaults.map(v => ({ ...v, files: files(v) })) };
                return refusal(409, 'loss-list-differs');
            } });
        };
        await numbers('a file is added meanwhile', v => v.files && v.files + 1);
        await numbers('others leave a vault meanwhile', () => 4);
        await numbers('no longer counted', v => v.files || null);
        await from('a part becomes all', early, { loss: LOSS }, { newPassphrase: (server) => {
            server.loss = { ...LOSS, vaults: LOSS.vaults.map(v => ({ ...v, whole: true })) };
            return 'new';
        } });
        let bent = true;
        await from('given up, and stored otherwise', early, { loss: LOSS,
            text: toyEnvelope([{ generation: 1, seed: 'a' }], 'forgotten'), stores(text) {
                if (!bent) return text;
                bent = false;
                return JSON.stringify({ ...JSON.parse(text), spoiled: true });
            } });
        // The same vaults, and one version of a key more.
        await from('another version is lost', early, { loss: LOSS }, { newPassphrase: (server) => {
            server.loss = { ...LOSS, vaults: [LOSS.vaults[0], { ...LOSS.vaults[1], generations: [2, 3] }] };
            return 'new';
        } });
        const uncounted = { ...LOSS, vaults: [{ ...LOSS.vaults[0], files: null },
            { vault_id: 'v1', whole: false, epochs: [1] }] };
        await from('not counted', early, { loss: uncounted });
        const noAnswer = (name, how) => from(name, early, { loss: LOSS, fault: (n, m, r) => (r.includes('/loss?')
            ? how : null) });
        await noAnswer('no answer about the loss', 'before');
        await noAnswer('the answer about the loss takes too long', new DOMException('late', 'TimeoutError'));
        await noAnswer('the server cannot say', refusal(503, 'busy', 'Try again.', { retryAfterMs: 1 }));
        // Busy once: asked again after the wait, with its whole time again.
        const signals = [];
        await from('the server is busy with other losses', early, { loss: LOSS, fault(n, m, r) {
            if (!r.includes('/loss?') || this.once) return null;
            this.once = true;
            return refusal(503, 'busy', 'Try again.', { retryAfterMs: 1 });
        }, onLoss: signal => signals.push(signal) });
        out['the server is busy with other losses'].ownTime = signals.length > 1
            && new Set(signals).size === signals.length && signals.every(s => s instanceof AbortSignal);
        await noAnswer('a server without the question', refusal(404, undefined, 'Not Found'));
        await from('an answer without vaults', early, { loss: { links_lost: 0 } });
        await from('an answer without links', early, { loss: { vaults: [] } });
        await from('the server names another list for good', early, { loss: LOSS, fault: (n, m) => (m === 'PUT'
            ? refusal(409, 'loss-list-differs') : null) });
        await from('a waiting key the kit lacks', whole, { last: 2,
            rows: [toyRow(1, 'a', 'active'), toyRow(2, 'b', 'pending-pop')] });
        await from('a kit with a waiting key and a seed nobody registered',
            toyEnvelope([{ generation: 1, seed: 'a' }, { generation: 2, seed: 'b' }, { generation: 3, seed: 'c' }],
                'recovery'), { last: 2, rows: [toyRow(1, 'a', 'active'), toyRow(2, 'b', 'pending-pop')] });
        await from('a kit with another key under the number', toyEnvelope([{ generation: 1, seed: 'q' }], 'recovery'),
            { loss: LOSS });
        await from('wrong recovery passphrase', toyEnvelope(null, 'another'), {});
        // The server's data come from before the key: it has never given this person one.
        for (const state of ['waiting', 'off', 'ready']) {
            const none = { last: 0, rows: [], state, text: toyEnvelope(null, 'forgotten') };
            await from(`a key the server never knew, ${state}`, whole, none);
            await from(`a newer kit without a key, ${state}`, toyEnvelope([], 'recovery'), none);
            await from(`a key the server never knew, ${state}, held back`, whole, { ...none, heldBack: true });
            await from(`a key given up before, ${state}`, whole, { ...none, last: 1,
                rows: [toyRow(1, 'a', 'retired')] });
        }
        await from('a key the server never knew, badly written', whole, { last: 0, rows: [], state: 'off', spoils: true,
            text: toyEnvelope(null, 'forgotten') });
        for (const later of ['waiting', 'off']) {
            await from(`a key the server never knew, ${later} by the time of the write`, whole, { last: 0, rows: [],
                text: toyEnvelope(null, 'forgotten') }, { newPassphrase: (server) => {
                server.fault = (n, m) => { if (m === 'PUT') server.state = later; return null; };
                return 'new';
            } });
        }
        await from('older server', whole, { older: true });
        let spoil = true;
        await from('stored otherwise than sent, held back', whole, { heldBack: true, stores(text) {
            if (!spoil) return text;
            spoil = false;
            return JSON.stringify({ ...JSON.parse(text), spoiled: true });
        } });
        return out;
    },

    async kit() {
        const out = {};
        const from = async (name, given) => {
            const server = toyServer({ last: 1, text: toyEnvelope([{ generation: 1, seed: 'a' }]),
                rows: [toyRow(1, 'a', 'active')], ...given });
            const p = page(server);
            let asked = 0;
            const got = await settle(() => p.kit('old', async () => {
                asked += 1;
                if (name === 'another passphrase meanwhile') server.text = toyEnvelope([], 'theirs');
                return 'recovery';
            }));
            const before = server.statements.length;
            const said = got.saved ? await settle(async () => { await got.saved(); return 'said'; }) : null;
            out[name] = { failed: got.failed, asked, cost: got.text && JSON.parse(got.text).iterations,
                offered: !!got.saved, lacks: got.lacksKeyInUse,
                before, said, statements: server.statements.length,
                opensWith: got.text && JSON.parse(got.text).pass, acknowledged: server.rows.map(r => !!r.kit),
                named: server.statements.map(s => s.component_ids[0] === server.rows[0].id),
                ...summary(server, p.lib) };
        };
        await from('kept', {});
        await from('key in use missing', { text: toyEnvelope([]) });
        await from('no key yet', { rows: [], last: 0, text: toyEnvelope([]) });
        await from('a higher cost', { cost: 800000 });
        await from('another passphrase meanwhile', {});
        const noted = how => ({ fault: (n, m, r) => (r.endsWith('/statements') ? how : null) });
        await from('the note arrives, its answer does not', noted('after'));
        await from('the note does not arrive', noted('before'));
        await from('the note does not arrive, an earlier one did', { ...noted('before'),
            rows: [toyRow(1, 'a', 'active', { kit: '2026-12-02T00:00:00Z' })] });
        await from('older server', { older: true });
        return out;
    },

    async early() {
        const out = {};
        const from = async (name, given) => {
            const server = toyServer({ state: 'waiting', offered: true, ...given });
            const p = page(server);
            const may = await settle(() => p.mayChooseEarly());
            const got = may === true
                ? await settle(async () => { await p.chooseEarly('old'); return 'chosen'; }) : null;
            const after = await settle(() => p.setUp('old'));
            out[name] = { may, got, after: after.state || after.failed, ...summary(server, p.lib) };
        };
        await from('offered', {});
        await from('not offered', { offered: false });
        await from('off', { state: 'off' });
        await from('offered after the wait', { state: 'ready' });
        await from('older server', { older: true });
        await from('answer busy, chosen', { fault: (n, m, r) => (r.endsWith('/statements') ? 'after' : null),
            lost: refusal(503, undefined, 'busy', { retryAfterMs: 1 }) });
        await from('answer lost', { fault: (n, m, r) => (r.endsWith('/statements') ? 'after' : null) });
        await from('request lost', { fault: (n, m, r) => (r.endsWith('/statements') ? 'before' : null) });
        return out;
    },

    async unlock() {
        const out = {};
        const from = async (name, given) => {
            const server = toyServer({ last: 1, text: toyEnvelope([{ generation: 1, seed: 'a' }]),
                rows: [toyRow(1, 'a', 'active')], ...given });
            const p = page(server);
            const pem = await p.unlock(server.text, 'old', PEM);
            const got = await settle(() => p.afterUnlock());
            const held = p.lib.made.filter(k => !p.lib.forgotten.has(k)).length;
            p.forgetAll();
            out[name] = { pem, state: got.state, ready: got.ready, failed: got.failed, kitSavedAt: got.kitSavedAt,
                madeAt: got.madeAt, held,
                heldAfterwards: p.lib.made.filter(k => !p.lib.forgotten.has(k)).length };
        };
        await from('held', {});
        await from('missing', { text: toyEnvelope([]), rows: [toyRow(1, 'a', 'active', { kit: 'a day' })] });
        await from('another key under the number', { text: toyEnvelope([{ generation: 1, seed: 'b' }]) });
        await from('the key under another number', { text: toyEnvelope([{ generation: 2, seed: 'a' }]) });
        await from('waiting', { rows: [toyRow(1, 'a', 'pending-pop')] });
        await from('none', { rows: [] });
        await from('none, and the wait goes on', { rows: [], text: toyEnvelope(), state: 'waiting' });
        await from('none, and none is made', { rows: [], text: toyEnvelope(), state: 'off' });
        await from('older server', { older: true });
        // A flow that ends does not take the key an unlock gave from the page.
        const server = toyServer({ last: 1, text: toyEnvelope([{ generation: 1, seed: 'a' }]),
            rows: [toyRow(1, 'a', 'active')] });
        const p = page(server);
        await p.unlock(server.text, 'old', PEM);
        const got = await p.afterUnlock();
        await p.changePassphrase('old', async () => 'new');
        out.beside = { still: !p.lib.forgotten.has(got.privateKey) };
        p.forget(got.privateKey);
        out.beside.then = p.lib.forgotten.has(got.privateKey);
        // The seeds an unlock found go with a lock, whether it comes before they were looked at or while it opens.
        const seeds = async (when) => {
            const q = page(server);
            const passed = [];
            const { forgetEnvelopeKeys } = q.lib;
            q.lib.forgetEnvelopeKeys = (held) => { passed.push(...held); forgetEnvelopeKeys(held); };
            if (when === 'before') q.forgetAll();
            await q.unlock(server.text, 'new', PEM);
            if (when === 'again') await q.unlock(server.text, 'new', PEM);
            if (when === 'after') q.forgetAll();
            return passed.length;
        };
        const locked = page(server);
        await locked.unlock(server.text, 'new', PEM);
        locked.forgetAll();
        out.locked = (await locked.afterUnlock()).state;
        out.seeds = { before: await seeds('before'), after: await seeds('after'), again: await seeds('again'),
            unlocked: await seeds('never') };
        return out;
    },

    async status() {
        const out = {};
        const ask = async (name, given) => {
            const got = await page(toyServer(given)).status();
            out[name] = [got.active && got.active.generation, got.wait && got.wait.state];
        };
        await ask('in use', { last: 1, text: toyEnvelope([]), rows: [toyRow(1, 'a', 'active')] });
        await ask('not shown yet', { last: 1, rows: [toyRow(1, 'a', 'pending-pop')] });
        await ask('waiting', { state: 'waiting' });
        await ask('older server', { older: true });
        return out;
    },

    /** Answers that are almost what the routes promise. */
    async almost() {
        const OWN = 'GET /ecc/keys/hybrid';
        const LOST = 'GET /ecc/keys/loss?for=restore';
        const PUT = 'PUT /ecc/keys/private';
        // `lies` makes of a route's answer what the page gets instead; `then` comes before the page reads it.
        const saying = (server, lies, then = async () => {}) => async (route, options = {}) => {
            const got = await server.request(route, options);
            const at = `${options.method || 'GET'} ${route}`;
            if (!lies[at]) return got;
            await then();
            return lies[at](got);
        };
        const RECORDS = [{ generation: 1, seed: 'a' }];
        const KEY = () => ({ text: toyEnvelope(RECORDS), last: 1, rows: [toyRow(1, 'a', 'active')] });
        const WORK = {
            'set-up': p => p.setUp('old'),
            'change': p => p.changePassphrase('old', async () => 'new'),
            'unlock': async (p, server) => { await p.unlock(server.text, 'old', PEM); return p.afterUnlock(); },
            'window': p => p.status(),
            'concerns': p => p.concerns(),
        };
        const one = async (given, lies, work, how, then) => {
            const server = toyServer(given);
            const p = page(server, { ...how, request: saying(server, lies, then && (() => then(server))) });
            const before = server.text;
            const got = await settle(() => work(p, server));
            return { got, ...summary(server, p.lib), same: server.text === before,
                opens: JSON.parse(server.text).pass };
        };
        const each = f => got => ({ ...got, components: got.components.map(c => ({ ...c, ...f })) });
        const LISTS = {
            'nothing': () => null,
            'no list': () => ({}),
            'no number': ({ next_generation: _, ...got }) => got,
            'the number as a text': got => ({ ...got, next_generation: '2' }),
            'a key given up': each({ status: 'retired' }),
            'a status of a later release': each({ status: 'ACTIVE' }),
            'no id': each({ component_id: undefined }),
            'a type of a later release': each({ key_suite: '0x0103' }),
            'the type as a number': each({ key_suite: 0x0102 }),
        };
        const lists = {};
        for (const [name, lie] of Object.entries(LISTS)) {
            lists[name] = {};
            for (const [what, work] of Object.entries(WORK)) {
                lists[name][what] = await one(KEY(), { [OWN]: lie }, work);
            }
        }
        const vaults = [{ vault_id: 'one', whole: true, files: 1, epochs: [1, 2] }];
        const vault = change => got => ({ ...got, vaults: [{ ...vaults[0], ...change }] });
        const LOSSES = {
            'nothing': () => null,
            'the links under another name': ({ links_lost: _, ...got }) => ({ ...got, links: 7 }),
            'the links as a text': got => ({ ...got, links_lost: '7' }),
            'fewer than no links': got => ({ ...got, links_lost: -1 }),
            'a vault without an id': got => ({ ...got, vaults: [{ whole: true, files: 1, epochs: [1, 2] }] }),
            'whole left open': vault({ whole: undefined }),
            'no versions': vault({ epochs: undefined }),
            'epochs and generations': vault({ generations: [1] }),
            'no version in the list': vault({ epochs: [] }),
            'a vault twice': got => ({ ...got, vaults: [vaults[0], { ...vaults[0], epochs: [3] }] }),
            'versions as a number': vault({ epochs: 2 }),
            'a version as a text': vault({ epochs: ['1'] }),
            'version 0': vault({ epochs: [0, 1] }),
            'versions out of order': vault({ epochs: [2, 1] }),
            'a version twice': vault({ epochs: [1, 1] }),
            'no vault': got => ({ ...got, vaults: [null] }),
            'another key': got => ({ ...got, component_id: randomUUID() }),
        };
        const losses = {};
        for (const [name, lie] of Object.entries(LOSSES)) {
            losses[name] = await one({ ...KEY(), loss: { vaults, links_lost: 7 } }, { [LOST]: lie },
                p => p.restore(toyEnvelope(null, 'recovery'), 'recovery'), { ask: YES });
        }
        // Another tab changes the passphrase between the write and the look at what is stored.
        const theirs = async (server) => { await page(server).changePassphrase('new', async () => 'theirs'); };
        const writes = {};
        for (const [name, lie] of Object.entries({
            'as promised': got => got,
            'no name': ({ envelope_sha256: _, ...got }) => got,
            'nothing': () => null,
            'the name in capitals': got => ({ ...got, envelope_sha256: got.envelope_sha256.toUpperCase() }),
        })) writes[name] = await one(KEY(), { [PUT]: lie }, WORK.change, {}, theirs);
        const steps = {};
        for (const [name, lies] of [
            ['the key is there, and the answer says nothing', { 'POST /ecc/keys/hybrid': () => null }],
            ['the key is there, and the answer does not name it', { 'POST /ecc/keys/hybrid': () => (
                { status: 'pending-pop' }) }],
            ['the key is active, and the answer says nothing', { 'POST /ecc/keys/hybrid/pop': () => null }],
            ['the check is not over', {}],
        ]) {
            const server = toyServer();
            if (name === 'the check is not over') {
                server.possess = async given => ({ component_id: given.component_id, status: 'pending-pop' });
            }
            const p = page(server, { request: saying(server, lies) });
            let begun;
            const got = await settle(() => p.setUp('old').catch((e) => { begun = !!e.begun; throw e; }));
            steps[name] = { got, begun, ...summary(server, p.lib) };
        }
        return { lists, losses, writes, steps };
    },

    async concerns() {
        const out = {};
        const ask = async (name, given, kit) => {
            const { known, here, failed } = await settle(() => page(toyServer(given)).concerns(kit));
            out[name] = failed || `${known ? 'known' : 'older'}, ${here ? 'here' : 'as before'}`;
        };
        await ask('version 1, no key', {});
        await ask('version 2', { text: toyEnvelope([]) });
        await ask('version 1 with a key in use', { last: 1, rows: [toyRow(1, 'a', 'active')] });
        await ask('version 2 on an older server', { text: toyEnvelope([]), older: true });
        await ask('version 1 on an older server', { older: true });
        await ask('a kit of version 2', {}, 'v2');
        await ask('a kit of version 1', {}, 'v1');
        const later = v => JSON.stringify({ v });
        await ask('damaged', { text: later(0) });
        await ask('a kit, damaged', { text: later(0) }, 'v1');
        await ask('a kit, damaged with a key in use', { text: later(0), last: 1,
            rows: [toyRow(1, 'a', 'active')] }, 'v1');
        await ask('a kit, of a later release', { text: later(3) }, 'v1');
        await ask('a kit of version 1, version 2 held back', { text: toyEnvelope([]), heldBack: true }, 'v1');
        return out;
    },

    async sentences() {
        const day = text => text.slice(0, 10);
        const wait = { state: 'waiting', first_fetch_at: '2026-12-01T00:00:00Z', wait_ends_at: '2027-01-10T00:00:00Z',
            clients: [{ name: 'Desktop 0.2', last_fetch_at: '2026-12-11T00:00:00Z', reads_new_format: false },
                { name: 'Firefox', last_fetch_at: '2026-12-20T00:00:00Z', reads_new_format: true },
                { name: '', last_fetch_at: '2026-12-12T00:00:00Z', reads_new_format: false }] };
        return { waiting: ZkHybridKeys.aboutTheWait(wait, day), none: ZkHybridKeys.aboutTheWait(null, day),
            ready: ZkHybridKeys.aboutTheWait({ ...wait, state: 'ready' }, day),
            fresh: ZkHybridKeys.aboutTheWait({ state: 'waiting', first_fetch_at: null, wait_ends_at: null }, day) };
    },
};

Object.assign(toy, {
    /** A page that cannot take every step to a key: it stores nothing for one, wherever it would have begun. */
    async cannot() {
        const cannot = () => Object.assign(toyLibrary(), { stops: coded('CRYPTO_UNAVAILABLE', 'provider.reserved') });
        const run = async (server, flow, lib = cannot(), ask = YES) => {
            const before = server.text;
            const got = await settle(() => flow(page(server, { lib, ask })));
            return { ...got, same: server.text === before, version: JSON.parse(server.text).v,
                rows: server.rows.map(r => r.status), wrote: server.log.filter(l => !l.startsWith('GET')).length };
        };
        const kitOf = records => toyEnvelope(records, 'recovery');
        const out = {
            setUp: await run(toyServer(), p => p.setUp('old')),
            early: await run(toyServer({ state: 'waiting', offered: true }), p => p.mayChooseEarly()),
            notOffered: await run(toyServer({ state: 'waiting' }), p => p.mayChooseEarly()),
            offline: await run(toyServer(), p => p.setUp('old'),
                Object.assign(toyLibrary(), { stops: coded('CRYPTO_NOT_LOADED', 'provider.load') })),
            hasOne: await run(toyServer({ text: toyEnvelope([{ generation: 1, seed: 'one' }]), last: 1,
                rows: [toyRow(1, 'one', 'active')] }), p => p.setUp('old')),
            waits: await run(toyServer({ text: toyEnvelope([{ generation: 1, seed: 'one' }]), last: 1,
                rows: [toyRow(1, 'one', 'pending-pop')] }), p => p.setUp('old')),
            restore: await run(toyServer(), p => p.restore(kitOf(null), 'recovery')),
            restoreNewer: await run(toyServer(), p => p.restore(kitOf([{ generation: 1, seed: 'x' }]), 'recovery')),
            // The newer format is there already, and no server lets the older one replace it.
            restoreOver: await run(toyServer({ text: toyEnvelope([]) }), p => p.restore(kitOf(null), 'recovery')),
        };
        out.able = await run(toyServer(), p => p.restore(kitOf(null), 'recovery'), toyLibrary());
        return out;
    },

    /** A server that does not know a write that takes a waiting key away: its own words reach nobody. */
    async notFinished() {
        const raw = 'pop.challenge_id and pop.mac are required';
        const run = async (flow, seed = 'one') => {
            const server = toyServer({ text: toyEnvelope([{ generation: 1, seed: 'one' }]), last: 1,
                rows: [toyRow(1, seed, 'pending-pop')] });
            server.fault = (n, m, r) => (m === 'PUT' && r === '/ecc/keys/private'
                ? refusal(400, undefined, raw) : null);
            const before = server.text;
            const p = page(server, { ask: YES });
            const got = await settle(() => flow(p));
            server.fault = () => null;
            const then = await settle(() => page(server).setUp('old'));
            return { ...got, same: server.text === before, then: then.state, rows: server.rows.map(r => r.status) };
        };
        return { change: await run(p => p.changePassphrase('old', async () => 'new')),
            restore: await run(p => p.restore(toyEnvelope(null, 'recovery'), 'recovery')) };
    },
});

// --- The page's own library, and a server that checks what it makes --------------------------------------------------

function realLibrary() {
    const lib = new ECCCryptoLibrary();
    // Run in this realm, so that the arrays it makes are this one's, as in a page.
    const noble = vm.runInThisContext('(() => {' + fs.readFileSync(path.join(js, 'vendor/noble/noble-pq.js'), 'utf8')
        + '\nreturn DockVaultNoble; })()', { filename: 'noble-pq.js' });
    lib.pqLoader = async () => noble;
    return lib;
}

/** ECDH gives both sides one secret: the server's one-time key with the account's public key makes the same MAC. */
function realChecks(lib) {
    const pairOf = async () => {
        const pair = await lib.generateKeypair();
        return { privateKey: await lib.importPrivateKeyPEM(await lib.exportPrivateKeyPEM(pair.privateKey), false),
            publicPem: await lib.exportPublicKeyPEM(pair.publicKey) };
    };
    return {
        async challenge() {
            return { nonce: b64(webcrypto.getRandomValues(new Uint8Array(32))), ...await pairOf() };
        },
        update: ({ id, nonce, privateKey }, pem, text) => lib.computeKeyUpdatePoP(
            pem, nonce, id, USER, pem, text, privateKey),
        account: (op, { id, nonce, privateKey }, pem, bodyString, row) => lib.computeAccountProof({
            op, challenge: { challenge_id: id, nonce, server_ephemeral_public_key: pem }, userId: USER,
            identityPem: pem, bodyString,
            component: row && { id: row.id, generation: row.generation, publicKey: bytes(row.key) } }, privateKey),
        async seal(row, id, expiry) {
            const use = 'proof.possession';
            const kem = await lib._crypto().hybridKem(use).ready();
            const { shared, kemOutput } = await kem.encapsulate(bytes(row.key), n => lib._randomBytes(n));
            const challenge = webcrypto.getRandomValues(new Uint8Array(32));
            // The page's own answer to this challenge, with the two steps that need the private key taken out.
            const own = Object.create(lib);
            let info;
            own._v3OwnKey = async () => bytes(row.key);
            own._v3Open = async (u, k, enc, sealed, given) => { info = given; return challenge.slice(); };
            const answer = await own.answerPossession({ sealedChallenge: b64([...kemOutput, ...new Uint8Array(48)]),
                challengeId: id, expiry, personId: USER, componentId: row.id, generation: row.generation,
                privateKey: null });
            const { key, nonce } = await lib._hpkeSchedule(use, shared, info);
            const sealed = new Uint8Array(await lib._crypto().aead(use).seal(key, nonce, challenge, new Uint8Array(0)));
            return { sealed: b64([...kemOutput, ...sealed]), answer };
        },
    };
}

const real = {
    /** A person's whole way: version 1, the key, a kit, a new passphrase, and a restore from that kit. */
    async wholeWay() {
        const lib = realLibrary();
        const pair = await lib.generateKeypair();
        const privatePem = await lib.exportPrivateKeyPEM(pair.privateKey);
        const server = new Server(realChecks(lib), { state: 'waiting', offered: true,
            text: JSON.stringify(await lib.encryptPrivateKeyV1(privatePem, 'old')),
            pem: await lib.exportPublicKeyPEM(pair.publicKey) });
        const p = page(server, { lib, ask: { newPassphrase: async () => 'third' } });
        const out = { may: await p.mayChooseEarly() };
        await p.chooseEarly('old');
        out.setUp = await settle(() => p.setUp('old'));
        out.rows = server.rows.map(r => `${r.generation} ${r.status}`);
        const kit = await p.kit('old', async () => 'recovery');
        await kit.saved();
        out.acknowledged = !!server.rows[0].kit;
        const changed = await settle(() => p.changePassphrase('old', async () => 'new'));
        out.changed = changed.pem === privatePem;
        out.oldRefused = (await settle(() => p.changePassphrase('old', async () => 'x'))).failed;
        const { recovery } = lib.parseRecoveryKitFile(kit.text).kit;
        const restored = await settle(() => p.restore(recovery, 'recovery'));
        out.restored = restored.pem === privatePem && restored.passphrase === 'third' && !restored.gaveUp;
        out.unlocked = await p.unlock(server.text, 'third', server.pem) === privatePem;
        const after = await p.afterUnlock();
        out.after = after.state;
        out.sameKey = b64(await lib.hybridPublicKey(after.privateKey)) === server.rows[0].key;
        p.forgetAll();
        await idle();
        out.gone = (await settle(() => lib.hybridPublicKey(after.privateKey))).failed;
        out.log = server.log.filter(l => !l.startsWith('GET')).map(l => l.replace(/[0-9a-f-]{36}/, 'ID'));
        return out;
    },

    /** The key in use is given up: a version-1 kit, the vaults confirmed, and a new key afterwards. */
    async gaveUp() {
        const lib = realLibrary();
        const pair = await lib.generateKeypair();
        const privatePem = await lib.exportPrivateKeyPEM(pair.privateKey);
        const pem = await lib.exportPublicKeyPEM(pair.publicKey);
        const server = new Server(realChecks(lib), { pem,
            text: JSON.stringify(await lib.encryptPrivateKeyV1(privatePem, 'old')) });
        const kit = await lib.encryptPrivateKeyV1(privatePem, 'recovery');
        const p = page(server, { lib, ask: { newPassphrase: async () => 'new', knowsPassphrase: async () => false,
            loss: async () => true } });
        await p.setUp('old');
        server.loss = { vaults: [{ vault_id: randomUUID(), whole: true, files: 1, epochs: [1] }], links_lost: 0 };
        const got = await settle(() => p.restore(kit, 'recovery'));
        const again = await settle(() => p.setUp('new'));
        return { gaveUp: got.gaveUp, failed: got.failed, again,
            rows: server.rows.map(r => `${r.generation} ${r.status}`) };
    },

    /** The page as it is, asked for a key by a server that makes them. */
    async asItIs() {
        const lib = realLibrary();
        const pair = await lib.generateKeypair();
        const text = JSON.stringify(await lib.encryptPrivateKeyV1(
            await lib.exportPrivateKeyPEM(pair.privateKey), 'old'));
        const server = new Server(realChecks(lib), { text, pem: await lib.exportPublicKeyPEM(pair.publicKey) });
        const got = await settle(() => page(server, { lib }).setUp('old'));
        return { got: got.failed || got.state, same: server.text === text, rows: server.rows.map(r => r.status) };
    },

    /** Every use of the way, taken down as it is used, against the list the page goes by before it begins. */
    async uses() {
        const out = {};
        const seen = (lib) => {
            const { _crypto: own } = Object.getPrototypeOf(lib);
            lib._crypto = function recorded() {
                const set = own.call(this);
                return Object.fromEntries(Object.entries(set).map(([family, of]) => [family, (use) => {
                    if (lib.takesDown) (out[use] = out[use] || new Set()).add(family);
                    return of(use);
                }]));
            };
            return lib;
        };
        const lib = seen(realLibrary());
        const pair = await lib.generateKeypair();
        const pem = await lib.exportPublicKeyPEM(pair.publicKey);
        const server = new Server(realChecks(realLibrary()), { pem, text: JSON.stringify(await lib.encryptPrivateKeyV1(
            await lib.exportPrivateKeyPEM(pair.privateKey), 'old')) });
        const p = page(server, { lib });
        // A key that waits, then a changed passphrase that takes it away, a new one, and its file.
        server.fault = (n, m, r) => (r === '/ecc/keys/hybrid/challenge' ? refusal(403, 'refused') : null);
        lib.takesDown = true;
        await settle(() => p.setUp('old'));
        server.fault = () => null;
        await p.changePassphrase('old', async () => 'new');
        await p.setUp('new');
        await p.kit('new', async () => 'recovery');
        lib.takesDown = false;
        return { ways: Object.fromEntries(Object.entries(out).map(([use, f]) => [use, [...f].sort()])),
            listed: Object.fromEntries(Object.entries(lib.HYBRID_KEY_STEPS).map(([use, f]) => [use, [...f].sort()])),
            rows: server.rows.map(r => r.status) };
    },

    /** One part of the way is not in use, only read, or fails its check: nothing is written, whichever it is. */
    async aPartIsMissing() {
        const out = {};
        for (const use of Object.keys(realLibrary().HYBRID_KEY_STEPS)) {
            for (const how of ['reserved', 'only read', 'fails its check']) {
                const lib = realLibrary();
                const pair = await lib.generateKeypair();
                const text = JSON.stringify(await lib.encryptPrivateKeyV1(
                    await lib.exportPrivateKeyPEM(pair.privateKey), 'old'));
                const server = new Server(realChecks(realLibrary()), {
                    text, pem: await lib.exportPublicKeyPEM(pair.publicKey) });
                const stops = where => coded('CRYPTO_UNAVAILABLE', where);
                const set = lib._crypto();
                lib._crypto = () => Object.fromEntries(Object.entries(set).map(([family, of]) => [family, (asked) => {
                    if (asked !== use) return of(asked);
                    if (family === 'writable') return how !== 'only read' && of(asked);
                    if (how === 'reserved') throw stops('provider.reserved');
                    if (how === 'only read') return of(asked);
                    return { ...of(asked), ready: async () => { throw stops('provider.selfTest'); } };
                }]));
                const got = await settle(() => page(server, { lib }).setUp('old'));
                out[`${use}, ${how}`] = { ...got, same: server.text === text, rows: server.rows.length,
                    wrote: server.log.filter(l => !l.startsWith('GET')).length };
            }
        }
        return out;
    },

    async withoutTheLibrary() {
        const lib = realLibrary();
        const pair = await lib.generateKeypair();
        const text = JSON.stringify(await lib.encryptPrivateKeyV1(
            await lib.exportPrivateKeyPEM(pair.privateKey), 'old'));
        const server = new Server(realChecks(realLibrary()), {
            text, pem: await lib.exportPublicKeyPEM(pair.publicKey) });
        lib.pqLoader = async () => { throw new Error('blocked'); };
        const got = await settle(() => page(server, { lib }).setUp('old'));
        return { ...got, same: server.text === text, rows: server.rows.length };
    },
};

if (require.main === module) {
    (async () => {
        const { run } = JSON.parse(fs.readFileSync(0, 'utf8'));
        const out = {};
        for (const name of run) out[name] = await (toy[name] || real[name])();
        process.stdout.write(JSON.stringify(out));
    })().catch((e) => {
        process.stderr.write(String(e && e.stack));
        process.exit(1);
    });
}

module.exports = { Server, refusal, realLibrary, realChecks, USER };
