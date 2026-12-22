/**
 * The keys of a call: how two tabs come to a secret nobody between them has, how a call through a media server shares
 * one, and how people check by voice that nobody is in the middle.
 *
 * What passes between the tabs goes through the vault, which is taken here as somebody who may read, change, keep,
 * repeat and make up every message. It can stop a call. It cannot come to know a secret or make two tabs take the
 * same wrong one without the check showing it.
 *
 * - A tab makes a key pair when it joins a call, of the type ML-KEM-1024 with P-384, and drops it when the call ends.
 *   Its name in everything here is SHA-384 of the public key in base64url, 64 characters.
 * - A pair secret needs a half from each side. The one who speaks first seals 32 random bytes to the other's key, the
 *   other one answers with 32 of its own, and both halves, sealed, and everything about the connection go into what
 *   is derived. Somebody who keeps the traffic needs both halves, so has to break both kinds of key.
 * - Through a media server one tab, the keeper, draws a secret for each change of who is in the call and seals it for
 *   everybody else under the pair secrets.
 * - For the check every tab promises a random value first and shows it once everybody has promised. The number that
 *   people read aloud is made of all of them and of the list of who is in the call.
 *
 * The secrets go to static/js/call_frames.worker.js, which makes the keys of the frames of them.
 *
 * This file has no cryptography of its own. It takes one object with these, each of which may answer with a promise:
 *
 *     random(length)                          bytes nobody can guess
 *     sha384(bytes)                           48 bytes
 *     hkdfSha384(secret, salt, info, length)  RFC 5869
 *     aesGcmSeal(key, nonce, bytes)           AES-256-GCM with a tag of 16 bytes at the end, nothing else covered
 *     aesGcmOpen(key, nonce, sealed)          fails when it does not open
 *     newKeyPair()                            { publicKey: 1,665 bytes, privateKey: whatever openFrom takes }
 *     sealTo(publicKey, info, bytes)          HPKE (RFC 9180), base mode, with the KEM MLKEM1024-P384 (0x0051),
 *                                             HKDF-SHA384 and AES-256-GCM, no associated data: the KEM's output, then
 *                                             the sealed bytes. Fails for a public key that is not one
 *     openFrom(privateKey, info, sealed)      fails when it does not open
 *
 * Every byte is a Uint8Array. What a method here answers has a `result`: 'new', 'same' (a message heard before: do
 * what was done then), 'old' (left behind: do nothing) or 'refused' with a `why`. After 'old' and 'refused' everything
 * is as if the message had never come.
 */
'use strict';

const CallKeys = (() => {
    // ---- The numbers and labels of this version, in one place --------------------------------------------------

    const FORMAT = 1;
    const KEY_TYPE = 0x0102;            // ML-KEM-1024 with P-384
    const PUBLIC_KEY_BYTES = 1665;
    const KEM_OUTPUT_BYTES = 1665;
    const TAG_BYTES = 16;
    const NONCE_BYTES = 12;
    const RANDOM_BYTES = 32;
    const SECRET_BYTES = 32;
    const HALF_BYTES = KEM_OUTPUT_BYTES + RANDOM_BYTES + TAG_BYTES;     // 1,713
    const SEALED_SECRET_BYTES = NONCE_BYTES + SECRET_BYTES + TAG_BYTES; // 60
    const MARK_BYTES = 16;
    const MAX_NUMBER = 2 ** 31 - 1;

    const KINDS = Object.freeze(['direct', 'server']);
    const LABELS = Object.freeze({
        half: 'dv-call-half',           // in the info of a sealed half, so short and in the form of that info
        pair: 'dv-call-pair v1',
        secret: 'dv-call-secret v1',
        list: 'dv-call-list v1',
        mark: 'dv-call-mark v1',
        people: 'dv-call-people v1',
        promise: 'dv-call-check v1',
        code: 'dv-call-code v1',
    });

    const CODE_DIGITS = 8;
    const ROUNDS_AT_MOST = 10;
    const UNFINISHED_AT_MOST = 3;

    // ---- Bytes and text ----------------------------------------------------------------------------------------

    const encoder = new TextEncoder();
    const text = value => encoder.encode(value);

    function joined(...parts) {
        const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
        let at = 0;
        for (const part of parts) {
            out.set(part, at);
            at += part.length;
        }
        return out;
    }

    /** Each value behind its length in two bytes, so that no two lists of values give the same bytes. */
    function fields(...values) {
        return joined(...values.flatMap(value => {
            if (value.length > 0xffff) throw new RangeError('a value is at most 65,535 bytes');
            return [Uint8Array.of(value.length >>> 8, value.length & 255), value];
        }));
    }

    const uint32 = value => Uint8Array.of(value >>> 24, value >>> 16 & 255, value >>> 8 & 255, value & 255);

    const toBase64 = bytes => {
        let out = '';
        for (let i = 0; i < bytes.length; i += 3072) out += btoa(String.fromCharCode(...bytes.subarray(i, i + 3072)));
        return out;
    };
    const toUrl = bytes => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    /** The bytes of a text of exactly this many, or null. One value has one text: another way to write it is none. */
    function fromBase64(value, length) {
        if (typeof value !== 'string' || value.length !== Math.ceil(length / 3) * 4) return null;
        let bytes;
        try {
            bytes = Uint8Array.from(atob(value), char => char.charCodeAt(0));
        } catch (e) {
            return null;
        }
        return bytes.length === length && toBase64(bytes) === value ? bytes : null;
    }
    function fromUrl(value, length) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) return null;
        const plain = value.replace(/-/g, '+').replace(/_/g, '/');
        return fromBase64(plain.padEnd(Math.ceil(plain.length / 4) * 4, '='), length);
    }

    const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
    const isNumber = value => Number.isSafeInteger(value) && value >= 1 && value <= MAX_NUMBER;
    const isCall = value => typeof value === 'string'
        && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
    const isName = value => fromUrl(value, 48) !== null;
    // Text that has bytes of its own: half a character would become the same replacement as any other half.
    const isText = value => typeof value === 'string' && !/\p{Surrogate}/u.test(value) && text(value).length <= 0xffff;

    const refused = why => ({ result: 'refused', why });
    const OLD = Object.freeze({ result: 'old' });

    /** One thing after another: what two messages do to the same keys never mixes. */
    class Turns {
        constructor() {
            this.last = Promise.resolve();
        }

        take(step) {
            const done = this.last.then(step);
            this.last = done.catch(() => {});
            return done;
        }
    }

    // ---- A tab in a call ---------------------------------------------------------------------------------------

    /** This tab in one call: its key pair, its name, and what it shares with the others. */
    class Tab {
        /** `call` is the call's id, a UUID in lower case. */
        static async join(primitives, call) {
            if (!isCall(call)) throw new TypeError('the id of a call');
            const { publicKey, privateKey } = await primitives.newKeyPair();
            if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_BYTES) {
                throw new TypeError('a public key of this type has 1,665 bytes');
            }
            const tab = new Tab();
            tab.primitives = primitives;
            tab.call = call;
            tab.privateKey = privateKey;
            tab.publicKey = toBase64(publicKey);
            tab.name = toUrl(await primitives.sha384(publicKey));
            tab.count = 0;
            tab.pairs = new Map();
            tab.shared = new Shared(tab);
            tab.checks = new Checks(tab);
            return tab;
        }

        /** What this tab has with the owner of a public key; the same object each time. With `name`, the key must be
         *  the one of that name. Null for a key that is malformed, not of that name, or this tab's own. */
        async meet(kind, publicKey, name) {
            if (!KINDS.includes(kind)) throw new TypeError('direct or server');
            const bytes = fromBase64(publicKey, PUBLIC_KEY_BYTES);
            if (!bytes || !this.privateKey) return null;
            const theirs = toUrl(await this.primitives.sha384(bytes));
            if (theirs === this.name || (name !== undefined && name !== theirs)) return null;
            const at = `${kind} ${theirs}`;
            if (!this.pairs.has(at)) this.pairs.set(at, new Pair(this, kind, bytes, theirs));
            return this.pairs.get(at);
        }

        /** The number of the next connection. This tab counts them for the whole call, and never gives one twice. */
        next() {
            if (this.count >= MAX_NUMBER) throw new RangeError('too many connections');
            this.count += 1;
            return this.count;
        }

        /** The call is over for this tab. */
        async leave() {
            const pairs = [...this.pairs.values()];
            this.pairs.clear();
            this.privateKey = null;
            await Promise.all([...pairs.map(pair => pair.close()), this.shared.close()]);
        }
    }

    // ---- Two tabs ----------------------------------------------------------------------------------------------

    /** What this tab has with one other tab, for one kind of connection. */
    class Pair {
        constructor(tab, kind, publicKey, name) {
            this.tab = tab;
            this.kind = kind;
            this.publicKey = publicKey;
            this.name = name;
            this.turns = new Turns();
            // The newest half of theirs that opened, with its number.
            this.seen = { number: 0, half: null };
            // The connection there is now, or null.
            this.now = null;
            // The pair secret, for the secrets of a call through a media server.
            this.secret = null;
        }

        /** This tab speaks first, for a new connection: { number, half } for the other one. */
        offer() {
            return this.turns.take(async () => {
                const number = this.tab.next();
                const mine = await this.tab.primitives.random(RANDOM_BYTES);
                const about = this.about(this.tab.name, this.name, number);
                const half = toBase64(await this.sealed(about, mine));
                this.forget();
                this.now = { first: true, mine, about, sent: { number, half }, heard: null };
                return { number, half };
            });
        }

        /** What was sent for the connection there is now, to be sent again as it is; null when there is none. */
        again() {
            return this.now ? { ...this.now.sent } : null;
        }

        /** The other one answered this tab's offer. 'new' comes with the pair secret. An offer takes one answer: with a
         *  second one a running connection would come to another secret. */
        answered(message) {
            return this.turns.take(async () => {
                const half = this.halfOf(message);
                if (!half) return refused('malformed');
                if (!this.now || !this.now.first) return refused('no offer');
                const known = this.known(message);
                if (known === 'same' && this.now.heard === message.number) return { result: 'same' };
                if (known === 'old') return OLD;
                if (known !== 'new') return refused('number');
                if (this.now.heard !== null) return refused('answered');
                const mine = fromBase64(this.now.sent.half, HALF_BYTES);
                const about = await this.aboutBoth(this.now.about, message.number, mine);
                const theirs = await this.opened(about, half);
                if (!theirs) return refused('not opened');
                const secret = await this.pairSecret(this.now.mine, theirs, about, this.now.sent.half, message.half);
                theirs.fill(0);
                this.now.mine.fill(0);
                this.now.heard = message.number;
                return { result: 'new', secret: this.took(message, secret) };
            });
        }

        /** The other one speaks first. 'new' comes with the pair secret and the answer; 'same' with the same answer.
         *  When both speak at once the page decides whose offer counts, and calls this only on the side whose own offer
         *  does not: hearing theirs ends it. */
        offered(message) {
            return this.turns.take(async () => {
                const half = this.halfOf(message);
                if (!half) return refused('malformed');
                const known = this.known(message);
                if (known === 'old') return OLD;
                if (known === 'other') return refused('number');
                if (known === 'same' && this.now && !this.now.first && this.now.heard === message.number) {
                    return { result: 'same', answer: this.again() };
                }
                // Also when the offer was heard before and its connection is gone: a new half, so a new secret, and the
                // counters of the frames may start at 0.
                const { primitives, name } = this.tab;
                const first = this.about(this.name, name, message.number);
                const theirs = await this.opened(first, half);
                if (!theirs) return refused('not opened');
                const number = this.tab.next();
                const about = await this.aboutBoth(first, number, half);
                const mine = await primitives.random(RANDOM_BYTES);
                const answer = { number, half: toBase64(await this.sealed(about, mine)) };
                const secret = await this.pairSecret(theirs, mine, about, message.half, answer.half);
                theirs.fill(0);
                mine.fill(0);
                this.forget();
                this.now = { first: false, sent: answer, heard: message.number };
                return { result: 'new', secret: this.took(message, secret), answer: { ...answer } };
            });
        }

        /** The connection is gone. A later one has new halves, whoever begins it. */
        close() {
            return this.turns.take(() => {
                this.forget();
                if (this.secret) this.secret.fill(0);
                this.secret = null;
            });
        }

        forget() {
            if (this.now && this.now.mine) this.now.mine.fill(0);
            this.now = null;
        }

        halfOf(message) {
            return message && isNumber(message.number) ? fromBase64(message.half, HALF_BYTES) : null;
        }

        /** Their numbers only go up, and a number has one half. */
        known({ number, half }) {
            if (number !== this.seen.number) return number < this.seen.number ? 'old' : 'new';
            return half === this.seen.half ? 'same' : 'other';
        }

        took({ number, half }, secret) {
            this.seen = { number, half };
            if (this.kind === 'server') {
                if (this.secret) this.secret.fill(0);
                this.secret = secret.slice();
            }
            return secret;
        }

        /** Everything both sides know when the first half is sealed. */
        about(first, second, number) {
            const names = [fromUrl(first, 48), fromUrl(second, 48)];
            return [Uint8Array.of(FORMAT), text(this.kind), text(this.tab.call), ...names, uint32(number)];
        }

        /** And when the second one is. */
        async aboutBoth(about, number, firstHalf) {
            return [...about, uint32(number), await this.tab.primitives.sha384(firstHalf)];
        }

        async info(about) {
            const label = text(LABELS.half);
            return joined(Uint8Array.of(label.length), label, await this.tab.primitives.sha384(fields(...about)));
        }

        async sealed(about, bytes) {
            const half = await this.tab.primitives.sealTo(this.publicKey, await this.info(about), bytes);
            if (half.length !== HALF_BYTES) throw new TypeError('a sealed half has 1,713 bytes');
            return half;
        }

        async opened(about, half) {
            try {
                // 32 bytes: a half of any other length was not taken.
                return await this.tab.primitives.openFrom(this.tab.privateKey, await this.info(about), half);
            } catch (e) {
                return null;
            }
        }

        async pairSecret(first, second, about, firstHalf, secondHalf) {
            const { primitives } = this.tab;
            const halves = [firstHalf, secondHalf].map(half => fromBase64(half, HALF_BYTES));
            const salt = await primitives.sha384(fields(...about, ...halves));
            const both = joined(first, second);
            const secret = await primitives.hkdfSha384(both, salt, text(LABELS.pair), SECRET_BYTES);
            both.fill(0);
            return secret;
        }
    }

    // ---- A call through a media server -------------------------------------------------------------------------

    /** The hash of who is in the call: [{ person, name }], the person as the vault calls them, the name of their tab.
     *  Null when the list is malformed or has one tab twice. */
    async function listHash(primitives, people) {
        return hashOf(primitives, LABELS.list, people, one => [one.person, one.name]);
    }

    async function hashOf(primitives, label, people, valuesOf) {
        if (!Array.isArray(people) || !people.length || !people.every(one => one && isName(one.name)
            && valuesOf(one).every(isText))) return null;
        if (new Set(people.map(one => one.name)).size !== people.length) return null;
        // By name, in the order of its characters: every tab has the same order, whatever the vault sent.
        const sorted = [...people].sort((a, b) => (a.name < b.name ? -1 : 1));
        return primitives.sha384(fields(text(label), ...sorted.flatMap(valuesOf).map(text)));
    }

    /** The secrets of a call through a media server, one for each number of its list. */
    class Shared {
        constructor(tab) {
            this.tab = tab;
            this.turns = new Turns();
            this.newest = null;
        }

        /** This tab is the keeper and draws the secret of this number. 'new' comes with what the worker needs. */
        make({ number, people }) {
            return this.turns.take(async () => {
                const about = await this.listed(number, people);
                if (!about) return refused('malformed');
                if (this.newest && number <= this.newest.number) return refused('number');
                return this.took(about, await this.tab.primitives.random(SECRET_BYTES), true);
            });
        }

        /** The secret this tab drew last, sealed for one of the others. Null when they are not in its list, when this
         *  tab did not draw it, or when there is no pair secret with them yet. */
        sealFor(pair) {
            return this.turns.take(async () => {
                const { newest, tab } = this;
                if (!newest || !newest.mine || !newest.names.includes(pair.name)) return null;
                const key = await this.wrapKey(pair, newest, tab.name, pair.name);
                if (!key) return null;
                const nonce = await tab.primitives.random(NONCE_BYTES);
                const sealed = await tab.primitives.aesGcmSeal(key, nonce, newest.secret);
                key.fill(0);
                return { number: newest.number, sealed: toBase64(joined(nonce, sealed)) };
            });
        }

        /** A secret from the keeper of this number, with this tab's own list for that number. One secret for a number,
         *  ever: another one is refused, and the same one again is 'same'. */
        take({ number, people, keeper, sealed }) {
            return this.turns.take(async () => {
                const bytes = fromBase64(sealed, SEALED_SECRET_BYTES);
                const about = await this.listed(number, people);
                if (!bytes || !about || !about.names.includes(keeper) || keeper === this.tab.name) {
                    return refused('malformed');
                }
                if (this.newest && number < this.newest.number) return OLD;
                const pair = this.tab.pairs.get(`server ${keeper}`);
                const key = pair && await this.wrapKey(pair, about, keeper, this.tab.name);
                if (!key) return refused('no pair');
                let secret;
                try {
                    secret = await this.tab.primitives.aesGcmOpen(key, bytes.subarray(0, NONCE_BYTES),
                        bytes.subarray(NONCE_BYTES));
                } catch (e) {
                    return refused('not opened');
                } finally {
                    key.fill(0);
                }
                if (this.newest && number === this.newest.number) {
                    return same(secret, this.newest.secret) && same(about.list, this.newest.list)
                        ? { result: 'same' } : refused('number');
                }
                return this.took(about, secret, false);
            });
        }

        async listed(number, people) {
            const list = isNumber(number) && await listHash(this.tab.primitives, people);
            const names = list && people.map(one => one.name);
            return names && names.includes(this.tab.name) ? { number, list, names } : null;
        }

        async wrapKey(pair, { number, list }, keeper, receiver) {
            if (!pair.secret) return null;
            const { primitives, call } = this.tab;
            return primitives.hkdfSha384(pair.secret, new Uint8Array(0), fields(text(LABELS.secret), text(call),
                uint32(number), list, fromUrl(keeper, 48), fromUrl(receiver, 48)), SECRET_BYTES);
        }

        async took({ number, list, names }, secret, mine) {
            const { primitives, call } = this.tab;
            this.wipe();
            this.newest = { number, list, names, secret, mine };
            // Everybody with this secret and this list has the same mark, which tells nothing about the secret. The
            // vault compares them, so that a tab with another one is noticed.
            const mark = await primitives.hkdfSha384(secret, new Uint8Array(0),
                fields(text(LABELS.mark), text(call), uint32(number), list), MARK_BYTES);
            return { result: 'new', number, list, names, secret: secret.slice(), mark: toUrl(mark) };
        }

        wipe() {
            if (this.newest) this.newest.secret.fill(0);
        }

        close() {
            return this.turns.take(() => {
                this.wipe();
                if (this.newest) this.newest.mine = false;
            });
        }
    }

    // ---- The check ---------------------------------------------------------------------------------------------

    /** The rounds of the check in one call. */
    class Checks {
        constructor(tab) {
            this.tab = tab;
            this.round = 0;
            this.rounds = 0;
            this.unfinished = 0;
            this.now = null;
            this.turns = new Turns();
        }

        /** Whether so many rounds in a row did not finish that somebody may be breaking them off until one suits them.
         *  The page then says that the check does not finish and the call is not to be taken as private. */
        get suspicious() {
            return this.unfinished >= UNFINISHED_AT_MOST;
        }

        /** A round begins, with everybody who holds a key as this page shows them: [{ person, shown, name }]. It gives
         *  a Check, or null for a malformed list, a round that was before, or more rounds than a call has. */
        begin(round, people) {
            return this.turns.take(async () => {
                if (!isNumber(round) || round <= this.round || this.rounds >= ROUNDS_AT_MOST) return null;
                if (this.now) this.now.stop();
                this.round = round;
                this.rounds += 1;
                const list = await peopleHash(this.tab.primitives, people);
                if (!list || people.length < 2 || !people.some(one => one.name === this.tab.name)) return null;
                const check = new Check(this, round, list, people.map(one => one.name));
                this.now = check;
                await check.draw();
                return check;
            });
        }
    }

    const peopleHash = (primitives, people) => (
        hashOf(primitives, LABELS.people, people, one => [one.person, one.shown, one.name]));

    /** One round, over a list that does not change any more. */
    class Check {
        constructor(checks, round, list, names) {
            this.checks = checks;
            this.round = round;
            this.list = list;
            this.names = [...names].sort();
            this.promises = new Map();
            this.values = new Map();
            this.state = 'promising';
            this.turns = new Turns();
        }

        async draw() {
            const { primitives, name } = this.checks.tab;
            this.value = await primitives.random(RANDOM_BYTES);
            /** What this tab sends to everybody first. */
            this.promise = await this.promiseOf(name, this.value);
            this.promises.set(name, this.promise);
            this.values.set(name, this.value);
        }

        async promiseOf(name, value) {
            const { primitives, call } = this.checks.tab;
            return toUrl(await primitives.sha384(fields(text(LABELS.promise), text(call), uint32(this.round),
                fromUrl(name, 48), this.list, value)));
        }

        /** Somebody's promise. Once everybody has promised it answers with this tab's value, to be sent to all; before
         *  that nobody gets it, else the vault could try keys until the numbers are the same. */
        promised(name, promise) {
            return this.turns.take(async () => {
                if (this.state === 'over' || this.state === 'stopped') return refused('over');
                if (!this.names.includes(name) || fromUrl(promise, 48) === null) return refused('malformed');
                if (this.promises.has(name)) {
                    return this.promises.get(name) === promise ? { result: 'same' } : this.broken('two promises');
                }
                this.promises.set(name, promise);
                if (this.promises.size < this.names.length) return { result: 'new' };
                this.state = 'showing';
                const end = await this.finish();
                // Values that came early and were not what was promised: this tab's value stays here.
                return end.result ? end : { result: 'new', value: toUrl(this.value), ...end };
            });
        }

        /** Somebody's value. With the last one comes the code. A value may come before the last promise does. */
        showed(name, value) {
            return this.turns.take(async () => {
                if (this.state === 'over' || this.state === 'stopped') return refused('over');
                const bytes = fromUrl(value, RANDOM_BYTES);
                if (!this.names.includes(name) || !bytes) return refused('malformed');
                if (this.values.has(name)) {
                    return same(this.values.get(name), bytes) ? { result: 'same' } : this.broken('two values');
                }
                this.values.set(name, bytes);
                return { result: 'new', ...await this.finish() };
            });
        }

        async finish() {
            if (this.state !== 'showing' || this.values.size < this.names.length) return {};
            for (const name of this.names) {
                if (await this.promiseOf(name, this.values.get(name)) !== this.promises.get(name)) {
                    return this.broken('not what was promised');
                }
            }
            const { primitives, call } = this.checks.tab;
            const digest = await primitives.sha384(fields(text(LABELS.code), text(call), uint32(this.round), this.list,
                ...this.names.map(name => this.values.get(name))));
            const number = digest.subarray(0, 8).reduce((sum, byte) => sum * 256n + BigInt(byte), 0n);
            const digits = String(number % 10n ** BigInt(CODE_DIGITS)).padStart(CODE_DIGITS, '0');
            if (this.state !== 'showing') return refused('over');
            this.state = 'over';
            this.checks.now = null;
            this.checks.unfinished = 0;
            return { code: `${digits.slice(0, 4)} ${digits.slice(4)}` };
        }

        broken(why) {
            this.stop();
            return refused(why);
        }

        /** Somebody came or went, somebody does not answer, or something did not fit: no number is shown. */
        stop() {
            if (this.state === 'over' || this.state === 'stopped') return;
            this.state = 'stopped';
            this.checks.now = null;
            this.checks.unfinished += 1;
        }
    }

    return Object.freeze({
        FORMAT, KEY_TYPE, LABELS, PUBLIC_KEY_BYTES, HALF_BYTES, SEALED_SECRET_BYTES, ROUNDS_AT_MOST,
        join: Tab.join, listHash, peopleHash, fields,
    });
})();

if (typeof module === 'object' && module.exports) module.exports = CallKeys;
