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
 * - Of a direct connection that is also the certificate of each side. Whoever puts their own into a session text gets
 *   two tabs that share no secret. So the browser's own encryption ends where ours does, and what it alone protects,
 *   such as who is muted, is not the vault's to change.
 * - Through a media server one tab, the keeper, draws a secret for each change of who is in the call and seals it for
 *   everybody else under the pair secrets. The keeper is somebody on the list, for the keeper holds every secret.
 * - For the check every tab promises a random value first and shows it once everybody has promised. All of them and
 *   the list of who is in the call give each person a number of their own, which they read aloud; the others hear it,
 *   and say so for that person. "Yes, same here" from somebody says nothing.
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
 *     forget(privateKey)                      the call is over: the key opens nothing more
 *     ready()                                 waits until all of the above can be used, and fails when they cannot. It is
 *                                             for whoever begins a call (static/js/call_crypto.js), before a key is made
 *
 * In the page that is static/js/call_primitives.js.
 *
 * A method reads or copies the bytes it is given before it waits for anything, and keeps none of them: this file
 * overwrites a secret as soon as it is done with it, and one read later would be zeros, which the vault knows too. The
 * bytes a method answers with are this file's own from then on, and are overwritten as well.
 *
 * Every byte is a Uint8Array. What a method here answers has a `result`: 'new', 'same' (a message heard before: do
 * what was done then), 'old' (left behind: do nothing) or 'refused' with a `why`. After 'old' and 'refused' everything
 * is as if the message had never come. Refused as 'list' or 'keeper': the vault says that somebody holds a key whom
 * this page does not show, so the page stops sending and says so.
 *
 * What was lost on the way is said again as it was, and only what cannot help any more is said anew:
 *
 * - again() gives the same half. The other side answers it as before, and neither draws anything: a connection that
 *   runs keeps its secret, and its frames go on counting. No secret is ever handed to the page twice, for a worker
 *   that takes one twice counts from 0 twice.
 * - A keeper who hears the same half again, 'same', also seals its newest secret for that tab again (sealFor): either
 *   the answer was lost or the secret, and it cannot know which. A tab that has it already takes it as 'same'.
 * - offer() gives a new half with a new number, for a new connection. It is for a page that starts over by itself;
 *   for a call through a media server when an answer was refused as 'not opened', in place of the next again(); and for
 *   an answer refused as 'answered' that says `startOver`. In a direct connection 'not opened' asks for nothing:
 *   anybody can make up a half that does not open.
 * - 'answered' means that the other side had given the pair up, heard the same offer again and answered with a new
 *   half. Taken, it would move a running connection to another secret. But the two no longer have one secret, and only
 *   the side that offered sees it. So its page closes the connection and offers a new one; nobody has to send a word
 *   for it. `startOver` is true at most once in 5 seconds for one person: so long a new connection may take to come up,
 *   and whoever repeats or makes up answers must not end each one before it has carried anything. When it is false the
 *   page does nothing: if it is still needed, the other side's next answer says so again.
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

    // People in one call, whatever the vault says: through a media server, and where the check can be made.
    const PEOPLE_AT_MOST = 50;
    const CHECK_AT_MOST = 6;

    const CODE_DIGITS = 8;
    // Each round is one guess at a number of eight digits for a vault in the middle. So a tab takes part in this many
    // in one call, whoever begins them, and says so when this many in a row did not finish.
    const ROUNDS_AT_MOST = 30;
    const UNFINISHED_AT_MOST = 3;

    // At most one new start with the same person in this time, in milliseconds, for an answer that came too late.
    const START_OVER_EVERY = 5000;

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

    /** The fingerprint of a certificate as a session text writes it (RFC 8122), and in one way: SHA-256, in capitals.
     *  Null for anything else. */
    function fingerprintOf(value) {
        const found = typeof value === 'string' && value.match(/^sha-256 ([0-9a-f]{2}(?::[0-9a-f]{2}){31})$/i);
        return found ? `sha-256 ${found[1].toUpperCase()}` : null;
    }

    /** The one fingerprint a session text gives. Null when there is none, when there are two different ones, and when
     *  the word stands anywhere this does not read, for a browser might. */
    function fingerprintIn(session) {
        if (typeof session !== 'string') return null;
        const start = 'a=fingerprint:';
        const read = session.split(/\r?\n/).filter(line => line.startsWith(start))
            .map(line => fingerprintOf(line.slice(start.length)));
        const all = session.match(/fingerprint/gi) || [];
        return read.length === all.length && new Set(read).size === 1 ? read[0] : null;
    }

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
        /** `call` is the call's id, a UUID in lower case; null for a call that has none yet (then `begins`). */
        static async join(primitives, call) {
            if (call !== null && !isCall(call)) throw new TypeError('the id of a call');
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

        /** The id of a call this tab started: its keys are made before the vault gives the call one. It is set once,
         *  before anything is made of the keys, for it goes into all of that. */
        begins(call) {
            if (!isCall(call)) throw new TypeError('the id of a call');
            if (this.call !== null) throw new Error('this tab has a call');
            this.call = call;
        }

        /** What this tab has with the owner of a public key; the same object each time. With `name`, the key must be
         *  the one of that name. Null for a key that is malformed, not of that name, or this tab's own. */
        async meet(kind, publicKey, name) {
            if (!KINDS.includes(kind)) throw new TypeError('direct or server');
            if (this.call === null) throw new Error('no call yet');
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
            const key = this.privateKey;
            this.pairs.clear();
            this.privateKey = null;
            await Promise.all([...pairs.map(pair => pair.close()), this.shared.close(),
                key === null ? null : this.primitives.forget(key)]);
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
            // The newest half of theirs that opened, with its number and the certificate it came with.
            this.seen = { number: 0, half: null, certificate: null };
            // The connection there is now, or null.
            this.now = null;
            // The pair secret, for the secrets of a call through a media server.
            this.secret = null;
            this.startedOver = -Infinity;
        }

        /** This tab speaks first, for a new connection: { number, half } for the other one, or null when the other
         *  one's public key is none. `certificate` is the fingerprint of the one this tab uses for a direct connection:
         *  its own session text has to say the same, for as long as the connection lasts. */
        offer(certificate) {
            return this.turns.take(async () => {
                const own = this.own(certificate);
                const number = this.tab.next();
                const mine = await this.tab.primitives.random(RANDOM_BYTES);
                const about = await this.about(this.tab.name, this.name, number, own);
                const bytes = await this.sealed(about, mine);
                if (!bytes) return null;
                const half = toBase64(bytes);
                this.forget();
                this.now = { first: true, mine, about, sent: { number, half }, heard: null };
                return { number, half };
            });
        }

        /** What was sent for the connection there is now, to be sent again as it is; null when there is none. */
        again() {
            return this.now ? { ...this.now.sent } : null;
        }

        /** The other one answered this tab's offer: { number, half }, and the session text as `sdp` in a direct one.
         *  'new' comes with the pair secret. An offer takes one answer: with a second one a running connection would
         *  come to another secret. That one is refused as 'answered', with `startOver` when the page is to offer anew:
         *  see the top of this file. Only for a half that opens as an answer to this very offer. */
        answered(message) {
            return this.turns.take(async () => {
                const half = this.halfOf(message);
                if (!half) return refused('malformed');
                const certificate = this.certificateOf(message);
                if (certificate === null) return refused('certificate');
                if (!this.now || !this.now.first) return refused('no offer');
                const known = this.known(message, certificate);
                if (known === 'same' && this.now.heard === message.number) return { result: 'same' };
                if (known === 'old') return OLD;
                if (known !== 'new') return refused('number');
                const mine = fromBase64(this.now.sent.half, HALF_BYTES);
                const about = await this.aboutBoth(this.now.about, message.number, mine, certificate);
                const theirs = await this.opened(about, half);
                if (!theirs) return refused('not opened');
                if (this.now.heard !== null) {
                    theirs.fill(0);
                    return { ...refused('answered'), startOver: this.mayStartOver() };
                }
                const secret = await this.pairSecret(this.now.mine, theirs, about, this.now.sent.half, message.half);
                theirs.fill(0);
                this.now.mine.fill(0);
                this.now.heard = message.number;
                return { result: 'new', secret: this.took(message, certificate, secret) };
            });
        }

        mayStartOver() {
            const now = performance.now();
            if (now - this.startedOver < START_OVER_EVERY) return false;
            this.startedOver = now;
            return true;
        }

        /** The other one speaks first. 'new' comes with the pair secret and the answer; 'same' with the same answer.
         *  When both speak at once the page decides whose offer counts, and calls this only on the side whose own offer
         *  does not: hearing theirs ends it. Before 'new' or 'same' the page does nothing with their session text. */
        offered(message, ownCertificate) {
            return this.turns.take(async () => {
                const own = this.own(ownCertificate);
                const half = this.halfOf(message);
                if (!half) return refused('malformed');
                const certificate = this.certificateOf(message);
                if (certificate === null) return refused('certificate');
                const known = this.known(message, certificate);
                if (known === 'old') return OLD;
                if (known === 'other') return refused('number');
                if (known === 'same' && this.now && !this.now.first && this.now.heard === message.number) {
                    return { result: 'same', answer: this.again() };
                }
                // Also when the offer was heard before and its connection is gone: a new half, so a new secret, and the
                // counters of the frames may start at 0.
                const { primitives, name } = this.tab;
                const first = await this.about(this.name, name, message.number, certificate);
                const theirs = await this.opened(first, half);
                if (!theirs) return refused('not opened');
                const number = this.tab.next();
                const about = await this.aboutBoth(first, number, half, own);
                const mine = await primitives.random(RANDOM_BYTES);
                const bytes = await this.sealed(about, mine);
                if (!bytes) {
                    theirs.fill(0);
                    return refused('not opened');
                }
                const answer = { number, half: toBase64(bytes) };
                const secret = await this.pairSecret(theirs, mine, about, message.half, answer.half);
                theirs.fill(0);
                mine.fill(0);
                this.forget();
                this.now = { first: false, sent: answer, heard: message.number };
                return { result: 'new', secret: this.took(message, certificate, secret), answer: { ...answer } };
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

        /** The certificate of their session text; '' where a connection has none, and null where it should. */
        certificateOf({ sdp }) {
            return this.kind === 'direct' ? fingerprintIn(sdp) : '';
        }

        own(certificate) {
            const own = this.kind === 'direct' ? fingerprintOf(certificate) : '';
            if (own === null) throw new TypeError('a direct connection needs the fingerprint of the own certificate');
            return own;
        }

        /** Their numbers only go up, and a number has one half and one certificate: also a text that comes later, for
         *  the same connection on another network. */
        known({ number, half }, certificate) {
            if (number !== this.seen.number) return number < this.seen.number ? 'old' : 'new';
            return half === this.seen.half && certificate === this.seen.certificate ? 'same' : 'other';
        }

        took({ number, half }, certificate, secret) {
            this.seen = { number, half, certificate };
            if (this.kind === 'server') {
                if (this.secret) this.secret.fill(0);
                this.secret = secret.slice();
            }
            return secret;
        }

        /** Everything both sides know when the first half is sealed: the certificate is that of the first. */
        async about(first, second, number, certificate) {
            const names = [fromUrl(first, 48), fromUrl(second, 48)];
            return [Uint8Array.of(FORMAT), text(this.kind), text(this.tab.call), ...names, uint32(number),
                ...await this.hashed(certificate)];
        }

        /** And when the second one is: the certificate is that of the second. */
        async aboutBoth(about, number, firstHalf, certificate) {
            return [...about, uint32(number), await this.tab.primitives.sha384(firstHalf),
                ...await this.hashed(certificate)];
        }

        async hashed(certificate) {
            return this.kind === 'direct' ? [await this.tab.primitives.sha384(text(certificate))] : [];
        }

        async info(about) {
            const label = text(LABELS.half);
            return joined(Uint8Array.of(label.length), label, await this.tab.primitives.sha384(fields(...about)));
        }

        /** Null when their public key is none: then there is no tab to share a secret with. */
        async sealed(about, bytes) {
            const info = await this.info(about);
            let half;
            try {
                half = await this.tab.primitives.sealTo(this.publicKey, info, bytes);
            } catch (e) {
                bytes.fill(0);
                return null;
            }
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

    /** The hash of who is in the call, [{ person, name }], and of who among them is the keeper: the person as the vault
     *  calls them, the name of their tab. Null for a list that is none, and for a keeper who is not on it. */
    async function listHash(primitives, people, keeper) {
        const hash = await hashOf(primitives, [LABELS.list, keeper], people, one => [one.person, one.name]);
        return hash && people.some(one => one.name === keeper) ? hash : null;
    }

    async function hashOf(primitives, before, people, valuesOf) {
        if (!Array.isArray(people) || !people.length || people.length > PEOPLE_AT_MOST || !before.every(isText)
            || !people.every(one => one && isName(one.name) && valuesOf(one).every(isText))) return null;
        // One key for one person: a second key under somebody's name is somebody else.
        for (const what of ['person', 'name']) {
            if (new Set(people.map(one => one[what])).size !== people.length) return null;
        }
        // By name, in the order of its characters: every tab has the same order, whatever the vault sent.
        const sorted = [...people].sort((a, b) => (a.name < b.name ? -1 : 1));
        return primitives.sha384(fields(...[...before, ...sorted.flatMap(valuesOf)].map(text)));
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
                if (!isNumber(number)) return refused('malformed');
                const about = await this.listed(number, people, this.tab.name);
                if (!about) return refused('list');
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
                if (!bytes || !isNumber(number)) return refused('malformed');
                // Whether the list itself is in order, and has this tab on it, is asked first: with this tab in the
                // keeper's place.
                if (!await this.listed(number, people, this.tab.name)) return refused('list');
                const about = keeper !== this.tab.name && await this.listed(number, people, keeper);
                if (!about) return refused('keeper');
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

        async listed(number, people, keeper) {
            const list = await listHash(this.tab.primitives, people, keeper);
            return list && { number, list, names: people.map(one => one.name) };
        }

        async wrapKey(pair, { number, list }, keeper, receiver) {
            if (!pair.secret) return null;
            const { primitives, call } = this.tab;
            // A copy: a new pairing, or the end of this one, overwrites the pair's own while this is worked on.
            const secret = pair.secret.slice();
            try {
                return await primitives.hkdfSha384(secret, new Uint8Array(0), fields(text(LABELS.secret), text(call),
                    uint32(number), list, fromUrl(keeper, 48), fromUrl(receiver, 48)), SECRET_BYTES);
            } finally {
                secret.fill(0);
            }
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

    /** Whether this is who read a wrong number: the person or the key is the same. */
    const isThem = (one, was) => one.person === was.person || one.name === was.name;

    /** Whether another number was heard from this person or key before, and not taken back. `moved` is for a person who
     *  has read the right number with another key since: then only the old key is in doubt. */
    const isInDoubt = (one, was) => one.name === was.name || (!was.moved && one.person === was.person);

    /** The rounds of the check in one call, and what this person said they heard. */
    class Checks {
        constructor(tab) {
            this.tab = tab;
            // Who holds a key now, as this page shows them, with the hash of that list. Null when it is in no order.
            this.here = null;
            this.round = 0;
            this.rounds = 0;
            this.unfinished = 0;
            // The round there is now, and the last one that gave numbers, for as long as nobody came or went.
            this.now = null;
            this.done = null;
            // Who read the right number, by the name of their tab, and who read another one: each as this page showed
            // them then, { person, shown, name }. The key alone would not do: the vault may show it as somebody else.
            this.right = new Map();
            this.wrong = [];
            // Who read a number that was another one, even once, for as long as nobody took it back: { person, name,
            // moved }. No list, no round and nobody's leaving ends it, for all of those are the vault's word.
            this.doubts = [];
            // Whether a number was another one, and still when it was read again, at any time in this call. Nothing
            // takes that back.
            this.earlier = false;
            this.turns = new Turns();
        }

        /** Who is in the call, at every change: [{ person, shown, name }]. The names on the tiles stay what they were
         *  when each person came. Somebody new has not been heard. Who left takes what was heard of them along, and
         *  does not bring it back, also not with the same key. A right number stays with one key, shown as one person
         *  under one name: when one of the three is another, nobody heard them. A wrong number stays for as long as
         *  the person or the key is there, so neither another window nor another name takes it away. */
        listed(people) {
            return this.turns.take(async () => {
                const list = await peopleHash(this.tab.primitives, people);
                const inOrder = Boolean(list) && people.some(one => one.name === this.tab.name);
                const before = this.here;
                this.here = inOrder ? { list, people: people.map(one => ({ ...one })) } : null;
                if (!inOrder || !before || !same(before.list, list)) {
                    this.done = null;
                    // Not counted as unfinished: people come and go.
                    if (this.now) this.now.stop(true);
                }
                if (!inOrder) {
                    this.right.clear();
                    return refused('list');
                }
                for (const [name, was] of [...this.right]) {
                    const still = one => one.name === name && one.person === was.person && one.shown === was.shown;
                    if (!people.some(still)) this.right.delete(name);
                }
                this.wrong = this.wrong.filter(was => people.some(one => isThem(one, was)));
                return { result: 'new' };
            });
        }

        /** What this person says of the number somebody read aloud: it was the one on that tile, or it was not. Only
         *  their own ears count, never what others pressed. `round` is the one whose number stood on the tile when they
         *  listened: the vault can begin another round at the moment of the press, and what was said of one number is
         *  nothing about the next.
         *
         *  The first "different" does not count yet: an ear slips, and the number is the same when it is read again. It
         *  answers with 'again', and that person is not checked. The page asks for the number once more, and takes no
         *  press for those seconds, so that two quick presses are not two answers. A second "different" is 'wrong',
         *  for the same number whatever was said in between, and for any later one unless a "same" took the first
         *  back: else the vault would only have to change the list or begin another round between the two, every time.
         */
        heard(round, name, fits) {
            return this.turns.take(() => {
                if (!this.done || this.done.round !== round) return refused('over');
                const one = this.here.people.find(there => there.name === name);
                if (!one || name === this.tab.name || typeof fits !== 'boolean') return refused('malformed');
                if (fits) {
                    this.right.set(name, one);
                    this.takeBack(one);
                } else {
                    this.right.delete(name);
                    if (this.done.different.has(name) || this.doubts.some(was => isInDoubt(one, was))) {
                        this.wrong.push(one);
                        this.earlier = true;
                    }
                    this.done.different.add(name);
                    this.doubts.push({ person: one.person, name, moved: false });
                }
                return { result: 'new', is: this.stands(one) };
            });
        }

        /** The number of this person was the right one: that it was another one before was a slip of the ear. But only
         *  with the same key. Heard with another key it says nothing about the one before, which stays in doubt
         *  whoever it is shown as; the person does not, for in an honest call they only went to another window. And
         *  nothing is taken back while they are 'wrong'. */
        takeBack(one) {
            if (this.stands(one) === 'wrong') return;
            this.doubts = this.doubts.filter(was => was.person !== one.person || was.name !== one.name)
                .map(was => (was.person === one.person ? { ...was, moved: true } : was));
        }

        /** One of the others: 'right', 'wrong', 'again' (their number is to be read once more) or 'not checked'. */
        stands(one) {
            if (this.wrong.some(was => isThem(one, was))) return 'wrong';
            if (this.right.has(one.name)) return 'right';
            return this.done && this.done.different.has(one.name) ? 'again' : 'not checked';
        }

        /** What the page shows. The call is 'wrong' when one of the others is, 'checked' when all are right, 'not
         *  checked' otherwise. A wrong number stays until that person leaves the call, whatever is read later.
         *  `earlier` is true from the first wrong number until this tab leaves, for who leaves is the vault's word: the
         *  one who was caught must not take the warning along.
         *
         *  `round` is the one whose numbers count now, null when there are none. When it is another one than before,
         *  the number on every tile is another one, and the page takes no press for 3 seconds, also when these are the
         *  first: whoever presses then still means what was there before. Nobody reads a number aloud in less. */
        state() {
            const others = this.here ? this.here.people.filter(one => one.name !== this.tab.name) : [];
            const people = others.map(one => ({ person: one.person, name: one.name, is: this.stands(one) }));
            const call = this.wrong.length ? 'wrong'
                : people.length && people.every(one => one.is === 'right') ? 'checked' : 'not checked';
            const round = this.done ? this.done.round : null;
            // Numbers of rounds only go up, so after the highest there is no other.
            const roundsLeft = this.round < MAX_NUMBER ? ROUNDS_AT_MOST - this.rounds : 0;
            return { call, people, round, earlier: this.earlier, roundsLeft };
        }

        /** Whether so many rounds in a row did not finish that somebody may be breaking them off until one suits them.
         *  The page then says that the check does not finish and the call is not to be taken as private. */
        get suspicious() {
            return this.unfinished >= UNFINISHED_AT_MOST;
        }

        /** A round begins, over the list as it is now. It gives a Check, or null: without a list in order, with nobody
         *  else in it or too many, for a round that was before, and after more rounds than a call has. */
        begin(round) {
            return this.turns.take(async () => {
                if (!isNumber(round) || round <= this.round || this.rounds >= ROUNDS_AT_MOST) return null;
                if (!this.here || this.here.people.length < 2 || this.here.people.length > CHECK_AT_MOST) return null;
                if (this.now) this.now.stop();
                this.done = null;
                this.round = round;
                this.rounds += 1;
                const check = new Check(this, round, this.here.list, this.here.people.map(one => one.name));
                this.now = check;
                await check.draw();
                return check;
            });
        }
    }

    const peopleHash = (primitives, people) => (
        hashOf(primitives, [LABELS.people], people, one => [one.person, one.shown, one.name]));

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
            // The names of those whose number was once said to be another one, in this round.
            this.different = new Set();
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

        /** Somebody's value. With the last one come the codes: for each name the number that person reads aloud, this
         *  tab's own among them. A value may come before the last promise does. */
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
            const codes = {};
            for (const name of this.names) codes[name] = await this.codeOf(name);
            if (this.state !== 'showing') return refused('over');
            this.state = 'over';
            this.checks.now = null;
            this.checks.done = this;
            this.checks.unfinished = 0;
            return { codes };
        }

        async codeOf(name) {
            const { primitives, call } = this.checks.tab;
            const digest = await primitives.sha384(fields(text(LABELS.code), text(call), uint32(this.round), this.list,
                ...this.names.map(one => this.values.get(one)), fromUrl(name, 48)));
            const number = digest.subarray(0, 8).reduce((sum, byte) => sum * 256n + BigInt(byte), 0n);
            const digits = String(number % 10n ** BigInt(CODE_DIGITS)).padStart(CODE_DIGITS, '0');
            return `${digits.slice(0, 4)} ${digits.slice(4)}`;
        }

        broken(why) {
            this.stop();
            return refused(why);
        }

        /** Somebody does not answer, or something did not fit, or, with `changed`, somebody came or went: no number is
         *  shown. */
        stop(changed = false) {
            if (this.state === 'over' || this.state === 'stopped') return;
            this.state = 'stopped';
            this.checks.now = null;
            if (!changed) this.checks.unfinished += 1;
        }
    }

    return Object.freeze({
        FORMAT, KEY_TYPE, LABELS, PUBLIC_KEY_BYTES, HALF_BYTES, SEALED_SECRET_BYTES, ROUNDS_AT_MOST, PEOPLE_AT_MOST,
        CHECK_AT_MOST, join: Tab.join, listHash, peopleHash, fields, fingerprintOf, fingerprintIn,
    });
})();

if (typeof module === 'object' && module.exports) module.exports = CallKeys;
