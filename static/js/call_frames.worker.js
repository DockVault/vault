/**
 * The frame worker of a call: it seals every frame of sound and picture before the browser sends it, and opens
 * every frame that arrives before the browser plays it.
 *
 * One worker for each tab. It ends with the call and loads nothing. The page hands it the call's secrets
 * (static/js/call_keys.js makes them); it derives the frame keys with the browser's own cryptography and holds them
 * as keys that cannot be read back.
 *
 * It refuses rather than lets through. A frame with no key, a frame that fails to seal, a frame that does not open, a
 * frame seen before and a frame of another kind than its line carries are dropped, and counted under their reason.
 * There is no way through this file for a frame as it is.
 *
 * The frame is SFrame (RFC 9605) with AES-256-GCM and SHA-512, suite 0x0005:
 *
 *     clear bytes (pictures only) | header: key number, counter | sealed part | tag, 16 bytes
 *
 * The tag also covers one byte for the version of this format and the clear bytes. Sound has no clear bytes. A VP8
 * picture has 10 when it stands alone and 1 otherwise, which is what the browser and a media server read to pass
 * pictures on.
 *
 * What is sealed of a picture is the rest of its bytes. What is sealed of sound is its length in two bytes, the sound,
 * and zeros up to a size that does not follow the words: how long a frame of speech is tells much about what was said.
 * Where the page says that the browser makes every frame the same size by itself, and it does, nothing is added after
 * a moment. An opener refuses a length that does not fit and filling that is not zero.
 *
 * The key number is 4 x the number of the call's secret + the source: 0 microphone, 1 camera, 2 screen. So each source
 * has a key and a counter of its own, and what a stream shows is known from the seal, never from what a server says.
 *
 * What the page sends (every message has an `id`, and gets one answer with the same `id`):
 *
 *     try     format, messages                       the versions the page was written for. Seals and opens a known
 *                                                    frame; the answer says whether that worked, and the versions of
 *                                                    this file
 *     secret  kind 'direct': line, secret, me, peer  the secret of one connection, for both directions
 *     secret  kind 'server': line, secret, call, number, list, names, me
 *                                                    the secret of a call through a media server at one number
 *     left    line, number                           somebody left with this number, also before the first secret:
 *                                                    without a secret for it or a later one, sending stops after 10 s
 *                                                    and older secrets open nothing more. A tab that is not sending
 *                                                    yet, or any more, does not send under an older one at all
 *     held    line, number                           everybody that secret was made for has it, as the vault says: when
 *                                                    nobody had left, the sender uses it now and waits no longer
 *     stream  stream, side, media, line, source, from, even
 *                                                    what one sender or receiver carries; a source or a line of null
 *                                                    drops its frames. even: true for sound the browser was asked to
 *                                                    make in frames of one size (cbr=1), where its own description of
 *                                                    the connection still says so
 *     forget  stream | line                          that stream or that line is over; its keys go
 *     end                                            the call is over for this tab: every key goes at once, nothing
 *                                                    passes any more, and every later message is refused ('over')
 *     alive                                          a sign of life, with the counts of every stream: how many frames
 *                                                    were sealed or opened, their bytes as sent, why others were
 *                                                    dropped, and how many pictures to be sent have come so far
 *
 * What it sends by itself: 'opened' (the first frame of a stream opened, or its source changed), 'paused' and
 * 'resumed' (sending stopped for want of a new secret, and went on), 'newer' (a frame carries a number above that of
 * the newest secret: perhaps a change was missed; at most once a second), 'ended' (a stream's frames stopped coming).
 *
 * Names are key names: SHA-384 of a tab's public key in base64url, 64 characters.
 */
'use strict';

const CallFrames = (() => {
    // The version of the frame, and that of the messages between this file and the page. A page from before an update
    // can get a newer worker: then it must not call.
    const FORMAT = 1;
    const MESSAGES = 1;
    const SOURCES = Object.freeze({ microphone: 0, camera: 1, screen: 2 });
    const SOURCE_NAMES = Object.freeze(['microphone', 'camera', 'screen']);
    const SOURCES_OF = Object.freeze({ audio: Object.freeze([0]), video: Object.freeze([1, 2]) });

    // RFC 9605, section 4.5: AES_256_GCM_SHA512_128.
    const SFRAME_SUITE = 0x0005;
    const TAG_BYTES = 16;
    const NONCE_BYTES = 12;

    const LABEL_DIRECT = 'dv-call-direct v1';
    const LABEL_SENDER = 'dv-call-sender v1';

    const SECRET_BYTES = 32;
    const HASH_BYTES = 48;
    const MAX_NUMBER = 2 ** 31 - 1;
    // Far more frames than any call sends, and far below where a counter would lose a digit.
    const MAX_COUNTER = 2 ** 40;
    // A receiver remembers this many counters of each key, by its source: 1.3 s of sound, some seconds of pictures.
    // This is also how far apart a server can put frames in another order.
    const WINDOWS = Object.freeze([64, 128, 128]);

    // The sizes a frame of sound is filled up to: the first holds what a browser makes of speech at 32 kbit/s, a rare
    // longer one gets the next. Longer than the last: the next multiple of the last.
    const SOUND_SIZES = Object.freeze([170, 340, 680, 1360]);
    const LENGTH_BYTES = 2;
    const MAX_SOUND = 0xffff;
    // This many frames in a row of one size, and the word of the page that the browser makes them so is believed.
    // Shorter ones do not count: a browser whose frames follow the sound makes very short ones, all alike, while nobody
    // speaks, and the first word would show as the moment the size changes.
    const EVEN_AFTER = 100;
    const EVEN_LEAST = 40;

    // Once a new secret is here, in milliseconds: how long the sender waits before it uses it, so that the others have
    // it too; and how long the receiver keeps an older one. Both when somebody who knew the older one is gone and when
    // nobody is, for then nothing is urgent. The wait after a join ends when the vault says that everybody has it. A
    // vault that says so too early makes the others miss sound until the secret is there; it learns nothing by it.
    const SWITCH_AFTER_LEAVE = 300;
    const SWITCH_AFTER_JOIN = 1000;
    const KEEP_AFTER_LEAVE = 2000;
    const KEEP_AFTER_JOIN = 10000;
    const KEEP_AT_MOST = 4;
    // Somebody left and no new secret came: this long, then nothing more is sent or played.
    const STOP_AFTER = 10000;
    // At most one request for a whole picture in this time, for each stream.
    const ASK_EVERY = 1000;
    // At most one word about a newer number in this time, for each line.
    const NEWER_EVERY = 1000;

    const text = value => new TextEncoder().encode(value);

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
        return joined(...values.map(value => {
            if (value.length > 0xffff) throw new Error('a field is too long');
            return joined(Uint8Array.of(value.length >> 8, value.length & 0xff), value);
        }));
    }

    const uint32 = value => Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);

    const isName = value => typeof value === 'string' && /^[A-Za-z0-9_-]{64}$/.test(value);
    const isCall = value => typeof value === 'string'
        && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
    const isId = value => typeof value === 'string' && value.length > 0 && value.length <= 200;
    const isNumber = value => Number.isInteger(value) && value >= 1 && value <= MAX_NUMBER;

    /** The 48 bytes behind a key name. */
    function nameBytes(name) {
        const raw = atob(name.replace(/-/g, '+').replace(/_/g, '/'));
        const out = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
        return out;
    }

    // ---- The SFrame header (RFC 9605, section 4.3) -------------------------------------------------------------

    /** A whole number in as few bytes as it takes, the largest first; at least one byte. */
    function shortest(value) {
        const out = [];
        do {
            out.unshift(value % 256);
            value = Math.floor(value / 256);
        } while (value > 0);
        return out;
    }

    /** The header of a key number and a counter: a value below 8 sits in the first byte, a larger one follows it. */
    function writeHeader(keyNumber, counter) {
        for (const value of [keyNumber, counter]) {
            if (!Number.isSafeInteger(value) || value < 0) throw new Error('not a number a header can hold');
        }
        const key = keyNumber < 8 ? [] : shortest(keyNumber);
        const count = counter < 8 ? [] : shortest(counter);
        const first = (key.length ? 0x80 | (key.length - 1) << 4 : keyNumber << 4)
            | (count.length ? 0x08 | (count.length - 1) : counter);
        return Uint8Array.of(first, ...key, ...count);
    }

    /** The header at the start of these bytes, or null when there is none that this file could have written. */
    function readHeader(bytes) {
        if (bytes.length < 1) return null;
        let at = 1;
        const read = (long, low) => {
            if (!long) return low;
            const length = low + 1;
            if (bytes.length < at + length) return NaN;
            let value = 0;
            for (let i = 0; i < length; i++) value = value * 256 + bytes[at + i];
            // One way to write each number: no empty byte in front, and none that fits in the first byte.
            if (value < 8 || (length > 1 && bytes[at] === 0)) return NaN;
            at += length;
            return value;
        };
        const keyNumber = read((bytes[0] & 0x80) !== 0, bytes[0] >> 4 & 7);
        if (!Number.isSafeInteger(keyNumber)) return null;
        const counter = read((bytes[0] & 0x08) !== 0, bytes[0] & 7);
        if (!Number.isSafeInteger(counter)) return null;
        return { keyNumber, counter, length: at };
    }

    // ---- One frame key and one frame ---------------------------------------------------------------------------

    /** SFrame's own derivation (RFC 9605, section 4.4.2): a base key and a key number give the key and the salt.
     *  Its use is 'encrypt' or 'decrypt': no key does both (section 4.4.1). */
    async function frameKey(baseBytes, keyNumber, use) {
        const base = await crypto.subtle.importKey('raw', baseBytes, 'HKDF', false, ['deriveKey', 'deriveBits']);
        const number = new Uint8Array(10);
        for (let i = 7, rest = keyNumber; i >= 0; i--, rest = Math.floor(rest / 256)) number[i] = rest % 256;
        number[8] = SFRAME_SUITE >> 8;
        number[9] = SFRAME_SUITE & 0xff;
        const how = label => ({
            name: 'HKDF', hash: 'SHA-512', salt: new Uint8Array(0), info: joined(text(label), number),
        });
        const [key, salt] = await Promise.all([
            crypto.subtle.deriveKey(how('SFrame 1.0 Secret key '), base, { name: 'AES-GCM', length: 256 }, false,
                [use]),
            crypto.subtle.deriveBits(how('SFrame 1.0 Secret salt '), base, NONCE_BYTES * 8),
        ]);
        return { keyNumber, key, salt: new Uint8Array(salt) };
    }

    /** The nonce and what the tag covers (RFC 9605, section 4.4.3): the header, then the metadata. */
    function gcm(frame, counter, header, metadata) {
        const nonce = frame.salt.slice();
        for (let i = NONCE_BYTES - 1, rest = counter; rest > 0; i--, rest = Math.floor(rest / 256)) {
            nonce[i] ^= rest % 256;
        }
        return { name: 'AES-GCM', iv: nonce, tagLength: TAG_BYTES * 8, additionalData: joined(header, metadata) };
    }

    /** Header and sealed part, as SFrame writes them. */
    async function sealWith(frame, counter, plain, metadata) {
        const header = writeHeader(frame.keyNumber, counter);
        const sealed = await crypto.subtle.encrypt(gcm(frame, counter, header, metadata), frame.key, plain);
        return joined(header, new Uint8Array(sealed));
    }

    /** What was sealed; throws when these bytes were not sealed with this key as they stand here. */
    async function openWith(frame, header, bytes, metadata) {
        const opened = await crypto.subtle.decrypt(
            gcm(frame, header.counter, bytes.subarray(0, header.length), metadata), frame.key,
            bytes.subarray(header.length));
        return new Uint8Array(opened);
    }

    /** A frame's metadata: the version of this format, and the bytes that stay readable. */
    const metadataOf = clear => joined(Uint8Array.of(FORMAT), clear);

    /** A picture that stands alone has 0 in the lowest bit of its first byte (RFC 6386, section 9.1). */
    const standsAlone = data => (data[0] & 1) === 0;
    const clearOf = (media, data) => (media === 'audio' ? 0 : standsAlone(data) ? 10 : 1);

    /** Whether these are the first ten bytes of a VP8 picture that stands alone: they carry VP8's start code. */
    const startsVp8 = data => data.length >= 10 && standsAlone(data)
        && data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a;

    /** Which counters of one key have been taken: the highest, and those below it as far as the window reaches. */
    class Taken {
        constructor(size) {
            this.highest = -1;
            this.size = size;
            this.bits = new Uint32Array(size / 32);
        }

        /** '' for a counter that may still be taken, or the reason why not. */
        refuses(counter) {
            if (counter > this.highest) return '';
            if (this.highest - counter >= this.size) return 'old';
            const at = counter % this.size;
            return this.bits[at >>> 5] >>> (at & 31) & 1 ? 'repeat' : '';
        }

        /** Takes a counter whose frame opened. False when another copy of the frame was quicker. */
        take(counter) {
            if (this.refuses(counter)) return false;
            if (counter - this.highest >= this.size) {
                this.bits.fill(0);
            } else {
                for (let c = this.highest + 1; c < counter; c++) {
                    const at = c % this.size;
                    this.bits[at >>> 5] &= ~(1 << (at & 31));
                }
            }
            const at = counter % this.size;
            this.bits[at >>> 5] |= 1 << (at & 31);
            if (counter > this.highest) this.highest = counter;
            return true;
        }
    }

    // ---- The keys of one line: a connection to one person, or a call through a media server ----------------------

    /** One secret of a line: the sender's keys, made at once, and those of the people heard, made when first needed. */
    class Held {
        constructor(line, number, names) {
            this.line = line;
            this.number = number;
            this.names = names;
            this.from = 0;
            this.until = Infinity;
            this.gone = false;
            this.sending = [];
            this.hearing = new Map();
        }

        async open(secret) {
            const root = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
            this.root = root;
            this.sending = await Promise.all(SOURCE_NAMES.map(async (_, source) => {
                const key = await this.derive(this.line.me, source, 'encrypt');
                key.next = 0;
                return key;
            }));
        }

        async derive(name, source, use) {
            const info = this.line.info(name, this.number);
            const base = new Uint8Array(await crypto.subtle.deriveBits(
                { name: 'HKDF', hash: 'SHA-384', salt: new Uint8Array(0), info }, this.root, SECRET_BYTES * 8));
            try {
                return await frameKey(base, 4 * this.number + source, use);
            } finally {
                base.fill(0);
            }
        }

        /** The key of one source of one person; the same promise each time, so there is one memory of counters. */
        heard(name, source) {
            const at = `${name} ${source}`;
            if (!this.hearing.has(at)) {
                this.hearing.set(at, this.derive(name, source, 'decrypt').then(key => {
                    key.taken = new Taken(WINDOWS[source]);
                    return key;
                }));
            }
            return this.hearing.get(at);
        }

        wipe() {
            this.gone = true;
            this.root = null;
            for (const key of this.sending) key.salt.fill(0);
            for (const heard of this.hearing.values()) heard.then(key => key.salt.fill(0), () => {});
            this.sending = [];
            this.hearing.clear();
        }
    }

    /**
     * Who left a line, as far as this tab was told: by the numbers of the changes, and which secrets that ends. It is
     * there before the line's first secret, for the two come by different ways: a leave told early counts like any
     * other.
     */
    class Leaves {
        constructor() {
            this.seals = 0;         // the lowest number this tab may still seal with
            this.opens = 0;         // and open with
            this.waits = new Map(); // the number somebody left with -> when older secrets end for want of a new one
        }

        /** Somebody who is talking goes on for a moment, until the new secret is here. Whoever is silent stays so. */
        told(number, talking, now) {
            if (number > this.opens && !this.waits.has(number)) this.waits.set(number, now + STOP_AFTER);
            if (!talking) this.seals = Math.max(this.seals, number);
        }

        /** A secret for this number is here. */
        came(number) {
            for (const waiting of [...this.waits.keys()]) {
                if (waiting <= number) this.waits.delete(waiting);
            }
        }

        /** What was waited for did not come in time: what the one who left knows ends, for good and both ways. */
        pass(now) {
            for (const [number, deadline] of [...this.waits]) {
                if (deadline > now) continue;
                this.seals = Math.max(this.seals, number);
                this.opens = Math.max(this.opens, number);
                this.waits.delete(number);
            }
        }
    }

    class Line {
        constructor({ kind, me, peer, call }, leaves) {
            this.kind = kind;
            this.me = me;
            this.peer = peer;
            this.call = call;
            this.lists = new Map();
            this.held = [];         // the oldest first
            this.highest = -1;      // the number of the newest secret ever taken
            this.leaves = leaves;
            this.told = { paused: false, newer: -Infinity };
        }

        /** Whether there is a secret that nobody who left holds, as far as this tab knows, or its time is not over. */
        get talking() {
            return this.highest >= this.leaves.seals;
        }

        info(name, number) {
            if (this.kind === 'direct') {
                const to = name === this.me ? this.peer : this.me;
                return fields(text(LABEL_DIRECT), nameBytes(name), nameBytes(to));
            }
            return fields(text(LABEL_SENDER), text(this.call), uint32(number), this.lists.get(number),
                nameBytes(name));
        }

        get newest() {
            return this.held[this.held.length - 1];
        }

        at(number, now) {
            this.wipeOld(now);
            return this.held.find(held => held.number === number);
        }

        /** The secret the sender uses now: the newest that has been here long enough for the others to have it, or the
         *  oldest it may use. A newer one coming in does not start the wait again, so a stream of joins cannot hold a
         *  sender back. After a stop nothing older may be used, so the new one is used at once. */
        current(now) {
            this.wipeOld(now);
            const mine = this.held.filter(held => held.number >= this.leaves.seals);
            return mine.filter(held => held.from <= now).pop() || mine[0];
        }

        add(held, now) {
            const somebodyLeft = older => [...older.names].some(name => !held.names.has(name));
            if (this.newest) {
                held.joins = !somebodyLeft(this.newest);
                held.from = now + (held.joins ? SWITCH_AFTER_JOIN : SWITCH_AFTER_LEAVE);
            }
            for (const older of this.held) {
                older.until = Math.min(older.until, now + (somebodyLeft(older) ? KEEP_AFTER_LEAVE : KEEP_AFTER_JOIN));
            }
            this.held.push(held);
            this.highest = held.number;
            this.leaves.came(held.number);
            while (this.held.length > KEEP_AT_MOST) this.drop(this.held[0]);
        }

        /** Everybody has the secret of this number. After a leave its short wait stays as it is. */
        everybodyHas(number, now) {
            const held = this.held.find(one => one.number === number);
            if (held && held.joins) held.from = now;
        }

        drop(held) {
            this.held = this.held.filter(one => one !== held);
            this.lists.delete(held.number);
            held.wipe();
        }

        wipeOld(now) {
            this.leaves.pass(now);
            for (const held of this.held) {
                if (held.until <= now || held.number < this.leaves.opens) this.drop(held);
            }
        }
    }

    // ---- Sound of one size ------------------------------------------------------------------------------------

    /** The size this frame is filled up to. One frame of another size, and all of the stream are filled for good. */
    function soundSize(stream, length) {
        const { even } = stream;
        if (length >= EVEN_LEAST && !even.off) {
            if (even.count && even.size !== length) even.off = true;
            even.size = length;
            even.count += 1;
        } else if (even.count) even.off = true;
        if (even.said && !even.off && even.count > EVEN_AFTER) return length;
        const last = SOUND_SIZES[SOUND_SIZES.length - 1];
        return SOUND_SIZES.find(size => size >= length) || Math.ceil(length / last) * last;
    }

    function filled(sound, size) {
        const out = new Uint8Array(LENGTH_BYTES + size);
        out[0] = sound.length >>> 8;
        out[1] = sound.length & 255;
        out.set(sound, LENGTH_BYTES);
        return out;
    }

    /** The sound without its filling, or null when the length does not fit or the filling is not zero: there is one way
     *  to write a frame, and nothing travels beside the sound. */
    function unfilled(bytes) {
        const end = LENGTH_BYTES + (bytes[0] << 8 | bytes[1]);
        if (bytes.length < LENGTH_BYTES || end === LENGTH_BYTES || end > bytes.length) return null;
        for (let i = end; i < bytes.length; i++) if (bytes[i] !== 0) return null;
        return bytes.slice(LENGTH_BYTES, end);
    }

    // ---- The worker --------------------------------------------------------------------------------------------

    class Refusal extends Error {}

    class Frames {
        constructor(post) {
            this.post = post;
            this.lines = new Map();
            this.leaves = new Map(); // of lines that have no secret yet
            this.streams = new Map();
            // A digest of every secret this tab was ever given. A secret that comes back would start a counter again
            // under a key that has been used, so it is refused for as long as the worker lives.
            this.given = new Map();
            this.order = Promise.resolve();
            this.over = false;
        }

        /** One message of the page. Those that change keys run one after another, in the order they came. */
        async hear(message) {
            const { id, op } = message || {};
            const answer = body => this.post({ op: 'answer', id, ...body });
            const run = {
                alive: () => ({ ok: true, streams: this.counts() }),
                try: () => this.tryOut(message),
                stream: () => this.setStream(message),
                left: () => this.somebodyLeft(message),
                held: () => this.everybodyHas(message),
                forget: () => this.forget(message),
                secret: () => this.takeSecret(message),
                end: () => this.end(),
            }[op];
            const inOrder = op === 'secret' || op === 'left' || op === 'held' || op === 'forget';
            const step = async () => {
                try {
                    if (!run) throw new Refusal('unknown');
                    if (this.over && op !== 'secret') throw new Refusal('over');
                    answer(await run());
                } catch (e) {
                    answer({ ok: false, why: e instanceof Refusal ? e.message : 'failed' });
                }
            };
            if (!inOrder) return step();
            this.order = this.order.then(step);
            return this.order;
        }

        async tryOut({ format, messages }) {
            const versions = { format: FORMAT, messages: MESSAGES };
            if (format !== FORMAT || messages !== MESSAGES) return { ok: false, why: 'version', ...versions };
            return { ok: await knownFrame().catch(() => false), ...versions };
        }

        async takeSecret(message) {
            const secret = message.secret instanceof ArrayBuffer ? new Uint8Array(message.secret) : message.secret;
            if (!(secret instanceof Uint8Array) || secret.length !== SECRET_BYTES) throw new Refusal('malformed');
            try {
                return await this.useSecret(message, secret);
            } finally {
                secret.fill(0);
            }
        }

        async useSecret({ kind, line: id, me, peer, call, number, list, names }, secret) {
            // Refused here and not before, so that its bytes are overwritten as those of any other.
            if (this.over) throw new Refusal('over');
            const direct = kind === 'direct';
            if (!isId(id) || !isName(me)) throw new Refusal('malformed');
            if (direct) {
                if (!isName(peer) || peer === me) throw new Refusal('malformed');
                number = 0;
                names = [me, peer];
            } else {
                const hash = list instanceof ArrayBuffer ? new Uint8Array(list) : list;
                if (kind !== 'server' || !isCall(call) || !isNumber(number)
                    || !(hash instanceof Uint8Array) || hash.length !== HASH_BYTES
                    || !Array.isArray(names) || !names.every(isName) || new Set(names).size !== names.length
                    || !names.includes(me)) throw new Refusal('malformed');
                list = hash.slice();
            }
            let line = this.lines.get(id);
            if (line && (line.kind !== kind || line.me !== me || line.peer !== peer || line.call !== call)) {
                throw new Refusal('another line');
            }
            const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', secret)));
            const place = `${id} ${number}`;
            if (this.given.has(digest)) {
                // The one in use, given again: nothing changes, and its counters go on.
                if (this.given.get(digest) === place && line && line.newest && line.newest.number === number
                    && (direct || same(line.lists.get(number), list))) return { ok: true, result: 'same' };
                throw new Refusal('used');
            }
            if (line && number <= line.highest) throw new Refusal('number');
            const leaves = line ? line.leaves : (!direct && this.leaves.get(id)) || new Leaves();
            leaves.pass(performance.now());
            if (number < leaves.opens) throw new Refusal('left');

            this.given.set(digest, place);
            if (!line) line = new Line({ kind, me, peer, call }, leaves);
            line.lists.set(number, list);
            const held = new Held(line, number, new Set(names));
            await held.open(secret);
            if (this.over) {
                held.wipe();
                throw new Refusal('over');
            }
            line.add(held, performance.now());
            this.lines.set(id, line);
            // Not before the line is there: when its keys cannot be made, who left stays known for the next secret.
            this.leaves.delete(id);
            this.sayPaused(id, line);
            // Not only when a frame asks: an old secret goes on time, also when nobody speaks.
            for (const older of line.held) {
                if (older.until !== Infinity) {
                    setTimeout(() => line.wipeOld(performance.now()), older.until - performance.now() + 1);
                }
            }
            return { ok: true, result: 'set' };
        }

        somebodyLeft({ line: id, number }) {
            const line = this.lines.get(id);
            if (!isId(id) || !isNumber(number) || (line && line.kind !== 'server')) throw new Refusal('malformed');
            if (!line && !this.leaves.has(id)) this.leaves.set(id, new Leaves());
            const leaves = line ? line.leaves : this.leaves.get(id);
            leaves.pass(performance.now());
            leaves.told(number, Boolean(line) && line.talking, performance.now());
            // Not only when a frame asks: the stop comes on time, and is told, also when nobody speaks.
            setTimeout(() => {
                const then = this.lines.get(id);
                if (!then) return;
                then.wipeOld(performance.now());
                this.sayPaused(id, then);
            }, STOP_AFTER + 1);
            return { ok: true };
        }

        everybodyHas({ line: id, number }) {
            const line = this.lines.get(id);
            if (!isId(id) || !isNumber(number) || (line && line.kind !== 'server')) throw new Refusal('malformed');
            if (line) line.everybodyHas(number, performance.now());
            return { ok: true };
        }

        setStream({ stream: id, side, media, line, source, from, even }) {
            const sends = side === 'send';
            if (!isId(id) || (!sends && side !== 'receive') || !Object.hasOwn(SOURCES_OF, media)
                || (line !== null && !isId(line))
                || (sends && source !== null && !SOURCES_OF[media].includes(SOURCES[source]))
                || (!sends && line !== null && !isName(from))) throw new Refusal('malformed');
            const stream = this.streams.get(id) || {
                id, side, media, came: 0, sealed: 0, opened: 0, bytes: 0, spent: 0, dropped: {},
                asked: -Infinity, even: { said: false, size: 0, count: 0, off: false },
            };
            if (stream.side !== side || stream.media !== media) throw new Refusal('another stream');
            stream.even.said = even === true;
            if (sends) {
                stream.source = source === null ? null : SOURCES[source];
            } else if (stream.line !== line || stream.from !== from) {
                // Another person's stream, or the first word of whose it is: nothing of it has opened yet.
                stream.from = from;
                stream.shows = null;
                stream.whole = false;
            }
            stream.line = line;
            this.streams.set(id, stream);
            return { ok: true };
        }

        forget({ stream, line: id }) {
            if (stream !== undefined) this.streams.delete(stream);
            const line = this.lines.get(id);
            if (line) {
                for (const held of [...line.held]) line.drop(held);
                this.lines.delete(id);
            }
            this.leaves.delete(id);
            return { ok: true };
        }

        /** Not in the order of the others: a secret that is being taken waits for nothing here, and is not kept. */
        end() {
            this.over = true;
            for (const line of [...this.lines.keys()]) this.forget({ line });
            this.streams.clear();
            return { ok: true };
        }

        counts() {
            const out = {};
            for (const [id, s] of this.streams) {
                out[id] = {
                    came: s.came, sealed: s.sealed, opened: s.opened, bytes: s.bytes, dropped: { ...s.dropped },
                    spent: s.spent,
                    shows: s.side === 'receive' && s.shows !== null ? SOURCE_NAMES[s.shows] || null : null,
                };
            }
            return out;
        }

        sayPaused(id, line) {
            const paused = !line.talking;
            if (paused !== line.told.paused) {
                line.told.paused = paused;
                this.post({ op: paused ? 'paused' : 'resumed', line: id });
            }
            return paused;
        }

        /** Nobody vouches for this number: the frame cannot be opened. It is a reason to ask the vault, no more. */
        sayNewer(id, line, number) {
            const now = performance.now();
            if (line.kind !== 'server' || number <= line.highest || now - line.told.newer < NEWER_EVERY) return;
            line.told.newer = now;
            this.post({ op: 'newer', line: id, number });
        }

        /** The sealed bytes of a frame, or the reason why it is not sent. */
        async seal(stream, data, ask) {
            if (!data.length) return 'empty';
            // A picture that builds on one that did not leave shows nothing to the others, so the camera is asked for
            // one that stands alone.
            if (stream.media === 'video' && !stream.whole && !standsAlone(data)) this.askFor(stream, ask);
            // A line of pictures starts with one that stands alone, and only VP8's has VP8's start code. So pictures of
            // any other codec never leave, which would have other bytes in the clear.
            if (stream.media === 'video' && (standsAlone(data) || !stream.vp8)) stream.vp8 = startsVp8(data);
            if (stream.source === null || stream.source === undefined) return 'no source';
            const line = this.lines.get(stream.line);
            const held = line && line.current(performance.now());
            if (line && this.sayPaused(stream.line, line)) return 'paused';
            if (!held) return 'no key';
            if (stream.media === 'video' && !stream.vp8) return 'format';
            const key = held.sending[stream.source];
            if (key.next > MAX_COUNTER) return 'no key';
            if (stream.media === 'audio' && data.length > MAX_SOUND) return 'length';
            // Taken before anything is waited for: no two frames ever get the same number, also when sealing fails.
            const counter = key.next++;
            const clearBytes = clearOf(stream.media, data);
            const clear = data.slice(0, clearBytes);
            const plain = stream.media === 'audio' ? filled(data, soundSize(stream, data.length))
                : data.subarray(clearBytes);
            const sealed = await sealWith(key, counter, plain, metadataOf(clear));
            return held.gone ? 'no key' : joined(clear, sealed);
        }

        /** The opened bytes of a frame, or the reason why it is not played. */
        async open(stream, data, ask) {
            const line = this.lines.get(stream.line);
            if (!line) return 'no key';
            const { from } = stream;
            // A browser that measures the line sends packets with nothing in them, and hands them on as frames.
            if (!data.length) return 'empty';
            const clearBytes = clearOf(stream.media, data);
            const clear = data.slice(0, clearBytes);
            const rest = data.subarray(clearBytes);
            const header = readHeader(rest);
            if (!header || rest.length < header.length + TAG_BYTES) return 'not sealed';
            const source = header.keyNumber % 4;
            const number = Math.floor(header.keyNumber / 4);
            this.sayNewer(stream.line, line, number);
            const held = line.at(number, performance.now());
            if (!held || from === line.me || !held.names.has(from)) return 'no key';
            if (!SOURCES_OF[stream.media].includes(source)) return 'source';
            const key = await held.heard(from, source);
            const refused = key.taken.refuses(header.counter);
            if (refused) return refused;
            let opened;
            try {
                opened = joined(clear, await openWith(key, header, rest, metadataOf(clear)));
            } catch (e) {
                return 'not opened';
            }
            // While it was being opened: the secret may have ended, the stream may have become another person's, and
            // a copy of the frame may have been quicker.
            line.wipeOld(performance.now());
            if (held.gone || stream.from !== from || this.lines.get(stream.line) !== line) return 'no key';
            if (!key.taken.take(header.counter)) return 'repeat';
            if (stream.media === 'audio') {
                opened = unfilled(opened);
                if (!opened) return 'length';
            }
            if (stream.media === 'video' && !this.follows(stream, opened, ask)) return 'no whole picture';
            if (stream.shows !== source) {
                stream.shows = source;
                this.post({ op: 'opened', stream: stream.id, source: SOURCE_NAMES[source] });
            }
            return opened;
        }

        /** Whether the player can do something with this picture: not before the first one that stands alone. When some
         *  were lost here the browser does not know it, so this asks the sender for one that stands alone. */
        follows(stream, opened, ask) {
            if (standsAlone(opened)) {
                stream.whole = true;
                stream.lost = false;
                return true;
            }
            if (!stream.whole || stream.lost) this.askFor(stream, ask);
            return stream.whole;
        }

        askFor(stream, ask) {
            const now = performance.now();
            if (now - stream.asked < ASK_EVERY) return;
            stream.asked = now;
            ask();
        }

        /** One sender's or receiver's frames, from here to the end of the stream. */
        carry(transformer) {
            const id = transformer.options && transformer.options.stream;
            // For a picture that stands alone: a sender asks its own camera, a receiver asks the sender.
            const ask = name => () => {
                try {
                    Promise.resolve(transformer[name]()).catch(() => {});
                } catch (e) { /* the next picture asks again */ }
            };
            // A browser counts a picture as sent when it was made, before this worker has it. So each picture that is
            // to be sent is taken and counted the moment it comes, and waits for its turn here. Then a picture that
            // only the browser counted went another way, however slowly this device seals. Of everything else one
            // frame at a time is taken, and the browser keeps the others.
            const comes = () => {
                const stream = this.streams.get(id);
                if (!stream || stream.side !== 'send' || stream.media !== 'video') return 1;
                stream.came += 1;
                return 0;
            };
            const each = new TransformStream({
                transform: async (frame, controller) => {
                    const started = performance.now();
                    const stream = this.streams.get(id);
                    // The page has not said what this is: nothing goes through.
                    if (!stream) return;
                    const sends = stream.side === 'send';
                    let made = 'failed';
                    let whole = false;
                    try {
                        const data = new Uint8Array(frame.data);
                        whole = sends && data.length > 0 && standsAlone(data);
                        made = await (sends ? this.seal(stream, data, ask('generateKeyFrame'))
                            : this.open(stream, data, ask('sendKeyFrameRequest')));
                        stream.bytes += sends ? made instanceof Uint8Array && made.length : data.length;
                        if (made instanceof Uint8Array) frame.data = made.buffer;
                    } catch (e) {
                        made = 'failed';
                    }
                    stream.spent += performance.now() - started;
                    if (made instanceof Uint8Array) {
                        if (whole) stream.whole = true;
                        stream[sends ? 'sealed' : 'opened'] += 1;
                        controller.enqueue(frame);
                    } else {
                        stream.dropped[made] = (stream.dropped[made] || 0) + 1;
                        if (sends) stream.whole = stream.whole && made === 'empty';
                        else if (stream.whole && !['repeat', 'old', 'empty'].includes(made)) stream.lost = true;
                    }
                },
            }, { highWaterMark: 1, size: comes });
            const over = () => this.post({ op: 'ended', stream: id });
            return transformer.readable.pipeThrough(each).pipeTo(transformer.writable).then(over, over);
        }
    }

    const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

    /** Whether this browser seals the RFC's own frame to the bytes printed there, opens it, and refuses it changed. */
    async function knownFrame() {
        const bytes = value => Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
        const [sealing, opening] = await Promise.all(['encrypt', 'decrypt'].map(
            use => frameKey(bytes(KNOWN.baseKey), KNOWN.keyNumber, use)));
        const plain = text(KNOWN.plain);
        const metadata = text(KNOWN.metadata);
        const sealed = await sealWith(sealing, KNOWN.counter, plain, metadata);
        if (hex(sealed) !== KNOWN.sealed) return false;
        const header = readHeader(sealed);
        if (!same(await openWith(opening, header, sealed, metadata), plain)) return false;
        sealed[sealed.length - 1] ^= 1;
        return openWith(opening, header, sealed, metadata).then(() => false, () => true);
    }
    // RFC 9605, appendix C.3, cipher suite 0x0005.
    const KNOWN = Object.freeze({
        baseKey: '000102030405060708090a0b0c0d0e0f',
        keyNumber: 0x0123,
        counter: 0x4567,
        metadata: 'IETF SFrame WG',
        plain: 'draft-ietf-sframe-enc',
        sealed: '990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279',
    });

    /** Puts the worker to work in its global scope. */
    function start(scope) {
        const frames = new Frames(message => scope.postMessage(message));
        scope.onmessage = event => { frames.hear(event.data); };
        scope.onrtctransform = event => { frames.carry(event.transformer); };
        return frames;
    }

    return Object.freeze({
        FORMAT, MESSAGES, SOURCES, start, writeHeader, readHeader, frameKey, sealWith, openWith, Taken, fields,
        knownFrame,
    });
})();

if (typeof DedicatedWorkerGlobalScope !== 'undefined' && self instanceof DedicatedWorkerGlobalScope) {
    CallFrames.start(self);
}
if (typeof module !== 'undefined' && module.exports) module.exports = CallFrames;
