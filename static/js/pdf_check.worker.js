/**
 * Looks into a PDF before the page gives it to the browser's own viewer: does it hold anything that acts by itself or
 * on a press? In Chrome and Edge no sandbox can hold that viewer. A PDF's own script would open a box there that says
 * the vault's address and asks for a password, and a button in it would send what was typed to any address.
 *
 * One worker for each PDF; it loads nothing and reaches nobody. The page (_pdfLook in static/js/app.js) sends the file
 * and gets one word back: '' (show it), 'acts' (a program, a form that sends, something that opens), 'locked'
 * (encrypted) or 'unsure'. Every doubt is a no: what cannot be read here, or takes too long, is not shown.
 *
 * Nothing the file says of where its parts are is believed, since a viewer repairs a broken file and an address in its
 * table may lead anywhere, into a picture's bytes too. Two readings make up for it:
 *
 *  1. Every byte, whatever it belongs to. An action has to be written as the name /S and its kind, however the names
 *     are written (#xx) and whatever white space or comments stand between them, or its kind stands alone as an object
 *     of its own. The same for the other names below. A chance hit in a picture's bytes would take five to ten bytes
 *     in a row, which no file has.
 *  2. Every place where an object can begin ("12 0 obj"), read forward as a viewer reads it. So each stream is known
 *     with every description of it a viewer could come to, and unpacked by that description, and what comes out is read
 *     as in 1. A picture's data is left as it is: no viewer looks for objects there.
 *
 * An object stream is what can hide an object from the first reading. A viewer takes a stream for one by the word
 * ObjStm, or by the numbers First and N. So such a stream has to unpack to its last byte and read as one, each ObjStm
 * in the file has to belong to a stream that did, and in a file with object streams every object has to be written so
 * that all viewers read it alike. Otherwise the answer is 'unsure'.
 *
 * What stays allowed: links, bookmarks, attached files (they open nothing by themselves), and forms whose fields only
 * hold what is typed.
 */
'use strict';

const PdfCheck = (() => {
    // Read at a time, and how far past it a name's value is followed. More white space or comment than AHEAD between
    // two words is a doubt.
    const PIECE = 1 << 20;
    const AHEAD = 1 << 16;
    const LIMITS = Object.freeze({
        ms: 30000,                          // for the whole file
        unpacked: 1024 * 1024 * 1024,       // of all streams together
        held: 64 * 1024 * 1024,             // of one object stream, or of one object's own text
    });

    const NOTHING = new Uint8Array(0);
    const [NAME, NUMBER, TEXT, OPEN, CLOSE, LIST, LIST_END, WORD, END] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    const DEEPEST = 60;                     // Chrome's viewer gives up at 64

    /** Why a file is not shown. */
    class No extends Error {
        constructor(why) { super(why); this.why = why; }
    }
    /** The bytes at hand end before the object does. */
    class Short extends Error {}

    // The kinds of action that run, send, load or open something, and the annotations that play something.
    const ACTS = new Set(['JavaScript', 'SubmitForm', 'ImportData', 'Launch', 'GoToR', 'GoToE', 'Rendition', 'Movie',
        'Sound', 'GoTo3DView', 'RichMediaExecute']);
    const PLAYS = new Set(['RichMedia', '3D', 'Screen', 'Movie', 'Sound']);
    const PICTURES = new Set(['DCTDecode', 'DCT', 'JPXDecode', 'CCITTFaxDecode', 'CCF', 'JBIG2Decode']);

    // What each byte is: 1 white space, 2 a mark of its own, 0 anything else. Chrome's viewer takes 0x80 and 0xFF for
    // white space, others do not (`oddly`).
    const KIND = new Uint8Array(256);
    for (const c of [0, 9, 10, 11, 12, 13, 32, 0x80, 0xFF]) KIND[c] = 1;
    for (const c of '()<>[]{}/%') KIND[c.charCodeAt(0)] = 2;
    const oddly = (c) => c === 11 || c === 0x80 || c === 0xFF;
    const digit = (c) => c >= 48 && c <= 57;
    const inNumber = (c) => digit(c) || c === 43 || c === 45 || c === 46;
    const hex = (c) => (digit(c) ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1);
    /** The same for any byte, by the sum a careless reader does for what is no such digit. */
    const nearlyHex = (c) => (c >= 97 && c <= 122 ? c - 87 : c > 57 ? c - 55 : c - 48);

    // ---- words ------------------------------------------------------------------------------------------------------

    /**
     * The place after white space and comments from `at`. Too much of it is a doubt, and so are bytes that end before
     * it does; `end`: they end there because the file, or the stream, does.
     */
    function gap(b, at, end) {
        const last = Math.min(b.length, at + AHEAD);
        for (let i = at; i < last; i += 1) {
            if (KIND[b[i]] === 1) continue;
            if (b[i] !== 37) return i;
            while (i < last && b[i] !== 10 && b[i] !== 13) i += 1;
        }
        if (end && last === b.length) return last;
        throw new No('unsure');
    }

    /** The name whose slash stands at `at`, as it is meant, its first 64 letters. */
    function nameAt(b, at) {
        let said = '';
        for (let i = at + 1; i < b.length && !KIND[b[i]] && said.length < 64; i += 1) {
            let c = b[i];
            if (c === 35 && KIND[b[i + 1]] === 0 && KIND[b[i + 2]] === 0) {
                c = (nearlyHex(b[i + 1]) * 16 + nearlyHex(b[i + 2])) & 255;
                i += 2;
            }
            said += String.fromCharCode(c);
        }
        return said;
    }

    /** The text whose bracket stands at `at`, (so) or <736f>, as it is meant, its first 64 letters. */
    function textAt(b, at) {
        let said = '';
        const last = Math.min(b.length, at + 1024);
        if (b[at] === 60) {
            for (let i = at + 1, high = -1; i < last && b[i] !== 62 && said.length < 64; i += 1) {
                const n = hex(b[i]);
                if (n < 0) continue;
                if (high < 0) { high = n; continue; }
                said += String.fromCharCode(high * 16 + n);
                high = -1;
            }
            return said;
        }
        for (let i = at + 1; i < last && b[i] !== 41 && said.length < 64; i += 1) {
            let c = b[i];
            if (c === 92) {
                c = b[i += 1];
                if (c === 13 && b[i + 1] === 10) i += 1;
                if (c === 10 || c === 13) continue;
                if (c >= 48 && c <= 55) {
                    let n = c - 48;
                    for (let k = 0; k < 2 && b[i + 1] >= 48 && b[i + 1] <= 55; k += 1) n = n * 8 + b[i += 1] - 48;
                    c = n & 255;
                }
            }
            said += String.fromCharCode(c);
        }
        return said;
    }

    /** What stands at `at` as a word: a name's or a text's; '' for anything else. */
    function wordAt(b, at) {
        if (b[at] === 47) return nameAt(b, at);
        return b[at] === 40 || (b[at] === 60 && b[at + 1] !== 60) ? textAt(b, at) : '';
    }

    /** Whether "12 0 R" stands at `at`. */
    function pointsAt(b, at, end) {
        let i = at;
        for (let n = 0; n < 2; n += 1) {
            const from = i;
            while (digit(b[i])) i += 1;
            if (i === from) return false;
            if (i > from + 32) return true;                     // no number of any object: a doubt
            const next = gap(b, i, end);
            if (next === i) return false;
            i = next;
        }
        return b[i] === 82 && (i + 1 >= b.length || KIND[b[i + 1]] !== 0);
    }

    // ---- an object, read as a viewer reads it -----------------------------------------------------------------------

    class Reader {
        /** @param whole false when `bytes` ends before what it is taken from does. */
        constructor(bytes, at, whole) {
            this.b = bytes;
            this.at = at;
            this.whole = whole;
            this.odd = false;       // written so that two viewers may read it differently
        }

        need(at) {
            if (at < this.b.length) return true;
            if (!this.whole) throw new Short();
            return false;
        }

        space() {
            const b = this.b;
            for (; this.need(this.at); this.at += 1) {
                const c = b[this.at];
                if (KIND[c] === 1) { if (oddly(c)) this.odd = true; continue; }
                if (c !== 37) return;
                while (this.need(this.at) && b[this.at] !== 10 && b[this.at] !== 13) this.at += 1;
                if (this.at >= b.length) return;
            }
        }

        /** The next token: its kind. `said`: a name or another word; `n`: a plain number up to nine digits, or -1. */
        token() {
            const b = this.b;
            this.space();
            this.from = this.at;
            this.said = '';
            if (this.at >= b.length) return END;
            const c = b[this.at];
            if (c === 47 || KIND[c] === 0) {
                this.at += 1;
                while (this.need(this.at) && KIND[b[this.at]] === 0) this.at += 1;
                if (c === 47) { this.said = nameAt(b, this.from); return NAME; }
                let number = true, n = 0;
                for (let i = this.from; number && i < this.at; i += 1) {
                    number = inNumber(b[i]);
                    n = n >= 0 && n < 1e8 && digit(b[i]) ? n * 10 + b[i] - 48 : -1;
                }
                this.n = n;
                if (number) return NUMBER;
                this.said = String.fromCharCode(...b.subarray(this.from, Math.min(this.at, this.from + 32)));
                return WORD;
            }
            this.need(this.at + 1);
            if (c === 60 && b[this.at + 1] === 60) { this.at += 2; return OPEN; }
            if (c === 62 && b[this.at + 1] === 62) { this.at += 2; return CLOSE; }
            this.at += 1;
            if (c === 91) return LIST;
            if (c === 93) return LIST_END;
            if (c === 60) {
                for (; this.need(this.at) && b[this.at] !== 62; this.at += 1) {
                    if (hex(b[this.at]) < 0 && KIND[b[this.at]] !== 1) this.odd = true;
                }
                this.at += 1;
                return TEXT;
            }
            if (c === 40) {
                for (let deep = 1; deep > 0; this.at += 1) {
                    if (!this.need(this.at)) { this.odd = true; return TEXT; }
                    if (b[this.at] === 92) this.at += 1;
                    else if (b[this.at] === 40) deep += 1;
                    else if (b[this.at] === 41) deep -= 1;
                }
                return TEXT;
            }
            return WORD;
        }

        /**
         * One value: {kind, said, n, from, keys, items, points}. keys (of a dictionary): name -> its last value; items
         * (of a list): the first few; points: whether it is "12 0 R", n being the 12. null at the end of what holds it,
         * or where nothing a viewer knows stands.
         */
        value(deep = 0) {
            const kind = this.token();
            const v = { kind, said: this.said, n: this.n, from: this.from, keys: null, items: null, points: false };
            if (kind === NUMBER) {
                const after = this.at;
                v.points = this.token() === NUMBER && this.token() === WORD && this.said === 'R';
                if (!v.points) this.at = after;
                return v;
            }
            if (kind === NAME || kind === TEXT) return v;
            if (kind === WORD && ['true', 'false', 'null'].includes(v.said)) return v;
            if (deep > DEEPEST || (kind !== OPEN && kind !== LIST)) { this.stopped = kind; return null; }
            if (kind === LIST) {
                v.items = [];
                for (let item; (item = this.value(deep + 1));) if (v.items.length < 16) v.items.push(item);
                if (this.stopped !== LIST_END) this.odd = true;
                return v;
            }
            v.keys = new Map();
            for (;;) {
                const key = this.token();
                if (key === CLOSE) return v;
                if (key !== NAME) {
                    this.odd = true;
                    if (key === END || (key === WORD && (this.said === 'endobj' || this.said === 'stream'))) return v;
                    continue;
                }
                const name = this.said;
                const held = this.value(deep + 1);
                if (!held) {
                    this.odd = true;
                    if (this.stopped === CLOSE || this.stopped === END) return v;
                    continue;
                }
                if (v.keys.has(name)) v.twice = true;
                v.keys.set(name, held);
            }
        }
    }

    const named = (v) => (v && v.kind === NAME ? v.said : '');
    const count = (v) => (v && v.kind === NUMBER && !v.points ? v.n : -1);

    /** Whether what a PDF does as it opens is no more than going to a page: a place, or a plain go-to. */
    function onlyGoes(v) {
        if (!v) return false;
        if (v.kind === LIST) return true;
        return v.kind === OPEN && !v.twice && named(v.keys.get('S')) === 'GoTo' && !v.keys.has('Next');
    }

    // ---- unpacking --------------------------------------------------------------------------------------------------

    // Each step reads bytes from a Feed until its data ends and hands on what it makes with put(bytes), which takes
    // them before it returns. The answer is whether the data was whole and well made. What came before a fault has
    // been handed on, as a viewer shows it.

    class Feed {
        /** @param more gives the next bytes, or null when there are none left. */
        constructor(more) { this.more = more; this.b = NOTHING; this.at = 0; }

        /** The next byte, -1 at the end. */
        next() {
            while (this.at >= this.b.length) {
                const b = this.more();
                if (!b) return -1;
                this.b = b;
                this.at = 0;
            }
            return this.b[this.at++];
        }
    }

    /** Hands on bytes made one at a time, in pieces. */
    class Out {
        constructor(put) { this.put = put; this.b = new Uint8Array(1 << 14); this.n = 0; }

        add(c) {
            this.b[this.n++] = c;
            if (this.n === this.b.length) this.end();
        }

        end() { if (this.n) { this.put(this.b.subarray(0, this.n)); this.n = 0; } }
    }

    // Deflate (RFC 1951): what a length or a distance code stands for, and the order of the lengths of codes.
    const LENGTH = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163,
        195, 227, 258];
    const LENGTH_BITS = LENGTH.map((_, i) => (i < 8 || i === 28 ? 0 : (i >> 2) - 1));
    const BACK_BITS = Array.from({ length: 30 }, (_, i) => (i < 4 ? 0 : (i >> 1) - 1));
    const BACK = BACK_BITS.map((n, i) => (i < 4 ? i + 1 : ((2 + (i & 1)) << n) + 1));
    const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    /** From the length of each symbol's code: a table that says for the next bits symbol * 16 + length, 0 for none. */
    function table(lengths) {
        const many = new Uint16Array(17), next = new Uint16Array(17);
        let bits = 0;
        for (const n of lengths) if (n) { many[n] += 1; if (n > bits) bits = n; }
        for (let n = 1; n <= 15; n += 1) next[n] = (next[n - 1] + many[n - 1]) << 1;
        const t = new Uint16Array(1 << bits);
        for (let s = 0; s < lengths.length; s += 1) {
            const n = lengths[s];
            if (!n) continue;
            const code = next[n]++;
            if (code >= 1 << n) return null;                    // more codes than there can be
            let at = 0;                                         // the code, its first bit lowest
            for (let i = 0; i < n; i += 1) at |= ((code >> i) & 1) << (n - 1 - i);
            for (; at < t.length; at += 1 << n) t[at] = (s << 4) | n;
        }
        return t;
    }

    const FIXED = [table(Uint8Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))),
        table(new Uint8Array(30).fill(5))];

    /**
     * What FlateDecode packed (zlib, RFC 1950). Written here and not the browser's DecompressionStream: that takes a
     * stray byte after the data, which many PDFs have, or a cut end for a fault, and may then keep back what it made.
     */
    function inflate(feed, put) {
        const PAST = 32768;                                     // how far back a copy may reach
        const out = new Uint8Array(PAST + (1 << 17) + 258), full = out.length - 258;
        let o = PAST, before = 0;                               // before: how many bytes went out already
        let hold = 0, bits = 0, padded = 0;                     // bits at hand; how many of them are not the data's
        const flush = () => {
            put(out.subarray(PAST, o));
            before += o - PAST;
            out.copyWithin(0, o - PAST, o);
            o = PAST;
        };
        const fill = (n) => {
            while (bits < n) {
                let c = feed.at < feed.b.length ? feed.b[feed.at++] : feed.next();
                if (c < 0) { c = 0; padded += 8; }
                hold |= c << bits;
                bits += 8;
            }
        };
        const take = (n) => {
            fill(n);
            const v = hold & ((1 << n) - 1);
            hold >>>= n;
            bits -= n;
            return v;
        };
        const symbol = (t) => {
            fill(15);
            const e = t[hold & (t.length - 1)], n = e & 15;
            hold >>>= n;
            bits -= n;
            return n && bits >= padded ? e >> 4 : -1;
        };
        const done = (well) => { flush(); return well && bits >= padded; };

        const head = take(8), flags = take(8);
        if ((head & 15) !== 8 || head >> 4 > 7 || (head * 256 + flags) % 31 || flags & 32 || padded) return false;
        for (let last = 0; !last;) {
            last = take(1);
            const type = take(2);
            if (type === 3 || bits < padded) return done(false);
            if (type === 0) {
                take(bits & 7);
                const size = take(8) | take(8) << 8, check = take(8) | take(8) << 8;
                if ((size ^ check) !== 0xFFFF) return done(false);
                for (let i = 0; i < size; i += 1) {
                    out[o++] = take(8);
                    if (bits < padded) return done(false);
                    if (o >= full) flush();
                }
                continue;
            }
            let [letters, backs] = FIXED;
            if (type === 2) {
                const many = take(5) + 257, all = new Uint8Array(many + take(5) + 1), of = new Uint8Array(19);
                for (let i = 0, n = take(4) + 4; i < n; i += 1) of[ORDER[i]] = take(3);
                const by = table(of);
                if (!by) return done(false);
                for (let i = 0; i < all.length;) {
                    const s = symbol(by);
                    if (s < 0 || (s === 16 && !i)) return done(false);
                    if (s < 16) { all[i++] = s; continue; }
                    const same = s === 16 ? all[i - 1] : 0;
                    const times = s === 16 ? 3 + take(2) : s === 17 ? 3 + take(3) : 11 + take(7);
                    if (i + times > all.length) return done(false);
                    all.fill(same, i, i + times);
                    i += times;
                }
                letters = table(all.subarray(0, many));
                backs = table(all.subarray(many));
                if (!letters || !backs) return done(false);
            }
            for (;;) {
                const s = symbol(letters);
                if (s < 0 || s > 285) return done(false);
                if (s < 256) {
                    out[o++] = s;
                    if (o >= full) flush();
                    continue;
                }
                if (s === 256) break;
                const length = LENGTH[s - 257] + take(LENGTH_BITS[s - 257]);
                const f = symbol(backs);
                if (f < 0 || f > 29) return done(false);
                const back = BACK[f] + take(BACK_BITS[f]);
                if (back > before + o - PAST) return done(false);
                for (let from = o - back, to = o + length; o < to;) out[o++] = out[from++];
                if (o >= full) flush();
            }
        }
        return done(true);
    }

    function lzw(feed, put, { early = 1 }) {
        const out = new Out(put);
        // Each code from 258 is an earlier code and one byte more: which one, that byte, its first byte, its length.
        const of = new Uint16Array(4096), end = new Uint8Array(4096), start = new Uint8Array(4096);
        const long = new Uint16Array(4096).fill(1), word = new Uint8Array(4096);
        for (let i = 0; i < 256; i += 1) end[i] = start[i] = i;
        let hold = 0, bits = 0, next = 258, past = -1;
        for (;;) {
            const width = next + early > 2047 ? 12 : next + early > 1023 ? 11 : next + early > 511 ? 10 : 9;
            while (bits < width) {
                const c = feed.next();
                if (c < 0) { out.end(); return false; }
                hold = (hold << 8 | c) & 0xFFFFFF;
                bits += 8;
            }
            bits -= width;
            const code = (hold >>> bits) & ((1 << width) - 1);
            if (code === 257) { out.end(); return true; }
            if (code === 256) { next = 258; past = -1; continue; }
            if (code > next || (code >= next && past < 0) || (code >= 258 && past < 0)) { out.end(); return false; }
            if (past >= 0 && next < 4096) {
                of[next] = past;
                start[next] = start[past];
                end[next] = code === next ? start[past] : start[code];
                long[next] = long[past] + 1;
                next += 1;
            }
            const n = long[code];
            for (let i = n - 1, c = code; i >= 0; i -= 1, c = of[c]) word[i] = end[c];
            for (let i = 0; i < n; i += 1) out.add(word[i]);
            past = code;
        }
    }

    function ascii85(feed, put) {
        const out = new Out(put);
        let n = 0, sum = 0, well = true;
        for (;;) {
            const c = feed.next();
            if (KIND[c] === 1) continue;
            if (c === 122 && !n) { for (let i = 0; i < 4; i += 1) out.add(0); continue; }
            if (c < 33 || c > 117) {
                well = well && c === 126 && n !== 1 && feed.next() === 62;
                break;
            }
            sum = sum * 85 + c - 33;
            n += 1;
            if (n < 5) continue;
            if (sum > 0xFFFFFFFF) well = false;
            for (let i = 24; i >= 0; i -= 8) out.add((sum >>> i) & 255);
            n = sum = 0;
        }
        for (let i = n; i > 1 && i < 5; i += 1) sum = sum * 85 + 84;
        for (let i = 1; i < n; i += 1) out.add((sum >>> (32 - 8 * i)) & 255);
        out.end();
        return well;
    }

    function asciiHex(feed, put) {
        const out = new Out(put);
        let high = -1, well = true;
        for (;;) {
            const c = feed.next();
            if (c < 0 || c === 62) { well = well && c === 62; break; }
            const n = hex(c);
            if (n < 0) { well = well && KIND[c] === 1; continue; }
            if (high < 0) { high = n; continue; }
            out.add(high * 16 + n);
            high = -1;
        }
        if (high >= 0) out.add(high * 16);
        out.end();
        return well;
    }

    function runLength(feed, put) {
        const out = new Out(put);
        for (;;) {
            const n = feed.next();
            if (n < 0 || n === 128) { out.end(); return n === 128; }
            if (n > 128) {
                const c = feed.next();
                if (c < 0) { out.end(); return false; }
                for (let i = 0; i < 257 - n; i += 1) out.add(c);
                continue;
            }
            for (let i = 0; i <= n; i += 1) {
                const c = feed.next();
                if (c < 0) { out.end(); return false; }
                out.add(c);
            }
        }
    }

    /** Undoes a predictor: each byte was written as its difference from its neighbours. */
    function unpredict(feed, put, { predictor, colours, depth, columns }) {
        const size = Math.ceil(colours * depth * columns / 8), near = Math.max(1, colours * depth >> 3);
        if (!(size > 0 && size < 1 << 26) || (predictor < 10 && (predictor !== 2 || depth !== 8))) return false;
        let row = new Uint8Array(size), above = new Uint8Array(size), well = true;
        for (;;) {
            const kind = predictor === 2 ? 1 : feed.next();
            if (kind < 0) return well;
            if (kind > 4) well = false;
            let i = 0;
            for (; i < size; i += 1) {
                const c = feed.next();
                if (c < 0) break;
                const left = i < near ? 0 : row[i - near], up = predictor === 2 ? 0 : above[i];
                const corner = i < near ? 0 : above[i - near];
                let by = 0;
                if (kind === 1) by = left;
                else if (kind === 2) by = up;
                else if (kind === 3) by = (left + up) >> 1;
                else if (kind === 4) {
                    const p = left + up - corner;
                    const [a, b, d] = [Math.abs(p - left), Math.abs(p - up), Math.abs(p - corner)];
                    by = a <= b && a <= d ? left : b <= d ? up : corner;
                }
                row[i] = c + by;
            }
            if (i) put(row.subarray(0, i));
            if (i < size) return well;
            [row, above] = [above, row];
        }
    }

    const STEPS = new Map([['FlateDecode', inflate], ['LZWDecode', lzw], ['ASCII85Decode', ascii85],
        ['ASCIIHexDecode', asciiHex], ['RunLengthDecode', runLength]]);
    const SHORT = new Map([['Fl', 'FlateDecode'], ['LZW', 'LZWDecode'], ['A85', 'ASCII85Decode'],
        ['AHx', 'ASCIIHexDecode'], ['RL', 'RunLengthDecode']]);

    // ---- the look ---------------------------------------------------------------------------------------------------

    const LOOKED_FOR = new Set(['S', 'Subtype', 'AA', 'XFA', 'JavaScript', 'OpenAction', 'Encrypt', 'ObjStm']);
    const FIRST = new Uint8Array(256);          // the letters they begin with; # may stand for any
    for (const c of 'SAXJOE#') FIRST[c.charCodeAt(0)] = 1;
    // What an object stream's description may say. Anything else there is a doubt.
    const OF_A_HOLDER = new Set(['Type', 'N', 'First', 'Length', 'Filter', 'DecodeParms', 'Extends', 'DL']);

    class Look {
        constructor(size, read, limits) {
            this.size = size;
            this.read = read;
            this.limits = limits;
            this.until = Date.now() + limits.ms;
            this.unpacked = 0;
            this.odd = false;               // an object that viewers may read differently
            this.words = new Set();         // where ObjStm stands in the file
            this.known = new Set();         // and where it belongs to an object stream that was read
            this.streams = 0;               // how many of those there are
            this.opens = new Set();         // the objects that say what happens as the file opens
            this.goes = new Uint8Array(1024);   // by an object's number: 1 only goes to a page, 2 does not
            this.view = new Uint8Array(PIECE);  // what comes out of a stream, a piece at a time
        }

        whole() {
            for (let from = 0; from < this.size; from += PIECE) {
                const base = Math.max(0, from - 4096), to = Math.min(this.size, from + PIECE + AHEAD + 1024);
                this.scan(this.read(base, to), from - base, Math.min(PIECE, this.size - from) + from - base,
                    { base, end: to === this.size });
            }
            for (const n of this.opens) {
                if (this.goes[n] !== 1) throw new No(this.goes[n] ? 'acts' : 'unsure');
            }
            for (const at of this.words) if (!this.known.has(at)) throw new No('unsure');
            if (this.streams && this.odd) throw new No('unsure');
        }

        late() { if (Date.now() > this.until) throw new No('unsure'); }

        /**
         * Reads the names in b[from, to). `base`: where b stands in the file, when it is a part of it; `end`: whether b
         * goes to the end of the file, or of the stream; `held`: b is what an object stream holds.
         */
        scan(b, from, to, { base = -1, end = true, held = false } = {}) {
            this.late();
            const file = base >= 0;
            for (let i = from; i < to; i += 1) {
                const c = b[i];
                if (c === 111 && file && b[i + 1] === 98 && b[i + 2] === 106 && KIND[b[i + 3]] !== 0) {
                    const number = this.numberBefore(b, i, base);
                    if (number >= 0) this.object(b, i + 3, base, end, number);
                }
                if (c !== 47 || !FIRST[b[i + 1]]) continue;
                const name = nameAt(b, i);
                if (!LOOKED_FOR.has(name)) continue;
                let at = i + 1;
                while (at < b.length && !KIND[b[at]]) at += 1;
                at = gap(b, at, end);
                const list = b[at] === 60 && b[at + 1] === 60, points = pointsAt(b, at, end);
                if (name === 'S' && ACTS.has(wordAt(b, at))) throw new No('acts');
                if (name === 'Subtype' && PLAYS.has(wordAt(b, at))) throw new No('acts');
                if (name === 'JavaScript' && (list || points)) throw new No('acts');
                if (name === 'XFA' && (points || [91, 40, 60].includes(b[at]))) throw new No('acts');
                if (name === 'AA' && (points || (list && b[gap(b, at + 2, end)] !== 62))) throw new No('acts');
                if (!file && !held) continue;
                if (name === 'Encrypt' && (list || points)) throw new No('locked');
                if (name === 'ObjStm' && file) this.words.add(base + i);
                if (name === 'OpenAction') this.opening(b, at, end);
            }
        }

        /** What happens as the file opens. */
        opening(b, at, end) {
            const r = new Reader(b, at, end), v = r.value();
            if (!v || r.odd) throw new No('unsure');
            if (v.kind === WORD && v.said === 'null') return;
            if (v.points) this.opens.add(v.n);
            else if (!onlyGoes(v)) throw new No('acts');
        }

        /** The number of the object whose "obj" stands at `at`, as in "12 0 obj"; -1 when that is not one. */
        numberBefore(b, at, base) {
            if (!KIND[b[at - 1]] && !inNumber(b[at - 1])) return -1;            // "endobj"
            const start = (i) => { let k = i; while (inNumber(b[k])) k -= 1; return k; };
            for (const second of this.wordsBefore(b, at - 1, base)) {
                const between = start(second.at);
                if (between === second.at || KIND[b[between]] !== 1) continue;
                for (const first of this.wordsBefore(b, between, base)) {
                    const from = start(first.at);
                    if (from === first.at) continue;
                    const number = b.subarray(from + 1, first.at + 1), other = b.subarray(between + 1, second.at + 1);
                    const plain = number.length < 20 && number.every(digit) && other.every(digit);
                    if (!plain || first.behind || second.behind) throw new No('unsure');    // nobody writes +5 0 obj
                    return Number(String.fromCharCode(...number));
                }
            }
            return -1;
        }

        /**
         * Where the word before b[i] can end: behind white space alone, or behind comments too (`behind`), which a
         * viewer goes over. Which % of a line begins a comment cannot be told from here, so each one counts.
         */
        wordsBefore(b, i, base) {
            const found = [], from = [i], seen = new Set();
            while (from.length) {
                let at = from.pop();
                while (at >= 0 && KIND[b[at]] === 1) at -= 1;
                found.push({ at, behind: found.length > 0 });
                let k = at;
                for (; k >= 0 && b[k] !== 10 && b[k] !== 13; k -= 1) {
                    if (b[k] !== 37) continue;
                    if (seen.has(k)) break;                     // the rest of the line has been walked
                    seen.add(k);
                    from.push(k - 1);
                }
                if (k < 0 && base > 0) throw new No('unsure');  // a line longer than what was read of it
            }
            return found;
        }

        /** An object of the file, from behind its "obj". */
        object(b, at, base, end, number) {
            this.late();
            let r, v, start = -1, more = b, from = at, off = base;
            for (let room = PIECE; ; room *= 8) {
                r = new Reader(more, from, end || off + more.length === this.size);
                try {
                    v = r.value();
                    if (v && v.kind === OPEN && r.token() === WORD && r.said === 'stream') start = this.dataAt(r);
                    break;
                } catch (e) {
                    if (!(e instanceof Short)) throw e;
                    if (room >= this.limits.held) { this.odd = true; return; }
                }
                this.late();
                off = base + at;
                from = 0;
                more = this.read(off, Math.min(this.size, off + room));
            }
            if (r.odd) this.odd = true;
            if (v && (v.kind === NAME || v.kind === TEXT)) this.alone(wordAt(more, v.from));
            this.remember(number, !v || (v.kind === WORD && v.said === 'null') || (onlyGoes(v) && !r.odd));
            if (start >= 0) this.stream(v, more, start, off);
        }

        /** Where a stream's data starts: behind the end of the line that says "stream". */
        dataAt(r) {
            const b = r.b;
            for (; r.need(r.at) && b[r.at] !== 10 && b[r.at] !== 13; r.at += 1) {
                if (b[r.at] !== 32 && b[r.at] !== 9) r.odd = true;
            }
            r.need(r.at + 1);
            return r.at + (b[r.at] === 13 && b[r.at + 1] === 10 ? 2 : 1);
        }

        /** An object that is one word and nothing more may be meant as an action's kind. */
        alone(word) { if (ACTS.has(word) || PLAYS.has(word)) throw new No('acts'); }

        remember(number, goes) {
            if (number > 1 << 23) return;                       // more than any viewer takes
            if (number >= this.goes.length) {
                const more = new Uint8Array(Math.max(number + 1, this.goes.length * 2));
                more.set(this.goes);
                this.goes = more;
            }
            this.goes[number] |= goes ? 1 : 2;
        }

        // ---- streams ------------------------------------------------------------------------------------------------

        /** A stream of the file: its dictionary, and its data from b[start], b being the file from `base`. */
        stream(v, b, start, base) {
            const k = v.keys, type = k.get('Type');
            const holds = named(type) === 'ObjStm' || k.has('First') || (type && type.kind !== NAME);
            if (holds) { this.holder(v, b, start, base); return; }
            if (named(k.get('Subtype')) === 'Image' && !k.has('N')) return;     // a picture
            const steps = this.steps(k, false);
            if (!steps.length) return;                          // read already, as it stands in the file
            const plain = steps[0].run === inflate;             // says itself where it ends
            const end = plain ? this.size : this.endOf(base + start, count(k.get('Length')));
            let n = 0;
            const view = this.view;
            this.unpack(steps, this.feed(b, start, base, end), (bytes) => {
                for (let i = 0; i < bytes.length;) {
                    const part = bytes.subarray(i, i + view.length - n);
                    view.set(part, n);
                    n += part.length;
                    i += part.length;
                    if (n < view.length) continue;
                    const keep = AHEAD + 1024;
                    this.scan(view, 0, n - keep, { end: false });
                    view.copyWithin(0, n - keep, n);
                    n = keep;
                }
            });
            this.scan(view.subarray(0, n), 0, n);
        }

        /** What takes a stream's packing off, step by step. `exact`: for an object stream, where nothing is guessed. */
        steps(k, exact) {
            const list = (v) => {
                if (!v || (v.kind === WORD && v.said === 'null')) return [];
                if (v.kind === LIST) return v.items;
                return [v];
            };
            const filters = list(k.get('Filter')), with_ = list(k.get('DecodeParms')), steps = [];
            if (filters.length > 8 || with_.length > 8) throw new No('unsure');
            for (let i = 0; i < filters.length; i += 1) {
                const word = named(filters[i]), name = (!exact && SHORT.get(word)) || word, run = STEPS.get(name);
                if (name === 'Crypt') throw new No('locked');
                if (PICTURES.has(name) && !exact) break;
                if (!run) throw new No('unsure');
                const p = with_[i], told = p && p.kind === OPEN ? p.keys : new Map();
                if (exact && p && (p.twice || (p.kind !== OPEN && p.said !== 'null'))) throw new No('unsure');
                const said = (key, other) => {
                    if (!told.has(key)) return other;
                    const n = count(told.get(key));
                    if (n < 0 && exact) throw new No('unsure');
                    return n < 0 ? other : n;
                };
                steps.push({ run, how: { early: said('EarlyChange', 1) } });
                const predictor = said('Predictor', 1);
                if (predictor > 1 && (run === inflate || run === lzw)) {
                    steps.push({ run: unpredict, how: { predictor, colours: said('Colors', 1),
                        depth: said('BitsPerComponent', 8), columns: said('Columns', 1) } });
                }
            }
            return steps;
        }

        /** The file's bytes from b[start] on, up to `end` in the file. */
        feed(b, start, base, end) {
            let at = base + start, near = b.subarray(start, Math.max(start, end - base));
            return new Feed(() => {
                const part = near || (at < end ? this.read(at, Math.min(end, at + (1 << 18))) : null);
                near = null;
                if (part) at += part.length;
                return part;
            });
        }

        /** Where a stream's data ends: by its length when "endstream" stands there, else where that word comes next. */
        endOf(start, length) {
            if (length >= 0 && start + length <= this.size) {
                const b = this.read(start + length, Math.min(this.size, start + length + 32)), at = gap(b, 0, true);
                if (String.fromCharCode(...b.subarray(at, at + 9)) === 'endstream') return start + length;
            }
            for (let from = start; from < this.size; from += PIECE) {
                this.late();
                const b = this.read(from, Math.min(this.size, from + PIECE + 8));
                for (let i = b.indexOf(101); i >= 0; i = b.indexOf(101, i + 1)) {
                    if (b[i + 1] !== 110) continue;
                    if (String.fromCharCode(...b.subarray(i, i + 9)) === 'endstream') return from + i;
                }
            }
            return this.size;
        }

        /** Takes the steps one after the other; what the last makes goes to put(). Whether all of it was well made. */
        unpack(steps, feed, put) {
            let well = true;
            const spent = (to) => (bytes) => {
                this.unpacked += bytes.length;
                if (this.unpacked > this.limits.unpacked) throw new No('unsure');
                this.late();
                to(bytes);
            };
            steps.forEach(({ run, how }, i) => {
                if (i === steps.length - 1) { well = run(feed, spent(put), how) && well; return; }
                const all = this.gather();
                well = run(feed, spent(all.put), how) && well;
                let rest = all.bytes();
                feed = new Feed(() => { const b = rest; rest = null; return b; });
            });
            return well;
        }

        gather() {
            let b = new Uint8Array(1 << 14), n = 0;
            return {
                put: (bytes) => {
                    if (n + bytes.length > b.length) {
                        if (n + bytes.length > this.limits.held) throw new No('unsure');
                        const more = new Uint8Array(Math.max(b.length * 2, n + bytes.length));
                        more.set(b);
                        b = more;
                    }
                    b.set(bytes, n);
                    n += bytes.length;
                },
                bytes: () => b.subarray(0, n),
            };
        }

        /** An object stream: it says the number and the place of each object it holds, and then come the objects. */
        holder(v, b, start, base) {
            const k = v.keys, many = count(k.get('N')), first = count(k.get('First'));
            const known = !v.twice && [...k.keys()].every((key) => OF_A_HOLDER.has(key));
            if (!known || named(k.get('Type')) !== 'ObjStm' || many < 0 || first < 0) throw new No('unsure');
            const steps = this.steps(k, true), all = this.gather();
            if (steps.length) {
                if (!this.unpack(steps, this.feed(b, start, base, this.size), all.put)) throw new No('unsure');
            } else {
                const end = this.endOf(base + start, count(k.get('Length')));
                if (end - base - start > this.limits.held) throw new No('unsure');
                all.put(this.read(base + start, end));
            }
            const held = all.bytes(), index = new Reader(held.subarray(0, first), 0, true);
            if (first > held.length) throw new No('unsure');
            this.streams += 1;
            this.known.add(base + k.get('Type').from);
            this.scan(held, 0, held.length, { held: true });
            const next = () => (index.token() === NUMBER && index.n >= 0 ? index.n : NaN);
            for (let i = 0; i < many; i += 1) {
                const number = next(), place = next();
                if (!(number >= 0 && first + place < held.length) || index.odd) throw new No('unsure');
                const at = gap(held, first + place, true);
                this.alone(wordAt(held, at));
                this.remember(number, this.goesOnly(held, at));
            }
        }

        goesOnly(held, at) {
            if (held[at] === 91) return true;
            if (held[at] !== 60) return false;
            try {
                const r = new Reader(held.subarray(at, at + 1024), 0, at + 1024 >= held.length);
                return onlyGoes(r.value()) && !r.odd;
            } catch (e) {
                if (e instanceof Short) return false;           // longer than any plain go-to
                throw e;
            }
        }
    }

    /**
     * Looks into a PDF of `size` bytes, read(from, to) giving a part of it: '' to show it, else why not ('acts',
     * 'locked' or 'unsure').
     */
    function look(size, read, limits = {}) {
        try {
            new Look(size, read, { ...LIMITS, ...limits }).whole();
            return '';
        } catch (e) {
            return e instanceof No ? e.why : 'unsure';
        }
    }

    /** Puts the worker to work: each file it is sent gets one answer. */
    function start(scope) {
        scope.onmessage = ({ data }) => {
            const files = new scope.FileReaderSync();           // a piece at a time, so the file is never here twice
            const read = (from, to) => new Uint8Array(files.readAsArrayBuffer(data.slice(from, to)));
            scope.postMessage(look(data.size, read));
        };
    }

    return Object.freeze({ look, start, inflate, lzw, ascii85, asciiHex, runLength, unpredict, Feed, LIMITS });
})();

if (typeof DedicatedWorkerGlobalScope !== 'undefined' && self instanceof DedicatedWorkerGlobalScope) {
    PdfCheck.start(self);
}
if (typeof module !== 'undefined' && module.exports) module.exports = PdfCheck;
