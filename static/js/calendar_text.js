/*
 * What stands in the calendar's encrypted texts: an event, a note to an answer, a person's own calendar. This makes and
 * reads the block that is encrypted (docs/design/vault-calendar-encryption-v1.md, section 3) and encrypts nothing.
 *
 *     CalendarText.block(kind, words, { copies, savedAt })     the bytes to seal
 *     CalendarText.read(kind, bytes)                           { words, copies, savedAt }
 *
 * `kind` is 'event', 'note' or 'own'. `words` has exactly the fields FIELDS names for it. Both refuse what the format
 * does not allow with an Error whose `code` is
 *
 *     INVALID_INPUT          block(): words no page may write
 *     CONTENT_UNSUPPORTED    read(): a later version wrote it. Nobody writes over such an item with this page
 *     CONTENT_INVALID        read(): damaged
 *
 * The words have one spelling, so the server and every page read the same in one text.
 */
(function () {
    'use strict';

    const FIXED = 32;
    const BEFORE = FIXED + 1 + 8 + 4;
    const MOST_SAVED_AT = 8640000000000000;
    const KINDS = {
        event: { magic: 'DVC1', most: 40 * 1024, copies: [0, 1] },
        note: { magic: 'DVA1', most: 4 * 1024, copies: [0, 1] },
        own: { magic: 'DVB1', most: 256 * 1024, copies: [0] },
    };

    // ---- what each field may be ----

    const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    const isText = (v) => typeof v === 'string';
    const isId = (v) => isText(v) && ID.test(v);
    const isFlag = (v) => typeof v === 'boolean';
    const isWhole = (v) => Number.isSafeInteger(v);
    const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
    const one = (...values) => (v) => values.includes(v);
    const orNull = (test) => (v) => v === null || test(v);
    const listOf = (test, least = 0) => (v) => Array.isArray(v) && v.length >= least && v.every(test);
    const isPair = (v) => Array.isArray(v) && v.length === 2 && v.every(isWhole);
    const isTime = (v) => Array.isArray(v) && v.length === 3 && isWhole(v[0]) && isWhole(v[1]) && isFlag(v[2]);
    const rising = (v) => v.every((id, i) => !i || v[i - 1] < id);
    const isKind = (v) => isObject(v) && Object.keys(v).join() === 'id,name,colour' && Object.values(v).every(isText);

    const FIELDS = {
        event: {
            title: isText, text: isText, place: isText, when: listOf(isObject, 1), times: listOf(isTime),
            months: orNull(isPair), all_day: isFlag, people_visible: isFlag, may_propose: isFlag,
            state: one('planned', 'vote'), people: orNull((v) => listOf(isId, 1)(v) && rising(v)), series: orNull(isId),
            replaces: orNull(isWhole),
        },
        note: {
            answer: one('yes', 'no', 'maybe'), time: isWhole, revision: isWhole, text: isText, proposes: orNull(isPair),
        },
        own: {
            kinds: listOf(isKind),
            of: (v) => isObject(v) && Object.entries(v).every(([event, kind]) => isId(event) && isText(kind)),
        },
    };

    // Whether `words` are those of a text of this kind, each field as it may be.
    function fits(kind, words) {
        const fields = FIELDS[kind];
        return Object.keys(fields).every((name) => Object.hasOwn(words, name) && fields[name](words[name]))
            // Everybody invited opens the text: who is invited is in it only where all may see it.
            && (kind !== 'event' || words.people_visible === (words.people !== null));
    }

    function refuse(code, what) {
        const error = new Error(what);
        error.code = code;
        throw error;
    }

    // Whether everything in `value` has one spelling: whole numbers and no half of a surrogate pair.
    function plain(value) {
        if (isText(value)) return !/[\uD800-\uDFFF]/u.test(value);
        if (value === null || isFlag(value)) return true;
        if (typeof value === 'number') return isWhole(value);
        if (Array.isArray(value)) return value.every(plain);
        return isObject(value) && Object.entries(value).every(([k, v]) => plain(k) && plain(v));
    }

    function sizeFor(length, most) {
        const size = [512, 1024, 2048].find((s) => s >= length) || Math.ceil(length / 4096) * 4096;
        return size <= most ? size : 0;
    }
    const isSize = (n, most) => n > 0 && n <= most && sizeFor(n, most) === n;

    function fixed(magic) {
        const bytes = new Uint8Array(FIXED);
        bytes.set(new TextEncoder().encode(magic));
        return bytes;
    }

    // ---- making ----

    function block(kind, words, { copies, savedAt }) {
        const K = KINDS[kind];
        const names = Object.keys(FIELDS[kind]);
        if (!isObject(words) || Object.keys(words).length !== names.length || !fits(kind, words)) {
            refuse('INVALID_INPUT', 'not the words of this text');
        }
        if (!K.copies.includes(copies)) refuse('INVALID_INPUT', 'who has a copy is not said');
        if (!isWhole(savedAt) || savedAt < 0 || savedAt > MOST_SAVED_AT) refuse('INVALID_INPUT', 'no time of saving');
        if (!plain(words)) refuse('INVALID_INPUT', 'a number or a letter that would come back as another');
        // In the order of the format, whatever the order of `words`.
        const spelt = new TextEncoder().encode(JSON.stringify(Object.fromEntries(names.map((n) => [n, words[n]]))));
        const size = sizeFor(BEFORE + spelt.length, K.most);
        if (!size) refuse('INVALID_INPUT', 'too long');
        const bytes = new Uint8Array(size);
        const view = new DataView(bytes.buffer);
        bytes.set(fixed(K.magic));
        view.setUint8(FIXED, copies);
        view.setBigUint64(FIXED + 1, BigInt(savedAt));
        view.setUint32(FIXED + 9, spelt.length);
        bytes.set(spelt, BEFORE);
        return bytes;
    }

    // ---- reading ----

    function read(kind, bytes) {
        const K = KINDS[kind];
        const letters = String.fromCharCode(...bytes.subarray(0, 4));
        if (letters.slice(0, 3) === K.magic.slice(0, 3) && letters !== K.magic) {
            refuse('CONTENT_UNSUPPORTED', 'a later layout');
        }
        if (!isSize(bytes.length, K.most) || !fixed(K.magic).every((b, i) => bytes[i] === b)) {
            refuse('CONTENT_INVALID', 'not a text of this kind');
        }
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const copies = view.getUint8(FIXED);
        if (!K.copies.includes(copies)) refuse('CONTENT_UNSUPPORTED', 'copies this version does not know');
        const savedAt = view.getBigUint64(FIXED + 1);
        const end = BEFORE + view.getUint32(FIXED + 9);
        if (savedAt > BigInt(MOST_SAVED_AT) || end > bytes.length || bytes.subarray(end).some((b) => b !== 0)) {
            refuse('CONTENT_INVALID', 'damaged');
        }
        let words;
        try {
            const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
            const spelt = strict.decode(bytes.subarray(BEFORE, end));
            words = JSON.parse(spelt);
            if (!isObject(words) || !plain(words) || JSON.stringify(words) !== spelt) words = null;
        } catch {                                   // no text, no JSON, or lists within lists without end
            words = null;
        }
        if (!words) refuse('CONTENT_INVALID', 'damaged');
        const names = Object.keys(FIELDS[kind]);
        const has = Object.keys(words);
        if (has.length > names.length && names.every((name) => has.includes(name))) {
            refuse('CONTENT_UNSUPPORTED', 'a field this version does not know');
        }
        if (has.join() !== names.join() || !fits(kind, words)) refuse('CONTENT_INVALID', 'damaged');
        return { words, copies, savedAt: Number(savedAt) };
    }

    window.CalendarText = Object.freeze({ block, read });
}());
