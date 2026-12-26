/*
 * What stands in the calendar's encrypted texts: an event, a note to an answer, a person's own calendar, and the list
 * an organiser keeps of who is in their event. This makes and reads the block that is encrypted
 * (docs/design/vault-calendar-encryption-v1.md, section 3) and encrypts nothing.
 *
 *     CalendarText.block(kind, words, { copies, savedAt })     the bytes to seal
 *     CalendarText.read(kind, bytes)                           { words, copies, savedAt }
 *
 * `kind` is 'event', 'note', 'own' or 'list'. `words` has exactly the fields FIELDS names for it. Both refuse what the
 * format does not allow with an Error whose `code` is
 *
 *     INVALID_INPUT          block(): words no page may write
 *     CONTENT_UNSUPPORTED    read(): a later version wrote it. Nobody writes over such an item with this page
 *     CONTENT_INVALID        read(): damaged, or changed by somebody
 *
 * The words have one spelling, so the server and every page read the same in one text. block() reads back what it made.
 */
(function () {
    'use strict';

    const FIXED = 32;
    const BEFORE = FIXED + 1 + 8 + 4;
    const MOST_SAVED_AT = 8640000000000000;
    const DAY = 86400;
    const DEEPEST = 8;                          // lists and objects within each other, the words themselves the first
    const KINDS = {
        event: { magic: 'DVC1', most: 40 * 1024, copies: [0, 1] },
        note: { magic: 'DVA1', most: 4 * 1024, copies: [0, 1] },
        own: { magic: 'DVB1', most: 512 * 1024, copies: [0] },
        list: { magic: 'DVR1', most: 40 * 1024, copies: [0] },
    };

    // ---- what each field may be ----

    const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    const isText = (v) => typeof v === 'string';
    const like = (pattern) => (v) => isText(v) && pattern.test(v);
    const isId = like(ID);
    const isHash = like(/^[0-9a-f]{96}$/);
    const isDay = like(/^\d{4}-\d{2}-\d{2}$/);
    const isFlag = (v) => typeof v === 'boolean';
    const isWhole = (v) => Number.isSafeInteger(v);
    const from = (least, most = Infinity) => (v) => isWhole(v) && v >= least && v <= most;
    const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
    const one = (...values) => (v) => values.includes(v);
    const orNull = (test) => (v) => v === null || test(v);
    // A place in a list that holds nothing is looked at too.
    const listOf = (test, least = 0) => (v) => Array.isArray(v) && v.length >= least
        && Array.from(v).every((one) => test(one));
    const row = (...tests) => (v) => Array.isArray(v) && v.length === tests.length && tests.every((t, i) => t(v[i]));
    // Each before the next one: none twice, and one order.
    const rising = (list, what) => list.every((v, i) => !i || what(list[i - 1]) < what(v));

    // A moment in seconds, up to the end of 2199: what a day and a month here can name, and every browser can draw.
    const LAST = 7258118400;
    const isMoment = from(0, LAST);
    const isSpan = (v) => row(isMoment, isMoment)(v) && v[0] <= v[1];
    const isMonth = (v) => from(190001, 219912)(v) && v % 100 >= 1 && v % 100 <= 12;
    // [start, end, what]: 0 takes place, 1 left out, 2 has an event of its own.
    const isTime = (v) => row(isMoment, isMoment, one(0, 1, 2))(v) && v[0] <= v[1];
    const isTimes = (v) => listOf(isTime, 1)(v) && rising(v, (time) => time[0]);

    // What the organiser entered, as static/js/calendar_time.js reads it: these names in this order.
    const ORDER = /^day,(clock,minutes,zone|days,allDay)(,rule)?(,without)?$/;
    const WHEN = {
        day: isDay, clock: like(/^([01]\d|2[0-3]):[0-5]\d$/), minutes: from(0), zone: isText, days: from(1),
        allDay: one(true), rule: isRule, without: listOf(isDay, 1),
    };
    const RULE_ORDER = {
        day: /^every,step,(until(,goesOn)?|count)$/,
        week: /^every,step,days(,weekStart)?,(until(,goesOn)?|count)$/,
        month: /^every,step,(on|nth,weekday),(until(,goesOn)?|count)$/,
        year: /^every,step,month,(on|nth,weekday),(until(,goesOn)?|count)$/,
    };
    const RULE = {
        every: isText, step: from(1), days: listOf(from(1, 7), 1), weekStart: from(1, 7), on: from(1, 31),
        nth: one(-1, 1, 2, 3, 4), weekday: from(1, 7), month: from(1, 12), until: isDay, count: from(1),
        goesOn: one(true),
    };
    // Each name is looked at by itself too: one name can hold a comma.
    const named = (v, order, tests) => isObject(v) && order.test(Object.keys(v).join())
        && Object.entries(v).every(([name, value]) => Object.hasOwn(tests, name) && tests[name](value));
    function isRule(v) {
        return isObject(v) && Object.hasOwn(RULE_ORDER, v.every) && named(v, RULE_ORDER[v.every], RULE);
    }
    const isEntered = (v) => named(v, ORDER, WHEN);
    // A name, a word for how often or a way of going on that a later page brought into it.
    function unknownIn(entered) {
        const other = (v, tests) => isObject(v) && Object.keys(v).some((name) => !Object.hasOwn(tests, name));
        return Array.isArray(entered) && entered.some((v) => other(v, WHEN) || (isObject(v) && (other(v.rule, RULE)
            || (isObject(v.rule) && ((isText(v.rule.every) && !Object.hasOwn(RULE_ORDER, v.rule.every))
                || (Object.hasOwn(v.rule, 'goesOn') && v.rule.goesOn !== true))))));
    }

    const isKind = (v) => named(v, /^id,name,colour$/, { id: isText, name: isText, colour: isText });
    const isWholeDays = ([start, end]) => start % DAY === 0 && end % DAY === 0 && end > start;
    const STATES = ['planned', 'vote', 'cancelled'];
    const ANSWERS = ['yes', 'no', 'maybe'];

    const FIELDS = {
        event: {
            title: isText, text: isText, place: isText, icon: like(/^([a-z-]{1,20})?$/), when: listOf(isEntered, 1),
            times: isTimes,
            months: orNull((v) => row(isMonth, isMonth)(v) && v[0] <= v[1]), all_day: isFlag, people_visible: isFlag,
            may_propose: isFlag, state: one(...STATES), vote_ends: orNull(isMoment),
            people: orNull((v) => listOf(isId, 1)(v) && rising(v, (id) => id)), series: orNull(isId),
            replaces: orNull(isMoment), asked: from(1), along: orNull((v) => row(from(1), from(1))(v) && v[0] <= v[1]),
            beside: (v) => listOf(row(like(/^[a-z]{1,20}$/), isHash))(v) && rising(v, (its) => its[0]),
        },
        note: {
            answer: one(...ANSWERS), time: from(-1, LAST), revision: from(1), to: isSpan, text: isText,
            proposes: orNull(isSpan),
        },
        own: {
            kinds: (v) => listOf(isKind)(v) && new Set(v.map((kind) => kind.id)).size === v.length,
            of: (v) => isObject(v) && Object.values(v).every(isText)
                && rising(Object.keys(v), (event) => event),
        },
        list: {
            revision: from(1), text: isHash,
            people: (v) => listOf(row(isId, orNull(isHash)), 1)(v) && rising(v, (person) => person[0]),
        },
    };

    // What the fields of one text say of each other.
    const TOGETHER = {
        event: (w) => w.people_visible === (w.people !== null)          // everybody invited opens the text
            && (w.series === null) === (w.replaces === null) && (w.series !== null || w.along === null)
            && w.when.every((entered) => w.all_day === Object.hasOwn(entered, 'allDay'))
            && (!w.all_day || w.times.every(isWholeDays))
            && (w.state !== 'planned' || w.when.length === 1)
            && (w.state === 'vote'
                ? w.when.length === w.times.length && w.when.every((entered) => !entered.rule)
                    && w.times.every((time) => time[2] === 0) && w.months === null
                : w.vote_ends === null)
            // Where the server is told no times, nothing can be held to one of them.
            && (w.months === null || w.times.every((time) => time[2] !== 2)),
        own: (w) => Object.values(w.of).every((id) => w.kinds.some((kind) => kind.id === id)),
    };

    // Whether `words` are those of a text of this kind, each field as it may be.
    function fits(kind, words) {
        const fields = FIELDS[kind];
        return Object.keys(fields).every((name) => Object.hasOwn(words, name) && fields[name](words[name]))
            && (!TOGETHER[kind] || TOGETHER[kind](words));
    }

    // Whether a later page wrote a word here that this one does not know: it is no damage.
    function unknown(kind, words) {
        const later = (name, known) => isText(words[name]) && !known.includes(words[name]);
        return (kind === 'event' && (later('state', STATES) || unknownIn(words.when)))
            || (kind === 'note' && later('answer', ANSWERS));
    }

    // ---- how much a page writes ----

    const bytesOf = (...texts) => texts.reduce((n, t) => n + new TextEncoder().encode(JSON.stringify(t)).length, 0);
    const MOST = {
        event: (w) => bytesOf(w.title, w.text, w.place) <= 12000 && w.times.length <= (w.state === 'vote' ? 10 : 400)
            && (!w.people || w.people.length <= 200) && w.beside.length <= 20,
        note: (w) => bytesOf(w.text) <= 3600,
        own: (w) => w.kinds.length <= 30 && Object.keys(w.of).length <= 10000 && w.kinds.every((kind) => (
            /^[a-z]{1,4}$/.test(kind.id) && [...kind.name].length <= 40 && /^[a-z]{1,20}$/.test(kind.colour))),
        list: (w) => w.people.length <= 200,
    };

    function refuse(code, what) {
        const error = new Error(what);
        error.code = code;
        throw error;
    }

    // Whether everything in `value` has one spelling: whole numbers, no half of a surrogate pair, and names that begin
    // with a letter, since JavaScript puts one that is a number before the others. The names in `ids` are ids. What
    // spells itself (toJSON) would be written as something else than it was looked at as.
    function plain(value, ids) {
        if (isText(value)) return !/[\uD800-\uDFFF]/u.test(value);
        if (value === null || isFlag(value)) return true;
        if (typeof value === 'number') return isWhole(value);
        if (typeof value.toJSON === 'function') return false;
        if (Array.isArray(value)) return value.every((v) => plain(v));
        return Object.entries(value).every(([name, v]) => plain(name)
            && (value === ids ? isId(name) : /^[A-Za-z]/.test(name)) && plain(v, ids));
    }
    // How many lists and objects stand within each other in JSON, without calling itself: how deep a call may go is
    // another number in every browser.
    function depthOf(spelt) {
        let depth = 0;
        let most = 0;
        let quoted = false;
        for (let i = 0; i < spelt.length; i += 1) {
            const c = spelt[i];
            if (quoted && c === 0x5c) i += 1;                                       // a backslash and what it is for
            else if (c === 0x22) quoted = !quoted;
            else if (!quoted && (c === 0x5b || c === 0x7b)) most = Math.max(most, depth += 1);
            else if (!quoted && (c === 0x5d || c === 0x7d)) depth -= 1;
        }
        return most;
    }

    function sizeFor(length, most) {
        const size = [512, 1024, 2048].find((s) => s >= length) || Math.ceil(length / 4096) * 4096;
        return size <= most ? size : 0;
    }
    const isSize = (n) => n > 0 && sizeFor(n, Infinity) === n;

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
        if (!plain(words, words.of)) refuse('INVALID_INPUT', 'a number or a letter that would come back as another');
        if (!MOST[kind](words)) refuse('INVALID_INPUT', 'too long');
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
        // Whoever saves this replaces what was there: it has to open.
        try {
            read(kind, bytes);
        } catch (e) {
            refuse('INVALID_INPUT', `would not open again: ${e.message}`);
        }
        return bytes;
    }

    // ---- reading ----

    function read(kind, bytes) {
        const K = KINDS[kind];
        const letters = String.fromCharCode(...bytes.subarray(0, 4));
        if (letters.length === 4 && letters.slice(0, 3) === K.magic.slice(0, 3) && letters !== K.magic) {
            refuse('CONTENT_UNSUPPORTED', 'a later layout');
        }
        if (!isSize(bytes.length) || !fixed(K.magic).every((b, i) => bytes[i] === b)) {
            refuse('CONTENT_INVALID', 'not a text of this kind');
        }
        if (bytes.length > K.most) refuse('CONTENT_UNSUPPORTED', 'larger than this version writes');
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const copies = view.getUint8(FIXED);
        if (!K.copies.includes(copies)) refuse('CONTENT_UNSUPPORTED', 'copies this version does not know');
        const savedAt = view.getBigUint64(FIXED + 1);
        const end = BEFORE + view.getUint32(FIXED + 9);
        if (savedAt > BigInt(MOST_SAVED_AT) || end > bytes.length || bytes.subarray(end).some((b) => b !== 0)) {
            refuse('CONTENT_INVALID', 'damaged');
        }
        let words = null;
        if (depthOf(bytes.subarray(BEFORE, end)) > DEEPEST) refuse('CONTENT_INVALID', 'damaged');
        try {
            const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
            const spelt = strict.decode(bytes.subarray(BEFORE, end));
            words = JSON.parse(spelt);
            if (!isObject(words) || !plain(words, kind === 'own' ? words.of : null)
                || JSON.stringify(words) !== spelt) words = null;
        } catch {                                   // no text, or no JSON
            words = null;
        }
        if (!words) refuse('CONTENT_INVALID', 'damaged');
        const names = Object.keys(FIELDS[kind]);
        const has = Object.keys(words);
        if (has.length > names.length && names.every((name) => has.includes(name))) {
            refuse('CONTENT_UNSUPPORTED', 'a field this version does not know');
        }
        if (has.join() !== names.join()) refuse('CONTENT_INVALID', 'damaged');
        if (unknown(kind, words)) refuse('CONTENT_UNSUPPORTED', 'a word this version does not know');
        if (!fits(kind, words)) refuse('CONTENT_INVALID', 'damaged');
        return { words, copies, savedAt: Number(savedAt) };
    }

    window.CalendarText = Object.freeze({ block, read });
}());
