// The two calls static/js/calendar_keys.js needs that the vault's library does not have yet: wrapping a text's key for
// somebody else, and opening what somebody else wrapped. Written from docs/design/vault-calendar-encryption-v1.md,
// section 4, and checked against its vectors; only the tests use it.
function calendarWraps(lib) {
    const HEADER = {
        'wrap-event': ['0a0281', 'dockvault-zk-event-key-v4'], 'wrap-answer': ['0b0291', 'dockvault-zk-answer-key-v4'],
        'wrap-book': ['0c02a1', 'dockvault-zk-book-key-v4'], 'wrap-roster': ['1102b1', 'dockvault-zk-roster-key-v4'],
    };
    const CURVE = { name: 'ECDH', namedCurve: 'P-384' };
    const utf8 = (text) => new TextEncoder().encode(text);
    const hex = (text) => Uint8Array.from(text.match(/../g), (b) => parseInt(b, 16));
    const join = (...parts) => Uint8Array.from(parts.flatMap((part) => [...part]));
    const importPoint = (raw) => crypto.subtle.importKey('raw', raw, CURVE, true, []);
    const agree = async (privateKey, publicKey) => new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'ECDH', public: publicKey }, privateKey, 384));

    async function wrapKey(kind, bound, point, recipient, sender, sealed, z, s) {
        const text = new Uint8Array(await crypto.subtle.digest('SHA-384', sealed));
        const base = await crypto.subtle.importKey('raw', join(z, s), 'HKDF', false, ['deriveKey']);
        return crypto.subtle.deriveKey({
            name: 'HKDF', hash: 'SHA-384', salt: utf8('dockvault-zk-envelope-v2-salt-01'),
            info: join(utf8(HEADER[kind][1]), [0], bound, point, recipient, sender, text),
        }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    }
    const head = (kind) => join(utf8('DVZ2'), [4], hex(HEADER[kind][0]));
    function context({ subjectId, recipientId, revision }) {
        const number = new Uint8Array(4);
        new DataView(number.buffer).setUint32(0, revision);
        return join(utf8(subjectId), [0], utf8(recipientId), [0], number);
    }
    async function ownPoint({ privateKey }) {
        return new Uint8Array(await crypto.subtle.exportKey('raw', lib.ownPublicKey(privateKey)));
    }

    lib.sealCalendarKey = async (kind, raw, sealed, given, own, recipient) => {
        const mine = await ownPoint(own);
        const to = recipient || mine;
        const once = await crypto.subtle.generateKey(CURVE, false, ['deriveBits']);
        const point = new Uint8Array(await crypto.subtle.exportKey('raw', once.publicKey));
        const theirs = await importPoint(to);
        const key = await wrapKey(kind, context(given), point, to, mine, sealed, await agree(once.privateKey, theirs),
            await agree(own.privateKey, theirs));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const body = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: join(head(kind), context(given)) }, key, raw));
        return btoa(String.fromCharCode(...head(kind), ...point, ...iv, ...body));
    };
    const decode = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
    const encode = (bytes) => btoa(String.fromCharCode(...bytes));
    // Every number the registry has in use, and the calendar's own.
    const inUse = (suite) => Object.values(HEADER).some(([its]) => parseInt(its.slice(2), 16) === suite)
        || CryptoSuites.registry.suites.some(({ id, status }) => parseInt(id, 16) === suite && status !== 'reserved');
    // The first eight bytes are read from the first eleven letters, whatever follows them. A later version, or a suite
    // that nothing has today, is a wrap of a later page.
    function check(kind, wrap) {
        const refuse = (code) => { throw Object.assign(new Error('no wrap of this kind'), { code }); };
        const first = wrap.slice(0, 11);
        if (!/^[A-Za-z0-9+/]{11}$/.test(first)) refuse('WRAP_INVALID');
        const its = decode(`${first}=`);
        const own = head(kind);
        if (!utf8('DVZ2').every((b, i) => its[i] === b) || its[4] < 4) refuse('WRAP_INVALID');
        if (its[4] > 4) refuse('WRAP_UNSUPPORTED');
        const suite = its[6] * 256 + its[7];
        const other = own[6] * 256 + own[7] !== suite;
        if (its[5] !== own[5] || (other && inUse(suite))) refuse('WRAP_INVALID');
        if (other) refuse('WRAP_UNSUPPORTED');
        if (!/^[A-Za-z0-9+/]*=*$/.test(wrap) || wrap.length % 4) refuse('WRAP_INVALID');
        const bytes = decode(wrap);
        if (bytes.length !== 165 || encode(bytes) !== wrap || bytes[8] !== 4) refuse('WRAP_INVALID');
        return bytes;
    }
    lib.openCalendarKey = async (kind, wrap, sealed, given, own, sender) => {
        const bytes = check(kind, wrap);
        const mine = await ownPoint(own);
        const from = sender || mine;
        const point = bytes.slice(8, 105);
        const [z, s] = [await importPoint(point), await importPoint(from)];
        const key = await wrapKey(kind, context(given), point, mine, from, sealed, await agree(own.privateKey, z),
            await agree(own.privateKey, s));
        return new Uint8Array(await crypto.subtle.decrypt({
            name: 'AES-GCM', iv: bytes.slice(105, 117), additionalData: join(head(kind), context(given)),
        }, key, bytes.slice(117)));
    };
    return lib;
}
