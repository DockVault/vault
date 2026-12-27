// static/js/calendar_keys.js in Node, with the vault's own library. tests/test_calendar_keys_js.py gives the cases and
// judges the answers.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..', '..');
globalThis.window = globalThis;
for (const file of ['static/js/crypto_suites.js', 'static/js/calendar_text.js', 'static/js/calendar_keys.js']) {
    vm.runInThisContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), { filename: file });
}
const Library = require(path.join(ROOT, 'static/js/ecc_crypto.js'));

const given = JSON.parse(fs.readFileSync(0, 'utf8'));
const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const b64 = (raw) => Buffer.from(raw).toString('base64');
const answerOf = (work) => work.then((value) => value, (error) => ({ why: error.why || String(error.stack) }));

async function person({ id, scalar, point }) {
    const raw = bytes(point);
    const url = (part) => Buffer.from(part).toString('base64url');
    const jwk = { kty: 'EC', crv: 'P-384', x: url(raw.slice(1, 49)), y: url(raw.slice(49)) };
    const curve = { name: 'ECDH', namedCurve: 'P-384' };
    const secret = { ...jwk, d: url(bytes(scalar)) };
    // As the page has it: from the text of a private key, and it cannot be taken out again.
    const whole = await crypto.subtle.importKey('jwk', secret, curve, true, ['deriveBits']);
    const lib = new Library();
    const privateKey = await lib.importPrivateKeyPEM(await lib.exportPrivateKeyPEM(whole), false);
    const has = { open: true, key: privateKey };
    const keys = CalendarKeys.make({
        lib, me: id, privateKey: () => (has.open ? privateKey : null), fingerprint: async (pem) => pem.split("\n")[0],
    });
    return { id, raw, lib, keys, has };
}

(async () => {
    const who = { ada: await person(given.people.ada), bob: await person(given.people.bob) };
    const out = { opened: {}, refused: {}, sealed: {}, closed: {} };
    for (const one of given.wraps) {
        out.opened[one.name] = await answerOf((await person(one.reader)).keys.open(one.kind, one.item, one.place).then(
            (got) => [JSON.stringify(got.words), got.copies, got.savedAt, got.sha384]));
    }
    for (const one of given.refusals) {
        out.refused[one.name] = await answerOf((await person(one.reader)).keys.open(one.kind, one.item, one.place));
    }
    for (const [kind, one] of Object.entries(given.seal)) {
        const place = { ...one.place, people: one.people.map((name) => ({ id: who[name].id, point: who[name].raw })) };
        out.sealed[kind] = await answerOf(who[one.by].keys.seal(kind, one.words, place));
    }
    const wrong = Object.entries(out.sealed).filter(([, one]) => one.why);
    if (wrong.length) throw new Error(`not sealed: ${JSON.stringify(wrong)}`);
    const event = given.seal.event;
    const mine = out.sealed.event;
    out.more = await answerOf(who.ada.keys.again('event', { text: mine.text, key: mine.keys[who.ada.id].key },
        event.place, [{ id: who.bob.id, point: who.bob.raw }]));
    out.by_copy = await answerOf(who.bob.keys.open('event', { text: mine.text, copy: mine.key }, event.place).then(
        (got) => JSON.stringify(got.words)));
    // Bob's wrap in Ada's hands, as a wrap for a key she does not have: is it a newer page's?
    const heads = { today: [], version: [[4, 5]], suite: [[7, 0x82]], longer: [[7, 0x82]], purpose: [[5, 0x0b]] };
    out.from_later = {};
    for (const [name, changes] of Object.entries(heads)) {
        const wrap = [...Buffer.from(mine.keys[who.bob.id].key, 'base64')];
        if (name === 'longer') wrap.push(...Array(1568).fill(7));
        changes.forEach(([at, byte]) => { wrap[at] = byte; });
        out.from_later[name] = await answerOf(who.ada.keys.fromLater('event', { text: mine.text, key: b64(wrap) },
            event.place));
    }
    out.look = await answerOf(who.ada.keys.look(b64(who.bob.raw)).then(
        ({ point, sha384, fingerprint }) => ({ point: b64(point), sha384, fingerprint })));
    // A key whose public half the library never worked out seals nothing: nobody else's word for it is taken.
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
    out.no_half = await answerOf(CalendarKeys.make({ lib: who.ada.lib, me: who.ada.id,
        privateKey: () => pair.privateKey }).seal('event', event.words, event.place));
    out.own = await who.ada.keys.own().then(({ point, sha384 }) => ({ point: b64(point), sha384 }));

    // A save that does not open again is none.
    const seal = who.ada.lib.wrapKeyFor.bind(who.ada.lib);
    who.ada.lib.wrapKeyFor = async (kind, raw, ...rest) => seal(kind, raw.map((b) => b ^ 1), ...rest);
    out.not_read_back = await answerOf(who.ada.keys.seal('event', event.words,
        { ...event.place, people: [{ id: who.ada.id }] }));
    delete who.ada.lib.wrapKeyFor;
    // Nor is one that opens as something else than what was meant.
    const encrypt = who.ada.lib.encryptFileV2.bind(who.ada.lib);
    const other = CalendarText.block('event', { ...event.words, title: 'Something else' }, event.place);
    who.ada.lib.encryptFileV2 = (block, ...rest) => encrypt(other, ...rest);
    out.not_what_was_meant = await answerOf(who.ada.keys.seal('event', event.words,
        { ...event.place, people: [{ id: who.ada.id }] }));
    delete who.ada.lib.encryptFileV2;

    // Every key of a text that went through the page's hands is overwritten when it is done with it.
    const held = [];
    const random = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = (array) => {
        const got = random(array);
        if (got.length === 32) held.push(got);
        return got;
    };
    const again = await who.ada.keys.seal('event', event.words, { ...event.place, people: [{ id: who.ada.id }] });
    delete crypto.getRandomValues;
    const unwrap = who.ada.lib.unwrapKeyFrom.bind(who.ada.lib);
    who.ada.lib.unwrapKeyFrom = async (...all) => { const raw = await unwrap(...all); held.push(raw); return raw; };
    await who.ada.keys.open('event', { text: again.text, key: again.keys[who.ada.id].key }, event.place);
    delete who.ada.lib.unwrapKeyFrom;
    out.keys_held = held.map((raw) => raw.some((byte) => byte !== 0));

    // A browser that cannot do it says so: that is no damage of the text.
    who.ada.lib.unwrapKeyFrom = async () => { throw Object.assign(new Error('no'), { code: 'CRYPTO_UNAVAILABLE' }); };
    out.no_cryptography = await who.ada.keys.open('event', { text: mine.text, key: mine.keys[who.ada.id].key },
        event.place).catch((error) => [error.why || null, error.code]);
    delete who.ada.lib.unwrapKeyFrom;

    // A key nobody can use, and a page whose person sets up a new key without loading it again.
    out.odd_key = [];
    for (const odd of ['', 'not base64', b64(who.bob.raw.slice(1)),
        b64(who.bob.raw.map((b, i) => (i === 96 ? b ^ 1 : b)))]) {
        out.odd_key.push(await answerOf(who.ada.keys.look(odd)));
    }
    const now = { key: who.ada.has.key };
    const changing = CalendarKeys.make({ lib: who.ada.lib, me: who.ada.id, privateKey: () => now.key,
        fingerprint: async () => '' });
    const first_key = (await changing.own()).sha384;
    const next = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    now.key = await who.ada.lib.importPrivateKeyPEM(await who.ada.lib.exportPrivateKeyPEM(next.privateKey), false);
    out.another_key = (await changing.own()).sha384 !== first_key;

    // The key locks in the middle of the work, at each look the page takes at it.
    out.locks = [];
    let looks = 0;
    let until = Infinity;
    const locking = CalendarKeys.make({ lib: who.ada.lib, me: who.ada.id, fingerprint: async () => '',
        privateKey: () => { looks += 1; return looks > until ? null : who.ada.has.key; } });
    for (const work of [
        () => locking.seal('event', event.words, { ...event.place, people: [{ id: who.ada.id }] }),
        () => locking.open('event', { text: again.text, key: again.keys[who.ada.id].key }, event.place),
    ]) {
        [looks, until] = [0, Infinity];
        await work();
        const all = looks;
        for (let n = 0; n < all; n += 1) {
            [looks, until] = [0, n];
            out.locks.push(await answerOf(work()));
        }
    }

    const refused = (work) => work.then(() => 'taken', (error) => error.code || String(error.stack));
    const ada = { id: who.ada.id };
    out.for_others = {};
    for (const kind of ['own', 'list']) {
        out.for_others[kind] = await refused(who.ada.keys.seal(kind, given.seal[kind].words,
            { ...given.seal[kind].place, people: [ada, { id: who.bob.id, point: who.bob.raw }] }));
    }
    out.no_point = await refused(who.ada.keys.seal('event', event.words,
        { ...event.place, people: [ada, { id: who.bob.id }] }));

    who.ada.has.open = false;
    const first = given.wraps[0];
    out.closed.own = await who.ada.keys.own();
    out.closed.open = await answerOf(who.ada.keys.open(first.kind, first.item, first.place));
    out.closed.seal = await answerOf(who.ada.keys.seal('event', event.words, { ...event.place, people: [] }));
    out.closed.by_copy = await answerOf(who.ada.keys.open('event', { text: mine.text, copy: mine.key }, event.place)
        .then((got) => got.copies));
    process.stdout.write(JSON.stringify(out));
})().catch((error) => { console.error(error); process.exit(1); });
