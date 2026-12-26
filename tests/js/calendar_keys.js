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
    const has = { open: true };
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
