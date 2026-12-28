#!/usr/bin/env node
'use strict';

// Runs static/js/notes-encrypted.js with the page's own crypto library, a store in memory and no page, and prints what
// it did as one JSON object. tests/test_notes_encrypted_js.py says what it must be.

const { webcrypto } = require('crypto');

global.window = { crypto: webcrypto };
console.error = console.warn = () => {};
const store = new Map();
global.localStorage = {
    getItem: key => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => { if (global.full) throw new Error('full'); store.set(key, value); },
    removeItem: key => store.delete(key),
    key: i => [...store.keys()][i],
    get length() { return store.size; },
};
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();
global.eccLib = () => lib;
const N = require('../../static/js/notes-encrypted.js');

const ME = '11111111-0000-4000-8000-000000000000';
const OTHER = '22222222-0000-4000-8000-000000000000';
const idOf = i => `${String(i).padStart(8, '0')}-aaaa-4000-8000-000000000000`;
const seen = () => JSON.parse(store.get('dv-note-revisions:' + ME) || '[]');
const said = async (run) => {
    try { return { gave: await run() }; } catch (e) { return { refused: e.code || e.message }; }
};

(async () => {
    const made384 = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const pem = await lib.exportPublicKeyPEM(made384.publicKey);
    const pair = { publicKey: made384.publicKey,
        privateKey: await lib.importPrivateKeyPEM(await lib.exportPrivateKeyPEM(made384.privateKey), false) };
    const out = {};
    const made = async (i, revision, title, body) => N.seal({ title, body }, idOf(i), revision, pair.privateKey);
    const noteOf = async (i, revision, title, body, more = {}) => ({ id: idOf(i), encrypted: true, revision,
        title: 'Encrypted note', body: 'old words', is_favorite: true,
        sealed: (await made(i, revision, title, body)).sealed, ...more });
    // Saved here, and the row the server then sends.
    const save = async (i, revision, title, body) => {
        const one = await made(i, revision, title, body);
        N.saved(idOf(i), revision, one, { title, body });
        return { id: idOf(i), encrypted: true, revision, title: 'x', sealed: one.sealed };
    };

    out.before = { can: N.canSeal(), seal: await said(() => made(1, 1, 'a', '')) };
    await N.holdKey(pem, ME);
    out.locked = await said(() => N.seal({ title: 'a', body: '' }, idOf(1), 1, null));
    const one = await made(1, 1, 'a', '');
    const hex = async (name, bytes) => Buffer.from(await webcrypto.subtle.digest(name, bytes)).toString('hex');
    out.made = { parts: Object.keys(one.sealed).sort(), key: one.sealed.key_sha384 === await hex('SHA-384',
        await webcrypto.subtle.exportKey('raw', pair.publicKey)),
    hash: one.hash === await hex('SHA-256', Buffer.from(one.sealed.text, 'base64')) };

    // A list is opened, some at a time, in its order.
    const notes = [];
    for (let i = 1; i <= 30; i++) notes.push(await noteOf(i, 3, 'title ' + i, 'text ' + i));
    let running = 0;
    let most = 0;
    const order = [];
    const openNote = lib.openNote.bind(lib);
    lib.openNote = async (sealed, context, key) => {
        running += 1; most = Math.max(most, running); order.push(context.noteId);
        try { return await openNote(sealed, context, key); } finally { running -= 1; }
    };
    const readable = { id: idOf(99), encrypted: false, revision: 1, title: 'plain', body: 'words' };
    out.closed = N.view(notes[0]);
    delete out.closed.sealed;
    const told = [];
    await N.open([readable, ...notes], pair.privateKey, ids => told.push(...ids));
    out.opened = { most, order: order.join() === notes.map(n => n.id).join(), told: told.length,
        first: (({ title, body, sealedState, older, is_favorite: star }) => (
            { title, body, sealedState, older, star }))(
            N.view(notes[0])),
        all: notes.every((n, i) => N.view(n).body === 'text ' + (i + 1)), row: notes[0].title,
        readable: (({ title, body, sealedState }) => ({ title, body, sealedState }))(N.view(readable)) };
    out.seen = { count: seen().length, first: seen().find(r => r[0] === idOf(1)).slice(0, 2),
        mark: seen().find(r => r[0] === idOf(1))[2] === (await N.hashOf(notes[0])).slice(0, 32) };

    // Opened once, it is not opened again; a later revision is.
    order.length = 0;
    await N.open(notes, pair.privateKey);
    const again = order.length;
    const later = await noteOf(1, 4, 'title 1, later', '');
    out.again = { none: again, laterClosed: N.isClosed(later), shown: N.view(later).title };
    await N.open([later], pair.privateKey);
    out.again.later = N.view(later).title;

    // The server sends the older one again.
    await N.open([notes[0]], pair.privateKey);
    out.older = { older: N.view(notes[0]).older, title: N.view(notes[0]).title,
        still: seen().find(r => r[0] === idOf(1))[1] };
    // Another text under the number that was seen, and the person's yes to it and to the older one.
    const twin = await noteOf(2, 3, 'title 2', 'text 2');
    out.other = { closed: N.isClosed(twin) };
    await N.open([twin], pair.privateKey);
    out.other.told = N.view(twin).older;
    N.accept(twin);
    N.accept(notes[0]);
    await Promise.resolve();
    out.other.accepted = [N.view(twin).older, N.view(notes[0]).older, seen().find(r => r[0] === idOf(1))[1]];
    N.accept({ ...twin, id: idOf(77) });
    out.other.unopened = seen().some(r => r[0] === idOf(77));

    // Notes that do not open are told apart from a browser that cannot.
    const moved = { ...notes[1], id: idOf(40) };
    const cut = { ...notes[2], id: idOf(41), sealed: { ...notes[2].sealed, text: '%%%' } };
    const bare = { id: idOf(42), encrypted: true, revision: 1 };
    await N.open([moved, cut, bare], pair.privateKey);
    out.failed = [moved, cut, bare].map(n => (({ title, body, sealedState, failed }) => ({ title, body, sealedState,
        failed }))(N.view(n)));
    out.otherKey = [moved, { ...moved, sealed: { ...moved.sealed, key_sha384: 'f'.repeat(96) } }].map(
        n => N.view(n).otherKey);
    out.failedSeen = seen().some(r => [idOf(40), idOf(41), idOf(42)].includes(r[0]));
    // A suite this page does not have is a later page's, not damage: the hybrid one, and one nobody defined yet.
    out.laterSuites = [];
    for (const [i, low] of [[43, 0x62], [44, 0xff]]) {
        const later = await noteOf(i, 1, 'later', '');
        const wrap = Buffer.from(later.sealed.key, 'base64');
        wrap[6] = 0x02;
        wrap[7] = low;
        later.sealed.key = wrap.toString('base64');
        await N.open([later], pair.privateKey);
        out.laterSuites.push(N.view(later).failed);
    }
    // Another key comes to the page while a note is encrypted: the note is named for the key that made it.
    const second = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const making = made(45, 1, 'between', '');
    await N.holdKey(await lib.exportPublicKeyPEM(second.publicKey), ME);
    out.keyChanged = (await making).sealed.key_sha384 === one.sealed.key_sha384;
    await N.holdKey(pem, ME);
    const fine = await noteOf(50, 1, 'fine', '');
    const openNow = lib.openNote;
    lib.openNote = async () => { throw Object.assign(new Error('x'), { code: 'CRYPTO_UNAVAILABLE' }); };
    out.trouble = { ...await said(() => N.open([fine], pair.privateKey)), closed: N.view(fine).sealedState };
    lib.openNote = openNow;

    // Locked in the middle: nothing that was begun before stays, and nobody is told of it.
    N.forget();
    out.afterLock = N.view(notes[5]).sealedState;
    let heard = 0;
    order.length = 0;
    const going = N.open(notes, pair.privateKey, () => { heard += 1; });
    await new Promise(done => setTimeout(done, 3));
    N.forget();
    await going;
    out.lockedMeanwhile = { begun: order.length > 0 && order.length < 30, heard,
        open: notes.filter(n => !N.isClosed(n)).length };
    out.stillWrites = N.canSeal();

    // What a save leaves.
    const row = await save(60, 7, 'kept', 'as typed');
    out.saved = { shown: N.view(row).body, hash: N.view(row).hash === await N.hashOf(row),
        otherRevision: N.view({ ...row, revision: 8 }).sealedState,
        otherText: N.view({ ...row, sealed: (await made(60, 7, 'kept', 'as typed')).sealed }).sealedState,
        seen: seen().find(r => r[0] === idOf(60)).slice(0, 2) };
    const lower = await save(60, 2, 'after a restored backup', '');
    out.saved.lower = [seen().find(r => r[0] === idOf(60))[1], N.view(lower).older];
    const begun = await made(61, 1, 'secret', '');
    N.forget();
    N.saved(idOf(61), 1, begun, { title: 'secret', body: '' });
    out.saved.locked = N.view({ id: idOf(61), encrypted: true, revision: 1, sealed: begun.sealed }).sealedState;
    N.deleted(idOf(60), ME);
    out.deleted = seen().some(r => r[0] === idOf(60));

    // Made readable by the person, and opened once more from a list that is from before: it comes readable to nobody's
    // surprise. Encrypted again later, by whichever device, it is one of those that are.
    const told62 = { id: idOf(62), encrypted: false, revision: 4, title: 'mine', body: '' };
    const from62 = await noteOf(62, 3, 'mine', '');
    await N.open([from62], pair.privateKey);
    const state62 = () => [N.known().has(idOf(62)), N.wasEncrypted(told62), N.view(told62).older];
    out.madeReadable = [state62()];
    N.madeReadable(N.view(from62), ME);
    out.madeReadable.push(state62());
    await N.open([from62], pair.privateKey);
    out.madeReadable.push(state62(), N.view(from62).older);
    const twin62 = await noteOf(62, 3, 'another', '');
    await N.open([twin62], pair.privateKey);
    out.madeReadable.push(N.view(twin62).older);
    await N.open([await noteOf(62, 5, 'mine again', '')], pair.privateKey);
    out.madeReadable.push(state62());
    N.deleted(idOf(62), ME);

    // What may be written.
    out.cleaned = [
        await said(() => N.cleaned('  a\u0007b\udd12 ', 'x\ud83d', 10)), await said(() => N.cleaned(' ', '', 10)),
        await said(() => N.cleaned('x'.repeat(256), '', 10)),
        await said(() => N.cleaned('', '\u{1f512}'.repeat(10), 10)),
        await said(() => N.cleaned('', '\u{1f512}'.repeat(11), 10)), await said(() => N.cleaned(null, 'y', undefined)),
    ];

    // At most so many are remembered, the last used stay, and a store that takes nothing stops nothing.
    store.set('dv-note-revisions:' + ME,
        JSON.stringify(Array.from({ length: 5000 }, (_, i) => [idOf(1000 + i), 1, ''])));
    await save(1000, 2, 't', '');
    await save(9000, 1, 't', '');
    const rows = seen();
    out.bounded = { count: rows.length, gone: !rows.some(r => r[0] === idOf(1001)),
        used: rows.find(r => r[0] === idOf(1000))[1], last: rows[rows.length - 1][0] === idOf(9000) };
    store.set('dv-note-revisions:' + ME, '{"not": "a list"}');
    global.full = true;
    out.fullStore = N.view(await save(9001, 1, 'kept all the same', '')).title;
    global.full = false;
    await save(9002, 1, 't', '');
    out.badStore = seen().map(r => r.slice(0, 2));

    // The first of a list are remembered longest, whatever order they were opened in.
    const last = seen().length;
    const some3 = [];
    for (let i = 81; i <= 83; i++) some3.push(await noteOf(i, 1, 't', 'x'.repeat(i === 82 ? 200000 : 1)));
    await N.open(some3, pair.privateKey);
    out.listOrder = seen().slice(last).map(r => r[0]).join() === [idOf(83), idOf(82), idOf(81)].join();
    some3.forEach(n => N.deleted(n.id, ME));

    // Signed out: no key, no text; the numbers stay. Another person on this computer has a list of their own.
    const plain = { id: idOf(70), encrypted: false, revision: 1, title: 'a', body: 'b' };
    out.yes = [N.saidYes(), (await N.agreed([plain])).length];
    global.full = true;                             // a browser that keeps nothing: for this page alone
    await N.sayYes([plain]);
    out.yes.push(N.saidYes(), store.has('dv-note-yes:' + ME), (await N.agreed([plain])).length);
    N.signedOut();                                  // and gone with the person
    await N.holdKey(pem, ME);
    out.yesHere = [N.saidYes(), (await N.agreed([plain])).length];
    global.full = false;
    await N.sayYes([plain]);
    out.yes.push((await N.agreed([plain, { ...plain, title: 'ab', body: '' }, { ...plain, id: idOf(71) }])).length);
    const left = () => N.toDo([plain, { ...plain, id: idOf(71) }, { ...plain, encrypted: true }]).length;
    out.toDo = [left()];
    store.set('dv-note-revisions:' + ME, JSON.stringify([...seen(), [plain.id, 1, 'f'.repeat(32)]]));
    N.deleted(idOf(72), ME);                        // read again
    out.toDo.push(left());
    out.yes.push((await N.agreed([plain])).length, N.view(plain).older);
    N.accept(plain);
    out.yes.push((await N.agreed([plain])).length, N.view(plain).older);
    // Nobody signed in, whoever it was, and the browser was closed in between: that they said yes stays.
    const kept = store.get('dv-note-yes:' + ME);
    await N.sayYes([plain]);
    await N.putOff([plain]);
    store.set('dv-note-yes:' + OTHER, '{"old":[["x","ff"]],"later":"ff"}');
    store.set('dv-note-yes:broken', 'no list');
    store.set('something-else', 'ff');
    N.nobodyHere();
    out.nobody = [ME, OTHER, 'broken'].map(who => store.get('dv-note-yes:' + who));
    out.nobodyElse = [store.get('something-else'), seen().length > 0];
    ['dv-note-yes:' + OTHER, 'dv-note-yes:broken', 'something-else'].forEach(k => store.delete(k));
    store.set('dv-note-yes:' + ME, kept);
    N.signedOut();
    out.yesAfter = [store.get('dv-note-yes:' + ME), N.saidYes()];
    out.signedOut = { can: N.canSeal(), account: N.account(), numbers: seen().length };
    const [some] = seen()[0];
    N.deleted(some, ME);                            // the key was never opened since the sign-in
    out.deletedLocked = seen().some(r => r[0] === some);
    await N.holdKey(pem, OTHER);
    await save(1, 1, 'b', '');
    out.somebodyElse = { mine: seen().length,
        theirs: JSON.parse(store.get('dv-note-revisions:' + OTHER)).map(r => r.slice(0, 2)) };
    const theirs = await save(2, 1, 'b', '');
    await N.holdKey(pem, ME);
    out.changedPerson = N.view(theirs).sealedState;
    process.stdout.write(JSON.stringify(out));
})().catch((error) => {
    process.stderr.write(String(error && error.stack));
    process.exit(1);
});
