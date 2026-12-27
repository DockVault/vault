#!/usr/bin/env node
'use strict';

// Harness for sealNoteCopy and openNoteCopy of static/js/ecc_crypto.js: a copy of an encrypted note, for the person it
// is sent to. It reads one JSON object from its input and prints one; tests/test_note_copies_js.py holds the answers.
//
//   in:  keys      two people's keys, in hex
//        waiting   a copy another implementation made just now, from the first to the second
//   out: waited    that copy, as the library read it
//        made      a copy the library made, for another implementation to open
//        refused   what the reader answers when something about it is not as it was made
//        writer    what the writer refuses
//        readBack  what the writer answers when what it sealed does not read as what it was given
//        left      whether the key of a copy was overwritten

const { webcrypto } = require('crypto');

global.window = { crypto: webcrypto };
console.error = console.warn = () => {};
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();

const GIVEN = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));

const answerOf = async (run) => {
    try {
        await run();
        return 'nothing refused';
    } catch (error) {
        return `${error && error.code} @ ${error && error.operation}`;
    }
};

(async () => {
    const people = {};
    for (const [name, key] of Object.entries(GIVEN.keys)) {
        const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(hex(key.pkcs8)).toString('base64')}\n`
            + '-----END PRIVATE KEY-----';
        people[name] = { own: { privateKey: await lib.importPrivateKeyPEM(pem, false) }, point: hex(key.point) };
    }
    const { from, to } = people;
    const { context, sealedKey, sealedText } = GIVEN.waiting;
    const read = (change = {}) => {
        const w = { sealedKey, sealedText: hex(sealedText), context, own: to.own, sender: from.point, ...change };
        return lib.openNoteCopy({ sealedKey: w.sealedKey, sealedText: w.sealedText }, w.context, w.own, w.sender);
    };
    const changed = (at, value) => {
        const bytes = Buffer.from(sealedKey, 'base64');
        bytes[at] = value;
        return bytes.toString('base64');
    };
    const out = { waited: await read() };

    const note = { title: 'Plan \u03bb', text: 'bread and milk '.repeat(200) };
    const mine = { noteId: context.noteId, recipientId: context.ownerId, savedAt: 1800000000456 };
    const drawn = [];
    const draw = lib._randomBytes;
    lib._randomBytes = function (size) {
        const bytes = draw.call(this, size);
        if (size === 32) drawn.push(bytes);
        return bytes;
    };
    const copy = await lib.sealNoteCopy(note, mine, from.own, to.point);
    delete lib._randomBytes;
    out.left = [drawn.length, drawn.some(bytes => bytes.some(byte => byte !== 0))];
    out.made = { note, context: mine, sealedKey: copy.sealedKey, sealedText: Buffer.from(copy.sealedText).toString('hex') };

    const text = hex(sealedText);
    text[text.length - 1] ^= 1;
    const refusals = {
        'the key of somebody else as the sender': { sender: to.point },
        'no key of a sender': { sender: undefined },
        'another person opens it': { own: from.own },
        'another note': { context: { ...context, noteId: context.ownerId } },
        'another owner': { context: { ...context, ownerId: context.noteId } },
        'another revision': { context: { ...context, revision: 2 } },
        'another text': { sealedText: text },
        'a note of one\'s own': { sealedKey: changed(5, 8) },
        'a later suite': { sealedKey: changed(7, 0xc2) },
        'a text that is no bytes': { sealedText: sealedText },
    };
    out.refused = {};
    for (const [name, change] of Object.entries(refusals)) out.refused[name] = await answerOf(() => read(change));

    const seal = (change = {}) => {
        const w = { note, context: mine, own: from.own, point: to.point, ...change };
        return lib.sealNoteCopy(w.note, w.context, w.own, w.point);
    };
    const writes = {
        'nothing wrong with it': {},
        'no key of the recipient': { point: undefined },
        "the recipient's point compressed": { point: Uint8Array.from([2, ...to.point.slice(1, 49)]) },
        'no key of one\'s own': { own: null },
        'no id': { context: { ...mine, noteId: undefined } },
        'no recipient': { context: { ...mine, recipientId: undefined } },
        'no text': { note: { title: 'x' } },
    };
    out.writer = {};
    for (const [name, change] of Object.entries(writes)) out.writer[name] = await answerOf(() => seal(change));

    const readBlock = lib._readNoteBlock;
    lib._readNoteBlock = function (...args) {
        return { ...readBlock.apply(this, args), text: 'something else' };
    };
    out.readBack = await answerOf(() => seal());
    delete lib._readNoteBlock;

    process.stdout.write(JSON.stringify(out));
})().catch((error) => {
    process.stderr.write(String((error && error.stack) || error));
    process.exit(1);
});
