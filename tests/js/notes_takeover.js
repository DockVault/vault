#!/usr/bin/env node
'use strict';

// The task that encrypts the notes a person had already (static/js/notes-takeover.js), run by the page's own runner
// (static/js/client_tasks.js) with its own crypto library, against the vault's routes: each request is one line on
// stdout, {"request": [method, path, body]}, answered by one line on stdin, {"status", "data"}, by
// tests/test_notes_takeover.py. An answer with `then` tells what happens here right after it arrived: "lock" (the
// key), "sign-out", or "corrupt" (this browser's library opens other words than it was given, from now on).
//
//   notes_takeover.js <file>   {pem, account, again, yes, known}: one unlock on one page; with `again` the key is
//                              unlocked once more after the run. The person said yes in this browser when the notes
//                              were those of `yes`, or, where it is null, as the server lists them first; false: never
//                              here. `known`: ids this browser has seen encrypted. The last line is
//                              {ok, tasks, shown, tookOver, tookOne, console, left, goesOn, listed}: `left`, what of
//                              the yes is still open; `tookOne`, what the page was told of each note; `goesOn`, whether
//                              it looks again by itself after each run; `listed`, how many encrypted ones a list had.

const fs = require('fs');
const { webcrypto } = require('crypto');

const { pem, account, again, yes, known } = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const written = [];
for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    console[level] = (...args) => { written.push(`${level}: ${args.join(' ')}`); };
}

global.window = { crypto: webcrypto };
const kept = new Map();
global.localStorage = { getItem: (k) => (kept.has(k) ? kept.get(k) : null), setItem: (k, v) => kept.set(k, v),
    removeItem: (k) => kept.delete(k) };
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();
const zk = global.zkState = { privateKey: null };
global.currentUser = { id: account };
if (known) kept.set('dv-note-revisions:' + account, JSON.stringify(known.map((id) => [id, 7, 'f'.repeat(32)])));
let tookOver = 0;
const tookOne = [];
global.eccLib = () => lib;
const listed = [];
global.NotesPage = { tookOver: () => { tookOver += 1; }, asListed: (rows) => listed.push(rows.length),
    tookOne: (id, revision, sealed) => tookOne.push([id, revision, !!(sealed && sealed.key && sealed.text)]) };
const N = global.EncryptedNotes = require('../../static/js/notes-encrypted.js');
global.NotesTakeOver = require('../../static/js/notes-takeover.js');
const ClientTasks = require('../../static/js/client_tasks.js');

let signedIn = true;
const goesOn = [];              // after each unlock's run, whether the page looks again by itself
let waiting = null;
let buffered = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
    buffered += chunk;
    for (let at = buffered.indexOf('\n'); at >= 0; at = buffered.indexOf('\n')) {
        const answer = JSON.parse(buffered.slice(0, at));
        buffered = buffered.slice(at + 1);
        if (answer.then === 'lock') { zk.privateKey = null; N.forget(); }
        if (answer.then === 'sign-out') signedIn = false;
        if (answer.then === 'corrupt') {
            const right = Library.prototype.openNote;
            lib.openNote = async (...args) => ({ ...await right.apply(lib, args), text: 'other words' });
        }
        waiting(answer);
    }
});
const request = (method, path, body) => new Promise((resolve, reject) => {
    waiting = (answer) => (answer.lost ? reject(new Error('Failed to fetch')) : resolve(answer));
    process.stdout.write(`${JSON.stringify({ request: [method, path, body === undefined ? null : body] })}\n`);
});

async function unlock() {
    await N.holdKey(await lib.derivePublicKeyPEMFromPrivatePEM(pem), account);
    zk.privateKey = await lib.importPrivateKeyPEM(pem, false);
    await ClientTasks.at('unlock', { request, live: () => signedIn, unlocked: () => !!zk.privateKey });
    goesOn.push(ClientTasks.state().goesOn);
    return ClientTasks.state().tasks.map((t) => [t.status, t.lastErrorCode, t.itemsDone, t.itemsTotal]);
}

(async () => {
    let answer;
    try {
        if (yes !== false) await N.sayYes(yes || (await request('GET', '/notes')).data.notes);
        const tasks = [await unlock()];
        if (again) tasks.push(await unlock());
        const answered = await request('GET', '/notes');
        const shown = answered.data.notes.map(N.view).map((n) => [n.title, n.body, n.sealedState, n.savedAt || null]);
        const left = (JSON.parse(kept.get('dv-note-yes:' + account) || 'null') || { old: [] }).old.map(([id]) => id);
        answer = { ok: true, tasks, shown, tookOver, tookOne, console: written, left, goesOn, listed,
            leftOut: [...NotesTakeOver.leftOut()] };
    } catch (error) {
        answer = { ok: false, error: String((error && error.stack) || error), console: written };
    }
    process.stdout.write(`${JSON.stringify(answer)}\n`, () => process.exit(0));
})();
