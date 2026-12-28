#!/usr/bin/env node
'use strict';

// Encrypted notes between people: static/js/notes-sent.js with static/js/notes-encrypted.js, the notes page's own
// module and the page's crypto library, against a server in memory that says of people and notes what a scenario makes
// it say. What app.js gives them stands in here; tests/test_ui_notes_sent.py has them all together in a browser.
//
// Writes {scenario: outcome}. tests/test_notes_sent_js.py says what each must be.

const { webcrypto } = require('crypto');
const { install } = require('./mini_dom.js');

const { document } = install(global);
global.window = { crypto: webcrypto, innerHeight: 800, addEventListener: () => {} };
global.CSS = { escape: t => t };
console.error = console.warn = () => {};
const lib = new (require('../../static/js/ecc_crypto.js'))();
const N = global.EncryptedNotes = require('../../static/js/notes-encrypted.js');
global.EncryptedLinks = require('../../static/js/note-links-encrypted.js');
const P = global.NotesPage = require('../../static/js/notes-encrypted-page.js');
const S = global.SentNotes = require('../../static/js/notes-sent.js');

const personId = i => `${String(i).repeat(8)}-0000-4000-8000-000000000000`;
const [ANN, BOB, CAROL] = [1, 2, 3].map(personId);
const NOTE = 'aaaaaaaa-0000-4000-8000-000000000000';
const COPY = 'bbbbbbbb-0000-4000-8000-000000000000';
const by = id => document.getElementById(id);
for (const id of ['notes-section', 'notes-state', 'note-share-internal', 'note-share-internal-disabled',
    'notes-readable-again']) {
    const el = document.createElement(id === 'note-share-internal' ? 'button' : 'div');
    el.id = id;
    document.body.appendChild(el);
}
by('notes-section').classList.add('active');

let t;                              // what this scenario saw and answers
const zk = global.zkState = { privateKey: null };
Object.assign(global, {
    currentUser: { id: ANN }, eccLib: () => lib, zkKeyUnlocked: () => !!zk.privateKey,
    isCodedCryptoError: e => !!(e && e.isCryptoError), safeMessageForCode: code => code,
    showError: text => t.said.push(text), showSuccess: () => {}, showWarning: () => {}, clientTasksAt: () => {},
    _svgIcon: () => _el('i'), _noteCard: () => _el('div'), renderNoteView: () => {}, renderNotes: () => P.drawn(),
    zkKeyFingerprint: async pem => (pem.includes('PUBLIC KEY') ? 'ABCD 1234' : 'no key'),
    askedFor: () => { const mine = t.newest = {}; return () => t.newest === mine; },
    _confirmOfNote: async (words, title) => { t.asked.push([words, title]); return t.yes; },
    _el: (tag, cls, text) => {
        const e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    },
    apiRequest: async (route, options = {}) => {
        const body = options.body && JSON.parse(options.body);
        t.requests.push([options.method || 'GET', route, body]);
        const got = t.answer(options.method || 'GET', route, body);
        if (got instanceof Error) throw got;
        return JSON.parse(JSON.stringify(got));
    },
    zkEnsureUnlocked: async why => {
        if (zk.privateKey) return zk.privateKey;
        t.passphrases.push(why);
        if (t.refuse) throw new Error('Unlock cancelled.');
        await unlock();
        return zk.privateKey;
    },
});

// How the page reads a note again is app.js's own.
const app = require('fs').readFileSync(require.resolve('../../static/js/app.js'), 'utf8');
for (const [name, head] of [['_inOrder', 'function '], ['_knownNotes', 'function '],
    ['_noteFromServer', 'async function ']]) {
    const start = app.indexOf(`\n${head}${name}(`);
    (0, eval)(app.slice(start, app.indexOf('\n}\n', start) + 3));
}

const people = {};
async function unlock() {
    await P.keyIs(people[ANN].pem, ANN);
    zk.privateKey = people[ANN].privateKey;
}
const lock = () => { zk.privateKey = null; P.keyLocked(); };
const base64 = bytes => Buffer.from(bytes).toString('base64');
const fault = (status, reason) => Object.assign(new Error(reason || `status ${status}`), { status, reason });
const refused = async run => {
    try { return ['gave', await run()]; } catch (e) { return ['refused', e.reason || e.message]; }
};
const partsOf = sealed => ({ sealedKey: sealed.key, sealedText: Buffer.from(sealed.text, 'base64') });
const answerFor = (id, more = {}) => ({ id, may: true, name: people[id].name, public_key: base64(people[id].point),
    key_sha384: 'the server says so', registered_after_admin_change: false, ...more });

// What everybody's server says: the people by their ids, the settings, and yes to all the rest.
const honest = (method, route, body) => {
    if (route === '/notes/public-keys') return { people: body.people.map(id => answerFor(id)) };
    if (route === '/zk-enabled') return { notes_encryption: t.policy };
    if (method === 'GET' && /^\/notes\//.test(route)) return t.note || fault(404);
    if (/\/adopt$/.test(route)) {
        return { id: route.split('/')[2], revision: body.revision + 1, encrypted: !!body.sealed };
    }
    return { ok: true };
};

async function ownNote(title, body, revision = 4, id = NOTE) {
    const made = await lib.sealNote({ title, text: body }, { noteId: id, ownerId: ANN, revision },
        { privateKey: people[ANN].privateKey });
    return { id, encrypted: true, revision, title: 'x', body: 'y',
        sealed: { key: made.sealedKey, text: base64(made.sealedText) } };
}

// A copy that `from` made for Ann, in her list of what others sent, from `says`.
async function received(from, says = from, { id = COPY, title = 'secret title', body = 'secret words' } = {}) {
    const made = await lib.sealNoteCopy({ title, text: body }, { noteId: id, recipientId: ANN },
        { privateKey: people[from].privateKey }, people[ANN].point);
    const row = { id, encrypted: true, revision: 1, title: 'x', body: 'y', adopted: false,
        sent_from: says && 'the name on the row', sent_from_user_id: says,
        sealed: { key: made.sealedKey, text: base64(made.sealedText) } };
    N.sentToMe([row]);
    return row;
}

const looks = shown => ({ title: shown.title, body: shown.body, state: shown.sealedState, from: shown.sent_from,
    of: shown.sent_from_user_id, words: P.wordsFor(shown) });
const opened = async row => { await refused(() => N.open([row], zk.privateKey)); return looks(N.view(row)); };
const formFor = async id => ({ id: NOTE, to: id, sealed: true, person: (await S.look([id])).get(id) });
const sends = () => t.requests.filter(([, route]) => /\/(send|adopt)$/.test(route)).map(([, , body]) => body);
const leaks = () => /secret|c2VjcmV0/.test(JSON.stringify(t.requests));

const SCENARIOS = {
    async a_copy_goes_out_for_that_person_alone() {
        t.note = await ownNote('secret title', 'secret words');
        const done = await S.send(await formFor(BOB));
        const [{ recipient_user_id: to, copy }] = sends();
        const read = await lib.openNoteCopy(partsOf(copy.sealed),
            { noteId: copy.id, ownerId: BOB, revision: 1 }, { privateKey: people[BOB].privateKey }, people[ANN].point);
        return { done, to, reads: [read.title, read.text], revision: copy.revision, leaks: leaks(),
            parts: [Object.keys(copy).sort(), Object.keys(copy.sealed).sort()], other: copy.id !== NOTE,
            keys: [copy.sealed.key_sha384 === await N.nameOfPoint(people[BOB].point),
                copy.sender_key_sha384 === await N.nameOfPoint(people[ANN].point)],
            passphrases: t.passphrases };
    },

    async who_cannot_get_one_is_told_before_the_press() {
        t.answer = () => ({ people: [answerFor(BOB, { public_key: null, name: 'Bob' }),
            answerFor(CAROL, { may: false, public_key: null, name: null })] });
        const found = await S.look([BOB, CAROL]);
        return { asked: t.requests[0][2], known: [...found.keys()], bob: S.whyNot(found.get(BOB), 'bob'),
            carol: S.whyNot(found.get(CAROL), 'carol'), ann: S.whyNot({ may: true, point: people[ANN].point }, 'ann') };
    },

    async somebody_else_in_the_answer_is_nobody_who_was_asked_for() {
        t.answer = () => ({ people: [answerFor(CAROL), answerFor(BOB)] });
        const found = await S.look([BOB]);
        return [...found.values()].map(p => [p.id, p.name]);
    },

    async many_people_are_asked_for_in_parts() {
        t.answer = (method, route, body) => ({ people: body.people.map(id => answerFor(BOB, { id })) });
        const found = await S.look(Array.from({ length: 120 }, (_, i) => `person ${i % 110}`));
        return { found: found.size, parts: t.requests.map(([, , body]) => body.people.length) };
    },

    async the_person_is_shown_with_their_code_and_a_warning() {
        const drawn = async more => {
            t.answer = () => ({ people: [answerFor(BOB, more)] });
            const box = _el('div');
            const stands = await S.drawPerson(box, (await S.look([BOB])).get(BOB));
            return [stands, ...box.children.map(c => c.textContent)];
        };
        const plain = await drawn({}), flagged = await drawn({ registered_after_admin_change: true });
        const works = global.zkKeyFingerprint;
        global.zkKeyFingerprint = async () => { throw new Error('no hash here'); };
        const without = await drawn({ registered_after_admin_change: true });
        global.zkKeyFingerprint = works;
        return { plain, flagged, without };
    },

    async the_way_is_closed_where_the_vault_takes_none() {
        const way = async (note, offered) => {
            t.policy = { offered, choice: 'on' };
            await S.drawWay(note);
            return [by('note-share-internal').disabled, by('note-share-internal-disabled').hidden];
        };
        const waits = S.drawWay({ encrypted: true });
        const while_asked = by('note-share-internal').disabled;
        await waits;
        return { while_asked, on: await way({ encrypted: true }, true), off: await way({ encrypted: true }, false),
            readable: await way({ encrypted: false }, false) };
    },

    async a_lost_answer_sends_no_second_copy() {
        t.note = await ownNote('secret title', '');
        const form = await formFor(BOB);
        const there = new Set();
        t.answer = (method, route, body) => {
            if (!/send$/.test(route)) return honest(method, route, body);
            if (there.has(body.copy.id)) return fault(409, 'note_id_taken');
            there.add(body.copy.id);
            return new Error('no answer');
        };
        const first = await refused(() => S.send(form));
        const second = await refused(() => S.send(form));
        form.person = (await S.look([CAROL])).get(CAROL);
        const other = await refused(() => S.send(form));
        return { first, second, other, copies: there.size };
    },

    async an_id_that_is_somebody_elses_is_not_a_copy_that_went() {
        t.note = await ownNote('secret title', '');
        const form = await formFor(BOB);
        t.answer = (method, route, body) => (/send$/.test(route) ? fault(409, 'note_id_taken')
            : honest(method, route, body));
        const first = await refused(() => S.send(form));
        const second = await refused(() => S.send(form));
        return { first, second, ids: new Set(sends().map(body => body.copy.id)).size };
    },

    async nothing_goes_out_of_a_note_the_server_calls_readable() {
        t.note = { id: NOTE, encrypted: false, revision: 5, title: 'secret', body: 'by the server' };
        const readable = await refused(async () => S.send(await formFor(BOB)));
        t.note = null;
        return { readable, deleted: await refused(async () => S.send(await formFor(BOB))), sent: sends().length };
    },

    // Another note of Ann's in place of the one she sends, or shares by a link: it opens, under its own id.
    async another_note_of_ones_own_does_not_go_in_its_place() {
        t.note = await ownNote('secret of another', 'not for bob', 1, COPY);
        t.yes = true;
        return { sending: await refused(async () => S.send(await formFor(BOB))),
            link: await refused(() => P.sealLink(NOTE, '')), sent: sends().length };
    },

    async nothing_goes_out_when_the_key_stays_locked() {
        t.note = await ownNote('secret title', '');
        const form = await formFor(BOB);
        lock();
        t.refuse = true;
        return { said: await refused(() => S.send(form)), passphrases: t.passphrases, sent: sends().length };
    },

    async an_older_version_is_sent_only_after_a_yes() {
        const older = await ownNote('secret title', 'older', 4);
        t.note = await ownNote('secret title', 'later', 5);
        await S.send(await formFor(BOB));
        t.note = older;
        const no = await refused(async () => S.send(await formFor(BOB)));
        t.yes = true;
        const yes = await refused(async () => S.send(await formFor(BOB)));
        return { no, yes, asked: t.asked.map(([, title]) => title), sent: sends().map(body => body.copy.revision) };
    },

    async one_that_came_opens_with_the_key_of_who_is_shown() {
        const row = await received(BOB);
        const closed = looks(N.view(row));
        const open = await opened(row);
        lock();
        return { closed, open, locked: looks(N.view(row)) };
    },

    async one_that_somebody_else_made_is_not_shown() {
        const gone = await received(BOB, null, { id: personId(7) });
        const keyless = await received(BOB, BOB, { id: personId(8) });
        const outcome = { under_another_name: await opened(await received(BOB, CAROL)),
            account_gone: await opened(gone) };
        t.answer = (method, route, body) => (/public-keys/.test(route)
            ? { people: body.people.map(id => answerFor(id, { public_key: null })) } : honest(method, route, body));
        return { ...outcome, key_gone: await opened(keyless) };
    },

    // The server moves a row from one list to the other.
    async a_list_does_not_make_a_note_ones_own_or_somebody_elses() {
        const copy = await received(BOB);
        const mine = await ownNote('secret title', '', 1);
        const asMine = { ...copy };                     // not in the list of what others sent
        const asSent = { ...mine, sent_from: 'bob', sent_from_user_id: BOB };
        N.sentToMe([asSent]);
        await opened(copy);
        const asSentByNobody = { ...mine, sent_from: 'bob', sent_from_user_id: null };
        N.sentToMe([asSentByNobody]);
        return { copy_as_mine: await opened(asMine), mine_as_sent: await opened(asSent),
            mine_as_sent_by_nobody: await opened(asSentByNobody) };
    },

    async one_from_a_later_version_says_so() {
        const row = await received(BOB);
        const head = Buffer.from(row.sealed.key, 'base64');
        head[4] = 5;
        row.sealed.key = head.toString('base64');
        return opened(row);
    },

    async who_sent_it_changed_on_the_row_and_it_is_checked_again() {
        const row = await received(BOB);
        const first = await opened(row);
        row.sent_from_user_id = CAROL;
        return { first: first.from, then: N.view(row).sealedState, now: await opened(row) };
    },

    async ones_own_open_where_the_senders_cannot_be_asked_for() {
        global.state = { notes: [await ownNote('mine', '')], notesReceived: [await received(BOB)] };
        t.answer = (method, route, body) => (/public-keys/.test(route) ? fault(503) : honest(method, route, body));
        const views = () => [].concat(state.notes, state.notesReceived).map(row => N.view(row).sealedState);
        P.drawn();
        await rest();
        const without = { views: views(), line: by('notes-state').textContent, said: [...t.said] };
        P.drawn();
        P.drawn();
        await rest();
        const times = t.requests.filter(([, route]) => /public-keys/.test(route)).length;
        t.answer = honest;
        await P.came();
        await rest();
        return { without, times, then: views(), line: by('notes-state').hidden };
    },

    async what_is_ones_own_goes_on_opening_without_the_senders() {
        const own = await ownNote('mine', '');
        const made = await global.EncryptedLinks.make({ title: 'the link', body: '' }, '', zk.privateKey);
        const link = { id: made.id, encrypted: true, sealed: { key: made.sealed.key, text: made.sealed.text } };
        global.state = { notes: [], notesReceived: [await received(BOB)], noteLinks: [link] };
        t.answer = (method, route, body) => (/public-keys/.test(route) ? fault(429) : honest(method, route, body));
        P.drawn();
        await rest();
        const linkSays = global.EncryptedLinks.view(link).title;
        state.notes = [own];                    // comes later, from another device
        P.drawn();
        await rest();
        return { link: linkSays, own: N.view(own).title, received: N.view(state.notesReceived[0]).sealedState,
            asked: t.requests.length };
    },

    async added_already_is_no_failure() {
        t.answer = (method, route, body) => (/adopt$/.test(route) ? fault(409, 'note_added')
            : honest(method, route, body));
        return refused(async () => S.add(await received(BOB)));
    },

    // The answer to a yes was lost: that the note is readable is what its owner wanted.
    async a_yes_whose_answer_was_lost_is_no_alarm_later() {
        t.policy = { offered: true, choice: 'later' };
        P.policyIs(t.policy);
        t.yes = true;
        t.answer = (method, route, body) => (/adopt$/.test(route) ? new Error('no answer')
            : honest(method, route, body));
        const row = await received(BOB);
        await opened(row);
        const before = N.known().has(COPY);
        await refused(() => S.add(row));
        const after = N.known().has(COPY);
        t.answer = (method, route, body) => (/adopt$/.test(route) ? fault(409, 'note_changed')
            : honest(method, route, body));
        await opened(await received(BOB));
        await refused(async () => S.add(await received(BOB)));
        return { before, after, refused: N.known().has(COPY) };
    },

    // A note that was only theirs to read comes readable, first among what others sent, then among their own.
    async the_way_to_keep_it_for_oneself_comes_with_the_note() {
        P.policyIs(t.policy);
        await opened(await received(BOB));
        const row = { id: COPY, encrypted: false, revision: 1, title: 'a', body: 'b' };
        const buttons = () => by('notes-readable-again').children.filter(c => c.tagName === 'BUTTON').length;
        global.state = { notes: [], notesReceived: [row] };
        P.drawn();
        const sent = buttons();
        state.notes = state.notesReceived.splice(0);
        P.drawn();
        return { sent, own: buttons() };
    },

    async a_lock_while_the_senders_are_asked_for_keeps_nothing() {
        const row = await received(BOB);
        const asking = N.open([row], zk.privateKey);
        lock();
        await asking;
        return N.view(row).sealedState;
    },

    async added_it_is_written_anew_for_oneself() {
        const row = await received(BOB);
        const done = await S.add(row);
        const [body] = sends();
        const read = await lib.openNote(partsOf(body.sealed),
            { noteId: COPY, ownerId: ANN, revision: 2 }, { privateKey: people[ANN].privateKey });
        const now = { id: COPY, encrypted: true, revision: 2, sealed: body.sealed };
        return { done, parts: Object.keys(body).sort(), reads: [read.title, read.text], revision: body.revision,
            hash: body.was_sha256 === await N.hashOf(row), key: body.sealed.key === row.sealed.key, asked: t.asked,
            held: N.view(now).title, leaks: leaks() };
    },

    async added_readable_only_after_a_yes() {
        t.policy = { offered: true, choice: 'later' };
        P.policyIs(t.policy);
        const row = await received(BOB);
        const no = [await S.add(row), sends().length];
        t.yes = true;
        const yes = await S.add(row);
        const [body] = sends();
        await opened(row);          // drawn once more from a list from before
        return { no, yes, asked: t.asked, body: { ...body, was_sha256: body.was_sha256 === await N.hashOf(row) },
            remembered: N.known().has(COPY) };
    },

    async whoever_chose_otherwise_here_is_told_so() {
        await N.sayYes([]);
        P.policyIs({ offered: false, choice: null });
        t.policy = { offered: false, choice: null };
        return [await S.add(await received(BOB)), sends().length, t.asked];
    },

    async what_the_vault_has_been_told_since_decides() {
        P.policyIs({ offered: true, choice: 'later' });         // this page's last word of it
        t.policy = { offered: true, choice: 'on' };             // chosen on another device since
        return [await S.add(await received(BOB)), Object.keys(sends()[0]).sort(), t.asked];
    },

    async one_that_could_not_be_checked_is_not_added() {
        return [await refused(async () => S.add(await received(BOB, CAROL))), sends().length];
    },

    // What stands on the page in place of a note that does not open is no note to send.
    async one_that_does_not_open_is_not_sent() {
        t.note = { ...await ownNote('secret title', ''), sealed: (await ownNote('another', '', 5)).sealed };
        return [await refused(async () => S.send(await formFor(BOB))), sends().length];
    },

    async another_version_than_the_one_seen_is_added_only_after_a_yes() {
        await opened(await received(BOB));
        const row = await received(BOB, BOB, { body: 'other words' });
        const no = [await S.add(row), sends().length];
        t.yes = true;
        return { no, yes: [await S.add(row), sends().length], asked: t.asked.map(([, title]) => title) };
    },

    async an_answer_about_something_else_is_not_taken_for_an_added_note() {
        const [row, said] = [await received(BOB), []];
        for (const wrong of [{ id: NOTE }, { revision: 7 }]) {
            t.answer = (method, route, body) => (/adopt$/.test(route)
                ? { ...honest(method, route, body), ...wrong } : honest(method, route, body));
            said.push(await refused(() => S.add(row)));
        }
        return said;
    },
};

const rest = () => new Promise(done => setTimeout(done, 150));

(async () => {
    for (const [id, name] of [[ANN, 'ann'], [BOB, 'bob'], [CAROL, 'carol']]) {
        const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
        const pem = await lib.exportPrivateKeyPEM(pair.privateKey);
        people[id] = { name, pem, privateKey: await lib.importPrivateKeyPEM(pem, false),
            point: new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)) };
    }
    const out = {};
    for (const [name, run] of Object.entries(SCENARIOS)) {
        t = { asked: [], said: [], requests: [], passphrases: [], yes: false, answer: honest,
            policy: { offered: true, choice: 'on' } };
        global.state = {};
        localStorage.clear();
        P.signedOut();
        P.policyIs(t.policy);
        await unlock();
        out[name] = await run();
    }
    process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stderr.write(String(e && e.stack)); process.exit(1); });
