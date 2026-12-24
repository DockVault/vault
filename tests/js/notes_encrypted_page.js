#!/usr/bin/env node
'use strict';

// static/js/notes-encrypted-page.js and static/js/notes-encrypted.js with the page's own crypto library, against a
// server in memory that keeps what it is sent and never opens it. What app.js gives them (the dialogs, the drawing of
// the lists, the unlock) stands in here; tests/test_ui_notes_encrypted.py has them all together in a browser.
//
// Writes {scenario: outcome}. tests/test_notes_encrypted_page_js.py says what each must be.

const { webcrypto, randomUUID, createHash } = require('crypto');
const { install } = require('./mini_dom.js');

const ME = '11111111-0000-4000-8000-000000000000';
const PLACEHOLDER = { title: 'Encrypted note', body: 'the words for an older page' };

const sha256 = base64 => createHash('sha256').update(Buffer.from(base64, 'base64')).digest('hex');

/** The notes of one person, as the server keeps them. It refuses as the server does. */
class Server {
    constructor() {
        this.notes = new Map();
        this.policy = { offered: true, choice: 'on', max_chars: 1000 };
        this.sent = [];
        this.lost = 0;                  // so many answers never arrive
        this.never = 0;                 // so many requests never arrive
        this.broken = 0;                // so many arrive, and what stands before the server answers 502
    }

    refuse(status, reason) {
        throw Object.assign(new Error(reason || `status ${status}`), { status, reason });
    }

    shown(n) {
        return { id: n.id, revision: n.revision, encrypted: !!n.sealed,
            ...(n.sealed ? { ...PLACEHOLDER, sealed: n.sealed } : { title: n.title, body: n.body }) };
    }

    settings() {
        const all = [...this.notes.values()];
        return { ...this.policy, encrypted: all.filter(n => n.sealed).length,
            readable: all.filter(n => !n.sealed).length };
    }

    answer(method, route, body) {
        if (route === '/zk-enabled') return { notes_encryption: this.settings() };
        if (route === '/notes/encryption-choice') { this.policy.choice = body.choice; return this.settings(); }
        if (route === '/notes' && method === 'GET') return { notes: [...this.notes.values()].map(n => this.shown(n)) };
        if (route === '/notes') {
            if (body.sealed && !(this.policy.offered && this.policy.choice === 'on')) this.refuse(403, 'not_offered');
            if (body.id && this.notes.has(body.id)) this.refuse(409, 'note_id_taken');
            const made = { revision: 1, ...body, id: body.id || randomUUID() };
            this.notes.set(made.id, made);
            return this.shown(made);
        }
        const n = this.notes.get(route.slice('/notes/'.length));
        if (!n) this.refuse(404);
        if (method === 'GET') return this.shown(n);
        if (body.revision !== n.revision) this.refuse(409, 'note_changed');
        if (body.was_sha256 && n.sealed && body.was_sha256 !== sha256(n.sealed.text)) this.refuse(409, 'note_changed');
        if (n.sealed && !body.sealed && !body.readable) this.refuse(409, 'note_encrypted');
        n.revision += 1;
        n.sealed = body.sealed;
        Object.assign(n, body.sealed ? {} : { title: body.title.trim(), body: body.body });
        return this.shown(n);
    }
}

const { document } = install(global);
global.window = { crypto: webcrypto, innerHeight: 800 };
global.CSS = { escape: t => t };
console.error = console.warn = () => {};
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();
const N = global.EncryptedNotes = require('../../static/js/notes-encrypted.js');
const P = require('../../static/js/notes-encrypted-page.js');

for (const id of ['notes-section', 'notes-list', 'notes-state', 'notes-lock-btn', 'note-view-modal']) {
    const el = document.createElement(id === 'notes-lock-btn' ? 'button' : 'div');
    el.id = id;
    if (id.endsWith('-modal')) el.classList.add('modal');
    (id === 'notes-section' || id === 'note-view-modal' ? document.body : document.getElementById('notes-section'))
        .appendChild(el);
}
const by = id => document.getElementById(id);

let server;
let t;                      // what this scenario saw and answers
const zk = global.zkState = { privateKey: null };
let pem;

Object.assign(global, {
    currentUser: { id: ME }, eccLib: () => lib, zkKeyUnlocked: () => !!zk.privateKey,
    isCodedCryptoError: e => !!(e && e.isCryptoError), safeMessageForCode: code => code,
    _svgIcon: name => _el('i', null, name),
    showError: text => t.said.push(['error', text]), showSuccess: text => t.said.push(['success', text]),
    showWarning: text => t.said.push(['warning', text]), clientTasksAt: at => t.said.push(['tasks', at]),
    openEncryptionKeyModal: () => t.said.push(['key page']),
    showConfirm: async (text, title) => { t.asked.push(title); return t.answers[title] === true; },
    Dialogs: { build: ({ title, actions }) => {
        t.asked.push(title);
        const one = actions.find(a => a.label === t.answers[title]);
        return { result: Promise.resolve(one ? one.value : null) };
    } },
    _el: (tag, cls, text) => {
        const e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    },
    _noteCard: (shown) => {
        const card = _el('div', 'card');
        card.dataset.noteId = shown.id;
        card.appendChild(_el('button', null, `${shown.sealedState || 'open'}: ${shown.title}|${shown.body}`));
        card.appendChild(_el('p', null, P.wordsFor(shown) + P.wordsForOlder(shown)));
        card.getBoundingClientRect = () => {
            const top = 300 * [...server.notes.keys()].indexOf(shown.id) - (t.scrolled || 0);
            return { top, bottom: top + 280, height: 280 };
        };
        return card;
    },
    renderNotes: () => {
        t.draws += 1;
        const needle = (state.notesQuery || '').trim();
        const shown = state.notes.map(N.view).filter(n => n.title.includes(needle));
        by('notes-list').replaceChildren(...shown.map(_noteCard));
        P.drawn();
    },
    renderNoteView: () => { t.views += 1; },
    apiRequest: async (route, options = {}) => {
        const method = options.method || 'GET';
        const body = options.body && JSON.parse(options.body);
        if (method !== 'GET') server.sent.push([method, route, body]);
        if (t.before) t.before(method, route);
        if (method !== 'GET' && server.never > 0) { server.never -= 1; throw new Error('No answer from the server'); }
        const got = JSON.parse(JSON.stringify(server.answer(method, route, body)));
        if (method !== 'GET' && server.lost > 0) { server.lost -= 1; throw new Error('No answer from the server'); }
        if (method !== 'GET' && server.broken > 0) { server.broken -= 1; server.refuse(502); }
        return got;
    },
    wholeList: async (route, name) => (await apiRequest(route))[name],
    _noteFromServer: async (id) => {
        try { return await apiRequest('/notes/' + id); } catch (e) { if (e.status === 404) return null; throw e; }
    },
    zkEnsureUnlocked: async (why) => {
        if (zk.privateKey) return zk.privateKey;
        t.passphrases.push(why);
        if (t.refuse) throw new Error('Unlock cancelled.');
        await P.keyIs(pem, ME);
        zk.privateKey = await lib.importPrivateKeyPEM(pem, false);
        P.keyOpened();
        return zk.privateKey;
    },
    zkLockAllVaults: () => { zk.privateKey = null; P.keyLocked(); },
    loadNotes: async () => {
        state.notes = await wholeList('/notes', 'notes');
        P.policyIs((await apiRequest('/zk-enabled')).notes_encryption);
        renderNotes();
        await P.came();
        await rest();
    },
});

// Until what was started in the background has come to rest.
const rest = () => new Promise(done => setTimeout(done, 120));
const lock = zkLockAllVaults;
const cards = () => by('notes-list').children.map(c => c.textContent);
const note = (title, body, id = ME, revision = 1) => server.notes.set(id, { id, revision, title, body });
const leaks = () => JSON.stringify(server.sent).includes('secret');
const editorOf = row => ({ id: row ? row.id : null, revision: row ? row.revision : undefined,
    sealed: !!(row && row.encrypted), hash: (row && N.view(row).hash) || '' });

const pair = async () => ({ privateKey: await lib.importPrivateKeyPEM(pem, false),
    publicKey: await lib.importPublicKeyPEM(await lib.derivePublicKeyPEMFromPrivatePEM(pem)) });

// A note as another device of the same person saves it.
async function elsewhere(title, body, id = randomUUID(), revision = 1) {
    const one = await lib.sealNote({ title, text: body }, { noteId: id, ownerId: ME, revision }, await pair());
    server.notes.set(id, { id, revision, sealed: { key: one.sealedKey,
        text: Buffer.from(one.sealedText).toString('base64') } });
    return id;
}

// What is kept of a note, opened as another device would.
async function opened(id) {
    const n = server.notes.get(id);
    const got = await lib.openNote({ sealedKey: n.sealed.key, sealedText: Buffer.from(n.sealed.text, 'base64') },
        { noteId: id, ownerId: ME, revision: n.revision }, await pair());
    return [got.title, got.text, n.revision];
}

const refused = async (run) => { try { await run(); return null; } catch (e) { return e.reason || e.message; } };

const SCENARIOS = {
    async a_new_note_goes_out_encrypted() {
        await loadNotes();
        const may = await P.mayWrite();
        const answer = await P.send(editorOf(null), { title: ' secret title ', body: 'secret text' });
        const [method, route, body] = server.sent[0];
        await loadNotes();
        return { may, sent: [method, route, Object.keys(body).sort()], leaks: leaks(), kept: await opened(answer.id),
            passphrases: t.passphrases, cards: cards() };
    },

    async an_edit_goes_out_for_the_next_revision() {
        const id = await elsewhere('secret one', 'x', undefined, 3);
        await loadNotes();
        await P.send(editorOf(state.notes[0]), { title: 'secret two', body: 'y' });
        return { sent: Object.keys(server.sent[0][2]).sort(), kept: await opened(id), leaks: leaks() };
    },

    async an_encrypted_note_stays_so_whatever_was_chosen() {
        server.policy = { offered: false, choice: 'later', max_chars: 1000 };
        const id = await elsewhere('secret one', '');
        note('plain', 'plain');
        await loadNotes();
        await P.send(editorOf(state.notes[0]), { title: 'secret two', body: '' });
        await P.send(editorOf(state.notes[1]), { title: 'plain two', body: '' });
        return { kept: await opened(id), plain: server.notes.get(ME).title, leaks: leaks() };
    },

    async a_readable_note_becomes_encrypted_when_saved() {
        note('old', 'old', ME, 4);
        await loadNotes();
        const before = t.passphrases.length;
        await P.send(editorOf(state.notes[0]), { title: 'secret', body: 'secret' });
        return { before, passphrases: t.passphrases, kept: await opened(ME), leaks: leaks() };
    },

    async nothing_goes_out_readable_when_the_key_stays_locked() {
        note('old', 'old');
        t.refuse = true;
        await loadNotes();
        const error = await refused(() => P.send(editorOf(state.notes[0]), { title: 'secret', body: '' }));
        return { may: await P.mayWrite(), error, sent: server.sent.length, said: t.said };
    },

    async the_passphrase_is_asked_for_once() {
        await elsewhere('one', 'x');
        await elsewhere('two', 'y');
        t.refuse = true;
        await loadNotes();
        const closed = { cards: cards(), state: by('notes-state').textContent, lock: by('notes-lock-btn').textContent };
        await loadNotes();
        const times = t.passphrases.length;
        t.refuse = false;
        by('notes-lock-btn').click();
        await rest();
        const open = { cards: cards(), hidden: by('notes-state').hidden, lock: by('notes-lock-btn').textContent };
        by('notes-lock-btn').click();
        return { closed, times, open, said: t.said, locked: cards() };
    },

    async nobody_without_an_encrypted_note_is_asked() {
        server.policy.choice = 'later';
        note('plain', 'plain');
        await loadNotes();
        await P.send(editorOf(null), { title: 'another', body: '' });
        return { passphrases: t.passphrases.length, asked: t.asked, lock: by('notes-lock-btn').hidden,
            state: by('notes-state').hidden, sent: server.sent[0][2] };
    },

    async a_lock_leaves_no_text_behind() {
        await elsewhere('secret one', 'secret text');
        await loadNotes();
        by('note-view-modal').classList.add('active');
        const open = cards();
        const views = t.views;
        lock();
        return { open, dialog: by('note-view-modal').classList.contains('active'), drawn: t.views > views,
            left: document.body.textContent.includes('secret'), again: await P.readable(state.notes[0], false),
            said: t.said };
    },

    async an_open_editor_saves_after_a_lock() {
        const id = await elsewhere('secret one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        lock();
        await P.send(edited, { title: 'secret two', body: 'typed before the lock' });
        return { passphrases: t.passphrases.length, kept: await opened(id), leaks: leaks() };
    },

    async a_save_the_person_gives_up_at_the_passphrase() {
        await elsewhere('secret one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        lock();
        t.refuse = true;
        const error = await refused(() => P.send(edited, { title: 'secret two', body: 'typed' }));
        return { error, sent: server.sent.length, passphrases: t.passphrases.length };
    },

    async what_does_not_read_back_is_not_sent() {
        await loadNotes();
        await P.mayWrite();
        const right = lib.openNote;
        lib.openNote = async (...args) => ({ ...await right.apply(lib, args), text: 'something else' });
        const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: 'typed' }));
        delete lib.openNote;
        return { error: /operation/i.test(error) || error, sent: server.sent.length };
    },

    async another_text_under_the_same_number_is_not_saved_over() {
        const id = await elsewhere('one', 'x');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        await elsewhere('one of another device', 'x', id, 1);
        const error = await refused(() => P.send(edited, { title: 'mine', body: '' }));
        await loadNotes();
        const shown = cards()[0].replace(/ This one was saved on .*/, '');
        P.accept(state.notes[0]);
        renderNotes();
        return { error, shown, kept: await opened(id), after: cards() };
    },

    async an_edit_whose_answer_was_lost() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        const typed = { title: 'secret two', body: 'x' };
        server.lost = 1;
        const error = await refused(() => P.send(edited, typed));
        const sent = server.sent.length;
        const answer = await P.send(edited, typed);                     // the same words: they are there
        const again = [answer.revision, server.sent.length - sent];
        server.lost = 1;
        await refused(() => P.send(edited, { title: 'secret three', body: '' }));
        await P.send(edited, { title: 'secret four', body: '' });       // written on since
        return { error, again, kept: await opened(id), leaks: leaks() };
    },

    // The answer to a save is lost, and what stands there when it is looked for is not that save: another key,
    // another text, another number, or in a readable note other words.
    async what_is_not_that_save_is_not_taken_for_it() {
        const out = {};
        const after = async (name, sealed, change) => {
            server = new Server();
            server.policy.choice = sealed ? 'on' : 'later';
            if (sealed) await elsewhere('one', '', ME); else note('one', '');
            await loadNotes();
            const edited = editorOf(state.notes[0]);
            server.lost = 1;
            await refused(() => P.send(edited, { title: 'two', body: 'x' }));
            change(server.notes.get(ME));
            out[name] = await refused(() => P.send(edited, { title: 'two', body: 'x' }));
        };
        const other = await elsewhere('another', 'x');
        const { key, text } = server.notes.get(other).sealed;
        await after('nothing', true, () => {});
        await after('key', true, (n) => { n.sealed.key = key; });
        await after('text', true, (n) => { n.sealed.text = text; });
        await after('readable', false, () => {});
        await after('number', false, (n) => { n.revision += 2; });
        await after('title', false, (n) => { n.title = 'theirs'; });
        await after('body', false, (n) => { n.body = 'theirs'; });
        return out;
    },

    async an_error_of_the_server_leaves_open_what_became_of_a_save() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        server.broken = 1;
        await refused(() => P.send(edited, { title: 'two', body: '' }));
        let opens = 0;
        const right = lib.openNote;
        lib.openNote = (...args) => { opens += 1; return right.apply(lib, args); };
        const { revision } = await P.send(edited, { title: 'two', body: '' });
        const shown = N.view(await _noteFromServer(id)).title;          // known already: nothing is opened for it
        delete lib.openNote;
        const sent = server.sent.length;
        await elsewhere('theirs', '', id, 5);
        const error = await refused(() => P.send(edited, { title: 'three', body: '' }));
        return { revision, sent, shown, opens, error, lost: !!edited.lost };    // a refusal leaves nothing open
    },

    async an_editor_goes_on_from_what_it_saved() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        const { revision } = await P.send(edited, { title: 'two', body: '' });
        await P.send(Object.assign(edited, { revision }), { title: 'three', body: '' });
        return await opened(id);
    },

    async an_edit_that_never_arrived() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        server.never = 1;
        await refused(() => P.send(edited, { title: 'two', body: '' }));
        await P.send(edited, { title: 'two', body: '' });
        server.never = 1;
        await refused(() => P.send(edited, { title: 'three', body: '' }));
        await elsewhere('theirs', '', id, 3);
        const error = await refused(() => P.send(edited, { title: 'three', body: '' }));
        return { error, kept: await opened(id) };
    },

    async an_edit_that_arrived_late() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        server.never = 1;
        await refused(() => P.send(edited, { title: 'two', body: '' }));
        const late = server.sent[0];
        t.before = (method) => { if (method === 'PATCH') { t.before = null; server.answer(...late); } };
        await P.send(edited, { title: 'two, and more', body: '' });
        return { kept: await opened(id) };
    },

    async a_readable_save_whose_answer_was_lost() {
        server.policy.choice = 'later';
        note('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        server.lost = 1;
        await refused(() => P.send(edited, { title: ' two ', body: 'x' }));
        await P.send(edited, { title: ' two ', body: 'x' });
        const once = [server.sent.length, server.notes.get(ME).revision];
        await P.send(edited, { title: 'three', body: 'x' });
        return { once, title: server.notes.get(ME).title };
    },

    async a_note_changed_meanwhile_is_refused_and_can_be_read() {
        const id = await elsewhere('one', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        await elsewhere('other', 'theirs', id, 2);
        const error = await refused(() => P.send(edited, { title: 'mine', body: '' }));
        const there = await P.readable(await _noteFromServer(id), false);
        return { error, there: [there.title, there.body], kept: await opened(id) };
    },

    async a_new_note_whose_answer_was_lost() {
        await loadNotes();
        await P.mayWrite();
        const edited = editorOf(null);
        server.lost = 1;
        const error = await refused(() => P.send(edited, { title: 'secret new', body: 'x' }));
        const answer = await P.send(edited, { title: 'secret new', body: 'x, and more' });
        return { error, notes: server.notes.size, kept: await opened(answer.id) };
    },

    async encrypted_in_the_background_while_edited() {
        server.policy.choice = 'later';
        note('plain', '');
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        await elsewhere('plain', '', ME, 1);
        await P.send(edited, { title: 'now', body: '' });
        return { kept: await opened(ME), last: Object.keys(server.sent.pop()[2]).sort() };
    },

    async an_older_version_is_told() {
        const id = await elsewhere('one', 'first');
        const first = server.notes.get(id);
        await elsewhere('two', 'second', id, 2);
        await loadNotes();
        const latest = cards();
        server.notes.set(id, first);
        await loadNotes();
        return { latest, card: cards()[0].replace(/saved on .*/, 'saved on ...') };
    },

    async a_note_that_does_not_open() {
        const id = await elsewhere('one', 'x');
        const other = await elsewhere('two', 'y');
        const later = await elsewhere('three', 'z');
        server.notes.get(id).sealed.text = server.notes.get(other).sealed.text;
        const key = Buffer.from(server.notes.get(later).sealed.key, 'base64');
        key[4] = 5;
        server.notes.get(later).sealed.key = key.toString('base64');
        await loadNotes();
        return { cards: cards(), state: by('notes-state').hidden, said: t.said };
    },

    async a_browser_that_cannot_is_told_once() {
        await elsewhere('one', 'x');
        const right = lib.openNote;
        lib.openNote = async () => {
            throw Object.assign(new Error('x'), { isCryptoError: true, code: 'CRYPTO_UNAVAILABLE' });
        };
        await loadNotes();
        renderNotes();
        await rest();
        lib.openNote = right;
        return { said: t.said, cards: cards(), state: by('notes-state').textContent };
    },

    async those_on_the_screen_open_first_and_keep_the_keyboard() {
        const ids = [];
        for (let i = 0; i < 12; i++) ids.push(await elsewhere('n' + i, ''));
        t.refuse = true;
        await loadNotes();
        t.refuse = false;
        t.scrolled = 300 * 8 + 10;                  // the ninth is at the top
        const order = [];
        const right = lib.openNote.bind(lib);
        lib.openNote = (sealed, context, key) => {
            order.push(ids.indexOf(context.noteId));
            return right(sealed, context, key);
        };
        by('notes-list').children[3].querySelector('button').focus();
        const draws = t.draws;
        await zkEnsureUnlocked('x');
        await rest();
        delete lib.openNote;
        return { order, draws: t.draws - draws, keyboard: document.activeElement.textContent };
    },

    async a_search_finds_what_is_open() {
        await elsewhere('alpha', '');
        await elsewhere('beta', '');
        state.notesQuery = 'alp';
        t.refuse = true;
        await loadNotes();
        const closed = cards();
        t.refuse = false;
        await zkEnsureUnlocked('x');
        await rest();
        return { closed, open: cards() };
    },

    async the_question_is_asked_once_and_kept() {
        server.policy.choice = null;
        note('plain', '');
        await loadNotes();
        await loadNotes();
        const closed = { asked: t.asked.length, sent: server.sent.length };
        P.signedOut();
        t.answers['Encrypt your notes?'] = 'Not now';
        await loadNotes();
        P.signedOut();
        await loadNotes();
        return { closed, asked: t.asked, choice: server.policy.choice, passphrases: t.passphrases.length };
    },

    async a_recovery_key_comes_first_where_wanted() {
        server.policy.choice = null;
        t.answers['Encrypt your notes?'] = 'Save a recovery key first';
        await loadNotes();
        const said = t.said.slice();
        t.answers['Encrypt your notes?'] = null;
        await loadNotes();
        return { said, sent: server.sent.length, asked: t.asked.length };
    },

    async yes_starts_with_the_notes_there_are() {
        server.policy.choice = null;
        note('plain', '');
        t.answers['Encrypt your notes?'] = 'Encrypt my notes';
        await loadNotes();
        return { choice: server.policy.choice, passphrases: t.passphrases, said: t.said, asked: t.asked };
    },

    async the_question_waits_for_an_open_dialog_and_for_notes() {
        server.policy.choice = null;
        P.policyIs(server.settings());
        by('notes-section').classList.remove('active');
        await zkEnsureUnlocked('a vault');
        const without = t.asked.length;                     // no notes, not on the page
        note('plain', '');
        P.policyIs(server.settings());
        by('note-view-modal').classList.add('active');
        P.keyOpened();
        const under = t.asked.length;
        by('note-view-modal').classList.remove('active');
        P.keyOpened();
        await rest();
        return { without, under, asked: t.asked };
    },

    async made_readable_again() {
        const one = await elsewhere('one', 'x');
        const bad = await elsewhere('two', 'y');
        const gone = await elsewhere('three', 'z');
        server.notes.get(bad).sealed.text = server.notes.get(one).sealed.text;
        await loadNotes();
        const box = document.createElement('div');
        document.body.appendChild(box);
        await P.drawChoice(box);
        const before = box.textContent;
        const press = async () => { box.querySelectorAll('button').pop().click(); await rest(); await rest(); };
        await press();
        const without = server.sent.length;
        t.answers['Stop encrypting your notes?'] = true;
        t.before = (method, route) => { if (method === 'PATCH' && route.endsWith(gone)) server.notes.delete(gone); };
        await press();
        const n = server.notes.get(one);
        const after = box.textContent;
        box.remove();
        return { before, without, after, choice: server.policy.choice, said: t.said,
            one: [n.title, n.body, !!n.sealed, n.revision], bad: !!server.notes.get(bad).sealed };
    },

    async an_older_version_is_never_made_readable() {
        const id = await elsewhere('one', 'first');
        const first = server.notes.get(id);
        await elsewhere('two', 'second', id, 2);
        await loadNotes();
        server.notes.set(id, first);
        const box = document.createElement('div');
        document.body.appendChild(box);
        await P.drawChoice(box);
        t.answers['Stop encrypting your notes?'] = true;
        box.querySelectorAll('button').pop().click();
        await rest();
        box.remove();
        return { sealed: !!server.notes.get(id).sealed, said: t.said };
    },

    async a_browser_that_cannot_work_out_the_key_still_unlocks() {
        await elsewhere('one', 'x');
        lib.derivePublicKeyPEMFromPrivatePEM = async () => { throw new Error('no'); };
        await loadNotes();
        const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: '' }));
        delete lib.derivePublicKeyPEMFromPrivatePEM;
        const said = by('notes-state').textContent;
        return { unlocked: !!zk.privateKey, cards: cards(), said, error,
            may: await P.mayWrite(), sent: server.sent.length };
    },

    async a_text_too_long_is_told_here() {
        server.policy.max_chars = 5;
        await loadNotes();
        const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: '123456' }));
        return { error, sent: server.sent.length };
    },
};

(async () => {
    const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', pair.privateKey)).toString('base64');
    pem = `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----`;
    const out = {};
    for (const [name, run] of Object.entries(SCENARIOS)) {
        server = new Server();
        t = { said: [], asked: [], answers: {}, passphrases: [], refuse: false, draws: 0, views: 0 };
        zk.privateKey = null;
        P.signedOut();
        localStorage.clear();
        global.state = { notes: [], notesReceived: [] };
        document.querySelectorAll('.active').forEach(el => el.classList.remove('active'));
        by('notes-section').classList.add('active');
        out[name] = await run();
    }
    process.stdout.write(JSON.stringify(out));
})().catch((error) => {
    process.stderr.write(String(error && error.stack));
    process.exit(1);
});
