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
            if (body.sealed && !this.policy.offered) this.refuse(403, 'notes_encryption_off');
            if (body.sealed && this.policy.choice !== 'on') this.refuse(409, 'notes_encryption_not_chosen');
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
const heard = {};               // what the page listens to on its window
global.window = { crypto: webcrypto, innerHeight: 800, addEventListener: (name, run) => { heard[name] = run; } };
global.CSS = { escape: t => t };
console.error = console.warn = () => {};
const Library = require('../../static/js/ecc_crypto.js');
const lib = new Library();
const N = global.EncryptedNotes = require('../../static/js/notes-encrypted.js');
global.EncryptedLinks = require('../../static/js/note-links-encrypted.js');
const P = require('../../static/js/notes-encrypted-page.js');

for (const id of ['notes-section', 'notes-list', 'notes-state', 'notes-readable-again', 'note-editor-who',
    'notes-lock-btn', 'note-view-modal', 'note-link-snapshot-modal', 'note-link-snapshot-title',
    'note-link-snapshot-body', 'note-public-link-modal', 'note-public-link-value', 'note-public-message',
    'note-public-pin', 'note-public-password', 'notes-search', 'notes-go-on',
    'note-editor-modal', 'note-editor-title-input', 'note-editor-body-input', 'confirm-modal']) {
    const el = document.createElement(['notes-lock-btn', 'notes-go-on'].includes(id) ? 'button' : 'div');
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
// The runner of the work in the background: whether it goes on, and who is told when that changes.
const work = { goesOn: true, told: [] };
global.ClientTasks = { state: () => ({ goesOn: work.goesOn }), subscribe: (fn) => { work.told.push(fn); } };
const workGoesOn = (yes) => { work.goesOn = yes; work.told.forEach((fn) => fn({ goesOn: yes })); };

Object.assign(global, {
    currentUser: { id: ME }, eccLib: () => lib, zkKeyUnlocked: () => !!zk.privateKey,
    isCodedCryptoError: e => !!(e && e.isCryptoError), safeMessageForCode: code => code,
    _svgIcon: name => _el('i', null, name),
    showError: text => t.said.push(['error', text]), showSuccess: text => t.said.push(['success', text]),
    showWarning: text => t.said.push(['warning', text]),
    clientTasksAt: at => { t.said.push(['tasks', at]); t.yesAtStart = (agreed() || []).length; },
    closeModal: () => t.said.push(['closed']),
    navigateToSection: (name) => t.said.push(['to', name]),
    openEncryptionKeyModal: () => t.said.push(['key page']),
    showConfirm: async (text, title) => { t.asked.push(title); t.words = text; return t.answers[title] === true; },
    Dialogs: { build: ({ title, actions, body }) => {
        t.asked.push(title);
        t.words = body.map(e => (e.children.length ? e.children : [e]).map(c => c.textContent).join('|')).join(' ');
        const more = body.find(e => e.tagName === 'BUTTON' && e.textContent.startsWith('Show all'));
        if (more) {                     // pressed as a person would, who then answers
            const listed = body.find(e => e.tagName === 'UL');
            t.all = { label: more.textContent };
            more.click();
            t.all.titles = listed.children.map(c => c.textContent);
        }
        const one = actions.find(a => a.label === t.answers[title]);
        let close;
        const result = new Promise(done => { close = done; });
        setTimeout(() => {              // a button in the text, or one of the answers
            const inside = body.find(e => e.tagName === 'BUTTON' && e.textContent === t.answers[title]);
            if (inside) inside.click(); else close(one ? one.value : null);
        }, 0);
        return { result, close };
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
        if (t.slow) await t.slow(method, route);
        if (method !== 'GET' && server.never > 0) { server.never -= 1; throw new Error('No answer from the server'); }
        const got = JSON.parse(JSON.stringify(server.answer(method, route, body)));
        if (method !== 'GET' && server.lost > 0) { server.lost -= 1; throw new Error('No answer from the server'); }
        if (method !== 'GET' && server.broken > 0) { server.broken -= 1; server.refuse(502); }
        return got;
    },
    wholeList: async (route, name) => (await apiRequest(route))[name],
    zkEnsureUnlocked: async (why) => {
        if (zk.privateKey) return zk.privateKey;
        t.passphrases.push(why);
        if (t.refuse) throw new Error('Unlock cancelled.');
        await P.keyIs(pem, ME);
        zk.privateKey = await lib.importPrivateKeyPEM(pem, false);
        P.keyOpened();
        return zk.privateKey;
    },
    settleConfirmModal: () => { t.said.push(['taken back']); by('confirm-modal').classList.remove('active'); },
    writeConfirmModal: (title, text) => { by('confirm-modal').textContent = text; },
    zkLockAllVaults: () => { zk.privateKey = null; P.keyLocked(); },
    loadNotes: async () => {
        state.notes = await wholeList('/notes', 'notes');
        P.policyIs((await apiRequest('/zk-enabled')).notes_encryption);
        renderNotes();
        await P.came();
        await rest();
    },
});

const LINK = ['note-public-message', 'note-public-pin', 'note-public-password', 'note-public-link-value'];
// Until what was started in the background has come to rest.
const rest = () => new Promise(done => setTimeout(done, 120));
// The same, and not before `done` holds, on a machine with much else to do.
const until = async (done) => { for (let i = 0; i < 100 && !done(); i++) await rest(); };
const lock = zkLockAllVaults;
const cards = () => by('notes-list').children.map(c => c.textContent);
const note = (title, body, id = ME, revision = 1) => server.notes.set(id, { id, revision, title, body });
const leaks = () => JSON.stringify(server.sent).includes('secret');
const editorOf = row => ({ id: row ? row.id : null, revision: row ? row.revision : undefined,
    sealed: !!(row && row.encrypted), hash: (row && N.view(row).hash) || '' });

const pair = async () => ({ privateKey: await lib.importPrivateKeyPEM(pem, false) });

// A note as another device of the same person saves it.
async function elsewhere(title, body, id = randomUUID(), revision = 1) {
    const one = await lib.sealNote({ title, text: body }, { noteId: id, ownerId: ME, revision }, await pair());
    server.notes.set(id, { id, revision, sealed: { key: one.sealedKey,
        text: Buffer.from(one.sealedText).toString('base64') } });
    return id;
}

// What this browser keeps of the yes: the notes it was for that are not encrypted yet.
const agreed = () => {
    const kept = JSON.parse(localStorage.getItem('dv-note-yes:' + ME) || 'null');
    return kept && kept.old.map(([id]) => id);
};
const button = (box, label) => box.querySelectorAll('button').find(b => b.textContent === label);
const keyPage = async () => {
    const box = document.createElement('div');
    document.body.appendChild(box);
    await P.drawChoice(box);
    return box;
};

// What is kept of a note, opened as another device would.
async function opened(id) {
    const n = server.notes.get(id);
    const got = await lib.openNote({ sealedKey: n.sealed.key, sealedText: Buffer.from(n.sealed.text, 'base64') },
        { noteId: id, ownerId: ME, revision: n.revision }, await pair());
    return [got.title, got.text, n.revision];
}

const refused = async (run) => { try { await run(); return null; } catch (e) { return e.reason || e.message; } };

// How the page reads a note again is app.js's own.
const app = require('fs').readFileSync(require.resolve('../../static/js/app.js'), 'utf8');
for (const head of ['function _inOrder(', 'function _knownNotes(', 'async function _noteFromServer(']) {
    const start = app.indexOf('\n' + head);
    (0, eval)(app.slice(start, app.indexOf('\n}\n', start) + 3));
}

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

    // The editor: opened, and changed or not, being saved, closed. A question over it, a link that is being made.
    async a_lock_takes_the_dialogs_with_words_away() {
        const fields = ['note-editor-title-input', 'note-editor-body-input'].map(by);
        const editor = by('note-editor-modal');
        const after = (typed, change = {}, active = true) => {
            state.noteEdited = { id: ME, sealed: true, began: ['secret', 'text'], ...change };
            fields[0].value = 'secret';
            fields[1].value = typed;
            editor.classList.toggle('active', active);
            lock();
            return [editor.classList.contains('active'), fields[0].value, fields[1].value, !!state.noteEdited];
        };
        const out = { same: after('text'), typed: after('text and more'), saving: after('text', { saving: true }),
            another: after('text', { id: null }), readable: after('text', { sealed: false }),
            closed: after('text and more', {}, false) };
        for (const [name, active] of [['shut', false], ['stands', true]]) {     // closed by the person, without a lock
            state.noteEdited = { id: ME, sealed: true, began: ['secret', 'text'] };
            fields.forEach((field) => { field.value = 'secret'; });
            by('note-public-link-modal').classList.toggle('active', active);
            editor.classList.toggle('active', active);
            LINK.forEach((id) => { by(id).value = 'secret'; });
            state._lastPublicLinkUrl = 'secret';
            if (active) fields[1].value = 'typed';
            if (!active) {                                      // a save that fails needs what was typed
                state.noteEdited.saving = true;
                P.dialogsClosed();
                out.underWay = [fields[0].value, by(LINK[0]).value];
                state.noteEdited.saving = false;
            }
            P.dialogsClosed();
            out[name] = [...fields, ...LINK.map(by)].map((field) => field.value)
                .concat(state._lastPublicLinkUrl, !!state.noteEdited);
        }
        editor.classList.remove('active');
        const ask = by('confirm-modal');
        ask.textContent = 'Delete note "secret"?';
        ask.classList.add('active');
        lock();                                                 // a question about something else stays
        out.other = [ask.classList.contains('active'), ask.textContent, t.said.length];
        state.noteQuestion = true;
        lock();
        state.noteQuestion = false;
        out.question = [ask.classList.contains('active'), ask.textContent, t.said];
        by('note-public-link-modal').classList.add('active');
        LINK.forEach((id) => { by(id).value = 'secret'; });
        by('note-public-link-value').value = state._lastPublicLinkUrl = 'https://vault/l/x#key';
        state.noteLinkForm = { id: ME, sealed: true };          // the first link: the list has none yet
        lock();
        out.link = [by('note-public-link-modal').classList.contains('active'), ...LINK.map((id) => by(id).value),
            state._lastPublicLinkUrl, state.noteLinkForm];
        const search = () => [state.notesQuery, by('notes-search').value];
        state.notesQuery = by('notes-search').value = 'secret';
        lock();                                                 // nothing encrypted is listed: nobody's words
        out.search = [search()];
        await elsewhere('secret one', 'x');
        await loadNotes();
        state.notesQuery = by('notes-search').value = 'secret';
        lock();
        out.search.push(search(), cards());
        return out;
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
            if (!sealed) N.sayNo();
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

    async who_locked_it_is_not_asked_at_once() {
        await elsewhere('one', 'x');
        await zkEnsureUnlocked('x');
        const before = t.passphrases.length;
        lock();
        await loadNotes();
        await loadNotes();
        return { asked: t.passphrases.length - before, button: by('notes-lock-btn').textContent };
    },

    async why_a_note_does_not_open_is_not_guessed() {
        const words = (named) => {
            return P.wordsFor({ sealedState: 'failed', failed: 'WRAP_FAILED', ...named });
        };
        return [words({ otherKey: true, keyNamed: true }), words({ keyNamed: true }), words({})];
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
        await until(() => cards().every((card) => card.startsWith('open')));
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
        t.answers['Keep your notes for yourself?'] = 'Not now';
        await loadNotes();
        P.signedOut();
        await loadNotes();
        return { closed, asked: t.asked, choice: server.policy.choice, passphrases: t.passphrases.length };
    },

    async a_recovery_key_comes_first_where_wanted() {
        server.policy.choice = null;
        t.answers['Keep your notes for yourself?'] = 'Save a recovery file first';
        await loadNotes();
        const said = t.said.slice();
        t.answers['Keep your notes for yourself?'] = null;
        await loadNotes();
        return { said, sent: server.sent.length, asked: t.asked.length };
    },

    async yes_starts_with_the_notes_there_are() {
        server.policy.choice = null;
        note('plain', '');
        t.answers['Keep your notes for yourself?'] = 'Keep my notes for myself';
        await loadNotes();
        return { choice: server.policy.choice, passphrases: t.passphrases, said: t.said, asked: t.asked,
            words: t.words, agreed: agreed() };
    },

    // The server puts a note among them between the question and the answer. In both questions.
    async a_yes_is_for_the_list_that_was_shown() {
        server.policy.choice = null;
        const late = [randomUUID(), randomUUID()];
        note('mine', '');
        t.answers['Keep your notes for yourself?'] = 'Keep my notes for myself';
        t.before = (method, route) => { if (route === '/notes/encryption-choice') note('late', '', late[0]); };
        await loadNotes();
        await rest();
        const first = { words: t.words, yes: agreed(), atStart: t.yesAtStart };
        t.answers['Keep 1 more note for yourself?'] = 'Keep it for myself';
        t.before = (method, route) => { if (route === '/notes/encryption-choice') note('later', '', late[1]); };
        const box = await keyPage();
        button(box, 'Keep the other 2 notes for myself').click();
        await rest();
        await rest();
        box.remove();
        return { first, second: { yes: agreed().map(id => [ME, ...late].indexOf(id)).sort(), atStart: t.yesAtStart } };
    },

    // A readable note turns up while the key is locked, and then while another dialog is open.
    async a_question_that_cannot_be_asked_now_is_asked_later() {
        note('found', '');
        t.refuse = true;
        t.answers['Keep 1 more note for yourself?'] = 'Not now';
        let lists = 0;
        t.before = (method, route) => { if (route === '/notes') lists += 1; };
        await loadNotes();
        const locked = { asked: t.asked.length, lists };
        t.refuse = false;
        by('note-link-snapshot-modal').classList.add('active');
        await zkEnsureUnlocked('x');
        await rest();
        const under = t.asked.length;
        by('note-link-snapshot-modal').classList.remove('active');
        await loadNotes();
        return { locked, under, after: t.asked };
    },

    // The yes covered one note. Another turns up as readable, with a word on the server's side of it.
    async a_note_found_later_waits_for_a_yes_of_its_own() {
        server.policy.choice = null;
        note('mine', '');
        t.answers['Keep your notes for yourself?'] = 'Keep my notes for myself';
        await loadNotes();
        let signedOut = null;
        const tasks = () => t.said.filter(([kind]) => kind === 'tasks').length;
        const first = tasks();
        // Another tab of the same browser later on, the first note not encrypted yet.
        const tab = async () => {
            const yes = localStorage.getItem('dv-note-yes:' + ME);
            lock();
            P.signedOut();
            signedOut = agreed();
            localStorage.setItem('dv-note-yes:' + ME, yes);     // another tab is no sign-out
            P.policyIs(server.settings());
            await loadNotes();
            await zkEnsureUnlocked('x');
            await rest();
        };
        await tab();
        const left = { asked: t.asked.length, tasks: tasks() };
        const late = randomUUID();
        note('found', 'words', late);
        await tab();
        const closed = { asked: t.asked.slice(1), words: t.words, agreed: agreed().length };
        t.answers['Keep 1 more note for yourself?'] = 'Not now';
        await tab();
        await tab();
        const later = { asked: t.asked.length, agreed: agreed().length };
        // Its words are other ones now, so what was put off is another question.
        note('found', 'other words', late, 2);
        t.answers['Keep 1 more note for yourself?'] = 'Keep it for myself';
        const before = tasks();
        await tab();
        return { first, left, closed, later, yes: { asked: t.asked.length, agreed: agreed().length,
            tasks: tasks() - before }, signedOut };
    },

    async the_key_page_encrypts_the_rest_by_name() {
        for (let i = 1; i <= 7; i++) note('note ' + i, '', randomUUID());
        await elsewhere('sealed', '');
        await loadNotes();
        const box = await keyPage();
        const before = box.children[0].children[0].textContent;
        t.answers['Keep 7 more notes for yourself?'] = 'Keep 7 notes for myself';
        button(box, 'Keep the other 7 notes for myself').click();
        await rest();
        await rest();
        box.remove();
        return { before, words: t.words, all: t.all, agreed: agreed().length, tasks: t.said };
    },

    // A yes on the key page, for the notes there are at that moment; and another device that said it.
    async the_key_page_asks_the_same_question() {
        server.policy.choice = 'later';
        note('one', '');
        await loadNotes();
        const none = agreed();
        const box = await keyPage();
        t.answers['Keep your notes for yourself?'] = 'Keep my notes for myself';
        button(box, 'Keep my notes for myself').click();
        await rest();
        await rest();
        box.remove();
        return { none, asked: t.asked, agreed: agreed(), choice: server.policy.choice };
    },

    async an_encrypted_note_that_comes_back_readable_is_told() {
        const id = await elsewhere('one', 'x', undefined, 4);
        await loadNotes();
        note('the account is', 'XX99', id, 5);
        await loadNotes();
        const box = by('notes-readable-again');
        const shown = { card: cards()[0], box: box.textContent, hidden: box.hidden, asked: t.asked.slice(),
            older: N.view(state.notes[0]).older, edit: P.wordsBeforeEdit(N.view(state.notes[0])) };
        lock();                                 // also where the key is not open, and after a sign-out
        P.signedOut();
        await loadNotes();
        const again = N.view(state.notes[0]).older;
        const page = await keyPage();
        button(page, 'Keep the other note for myself').click();
        await rest();
        page.remove();
        const tasks = t.said.filter(([kind]) => kind === 'tasks').length;
        button(box, 'Leave it as it is').click();
        return { shown, again, tasks, said: t.said, after: cards(), hidden: box.hidden };
    },

    // An older backup was put back: their notes are readable again, and the choice is gone too.
    async notes_that_came_back_readable_are_encrypted_again() {
        const ids = [await elsewhere('one', 'x', undefined, 2), await elsewhere('two', 'y', undefined, 2)];
        await loadNotes();
        const box = by('notes-readable-again');
        server.policy.choice = 'later';
        ids.forEach((id, i) => note('old ' + i, '', id, 1));
        await loadNotes();
        const both = box.textContent;
        t.refuse = true;
        lock();
        t.asked = [];
        const again = () => button(box, 'I looked at them, keep these 2 for myself again');
        again().click();                                        // the passphrase is not given: nothing is said yes to
        await rest();
        const refused = { yes: agreed(), hidden: box.hidden, choice: server.policy.choice };
        t.refuse = false;
        again().click();
        await rest();
        await rest();
        const yes = { agreed: agreed().sort().join() === ids.slice().sort().join(), hidden: box.hidden,
            choice: server.policy.choice, asked: t.asked, tasks: t.said.filter(([kind]) => kind === 'tasks') };
        // Where the server offers it no more, there is nothing to press but to leave them.
        note('older', '', await elsewhere('three', '', undefined, 2), 1);
        const third = [...server.notes.keys()][2];
        server.notes.get(third).sealed = undefined;
        await elsewhere('three', '', third, 2);
        await loadNotes();
        note('older', '', third, 1);
        const labels = () => box.querySelectorAll('button').map(b => b.textContent);
        await loadNotes();
        const offered = labels();
        server.policy.offered = false;
        await loadNotes();
        return { both, refused, yes, offered, labels: labels() };
    },

    // The list was asked for before a note was encrypted, here or in another tab, and arrives after.
    async a_list_asked_for_before_a_note_was_encrypted_is_no_alarm() {
        note('one', 'x');
        note('two', 'y', randomUUID());
        const two = [...server.notes.keys()][1];
        t.answers['Keep 2 more notes for yourself?'] = 'Keep 2 notes for myself';
        await loadNotes();
        await zkEnsureUnlocked('x');
        await rest();
        const rowsBefore = state.notes;
        const known = N.known();
        const late = JSON.parse(JSON.stringify([...server.notes.values()].map(n => server.shown(n))));
        const sealed = await N.seal({ title: 'one', body: 'x' }, ME, 1, zk.privateKey);
        N.saved(ME, 1, sealed, { title: 'one', body: 'x' });
        const told = () => [by('notes-readable-again').hidden, state.notes.map(n => N.view(n).older)];
        P.tookOne(ME, 1, sealed.sealed);
        await rest();
        const own = { same: state.notes === rowsBefore, told: told(), cards: cards(),
            state: by('notes-state').textContent, open: !!state.notes[0].encrypted && !state.notes[0].title };
        state.notes = N.came(late, known);
        renderNotes();
        const lateOne = { told: told(), yes: (await N.agreed(state.notes)).map(n => n.id === two),
            late: [N.cameLate(late, known), N.cameLate(late, N.known())],
            rows: N.late(state.notes).map(n => n.id === ME) };
        // Asked for after that, the same rows are what they look like.
        state.notes = N.came(JSON.parse(JSON.stringify(late)), N.known());
        renderNotes();
        const after = told().concat(N.late(state.notes).length);
        // A row nobody can tell the time of counts as the later kind.
        const unknown = N.view(JSON.parse(JSON.stringify(late))[0]).older;
        // A row of another number than was encrypted stays as it is.
        const other = JSON.parse(JSON.stringify(late));
        state.notes = N.came(other, known);
        P.tookOne(ME, 9, sealed.sealed);
        P.tookOne(randomUUID(), 1, sealed.sealed);
        return { own, lateOne, after, unknown, other: other.map(n => n.encrypted) };
    },

    async how_many_are_still_to_be_encrypted_is_said() {
        for (let i = 1; i <= 3; i++) note('note ' + i, '', randomUUID());
        const ids = [...server.notes.keys()];
        t.answers['Keep 3 more notes for yourself?'] = 'Keep 3 notes for myself';
        const line = () => by('notes-state').textContent;
        await loadNotes();
        const none = line();
        await zkEnsureUnlocked('x');
        await rest();
        await rest();
        const said = { none, open: line(), lock: by('notes-lock-btn').hidden };
        const made = await N.seal({ title: 'note 1', body: '' }, ids[0], 1, zk.privateKey);
        N.saved(ids[0], 1, made, { title: 'note 1', body: '' });
        P.tookOne(ids[0], 1, made.sealed);
        server.notes.get(ids[0]).sealed = made.sealed;
        said.one = line();
        global.NotesTakeOver = { leftOut: () => new Map([[ids[1], 'refused']]) };
        P.tookOver();
        said.without = line();
        delete global.NotesTakeOver;
        lock();
        said.locked = line();
        server.policy.choice = 'later';
        await loadNotes();
        said.stopped = line();
        return said;
    },

    async what_is_said_of_the_work_follows_it() {
        for (let i = 1; i <= 2; i++) note('note ' + i, '', randomUUID());
        t.answers['Keep 2 more notes for yourself?'] = 'Keep 2 notes for myself';
        await loadNotes();
        await zkEnsureUnlocked('x');
        await rest();
        const now = () => [by('notes-state').textContent, by('notes-go-on').hidden];
        const seen = [now()];
        workGoesOn(false);
        seen.push(now());
        t.said = [];
        server.sent = [];
        by('notes-go-on').click();
        await rest();
        const pressed = [t.said, server.sent.map(([method, route]) => `${method} ${route}`)];
        workGoesOn(true);
        seen.push(now());
        workGoesOn(false);
        lock();
        seen.push(now());
        by('notes-go-on').hidden = false;     // as it stood before the lock: signing out takes it away by itself
        P.signedOut();
        seen.push(now());
        workGoesOn(true);
        return { seen, pressed };
    },

    // The answer to the last step was lost, or another tab was faster: the server says so in the next list.
    async a_note_the_server_lists_as_encrypted_is_so_on_the_page() {
        const id = randomUUID();
        note('secret', 'words', id);
        note('two', 'y', randomUUID());
        await loadNotes();
        await zkEnsureUnlocked('x');
        const row = state.notes[0];
        await elsewhere('secret', 'words', id);
        const listed = [server.shown(server.notes.get(id))];
        P.asListed(listed);
        const kept = [state.notes[1].title];
        const text = [row.title, row.body, row.encrypted].map((one, i) => one !== ['secret', 'words'][i]);
        await rest();
        const open = cards();
        lock();
        const draws = t.draws;
        P.asListed(listed);
        const idle = t.draws === draws;
        await zkEnsureUnlocked('x');
        Object.assign(row, { sealed: null });                   // encrypted here, and its text not in the page yet
        const waits = [N.isClosed(row), N.view(row).sealedState];
        P.asListed(listed);
        waits.push(!!row.sealed);
        await rest();
        return { text, open, locked: ['closed: |', cards()[1]], kept, idle, waits, came: cards() };
    },

    // This tab shows a readable note, and another tab of the same browser encrypts it.
    async another_tab_encrypts_a_note_that_stands_here() {
        const plain = global.wholeList;
        global.wholeList = async (route, name) => {             // as app.js reads a list of notes
            const before = N.known();
            return N.came((await apiRequest(route))[name], before);
        };
        const stands = () => [cards().filter((c) => c.includes('secret')).length,
            state.notes.filter((n) => (n.title + n.body).includes('secret')).length];
        const elsewhereSealed = async (id) => {
            await elsewhere('secret one', 'secret words', id);
            const { text } = server.notes.get(id).sealed;
            const key = 'dv-note-revisions:' + ME;
            localStorage.setItem(key, JSON.stringify([...JSON.parse(localStorage.getItem(key) || '[]'),
                [id, 1, sha256(text).slice(0, 32)]]));
            await rest();                                       // what is kept is read afresh
            return key;
        };
        const out = {};
        try {
            for (const way of ['lock', 'told', 'followed']) {
                server.notes.clear();
                localStorage.clear();
                const id = randomUUID();
                note('secret one', 'secret words', id);
                note('other', 'words', randomUUID());
                server.policy.choice = 'later';
                await loadNotes();
                await zkEnsureUnlocked('x');
                const seen = [stands()];
                const key = await elsewhereSealed(id);
                if (way === 'lock') {
                    lock();
                    seen.push(stands());
                } else if (way === 'told') {
                    state.noteEdited = { id, revision: 1, sealed: false, saving: true, began: ['', ''] };
                    state.noteViewId = id;
                    const views = t.views;
                    heard.storage({ key: 'something else' });
                    seen.push(stands());
                    heard.storage({ key });
                    seen.push(stands(), state.noteEdited.sealed, by('note-editor-who').textContent, t.views > views);
                    state.noteEdited = null;
                    await until(() => state.notes[0].sealed && stands()[0]);
                    seen.push(stands(), cards()[1]);            // read again, and opened with the key that is open
                    lock();
                    seen.push(stands());
                } else {
                    seen.push(P.forgetLate().length, P.forgetLate().length, stands()[1]);
                }
                out[way] = seen;
                lock();
            }
        } finally {
            global.wholeList = plain;
        }
        return out;
    },

    async a_person_can_look_at_the_notes_before_they_say_yes() {
        const LOOK = 'Something here you did not write? Look at it before you go on.';
        server.policy.choice = null;
        for (let i = 1; i <= 7; i++) note('note ' + i, '', randomUUID());
        t.answers['Keep your notes for yourself?'] = LOOK;
        await loadNotes();
        const words = t.words;
        const first = { said: t.said.slice(), choice: server.policy.choice, yes: agreed(), asked: t.asked.length };
        await loadNotes();                                      // asked again at the next visit
        const again = t.asked.length;
        const box = await keyPage();
        by('notes-section').classList.remove('active');
        button(box, 'Keep my notes for myself').click();        // from elsewhere: brought there, and not asked over it
        await rest();
        await rest();
        by('notes-section').classList.add('active');
        await loadNotes();
        box.remove();
        const elsewhere = { said: t.said.slice(), asked: t.asked.length };
        server.policy.choice = 'on';
        t.answers['Keep 7 more notes for yourself?'] = LOOK;
        await loadNotes();
        await zkEnsureUnlocked('x');
        await rest();
        await rest();
        t.said = [];
        const other = await keyPage();
        by('notes-section').classList.remove('active');
        button(other, 'Keep the other 7 notes for myself').click();
        await rest();
        await rest();
        by('notes-section').classList.add('active');
        other.remove();
        elsewhere.others = t.said.slice();
        return { words, first, again, elsewhere, more: t.asked.slice(-1), yes: agreed(), last: server.sent.length };
    },

    // The server's data was put back from before the choice. And the list the question needs did not come at first.
    async asked_again_the_answer_counts_again() {
        await loadNotes();
        await zkEnsureUnlocked('x');
        await rest();
        const first = N.saidYes();
        server.policy.choice = null;
        let gets = 0;
        t.before = (method, route) => {
            if (method === 'GET' && route === '/notes' && ++gets === 2) throw new Error('busy');
        };
        t.answers['Keep your notes for yourself?'] = 'Not now';
        await loadNotes();
        await rest();
        const failed = t.asked.slice();
        t.before = null;
        await loadNotes();
        await rest();
        return { first, failed, asked: t.asked, choice: server.policy.choice, yes: N.saidYes() };
    },

    async made_readable_here_is_no_surprise() {
        await elsewhere('one', 'x');
        await loadNotes();
        const box = await keyPage();
        t.answers['Let administrators read your notes?'] = true;
        button(box, 'Let administrators read my notes').click();
        await rest();
        await rest();
        box.remove();
        await loadNotes();
        await P.send(editorOf(null), { title: 'plain', body: '' });
        return { cards: cards(), hidden: by('notes-readable-again').hidden, asked: t.asked, yes: agreed() };
    },

    // The page is drawn while the work goes on, from the list it had, and that list comes once more after it. The
    // answer for the second note is lost.
    async a_list_from_before_the_notes_were_readable_is_no_alarm() {
        await elsewhere('one', 'x');
        await elsewhere('two', 'y');
        await loadNotes();
        const before = state.notes;
        const box = await keyPage();
        t.answers['Let administrators read your notes?'] = true;
        let patched = 0;
        t.slow = async (method) => {
            if (method !== 'PATCH') return;
            renderNotes();
            await rest();
            patched += 1;
            if (patched === 2) server.lost = 1;
        };
        button(box, 'Let administrators read my notes').click();
        await until(() => t.said.length);
        state.notes = before.slice(0, 1);
        renderNotes();
        await rest();
        box.remove();
        await loadNotes();
        return { readable: [...server.notes.values()].map(n => !n.sealed), hidden: by('notes-readable-again').hidden,
            cards: cards(), said: t.said.map(([kind]) => kind) };
    },

    // The person's yes, and then the server says that they thought better of it, or offers it no more.
    async a_note_goes_out_readable_only_with_their_word() {
        const out = {};
        for (const [name, change] of [['later', { choice: 'later' }], ['off', { offered: false }]]) {
            server = new Server();
            localStorage.clear();
            t.asked = [];
            await loadNotes();
            await zkEnsureUnlocked('x');
            await rest();
            state.noteEdited = editorOf(null);
            P.sayWhoReads();
            const before = by('note-editor-who').textContent;
            Object.assign(server.policy, change);
            await loadNotes();
            const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: '' }));
            const sent = server.sent.length;
            t.answers['Save this note so that administrators can read it?'] = true;
            const now = by('note-editor-who').textContent;         // nobody opened it again
            state.noteEdited = null;
            await P.send(editorOf(null), { title: 'plain', body: '' });
            const words = t.words;
            await P.send(editorOf(null), { title: 'plain', body: '' });
            t.answers = {};
            out[name] = { before, now, error, sent, asked: t.asked, words, notes: server.notes.size };
        }
        return out;
    },

    // The answer to a save names the note in capitals: the browser would remember it by that.
    async an_answer_with_an_id_in_capitals_is_none() {
        await loadNotes();
        t.answers = {};
        const real = server.shown.bind(server);
        server.shown = (n) => ({ ...real(n), id: n.id.toUpperCase() });
        const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: '' }));
        server.policy.choice = 'later';                 // and of a readable one
        N.sayNo();
        P.policyIs(server.settings());
        const plain = await refused(() => P.send(editorOf(null), { title: 'plain', body: '' }));
        return { error, plain, remembered: localStorage.getItem('dv-note-revisions:' + ME),
            orderly: [[], [{ id: randomUUID() }], [{ id: randomUUID().toUpperCase() }], [{}], [null], [{ id: '' }]]
                .map(N.orderly) };
    },

    // Which notes stayed readable when the others were encrypted.
    async what_could_not_be_encrypted_is_named() {
        const ids = Array.from({ length: 8 }, () => randomUUID());
        ids.forEach((id, i) => note(i ? `plan ${i}` : 'nenc1:AAAA', 'words', id));
        const why = new Map(ids.map((id, i) => [id, i ? 'refused' : 'unreadable']));
        global.NotesTakeOver = { leftOut: () => why };
        server.policy.choice = 'later';
        await loadNotes();
        const all = by('notes-state').textContent;
        ids.slice(2).forEach((id) => why.delete(id));
        renderNotes();
        const two = by('notes-state').textContent;
        why.clear();
        renderNotes();
        delete global.NotesTakeOver;
        return { all, two, none: by('notes-state').hidden };
    },

    // Saved while the yes is still on its way, while that gets lost, and before the page has heard what was chosen.
    async a_save_goes_by_the_answer_not_by_when_it_arrives() {
        const out = {};
        const yes = async (fails) => {
            server = new Server();
            localStorage.clear();
            zk.privateKey = null;
            P.signedOut();
            state.notes = [];
            Object.assign(server.policy, { offered: true, choice: null });
            t.answers = { 'Keep your notes for yourself?': 'Keep my notes for myself' };
            let arrive;
            const way = new Promise(done => { arrive = done; });
            t.slow = async (method, route) => {
                if (route !== '/notes/encryption-choice') return;
                await way;
                if (fails) throw new Error('No answer from the server');
            };
            const loading = loadNotes();            // comes to its end with the answer
            await rest();
            let done = false;
            const saving = refused(() => P.send(editorOf(null), { title: 'secret', body: 'soon' }))
                .then((error) => { done = true; return error; });
            await rest();
            const waited = !done && !server.sent.some(([, route]) => route === '/notes');
            arrive();
            const error = await saving;
            await loading;
            t.slow = null;
            return { waited, error, readable: leaks(), kept: [...server.notes.values()].map(n => !!n.sealed) };
        };
        out.slow = await yes(false);
        out.lost = await yes(true);

        // Signed in, and a note is written before the page heard anything; then the server does not say.
        for (const [name, fails] of [['unheard', false], ['unsaid', true]]) {
            server = new Server();
            localStorage.clear();
            zk.privateKey = null;
            P.signedOut();
            t.slow = async (method, route) => {
                if (fails && route === '/zk-enabled') throw new Error('No answer from the server');
            };
            const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: 'early' }));
            out[name] = { error, readable: leaks(), kept: [...server.notes.values()].map(n => !!n.sealed) };
        }
        t.slow = null;

        // Chosen in another tab or on another device since this page last heard.
        server = new Server();
        zk.privateKey = null;
        P.signedOut();
        localStorage.clear();
        server.policy.choice = 'later';
        await loadNotes();
        server.policy.choice = 'on';
        const error = await refused(() => P.send(editorOf(null), { title: 'secret', body: 'other tab' }));
        out.elsewhere = { error, readable: leaks(), kept: [...server.notes.values()].map(n => !!n.sealed) };

        // Turned off in the second of the save.
        t.asked = [];
        server.sent = [];
        server.policy.offered = false;
        const off = [await refused(() => P.send(editorOf(null), { title: 'secret', body: 'off' }))];
        off.push(t.asked.slice(), await refused(() => P.send(editorOf(null), { title: 'secret', body: 'off' })));
        out.off = [...off, t.asked, leaks(), server.notes.size];
        const link = await refused(() => P.whatHolds('No link was made.'));
        t.slow = async (method, route) => { if (route === '/zk-enabled') throw new Error('No answer'); };
        out.link = [link, await refused(() => P.whatHolds('No link was made.'))];
        t.slow = null;
        return out;
    },

    // The answer to a save names another number, or another note, than the one it was encrypted for.
    async an_answer_about_something_else_is_none() {
        const id = await elsewhere('one', '', undefined, 2);
        const first = { ...server.notes.get(id) };
        await loadNotes();
        const edited = editorOf(state.notes[0]);
        const right = server.shown;
        server.shown = n => ({ ...right.call(server, n), revision: 1 });
        const number = await refused(() => P.send(edited, { title: 'two', body: '' }));
        server.shown = n => ({ ...right.call(server, n), id: ME });
        edited.lost = null;
        edited.revision = 3;
        edited.hash = '';
        const other = await refused(() => P.send(edited, { title: 'three', body: '' }));
        delete server.shown;
        const answer = await P.send(edited, { title: 'three', body: '' });      // looked up, and there
        server.notes.set(id, { ...first, revision: 2 });
        await loadNotes();
        return { number, other, revision: answer.revision, older: N.view(state.notes[0]).older };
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
        t.answers['Let administrators read your notes?'] = true;
        t.before = (method, route) => { if (method === 'PATCH' && route.endsWith(gone)) server.notes.delete(gone); };
        await press();
        const n = server.notes.get(one);
        const after = box.textContent;
        box.remove();
        return { before, without, after, choice: server.policy.choice, said: t.said,
            one: [n.title, n.body, !!n.sealed, n.revision], bad: !!server.notes.get(bad).sealed };
    },

    async the_keys_page_says_what_is_left_once_the_work_ended() {
        note('one', 'x');
        const box = await keyPage();
        const before = box.textContent;
        await elsewhere('one', 'x', ME);                // encrypted by the work behind the window
        P.tookOver();
        await rest();
        const after = box.textContent;
        box.remove();
        note('two', 'y');
        P.tookOver();
        await rest();
        return { before, after, closed: box.textContent === after };
    },

    // They change their mind while their notes are still being encrypted, which ends that work at once.
    async a_press_on_the_keys_page_is_not_offered_again_before_it_is_done() {
        for (const title of ['one', 'two', 'three']) await elsewhere(title, 'x');
        await loadNotes();
        const box = await keyPage();
        t.answers['Let administrators read your notes?'] = true;
        const seen = [];
        t.slow = async (method) => {
            if (method !== 'PATCH') return;
            if (!seen.length) P.tookOver();
            await rest();
            seen.push(box.querySelectorAll('button').some((b) => !b.disabled));
        };
        button(box, 'Let administrators read my notes').click();
        await until(() => seen.length === 3);
        await until(() => box.textContent.startsWith('Administrators can read your notes.'));
        const after = box.textContent;
        box.remove();
        return { seen, after };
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
        t.answers['Let administrators read your notes?'] = true;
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

    async a_link_is_a_copy_of_what_the_note_is_now() {
        const id = await elsewhere('secret one', 'secret text');
        note('plain', 'words');
        await loadNotes();
        await zkEnsureUnlocked('x');
        const seals = state.notes.map(P.sealsLink);
        await elsewhere('secret two', 'secret later', id, 2);           // saved on another device since
        const read = async (one) => {
            const got = await lib.openNoteLink(Buffer.from(one.sealed.text, 'base64'), one.key, { linkId: one.id });
            return [got.title, got.text, got.message];
        };
        const made = await read(await P.sealLink(id, 'for you'));
        const plain = await read(await P.sealLink(ME, ''));
        // An older version is shared only after the person was told; one that does not open, or is gone, not at all.
        await zkEnsureUnlocked('x');
        await elsewhere('secret one', 'secret text', id, 1);
        const older = [await P.sealLink(id, ''), t.asked.slice()];
        t.answers['Share this version?'] = true;
        older.push(await read(await P.sealLink(id, '')));
        server.notes.get(id).revision = 9;
        const broken = await refused(() => P.sealLink(id, ''));
        server.notes.delete(id);
        const gone = await refused(() => P.sealLink(id, ''));
        const words = [P.whoReadsLink(true), P.whoReadsLink(false)];
        server.policy.choice = 'later';
        await loadNotes();
        return { seals, made, plain, older, broken, gone, words, off: [P.sealsLink(state.notes[0]),
            P.sealsLink({ encrypted: true })], sent: server.sent.length };
    },

    async another_note_does_not_stand_in_for_the_one_asked_for() {
        const id = await elsewhere('for the visitor', 'words');
        const other = await elsewhere('secret one', 'secret text');
        await loadNotes();
        await zkEnsureUnlocked('x');
        server.notes.set(id, server.notes.get(other));
        try {
            const one = await P.sealLink(id, '');
            const got = await lib.openNoteLink(Buffer.from(one.sealed.text, 'base64'), one.key, { linkId: one.id });
            return `shared: ${got.title}`;
        } catch (error) { return error.message; }
    },

    async a_lock_takes_the_links_away_too() {
        await loadNotes();
        await zkEnsureUnlocked('x');
        const made = await EncryptedLinks.make({ title: 'secret', body: 'secret' }, '', zk.privateKey);
        const link = { id: made.id, encrypted: true, sealed: { key: made.sealed.key, text: made.sealed.text } };
        state.noteLinks = [link];
        lock();
        t.refuse = true;
        const cancelled = [await P.readableLink(link), t.said.slice()];
        t.refuse = false;
        const read = await P.readableLink(link);
        by('note-link-snapshot-title').textContent = by('note-link-snapshot-body').textContent = read.title;
        by('note-public-link-value').value = state._lastPublicLinkUrl = 'https://vault/l/x#' + made.key;
        by('note-link-snapshot-modal').classList.add('active');
        by('note-public-link-modal').classList.add('active');
        const shown = () => [EncryptedLinks.view(link).title, by('note-link-snapshot-title').textContent,
            by('note-link-snapshot-body').textContent, by('note-public-link-value').value, state._lastPublicLinkUrl,
            document.querySelectorAll('.modal.active').length];
        const before = shown();
        lock();
        t.said = [];
        const wrong = { ...link, sealed: { ...link.sealed, key: link.sealed.key.slice(0, -4) + 'AAAA' } };
        return { cancelled, before, after: shown(), wrong: [await P.readableLink(wrong), t.said], button: [
            by('notes-lock-btn').hidden, by('notes-lock-btn').textContent] };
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
        work.goesOn = true;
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
