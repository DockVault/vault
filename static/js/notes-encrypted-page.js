/*
 * The notes page's side of encrypted notes: when the passphrase is asked for, how a list fills in as it opens, the
 * question whether to encrypt, and what a save sends. What was opened is kept by static/js/notes-encrypted.js.
 *
 * app.js calls it: policyIs() with the server's answer (GET /zk-enabled), keyIs(), keyOpened() and keyLocked() as the
 * account key comes and goes, signedOut(), drawn() after each drawing of the lists and came() when the person came to
 * Notes. follow.js calls forgetLate() with a list it asked for by itself.
 *
 * Going to Notes asks for the passphrase once in a tab, and only where an encrypted note is listed. A person who
 * closes that dialog sees which notes are encrypted and a button to unlock. Nothing here asks in the background.
 *
 * The answers that decide who can read a note are the person's, given in this browser, and not the server's word for
 * them: which readable notes are encrypted afterwards, and whether a new note goes out readable once they chose to
 * encrypt.
 *
 * Uses app.js's functions at call time; loaded before it.
 */
'use strict';

const NotesPage = (() => {
    const FOR_NOTES = 'Enter your encryption passphrase to open your notes.';
    const FOR_ALL = 'Enter your encryption passphrase to keep your notes for yourself.';
    const FOR_LINK = 'Enter your encryption passphrase to share this note.';
    const FOR_SAVING = 'Enter your encryption passphrase to save this note.';
    const FIRST = 5;                // titles that a question shows at once
    const COUNTS = 'From then on, a note counts as written by you.';
    const NOT_THESE = 'Administrators can still read copies and public links you made before, and backups made before.';
    // What is typed for a link, and its address.
    const LINK_FIELDS = ['note-public-message', 'note-public-pin', 'note-public-password', 'note-public-link-value'];
    const NOTHING = Object.freeze({ offered: false, choice: null, max_chars: 0, readable: 0, encrypted: 0 });

    let policy = NOTHING;
    let choosing = null;            // their answer, while it is on its way to the server
    let askedForKey = false;        // this tab has asked for the passphrase by itself, or was locked since
    let askedToEncrypt = false;     // and whether to encrypt
    let askedForOld = false;        // and that the notes that are readable still be encrypted
    let opening = false;
    let again = false;              // rows came while others were being opened
    let trouble = false;            // the browser itself could not: not tried again by a mere drawing
    let unasked = false;            // who sent some of them could not be looked up: tried at the next visit to Notes

    const byId = (id) => document.getElementById(id);
    const unlocked = () => typeof zkKeyUnlocked === 'function' && zkKeyUnlocked();
    const rows = () => [].concat(state.notes || [], state.notesReceived || []);
    const links = () => state.noteLinks || [];
    const count = (many, one, more) => (many === 1 ? one : more);
    const onPage = () => { const s = byId('notes-section'); return !!s && s.classList.contains('active'); };
    const cancelled = (error) => /cancel/i.test((error && error.message) || '');

    function told(error, otherwise) {
        if (cancelled(error)) return;
        showError(isCodedCryptoError(error) ? safeMessageForCode(error.code, 'unlock')
            : (error && error.message) || otherwise);
    }

    // ---- what the server says ---------------------------------------------------------------------------------

    function policyIs(answer) {
        policy = answer && typeof answer === 'object' ? { ...NOTHING, ...answer } : NOTHING;
        sayWhoReads();
    }

    async function readPolicy() {
        const answer = await apiRequest('/zk-enabled', { silent: true });
        policyIs(answer && answer.notes_encryption);
    }

    // Whether the vault takes encrypted notes now; where it cannot be asked, as it was last known.
    async function offersNow() {
        try { await readPolicy(); } catch (_) { /* as it was */ }
        return policy.offered;
    }

    // Before anything readable goes out: what the person chose holds from their answer on, not from the moment the
    // server has it, and also where they gave it in another tab or on another device since. Where that cannot be found
    // out, `nothing` says what did not happen.
    async function whatHolds(nothing) {
        if (choosing) {
            try {
                await choosing;
            } catch (_) {
                if (!sealsNew()) throw new Error(`Your answer about your notes could not be saved. ${nothing}`);
            }
        }
        if (sealsNew()) return;
        try {
            await readPolicy();
        } catch (_) {
            throw new Error(`The vault did not say who can read your notes. ${nothing}`);
        }
    }

    // The server refused to take something encrypted, because it was turned off since: the next try goes by that, and
    // asks before it sends anything readable.
    async function heardWhy(error) {
        if (!error || !['notes_encryption_off', 'notes_encryption_not_chosen'].includes(error.reason)) return;
        try { await readPolicy(); } catch (_) { /* refused again, then */ }
    }

    // Whether a note that is not encrypted yet becomes so when it is saved.
    const sealsNew = () => policy.offered && policy.choice === 'on';

    // ---- the key ----------------------------------------------------------------------------------------------

    // The private key, asked for where it is not open. Throws where the person thought better of it.
    async function key(why) {
        const mine = await zkEnsureUnlocked(why);
        if (!EncryptedNotes.canSeal()) {
            throw new Error('This browser cannot open or save notes that only you can read.');
        }
        return mine;
    }

    // The account's private key as text, while an unlock has it: what encrypts for it is worked out here. A browser
    // that cannot goes on without encrypted notes; the vaults open all the same.
    async function keyIs(pem, accountId) {
        try {
            await EncryptedNotes.holdKey(await eccLib().derivePublicKeyPEMFromPrivatePEM(pem), accountId);
        } catch (_) {
            EncryptedNotes.signedOut();
        }
    }

    function keyOpened() {
        trouble = unasked = false;
        if (Array.isArray(state.notes)) drawn();        // the cards fill in one by one: the keyboard stays where it is
        askWhetherToEncrypt().catch(() => { /* asked again at the next visit */ });
        encryptOld().catch(() => { /* asked again at the next visit */ });
    }

    // What was opened goes first, whatever becomes of the drawing: a lock and a sign-out go on in any case.
    // Who locked it is not asked for the passphrase at once again: there is a button.
    function keyLocked() {
        askedForKey = true;
        EncryptedNotes.forget();
        EncryptedLinks.forget();
        try {
            forgetLate();
            ['note-link-snapshot-modal', 'note-public-link-modal'].forEach((id) => {
                const dialog = byId(id);
                if (dialog && links().some((l) => l.encrypted)) dialog.classList.remove('active');
            });
            forgetLinkShown();
            forgetEditor();
            forgetQuestion();
            forgetSearch();
            const view = byId('note-view-modal');
            if (view && rows().some((n) => n.encrypted)) {
                renderNoteView();                   // also where it is closed: its text is still in the page
                view.classList.remove('active');
            }
            if (Array.isArray(state.notes)) renderNotes();
        } catch (_) { /* drawn again when the page is opened */ }
        /^/.test('');                               // the browser keeps the last text that a pattern was tried on
    }

    // The notes among `list` that became encrypted since the server was asked for it, in this tab or another: they
    // stand there readable, and lose their words. Answers their ids. What an editor has of one is saved encrypted.
    function forgetLate(list = state.notes || []) {
        const these = EncryptedNotes.late(list);
        these.forEach((n) => Object.assign(n, { encrypted: true, sealed: null, title: '', body: '' }));
        const ids = these.map((n) => n.id);
        const edited = state.noteEdited;
        if (edited && ids.includes(edited.id)) {
            edited.sealed = true;
            sayWhoReads();
        }
        return ids;
    }

    // Another tab encrypted a note, or opened one: what this one still shows of it goes at once, and once the other is
    // through, the server is asked for them as they are now.
    let soon = null;
    function anotherTabWrote() {
        const ids = forgetLate();
        if (!ids.length) return;
        fillIn(ids);
        if (ids.includes(state.noteViewId)) renderNoteView();       // also where it is closed
        sayState();
        drawLock();
        clearTimeout(soon);
        soon = setTimeout(async () => {
            try {
                asListed((await wholeList('/notes', 'notes', { silent: true })).filter((n) => n.encrypted));
            } catch (_) { /* they are there when Notes is opened again */ }
        }, 1000);
    }
    window.addEventListener?.('storage', (event) => { if (event.key === EncryptedNotes.seenKey()) anotherTabWrote(); });

    // An open editor stays with what was typed in it, which is asked for the key when it is saved. One in which nothing
    // was changed only shows an encrypted note, and goes; one that is closed keeps no text, whoever closed it.
    function forgetEditor() {
        const editor = byId('note-editor-modal');
        const fields = ['note-editor-title-input', 'note-editor-body-input'].map(byId);
        if (!editor || fields.includes(null)) return;
        const edited = state.noteEdited;
        if (editor.classList.contains('active')) {
            if (!edited || !edited.sealed || !edited.id || edited.saving) return;
            if (fields.some((field, i) => field.value !== edited.began[i])) return;
            editor.classList.remove('active');
        }
        state.noteEdited = null;
        fields.forEach((field) => { field.value = ''; });
    }

    // The words of the search, which can be a title's.
    function forgetSearch() {
        if (!rows().concat(links()).some((n) => n.encrypted)) return;
        state.notesQuery = '';
        if (byId('notes-search')) byId('notes-search').value = '';
    }

    // Every dialog was closed: what was written in the notes' own ones does not wait in the page for the next lock.
    function dialogsClosed() {
        try {
            if (!state.noteEdited || !state.noteEdited.saving) forgetEditor();      // a save that fails has it still
            const form = byId('note-public-link-modal');
            if (!form || form.classList.contains('active')) return;
            state._lastPublicLinkUrl = '';
            LINK_FIELDS.forEach((id) => { if (byId(id)) byId(id).value = ''; });
        } catch (_) { /* a lock empties them too */ }
    }

    // A question that names a note is taken back, and one that was answered leaves no title in the page.
    function forgetQuestion() {
        if (state.noteQuestion) settleConfirmModal();
        const dialog = byId('confirm-modal');
        if (dialog && !dialog.classList.contains('active')) writeConfirmModal('', '');
    }

    // The text of a copy and the address of a link, where the page last showed them. A link that is still being made
    // is not shown in its form any more: it is under Shared.
    function forgetLinkShown() {
        const form = state.noteLinkForm;
        if (form && form.sealed) {
            state.noteLinkForm = null;
            byId('note-public-link-modal').classList.remove('active');
            LINK_FIELDS.forEach((id) => { if (byId(id)) byId(id).value = ''; });
        } else if (!links().some((l) => l.encrypted)) return;
        state._lastPublicLinkUrl = '';
        const address = byId('note-public-link-value');
        if (address) address.value = '';
        ['note-link-snapshot-title', 'note-link-snapshot-body'].forEach((id) => {
            if (byId(id)) byId(id).textContent = '';
        });
    }

    function signedOut() {
        EncryptedNotes.signedOut();
        EncryptedLinks.forget();
        clearTimeout(soon);
        policy = NOTHING;
        choosing = null;
        askedForKey = askedToEncrypt = askedForOld = again = trouble = unasked = false;
        if (byId('notes-go-on')) byId('notes-go-on').hidden = true;
        ['notes-state', 'notes-readable-again'].forEach((id) => {
            const said = byId(id);
            if (!said) return;
            said.replaceChildren();
            said.dataset.many = '';
        });
    }

    // The button beside "New note": Lock or Unlock, for a person who has an encrypted note.
    function drawLock() {
        const button = byId('notes-lock-btn');
        if (!button) return;
        button.hidden = ![].concat(rows(), links()).some((n) => n.encrypted) && !toDo().length;
        const open = unlocked();
        button.replaceChildren(_svgIcon(open ? 'unlock' : 'lock', 'icon-sm'), open ? ' Lock' : ' Unlock');
        button.title = open ? 'Lock your notes and zero-knowledge vaults' : 'Open your notes';
        if (!button.dataset.wired) {
            button.dataset.wired = '1';
            button.addEventListener('click', () => {
                if (unlocked()) zkLockAllVaults();
                else unlock();
            });
        }
    }

    async function unlock() {
        try {
            await key(FOR_NOTES);
        } catch (error) {
            told(error, 'Your notes could not be unlocked.');
        }
    }

    // ---- opening ----------------------------------------------------------------------------------------------

    // Without the senders, what others sent stays closed, and one's own opens.
    const toOpen = () => rows().filter((n) => EncryptedNotes.isClosed(n)
        && !(unasked && (state.notesReceived || []).includes(n)));

    function drawn() {
        followWork();
        drawLock();
        const may = unlocked() && EncryptedNotes.canSeal() && !trouble;
        if (may && (toOpen().length || links().some(EncryptedLinks.isClosed))) openAll();
        else if (!opening) sayState();
    }

    // Notes this browser knows as encrypted, and that came without: who did not do it themselves should know.
    function sayReadableAgain() {
        const box = byId('notes-readable-again');
        if (!box) return;
        const these = () => rows().filter(EncryptedNotes.lostIt);
        const many = these().length;
        const own = () => these().filter((n) => (state.notes || []).includes(n));
        const mine = own().length;
        const drawnFor = many ? `${many} ${mine} ${policy.offered}` : '';
        box.hidden = !many;
        if (box.dataset.many === drawnFor) return;
        box.dataset.many = drawnFor;
        if (!many) { box.replaceChildren(); return; }
        const press = (label, run) => {
            const button = _el('button', 'btn btn-secondary btn-sm', label);
            button.type = 'button';
            button.addEventListener('click', run);
            return button;
        };
        const it = count(many, 'it', 'them');
        box.replaceChildren(paragraph(`Administrators can read ${count(many, '1 note', `${many} notes`)} that only you `
            + 'could read before. That is right if you changed this on another device, or if the vault was put back to '
            + `an older backup. If neither is so, do not trust what is in ${it}.`),
        ...(policy.offered && mine ? [press(count(mine, 'I looked at it, keep it for myself again',
            `I looked at them, keep these ${mine} for myself again`), () => encryptAgain(own())), ' '] : []),
        press(count(many, 'Leave it as it is', 'Leave them as they are'), () => {
            these().forEach(EncryptedNotes.accept);
            renderNotes();
        }));
    }

    // The person looked at these notes, which the server sent without their encryption: a yes for them as they are now.
    async function encryptAgain(notes) {
        if (!await mayWrite(FOR_ALL)) return;
        notes.forEach(EncryptedNotes.accept);
        await EncryptedNotes.sayYes(notes);
        try {
            await startAgain();
        } catch (error) {
            told(error, 'The vault could not be reached. Try again.');
        }
        renderNotes();
    }

    // What the person said yes to and is still readable, without what could not be encrypted.
    const toDo = () => EncryptedNotes.toDo(state.notes || []).filter((n) => !leftOut().has(n.id));
    const leftOut = () => (typeof NotesTakeOver === 'undefined' ? new Map() : NotesTakeOver.leftOut());

    // Whether the rest is encrypted without the person doing anything: the runner is at it, or looks again later.
    const goesOn = () => typeof ClientTasks !== 'undefined' && ClientTasks.state().goesOn;

    function sayToDo() {
        const many = sealsNew() ? toDo().length : 0;
        const stands = !!many && unlocked() && !goesOn();
        const button = byId('notes-go-on');
        if (button) {
            button.hidden = !stands;
            if (!button.dataset.wired) {
                button.dataset.wired = '1';
                button.addEventListener('click', goOn);
            }
        }
        return !many ? '' : `Administrators can still read ${count(many, '1 note', `${many} notes`)}.${stands ? ''
            : unlocked() ? ' This changes by itself while the page is open.' : ' Unlock to change that.'}`;
    }

    // The person pressed for the rest, after it stopped.
    async function goOn() {
        try {
            if (await mayWrite(FOR_ALL)) await encryptRest(true);
        } catch (error) {
            told(error, 'The vault could not be reached. Try again.');
        }
    }

    // What is said of the work follows it: also where it stops long after the lists were drawn.
    let went = null;
    function followWork() {
        if (went !== null || typeof ClientTasks === 'undefined') return;
        went = goesOn();
        ClientTasks.subscribe((now) => {
            if (now.goesOn === went) return;
            went = now.goesOn;
            if (state.notes) sayState();
        });
    }

    function sayState() {
        sayReadableAgain();
        const said = byId('notes-state');
        if (!said) return;
        const closed = rows().filter(EncryptedNotes.isClosed).length;
        // A search looks at the titles there are: one that is not open yet is not found.
        const text = !closed ? '' : opening ? 'Opening your notes\u2026'
            : unlocked() && unasked ? 'The vault could not say who sent you some notes. Open Notes again to try again.'
            : unlocked() ? 'Some notes could not be opened in this browser.'
                : closed === 1 ? '1 note is locked. Unlock it to read and search it.'
                    : `${closed} notes are locked. Unlock them to read and search them.`;
        const all = [text, sayToDo(), sayLeftOut()].filter(Boolean).join(' ');
        if (said.textContent !== all) said.textContent = all;
        said.hidden = !all;
    }

    // The notes that could not be encrypted when the others were (static/js/notes-takeover.js), and which.
    function sayLeftOut() {
        const why = leftOut();
        const still = rows().filter((n) => !n.encrypted && why.has(n.id));
        const closed = still.filter((n) => why.get(n.id) === 'unreadable').length;
        const names = still.filter((n) => why.get(n.id) !== 'unreadable')
            .map((n) => `\u201c${n.title || 'Untitled note'}\u201d`);
        const which = names.slice(0, 5).join(', ') + (names.length > 5 ? ` and ${names.length - 5} more` : '');
        return [!names.length ? '' : `${count(names.length, '1 note', `${names.length} notes`)} could not be changed, `
            + `so administrators can still read ${count(names.length, 'it', 'them')}: ${which}.`,
        !closed ? '' : `${count(closed, '1 note does not open and was left as it is',
            `${closed} notes do not open and were left as they are`)}. Tell your administrator.`,
        ].filter(Boolean).join(' ');
    }

    const cardOf = (id) => document.querySelector(`#notes-section [data-note-id="${CSS.escape(id)}"]`);

    // Those on the screen first, the rest in the order of the lists.
    function inOrder(notes) {
        const seen = (note) => {
            const box = cardOf(note.id) && cardOf(note.id).getBoundingClientRect();
            return !!box && box.height > 0 && box.bottom > 0 && box.top < window.innerHeight;
        };
        const first = notes.filter(seen);
        const taken = new Set(first);
        return first.concat(notes.filter((n) => !taken.has(n)));
    }

    async function openAll() {
        if (opening) { again = true; return; }
        opening = true;
        sayState();
        try {
            do {
                again = false;
                try {
                    await EncryptedNotes.open(inOrder(toOpen()), zkState.privateKey, fillIn);
                } catch (error) {
                    if (!error || !error.lookUp) throw error;
                    unasked = true;                             // the line above the lists says it
                }
                await EncryptedLinks.open(links(), zkState.privateKey, () => renderNotes());
            } while (again && unlocked());
        } catch (error) {
            trouble = true;
            told(error, 'Your notes could not be opened.');
        } finally {
            opening = false;
            sayState();
        }
    }

    // The cards of what was just opened, each where it stands; with a search the lists change, so they are drawn whole.
    function fillIn(ids) {
        if ((state.notesQuery || '').trim()) {
            renderNotes();
        } else {
            const opened = new Set(ids);
            [[state.notes, false], [state.notesReceived, true]].forEach(([list, received]) => (list || [])
                .filter((n) => opened.has(n.id)).forEach((n) => {
                    const card = cardOf(n.id);
                    if (!card) return;
                    const held = card.contains(document.activeElement);
                    const fresh = _noteCard(EncryptedNotes.view(n), received);
                    card.replaceWith(fresh);
                    if (held) fresh.querySelector('button').focus({ preventScroll: true });
                }));
        }
        const view = byId('note-view-modal');
        if (view && view.classList.contains('active')) renderNoteView();
    }

    // `note` as it is to be shown, opened where the key is open; the passphrase is asked for only when `ask`. Null when
    // it stays closed: the person was told why, or did not want to.
    async function readable(note, ask = true) {
        if (EncryptedNotes.isClosed(note)) {
            if (!ask && !unlocked()) return null;
            try {
                await EncryptedNotes.open([note], ask ? await key(FOR_NOTES) : zkState.privateKey);
            } catch (error) {
                told(error, 'The note could not be opened.');
                return null;
            }
        }
        const shown = EncryptedNotes.view(note);
        return shown.sealedState === 'closed' ? null : shown;       // locked again meanwhile
    }

    // ---- links ------------------------------------------------------------------------------------------------

    // One's own link as it is to be shown, with the passphrase asked for where it is needed. Null where it stays
    // closed.
    async function readableLink(link) {
        if (EncryptedLinks.isClosed(link)) {
            try {
                await EncryptedLinks.open([link], await key(FOR_NOTES));
            } catch (error) {
                told(error, 'The link could not be opened.');
                return null;
            }
        }
        const shown = EncryptedLinks.view(link);
        if (shown.sealedState === 'failed') {
            showError(wordsForLink(shown));
            return null;
        }
        return shown.sealedState ? null : shown;
    }

    const wordsForLink = (shown) => (shown.sealedState !== 'failed' ? ''
        : /_UNSUPPORTED$/.test(shown.failed) ? 'This link was made by a newer version of DockVault than this page. '
            + 'Reload the page or update the DockVault desktop app.'
            : 'This link does not open any more. Make a new one.');

    // Whether a link to `note` is made encrypted: where the note is, and where the person wants their notes to be.
    const sealsLink = (note) => !!(note && note.encrypted) || sealsNew();

    // Under the name of who is sent a copy: who can read it.
    const whoReadsCopy = (encrypted) => (encrypted ? 'Only you and the person you choose can read this copy.'
        : whoReads(false) ? 'Administrators can read this copy.' : '');

    // Under the form for a link, and on the card of one: who can read the copy. '' where nobody was ever offered
    // anything else.
    const whoReadsLink = (encrypted) => (encrypted
        ? 'Only people who have the whole link can read this copy. The browser that opens it keeps the link in its '
            + 'history: for a shared computer, set a PIN, an end date or a number of views.'
        : whoReads(false) ? 'Administrators can read this copy.' : '');

    // What goes into the request that shares note `id` encrypted, and `key`, for the address. Null where the person was
    // told why not, or thought better of it. The note is read again: the copy is of what it is now.
    async function sealLink(id, message) {
        const mine = await key(FOR_LINK);
        const note = await _noteFromServer(id);
        if (!note) throw new Error('This note was deleted.');
        const shown = await readable(note);
        if (!shown) return null;
        if (shown.sealedState) throw new Error(wordsFor(shown));
        if (shown.older && !await showConfirm(wordsForOlder(shown), 'Share this version?', null, 'Share it')) {
            return null;
        }
        return EncryptedLinks.make(shown, message, mine);
    }

    // What stands where the text of a note would, that has none to show.
    function wordsFor(shown) {
        if (shown.sealedState !== 'failed') return '';
        if (/_UNSUPPORTED$/.test(shown.failed)) {
            return 'This note was saved by a newer version of DockVault than this page. Reload the page or update the '
                + 'DockVault desktop app.';
        }
        if (shown.sent) return 'This note could not be checked, so it is not shown.';
        // Damage shows at the note's key first. Which key it was made for only the server says.
        if (shown.otherKey) {
            return 'This note does not open. The vault says that it was saved before you set up your passphrase anew.';
        }
        return shown.keyNamed ? 'This note is damaged or somebody changed it, so it does not open.'
            : 'This note does not open. It is damaged, or it was saved before you set up your passphrase anew.';
    }

    function wordsForOlder(shown) {
        if (!shown.older) return '';
        if (shown.older === 'readable') return 'Administrators can read this note. Only you could read it before.';
        const when = shown.savedAt ? ` This one was saved on ${new Date(shown.savedAt).toLocaleString()}.` : '';
        return `${shown.older === 'older' ? 'This is an older version of this note than the one you last opened here.'
            : 'This is another version of this note than the one you last opened here.'}${when}`;
    }

    // Asked before the person edits a version that is not the one this browser knows.
    const wordsBeforeEdit = (shown) => `${wordsForOlder(shown)} ${shown.older === 'readable'
        ? 'If you change and save it, you go on from what stands here.'
        : 'If you change and save it, this version replaces the later one.'}`;

    // The person was told that this version is an older or another one, and goes on with it.
    const accept = (note) => EncryptedNotes.accept(note);

    // ---- saving -----------------------------------------------------------------------------------------------

    // Before an editor opens whose text will be encrypted: so that nobody writes what they cannot save.
    async function mayWrite(why = FOR_SAVING) {
        try {
            await key(why);
            return true;
        } catch (error) {
            told(error, 'Your notes could not be unlocked.');
            return false;
        }
    }

    // The title and text as they are kept: what an encrypted note holds is cleaned here, as the server cannot.
    function kept(typed, sealed) {
        return sealed ? EncryptedNotes.cleaned(typed.title, typed.body, policy.max_chars) : typed;
    }

    // Under an editor's text: who will be able to read it. Nothing where nobody was ever offered anything else.
    function whoReads(sealed) {
        if (sealed || sealsNew()) return 'Only you can read this note.';
        return policy.offered || policy.encrypted > 0 || EncryptedNotes.saidYes()
            ? 'Administrators can read this note.' : '';
    }

    // Said again when the choice changes: a save goes by what holds then, not by what held when the editor opened.
    function sayWhoReads() {
        const line = byId('note-editor-who');
        if (!line) return;
        line.textContent = state.noteEdited ? whoReads(state.noteEdited.sealed) : '';
        line.hidden = !line.textContent;
    }

    // The person chose in this browser to encrypt their notes, and the server says something else: before the first
    // note goes out readable, it is their word that counts.
    async function readableAfterAll() {
        const sure = await showConfirm(`You chose that only you can read your notes. ${policy.offered
            ? 'This was turned off, which is right if you did so on another device.'
            : 'That is not possible here at the moment.'} Saved now, administrators can read this note.`,
        'Save this note so that administrators can read it?', null, 'Save it');
        if (!sure) throw new Error('Nothing was saved. What you typed is still in the editor.');
        EncryptedNotes.sayNo();
    }

    // Whether an answer that did not come, or an error of the server's own, leaves open what became of the request.
    const unsaid = (error) => !(error && error.status >= 400 && error.status < 500);

    // The words as the server keeps them in a readable note; it would have refused those that cannot be.
    function asStored(typed) {
        try {
            return EncryptedNotes.cleaned(typed.title, typed.body, 0);
        } catch (_) {
            return null;
        }
    }

    // The request that saves `typed` over the note an editor was opened with, or as a new one. Resolves to the server's
    // answer. Where none came, `edited.lost` says what was sent: it may be there all the same.
    async function sendOnce(edited, typed) {
        if (!edited.sealed) await whatHolds('Nothing was saved. What you typed is still in the editor.');
        const isNew = !edited.id;
        const sealed = !!edited.sealed || sealsNew();
        if (!sealed && EncryptedNotes.saidYes()) await readableAfterAll();
        // An encrypted note's id is chosen here, once for the editor: it is part of what is encrypted.
        if (sealed && isNew && !edited.newId) edited.newId = crypto.randomUUID();
        const id = edited.id || edited.newId;
        const next = isNew ? 1 : edited.revision + 1;
        const from = isNew ? {} : { revision: edited.revision };
        let body = { ...typed, ...from };
        let made = null;
        let text = null;
        if (sealed) {
            const mine = await key(FOR_SAVING);         // open already, or asked for now: what was typed stays
            text = kept(typed, true);
            made = await EncryptedNotes.seal(text, id, next, mine);
            body = isNew ? { id, sealed: made.sealed }
                : { ...from, sealed: made.sealed, ...(edited.hash ? { was_sha256: edited.hash } : {}) };
        }
        let answer;
        try {
            answer = await apiRequest(isNew ? '/notes' : `/notes/${id}`,
                { method: isNew ? 'POST' : 'PATCH', body: JSON.stringify(body) });
            // An answer about another note or number than this was encrypted for says nothing of this save, nor does
            // one that names the note in another way.
            if (!answer || !EncryptedNotes.orderly([answer])
                || (made && !(answer.id === id && answer.revision === next))) {
                throw new Error('No clear answer came. Save again: the page looks first whether the note is saved.');
            }
        } catch (error) {
            if (id && unsaid(error)) edited.lost = { id, revision: next, made, text: text || asStored(typed), typed };
            throw error;
        }
        if (made) {
            EncryptedNotes.saved(id, next, made, text);
            edited.hash = made.hash;
        }
        return answer;
    }

    // The save whose answer was lost, where the server has it: number and text are asked for, never taken as read. The
    // editor then goes on from it.
    async function foundLost(edited) {
        const { lost } = edited;
        const there = await _noteFromServer(lost.id);
        const same = !!there && there.revision === lost.revision && (lost.made
            ? !!there.sealed && there.sealed.key === lost.made.sealed.key
                && await EncryptedNotes.hashOf(there) === lost.made.hash
            : !!lost.text && !there.encrypted && there.body === lost.text.body && there.title === lost.text.title);
        edited.lost = null;
        if (!same) return null;
        Object.assign(edited, { id: there.id, revision: there.revision, sealed: !!lost.made,
            hash: lost.made ? lost.made.hash : '' });
        if (lost.made) EncryptedNotes.saved(there.id, there.revision, lost.made, lost.text);
        const again = (typed) => typed.title === lost.typed.title && typed.body === lost.typed.body;
        return { there, again };
    }

    // What an editor holds is saved, encrypted or not. `edited`: {id, revision, sealed, hash} of the note it was opened
    // with (id null: a new one). An encrypted note stays encrypted whatever was chosen since; a readable one becomes
    // encrypted when the person has chosen so.
    async function send(edited, typed) {
        const once = () => sendOnce(edited, typed);
        const { lost } = edited;
        if (lost) {
            const found = await foundLost(edited);
            if (found && found.again(typed)) return found.there;
        }
        try {
            return await once();
        } catch (error) {
            if (lost && error && ['note_changed', 'note_id_taken'].includes(error.reason)) {
                // It arrived after it was asked for: the refusal is this editor's own save.
                edited.lost = lost;
                const found = await foundLost(edited);
                if (found) return found.again(typed) ? found.there : once();
            }
            if (error && error.reason === 'note_encrypted') {
                // It became encrypted since the editor was opened, in the background or on another device. The number
                // it was opened with still decides whether its text is the same.
                edited.sealed = true;
            } else if (error && error.reason === 'note_id_taken' && !edited.id) {
                edited.newId = null;        // somebody else's, or changed since: this one gets an id of its own
            } else {
                await heardWhy(error);
                throw error;
            }
            return once();
        }
    }

    // ---- whether to encrypt -----------------------------------------------------------------------------------

    function somethingOpen() {
        return !!document.querySelector('.modal.active, .call-stage:not(.is-mini)');
    }

    async function choose(choice) {
        const told = apiRequest('/notes/encryption-choice', { method: 'PUT', body: JSON.stringify({ choice }) })
            .then((answer) => {
                if (choosing !== told) return;          // signed out, or answered again since
                policyIs(answer);
                if (choice !== 'on') EncryptedNotes.sayNo();
            });
        choosing = told;
        try {
            await told;
        } finally {
            if (choosing === told) choosing = null;
        }
    }

    // Once for each person: the answer is kept on the account. Closed without one, it is asked in another visit.
    async function askWhetherToEncrypt() {
        if (askedToEncrypt || !policy.offered || policy.choice !== null) return;
        if (!onPage() && !(policy.readable > 0)) return;
        if (somethingOpen()) return;
        askedToEncrypt = true;
        let old = null;
        try {
            old = await readableNow();
        } finally {
            askedToEncrypt = !!old && policy.offered && policy.choice === null && !somethingOpen();
        }
        if (askedToEncrypt) await ask(old);
    }

    // The person's own notes that are readable, as the server lists them now. What this browser knows as encrypted is
    // not among them: it is shown and said (wordsForOlder), and never encrypted again by itself.
    async function readableNow() {
        return (await wholeList('/notes', 'notes')).filter((n) => !n.encrypted && !EncryptedNotes.wasEncrypted(n));
    }

    const paragraph = (words) => _el('p', null, words);

    // A question about these readable notes, which it names: only the person can tell one that is not theirs. The
    // answer is an action's value, 'look' where they want to see the notes first, or null.
    function asked(notes, { before, after, ...rest }) {
        const names = notes.map((n) => _el('li', null, n.title || 'Untitled note'));
        const list = _el('ul', 'notes-encrypt-names');
        list.append(...names.slice(0, FIRST));
        // All of them can be read here: the order is the server's, and so is what stands behind the first few.
        const all = _el('button', 'btn btn-ghost btn-sm notes-encrypt-look', `Show all ${names.length} titles`);
        all.type = 'button';
        all.addEventListener('click', () => {
            list.replaceChildren(...names);
            all.remove();
            list.tabIndex = 0;
            list.focus();
        });
        const link = _el('button', 'btn btn-ghost btn-sm notes-encrypt-look',
            'Something here you did not write? Look at it before you go on.');
        link.type = 'button';
        const dialog = Dialogs.build({ ...rest, body: [...before, ...(notes.length
            ? [list, ...(names.length > FIRST ? [all] : []), link, paragraph(COUNTS), paragraph(NOT_THESE)] : []),
        ...after] });
        link.addEventListener('click', () => dialog.close('look'));
        return dialog.result;
    }

    function look() {
        if (onPage()) return;
        closeModal();
        navigateToSection('notes');
    }

    // `old`: the readable notes there are. The yes is for these and for what is written from now on.
    async function ask(old) {
        const many = old.length;
        const answer = await asked(old, {
            id: 'notes-encrypt-modal', title: 'Keep your notes for yourself?',
            before: [paragraph('Administrators can then no longer read them.'),
                ...(many ? [paragraph(`This also goes for ${count(many, 'the note', `the ${many} notes`)} you `
                    + 'have:')] : [])],
            after: [paragraph('If you lose your passphrase and your recovery file, your notes are lost.')],
            actions: [{ label: 'Not now', value: 'later' }, { label: 'Save a recovery file first', value: 'recovery' },
                { label: 'Keep my notes for myself', value: 'on', primary: true }],
        });
        if (answer === 'recovery') {
            askedToEncrypt = false;         // asked again at the next visit to Notes
            openEncryptionKeyModal();
        } else if (answer === 'look') {
            askedToEncrypt = !onPage();     // the same, but not over the list they are sent to
            look();
        } else if (answer) {
            await turn(answer, old);
        }
    }

    async function turn(choice, old) {
        try {
            await choose(choice);
        } catch (error) {
            told(error, 'Your answer could not be saved.');
            return;
        }
        if (choice !== 'on') return;
        await EncryptedNotes.sayYes(old);
        showSuccess('From now on only you can read the notes you write');
        askedForOld = true;             // the answer itself started it
        if (await mayWrite(FOR_ALL)) encryptThem();
    }

    // Those the person said yes to, in the background; the page says how many there are.
    function encryptThem() {
        drawn();
        clientTasksAt('unlock');
    }

    // The person came to Notes and the lists are there.
    async function came() {
        if (!onPage()) return;
        if (unasked) {
            unasked = false;
            drawn();
        }
        if (!unlocked() && !askedForKey && rows().some((n) => n.encrypted)) {
            askedForKey = true;
            await unlock();
        }
        try {
            await askWhetherToEncrypt();
            await encryptOld();
        } catch (_) { /* the list a question needs did not come: asked at the next visit */ }
    }

    // Notes that are readable although the person wants them encrypted, looked for once in a tab while the key is open.
    async function encryptOld() {
        if (!sealsNew() || !unlocked()) return;
        if (!EncryptedNotes.saidYes()) await EncryptedNotes.sayYes([]);     // said on another device
        if (askedForOld || !(policy.readable > 0)) return;
        askedForOld = true;
        let asked = false;
        try {
            asked = await encryptRest();
        } finally {
            askedForOld = asked;
        }
    }

    // The choice said again starts the task for the readable notes there are.
    async function startAgain() {
        await choose('on');
        encryptThem();
    }

    // Those that were there at the person's yes, left when they locked or closed the page, go on at once. Any other,
    // written by an older page or on another device, or put there by the server, waits for a yes that names how many
    // there are. False where that could not be asked now. `anyway`: the person pressed for it.
    async function encryptRest(anyway = false) {
        const old = await readableNow();
        const agreed = await EncryptedNotes.agreed(old);
        const others = old.filter((n) => !agreed.includes(n));
        if (agreed.length) await startAgain();
        if (!others.length) {
            if (anyway && !agreed.length) {
                showWarning('What is left was yours alone before. On the Notes page you can look at it and keep it for '
                    + 'yourself again.');
            }
            return true;
        }
        if (!anyway) {
            if (await EncryptedNotes.wasPutOff(others)) return true;
            if (somethingOpen()) return false;
        }
        const answer = await askForOthers(others);
        if (answer === 'later') await EncryptedNotes.putOff(others);
        if (answer === 'look') look();
        if (answer !== 'on') return true;
        await EncryptedNotes.sayYes(others);
        await startAgain();
        return true;
    }

    function askForOthers(notes) {
        const many = notes.length;
        return asked(notes, {
            id: 'notes-encrypt-more-modal',
            title: count(many, 'Keep 1 more note for yourself?', `Keep ${many} more notes for yourself?`),
            before: [paragraph(`Administrators can read ${count(many, 'this note', 'these notes')}:`)],
            after: [],
            actions: [{ label: 'Not now', value: 'later' },
                { label: count(many, 'Keep it for myself', `Keep ${many} notes for myself`), value: 'on',
                    primary: true }],
        });
    }

    // Note `id` was just encrypted in the background, and `sealed` is what the server has: the page's own row says so
    // from this moment on.
    function tookOne(id, revision, sealed) {
        const row = (state.notes || []).find((n) => n.id === id && n.revision === revision && !n.encrypted);
        if (!row) return;
        Object.assign(row, { encrypted: true, sealed, title: '', body: '' });
        fillIn([id]);
        sayState();
        drawLock();
    }

    // The server's `rows` of encrypted notes, while that work goes on. One that stands readable on the page became
    // encrypted without this page hearing of it: the answer was lost, or another tab did it.
    function asListed(rows) {
        const now = new Map(rows.map((row) => [row.id, row]));
        const stale = (state.notes || []).filter((n) => (!n.encrypted || n.sealed === null) && now.has(n.id));
        if (!stale.length) return;
        stale.forEach((n) => Object.assign(n, now.get(n.id)));
        renderNotes();
    }

    // That work ended, whatever came of it: the key's page, where it is open, says how many are left. Not while a press
    // there is still at work, which draws it anew at its end: its buttons would be there again before that.
    function tookOver() {
        if (state.notes) sayState();
        const atWork = choiceIn && [...choiceIn.querySelectorAll('button')].some((button) => button.disabled);
        if (choiceIn && !atWork) redrawChoice(choiceIn).catch(() => {});
    }

    // ---- the encryption key's page ----------------------------------------------------------------------------

    // The line about notes under the key's own status, in `box`.
    let choiceIn = null;
    async function drawChoice(box) {
        choiceIn = box;
        try { await readPolicy(); } catch (_) { return; }
        const on = policy.choice === 'on';
        const some = policy.encrypted > 0;
        if (!policy.offered && !on && !some) return;
        const left = policy.readable;
        const own = count(policy.encrypted, '1 note', `${policy.encrypted} notes`);
        const words = !on ? (some ? `Only you can read ${own}. Administrators can read the notes you write from now on.`
            : 'Administrators can read your notes.')
            : left > 0 ? `Only you can read the notes you write from now on${some ? `, and ${own} you have` : ''}. `
                + `Administrators can still read ${count(left, '1 note', `${left} notes`)}.`
                : 'Only you can read your notes.';
        const row = _el('div', 'key-notes mt-md');
        row.appendChild(_el('p', 'text-sm', words));
        const press = (label, run) => {
            const button = _el('button', 'btn btn-secondary btn-sm', label);
            button.type = 'button';
            button.addEventListener('click', async () => {
                button.disabled = true;
                try { await run(); } finally { await redrawChoice(box); }
            });
            row.append(button, ' ');
        };
        const tried = (run) => async () => {
            try { await run(); } catch (error) { told(error, 'The vault could not be reached. Try again.'); }
        };
        if (!on && policy.offered) press('Keep my notes for myself', tried(async () => ask(await readableNow())));
        if (sealsNew() && left > 0) {
            const others = count(left, 'note', `${left} notes`);
            press(`Keep the other ${others} for myself`, tried(async () => {
                if (await mayWrite(FOR_ALL)) await encryptRest(true);
            }));
        }
        if (on || some) press(on ? 'Let administrators read my notes' : 'Let administrators read them', makeReadable);
        box.replaceChildren(row);
    }

    async function redrawChoice(box) {
        if (box.isConnected) await drawChoice(box);
    }

    // Every encrypted note of the person's own is opened and saved readable, one after the other. Stopped in the
    // middle it does not go on by itself: the key's page says how many are left, and has the button.
    async function makeReadable() {
        const sure = await showConfirm('Administrators will be able to read your notes again.',
            'Let administrators read your notes?', null, 'Let them read my notes');
        if (!sure) return;
        try {
            const mine = await key(FOR_NOTES);
            if (policy.choice === 'on') await choose('later');
            EncryptedNotes.sayNo();
            const notes = (await wholeList('/notes', 'notes')).filter((n) => n.encrypted);
            let left = 0;
            for (const note of notes) {
                if (!await oneReadable(note, mine)) left += 1;
            }
            if (left) {
                showWarning(left === 1 ? '1 note stays as it is: it could not be opened or was changed meanwhile.'
                    : `${left} notes stay as they are: they could not be opened or were changed meanwhile.`);
            } else {
                showSuccess('Administrators can read your notes again');
            }
        } catch (error) {
            told(error, 'Your notes could not be changed.');
        }
        if (state.notes && onPage()) await loadNotes();
    }

    async function oneReadable(note, mine) {
        const whose = currentUser.id;
        await EncryptedNotes.open([note], mine);
        const shown = EncryptedNotes.view(note);
        if (shown.sealedState === 'closed') throw new Error('Your notes were locked. Unlock them to go on.');
        if (shown.sealedState || shown.older) return false;     // an older version never replaces a later one
        try {
            await apiRequest(`/notes/${note.id}`, { method: 'PATCH', silent: true, body: JSON.stringify(
                { title: shown.title, body: shown.body, revision: note.revision, readable: true }) });
            EncryptedNotes.madeReadable(shown, whose);
            return true;
        } catch (error) {
            // Readable is what they wanted it to be, also where no answer says whether it is.
            if (unsaid(error)) EncryptedNotes.deleted(note.id, whose);
            if (error && error.status === 404) return true;         // deleted meanwhile: nothing is left of it
            if (error && error.status === 409) return false;
            throw error;
        }
    }

    return Object.freeze({
        policyIs, sealsNew, keyIs, keyOpened, keyLocked, signedOut, drawn, came, readable, wordsFor, wordsForOlder,
        wordsBeforeEdit, readableLink, wordsForLink, sealsLink, whoReadsLink, sealLink, whoReadsCopy, offersNow,
        key, unsaid, whatHolds, heardWhy,
        sayWhoReads, mayWrite, kept,
        send, drawChoice, accept, tookOne, tookOver, asListed, dialogsClosed, forgetLate,
    });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = NotesPage;
