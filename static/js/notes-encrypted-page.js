/*
 * The notes page's side of encrypted notes: when the passphrase is asked for, how a list fills in as it opens, the
 * question whether to encrypt, and what a save sends. What was opened is kept by static/js/notes-encrypted.js.
 *
 * app.js calls it: policyIs() with the server's answer (GET /zk-enabled), keyIs(), keyOpened() and keyLocked() as the
 * account key comes and goes, signedOut(), drawn() after each drawing of the lists and came() when the person came to
 * Notes.
 *
 * Going to Notes asks for the passphrase once in a tab, and only where an encrypted note is listed. A person who
 * closes that dialog sees which notes are encrypted and a button to unlock. Nothing here asks in the background.
 *
 * Uses app.js's functions at call time; loaded before it.
 */
'use strict';

const NotesPage = (() => {
    const FOR_NOTES = 'Enter your encryption passphrase to open your encrypted notes.';
    const FOR_ALL = 'Enter your encryption passphrase to encrypt your notes.';
    const FOR_SAVING = 'Enter your encryption passphrase to save this note encrypted.';
    const NOTHING = Object.freeze({ offered: false, choice: null, max_chars: 0, readable: 0, encrypted: 0 });

    let policy = NOTHING;
    let askedForKey = false;        // this tab has asked for the passphrase by itself
    let askedToEncrypt = false;     // and whether to encrypt
    let askedForOld = false;        // and that the notes that are readable still be encrypted
    let opening = false;
    let again = false;              // rows came while others were being opened
    let trouble = false;            // the browser itself could not: not tried again by a mere drawing

    const byId = (id) => document.getElementById(id);
    const unlocked = () => typeof zkKeyUnlocked === 'function' && zkKeyUnlocked();
    const rows = () => [].concat(state.notes || [], state.notesReceived || []);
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
    }

    async function readPolicy() {
        const answer = await apiRequest('/zk-enabled', { silent: true });
        policyIs(answer && answer.notes_encryption);
    }

    // Whether a note that is not encrypted yet becomes so when it is saved.
    const sealsNew = () => policy.offered && policy.choice === 'on';

    // ---- the key ----------------------------------------------------------------------------------------------

    // The private key, asked for where it is not open. Throws where the person thought better of it.
    async function key(why) {
        const mine = await zkEnsureUnlocked(why);
        if (!EncryptedNotes.canSeal()) throw new Error('Notes cannot be encrypted in this browser.');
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
        trouble = false;
        if (Array.isArray(state.notes)) drawn();        // the cards fill in one by one: the keyboard stays where it is
        askWhetherToEncrypt().catch(() => { /* asked again at the next visit */ });
        encryptOld().catch(() => { /* asked again after the next sign-in */ });
    }

    // What was opened goes first, whatever becomes of the drawing: a lock and a sign-out go on in any case.
    function keyLocked() {
        EncryptedNotes.forget();
        try {
            const view = byId('note-view-modal');
            if (view && rows().some((n) => n.encrypted)) {
                renderNoteView();                   // also where it is closed: its text is still in the page
                view.classList.remove('active');
            }
            if (Array.isArray(state.notes)) renderNotes();
        } catch (_) { /* drawn again when the page is opened */ }
    }

    function signedOut() {
        EncryptedNotes.signedOut();
        policy = NOTHING;
        askedForKey = askedToEncrypt = askedForOld = again = trouble = false;
        const said = byId('notes-state');
        if (said) said.textContent = '';
    }

    // The button beside "New note": Lock or Unlock, for a person who has an encrypted note.
    function drawLock() {
        const button = byId('notes-lock-btn');
        if (!button) return;
        button.hidden = !rows().some((n) => n.encrypted);
        const open = unlocked();
        button.replaceChildren(_svgIcon(open ? 'unlock' : 'lock', 'icon-sm'), open ? ' Lock' : ' Unlock');
        button.title = open ? 'Lock your encrypted notes and vaults' : 'Open your encrypted notes';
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

    function drawn() {
        drawLock();
        const may = unlocked() && EncryptedNotes.canSeal() && !trouble;
        if (may && rows().some(EncryptedNotes.isClosed)) openAll();
        else if (!opening) sayState();
    }

    function sayState() {
        const said = byId('notes-state');
        if (!said) return;
        const closed = rows().filter(EncryptedNotes.isClosed).length;
        // A search looks at the titles there are: one that is not open yet is not found.
        const text = !closed ? '' : opening ? 'Opening your notes\u2026'
            : unlocked() ? 'Some notes could not be opened in this browser.'
                : closed === 1 ? '1 note is encrypted. Unlock it to read and search it.'
                    : `${closed} notes are encrypted. Unlock them to read and search them.`;
        if (said.textContent !== text) said.textContent = text;
        said.hidden = !text;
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
                await EncryptedNotes.open(inOrder(rows().filter(EncryptedNotes.isClosed)), zkState.privateKey, fillIn);
            } while (again && unlocked());
        } catch (error) {
            trouble = true;
            told(error, 'Your encrypted notes could not be opened.');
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

    // What stands where the text of a note would, that has none to show.
    function wordsFor(shown) {
        if (shown.sealedState !== 'failed') return '';
        if (/_UNSUPPORTED$/.test(shown.failed)) {
            return 'This note was saved by a newer version of DockVault than this page. Reload the page or update the '
                + 'DockVault desktop app.';
        }
        // Damage shows at the note's key first, so the key is only named where the server says it was another one.
        return shown.otherKey ? 'This note was encrypted with an earlier encryption key of yours.'
            : 'This note is damaged or was changed on the server, so it does not open.';
    }

    function wordsForOlder(shown) {
        if (!shown.older) return '';
        const when = shown.savedAt ? ` This one was saved on ${new Date(shown.savedAt).toLocaleString()}.` : '';
        return `${shown.older === 'older' ? 'The server sent an older version of this note.'
            : 'The server sent another version of this note than the one you last opened here.'}${when}`;
    }

    // The person was told that this version is an older or another one, and goes on with it.
    const accept = (note) => EncryptedNotes.accept(note);

    // ---- saving -----------------------------------------------------------------------------------------------

    // Before an editor opens whose text will be encrypted: so that nobody writes what they cannot save.
    async function mayWrite(why = FOR_SAVING) {
        try {
            await key(why);
            return true;
        } catch (error) {
            told(error, 'Your encryption key could not be unlocked.');
            return false;
        }
    }

    // The title and text as they are kept: what an encrypted note holds is cleaned here, as the server cannot.
    function kept(typed, sealed) {
        return sealed ? EncryptedNotes.cleaned(typed.title, typed.body, policy.max_chars) : typed;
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
        const isNew = !edited.id;
        const sealed = !!edited.sealed || sealsNew();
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
        } catch (error) {
            if (id && unsaid(error)) edited.lost = { id, revision: next, made, text: text || asStored(typed), typed };
            throw error;
        }
        if (made) {
            EncryptedNotes.saved(answer.id, answer.revision, made, text);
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
        policyIs(await apiRequest('/notes/encryption-choice', { method: 'PUT', body: JSON.stringify({ choice }) }));
    }

    // Once for each person: the answer is kept on the account. Closed without one, it is asked in another visit.
    async function askWhetherToEncrypt() {
        if (askedToEncrypt || !policy.offered || policy.choice !== null) return;
        if (!onPage() && !(policy.readable > 0)) return;
        if (somethingOpen()) return;
        askedToEncrypt = true;
        const text = (words) => _el('p', null, words);
        const answer = await Dialogs.build({
            id: 'notes-encrypt-modal', title: 'Encrypt your notes?',
            body: [text('Your browser encrypts them before they are saved. The server then cannot read them.'),
                text('If you lose your passphrase and your recovery key, your notes are lost.')],
            actions: [{ label: 'Not now', value: 'later' }, { label: 'Save a recovery key first', value: 'recovery' },
                { label: 'Encrypt my notes', value: 'on', primary: true }],
        }).result;
        if (answer === 'recovery') {
            askedToEncrypt = false;         // asked again at the next visit to Notes
            openEncryptionKeyModal();
        } else if (answer) {
            await turn(answer);
        }
    }

    async function turn(choice) {
        try {
            await choose(choice);
        } catch (error) {
            told(error, 'Your answer could not be saved.');
            return false;
        }
        if (choice === 'on') {
            showSuccess('Your notes will be encrypted');
            askedForOld = true;             // the answer itself started it
            if (await mayWrite(FOR_ALL)) clientTasksAt('unlock');      // those there are, in the background
        }
        return true;
    }

    // The person came to Notes and the lists are there.
    async function came() {
        if (!onPage()) return;
        if (!unlocked() && !askedForKey && rows().some((n) => n.encrypted)) {
            askedForKey = true;
            await unlock();
        }
        await askWhetherToEncrypt();
    }

    // Notes that are readable although the person wants them encrypted: written by an older page, or left when the
    // encryption was turned off here for a while. The choice said again starts the task for them, once in a tab.
    async function encryptOld() {
        if (askedForOld || !sealsNew() || !(policy.readable > 0)) return;
        askedForOld = true;
        await choose('on');
        clientTasksAt('unlock');
    }

    // Notes were encrypted in the background: the lists show it.
    function tookOver() {
        if (state.notes && onPage()) loadNotes().catch(() => { /* drawn at the next visit */ });
    }

    // ---- the encryption key's page ----------------------------------------------------------------------------

    // The line about notes under the key's own status, in `box`.
    async function drawChoice(box) {
        try { await readPolicy(); } catch (_) { return; }
        const on = policy.choice === 'on';
        const some = policy.encrypted > 0;
        if (!policy.offered && !on && !some) return;
        const count = policy.encrypted === 1 ? '1 note is encrypted.' : `${policy.encrypted} notes are encrypted.`;
        const words = on ? `Your notes are encrypted in your browser. ${count}`
            : some ? `New notes are not encrypted. ${count}` : 'Your notes are not encrypted.';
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
        if (!on && policy.offered) press('Encrypt my notes', () => turn('on'));
        if (on || some) press(on ? 'Stop encrypting my notes' : 'Make them readable again', makeReadable);
        box.replaceChildren(row);
    }

    async function redrawChoice(box) {
        if (box.isConnected) await drawChoice(box);
    }

    // Every encrypted note of the person's own is opened and saved readable, one after the other. Stopped in the
    // middle it does not go on by itself: the key's page says how many are left, and has the button.
    async function makeReadable() {
        const sure = await showConfirm('The server will be able to read your notes again.',
            'Stop encrypting your notes?', null, 'Make my notes readable');
        if (!sure) return;
        try {
            const mine = await key(FOR_NOTES);
            if (policy.choice === 'on') await choose('later');
            const notes = (await wholeList('/notes', 'notes')).filter((n) => n.encrypted);
            let left = 0;
            for (const note of notes) {
                if (!await oneReadable(note, mine)) left += 1;
            }
            if (left) {
                showWarning(left === 1 ? '1 note stays encrypted: it could not be opened or was changed meanwhile.'
                    : `${left} notes stay encrypted: they could not be opened or were changed meanwhile.`);
            } else {
                showSuccess('Your notes are readable again');
            }
        } catch (error) {
            told(error, 'Your notes could not be made readable.');
        }
        if (state.notes && onPage()) await loadNotes();
    }

    async function oneReadable(note, mine) {
        await EncryptedNotes.open([note], mine);
        const shown = EncryptedNotes.view(note);
        if (shown.sealedState === 'closed') throw new Error('Your encryption key was locked. Unlock it to go on.');
        if (shown.sealedState || shown.older) return false;     // an older version never replaces a later one
        try {
            await apiRequest(`/notes/${note.id}`, { method: 'PATCH', silent: true, body: JSON.stringify(
                { title: shown.title, body: shown.body, revision: note.revision, readable: true }) });
            return true;
        } catch (error) {
            if (error && error.status === 404) return true;         // deleted meanwhile: nothing is left of it
            if (error && error.status === 409) return false;
            throw error;
        }
    }

    return Object.freeze({
        policyIs, sealsNew, keyIs, keyOpened, keyLocked, signedOut, drawn, came, readable, wordsFor, wordsForOlder,
        mayWrite, kept, send, drawChoice, accept, tookOver,
    });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = NotesPage;
