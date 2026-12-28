/*
 * A note that only its owner can read, sent to somebody in the vault: a copy that is encrypted here for that person
 * (docs/design/vault-note-encryption-v1.md, sections 4.4 and 8.6), and what becomes of one that somebody sent.
 *
 * Name and key of a person come from one look at them (look()). Who sends sees that name and encrypts for that key. Who
 * was sent a copy opens it with the key of the person it is shown to be from (EncryptedNotes.open): one that somebody
 * else made does not open, and is not shown under that name.
 *
 * Kept, a copy is written anew by this browser: for its new owner alone where their notes are so, and otherwise
 * readable for administrators, after a question that says so.
 *
 * Uses app.js's functions, NotesPage and EncryptedNotes at call time; loaded before app.js.
 */
'use strict';

const SentNotes = (() => {
    const FOR_SENDING = 'Enter your encryption passphrase to send this note.';
    const FOR_ADDING = 'Enter your encryption passphrase to add this note to yours.';
    const AT_ONCE = 50;             // people in one request (app/core/note_copies.py)

    const byId = (id) => document.getElementById(id);

    // ---- people -----------------------------------------------------------------------------------------------

    // Those of `ids` the vault says anything of: id -> {id, may, name, point, sha384, flagged}. `point` is null for
    // somebody without a key, and `sha384`, by which a request names the key, is of the bytes that came.
    async function look(ids) {
        const found = new Map();
        const all = [...new Set(ids.map(String))];
        for (let i = 0; i < all.length; i += AT_ONCE) {
            const some = all.slice(i, i + AT_ONCE);
            const { people } = await apiRequest('/notes/public-keys',
                { method: 'POST', silent: true, body: JSON.stringify({ people: some }) });
            for (const one of people) {
                if (!some.includes(one.id) || !one.name) continue;
                const point = one.public_key ? EncryptedNotes.bytesOf(one.public_key) : null;
                found.set(one.id, { id: one.id, may: one.may === true, name: one.name, point,
                    sha384: point && await EncryptedNotes.nameOfPoint(point),
                    flagged: one.registered_after_admin_change === true });
            }
        }
        return found;
    }

    // Why the copy cannot go to `person`, as look() found them; '' where it can.
    function whyNot(person, name) {
        if (!person || !person.may) return `You cannot send a note to ${(person && person.name) || name}.`;
        return person.point ? '' : `${person.name} has not set up an encryption key yet. Ask them to do it in their `
            + 'menu, under "Encryption key". Until then, you can only send them notes that administrators can read.';
    }

    // Under the name of the person who was chosen: how to be sure of them, in the words of the dialog that shares a
    // vault (showGrantRecipientKey). Says whether the code stands there: without it nothing is sent.
    async function drawPerson(box, person) {
        const code = _el('p', 'text-tertiary text-sm', 'Security code: ...');
        box.append(code);
        if (person.flagged) {
            const warning = _el('p', 'text-sm text-warning', 'This code was made within 14 days after an administrator '
                + "changed this account's sign-in details, or while its password was one an administrator chose. "
                + 'Somebody else may be behind it. Compare the code with the person before sending.');
            warning.setAttribute('role', 'note');
            box.append(warning);
        }
        try {
            const key = await eccLib()._crypto().kem('key').publicFromRaw(person.point);
            code.textContent = `Security code: ${await zkKeyFingerprint(await eccLib().exportPublicKeyPEM(key))}. `
                + 'To be sure it is really them, compare this code with them by phone. They find it in their menu, '
                + 'under "Encryption key".';
            return true;
        } catch (_error) {
            code.textContent = 'The security code of this person could not be shown. Choose them again before you send.';
            return false;
        }
    }

    // The way to a person in the vault, in the dialog that shares `note`: closed, and said why, before anybody is
    // looked for, where the vault takes no encrypted note now.
    async function drawWay(note) {
        const way = byId('note-share-internal');
        const said = byId('note-share-internal-disabled');
        if (!way || !said) return;
        const newest = askedFor(said);
        said.hidden = true;
        way.disabled = !!(note && note.encrypted);
        if (!way.disabled) return;
        const offered = await NotesPage.offersNow();
        if (!newest()) return;
        way.disabled = !offered;
        said.hidden = offered;
    }

    // ---- sending ----------------------------------------------------------------------------------------------

    // Sends the copy that `form` stands for: {id, to, person, tried}. False where whoever sends thought better of it.
    // The note is read again: the copy is of what it is now, and the vault refuses it when that changed since.
    async function send(form) {
        const { id, person } = form;
        const mine = await NotesPage.key(FOR_SENDING);
        const note = await _noteFromServer(id);
        if (!note) throw new Error('This note was deleted.');
        if (!note.encrypted) {
            throw new Error('Administrators can read this note now. Close this and look at it before you send it.');
        }
        const shown = await NotesPage.readable(note);
        if (!shown) return false;
        if (shown.sealedState) throw new Error(NotesPage.wordsFor(shown));
        if (shown.older && !await _confirmOfNote(NotesPage.wordsForOlder(shown), 'Send this version?', null,
            'Send it')) return false;
        // The copy's id is chosen here, once for this person: whether it came where no answer did is told by it.
        if (!form.tried || form.tried.to !== person.id) form.tried = { to: person.id, copy: crypto.randomUUID() };
        const { tried } = form;
        const made = await eccLib().sealNoteCopy({ title: shown.title, text: shown.body },
            { noteId: tried.copy, recipientId: person.id }, { privateKey: mine }, person.point);
        const copy = { id: tried.copy, revision: note.revision, sender_key_sha384: await EncryptedNotes.nameOf(mine),
            sealed: { key: made.sealedKey, text: EncryptedNotes.base64Of(made.sealedText),
                key_sha384: person.sha384 } };
        try {
            await apiRequest(`/notes/${id}/send`,
                { method: 'POST', silent: true, body: JSON.stringify({ recipient_user_id: person.id, copy }) });
        } catch (error) {
            if (error && error.reason === 'note_id_taken') {
                if (tried.unsaid) return true;          // it went before, and only the answer was lost
                form.tried = null;
            } else if (NotesPage.unsaid(error)) {
                tried.unsaid = true;
            }
            await NotesPage.heardWhy(error);
            throw error;
        }
        return true;
    }

    // ---- adding one that somebody sent -------------------------------------------------------------------------

    // Takes `note`, an encrypted copy, among one's own notes. False where whoever was sent it thought better of it,
    // and 'already' where it is among them: by another page, or by a request whose answer was lost.
    async function add(note) {
        const shown = await NotesPage.readable(note);
        if (!shown) return false;
        if (shown.sealedState) throw new Error(NotesPage.wordsFor(shown));
        if (shown.older && !await _confirmOfNote(NotesPage.wordsForOlder(shown), 'Add this version?', null,
            'Add it')) return false;
        await NotesPage.whatHolds('Nothing was added.');
        const whose = currentUser.id;
        const next = note.revision + 1;
        const text = EncryptedNotes.cleaned(shown.title, shown.body, 0);
        const from = { revision: note.revision, was_sha256: shown.hash };
        const adopt = async (body) => {
            try {
                return await apiRequest(`/notes/${note.id}/adopt`,
                    { method: 'POST', silent: true, body: JSON.stringify({ ...from, ...body }) });
            } catch (error) {
                if (error && error.reason === 'note_added') return null;
                throw error;
            }
        };
        if (!NotesPage.sealsNew()) {
            // Somebody who chose otherwise in this browser is told so, as when they save a note (NotesPage.sendOnce).
            const chose = EncryptedNotes.saidYes() ? 'You chose here that only you can read your notes. The vault says '
                + 'otherwise now. ' : '';
            if (!await _confirmOfNote(`${chose}Administrators will be able to read this note.`, 'Add it to your notes?',
                null, 'Add it')) return false;
            let answer;
            try { answer = await adopt(text); }
            catch (error) {
                // Readable is what they wanted it to be, also where no answer says whether it is.
                if (NotesPage.unsaid(error)) EncryptedNotes.deleted(note.id, whose);
                throw error;
            }
            EncryptedNotes.madeReadable(shown, whose);
            return answer ? true : 'already';
        }
        const made = await EncryptedNotes.seal(text, note.id, next, await NotesPage.key(FOR_ADDING));
        const answer = await adopt({ sealed: made.sealed });
        if (!answer) return 'already';
        if (answer.id !== note.id || answer.revision !== next) {
            throw new Error('No clear answer came. Reload the page to see whether the note is among yours.');
        }
        EncryptedNotes.saved(note.id, next, made, text);
        return true;
    }

    return Object.freeze({ look, whyNot, drawPerson, drawWay, send, add });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = SentNotes;
