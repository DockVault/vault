/*
 * Notes the server cannot read (docs/design/vault-note-encryption-v1.md), as the web app keeps and shows them.
 *
 * The rows of the list stay as the server sent them. What was opened of them is kept here, by the note's id and its
 * revision, and view() lays the two together for whatever draws a note. So a list that is read again shows what is
 * open without opening it again, and one call to forget() takes every opened text away.
 *
 * What a browser remembers of an account when nobody is signed in: the last revision of each encrypted note it has
 * opened or saved, and the first bytes of a hash of its encrypted text. A server that later sends an older version of a
 * note, or another one under the same number, or the note without any encryption, is told by it. It says nothing of
 * what is in a note, and only a note that opened is written down: a number alone could be any.
 *
 * It also remembers that the person said yes to encrypting their notes, and which readable ones there were then: the
 * hash of each one's words, until it is encrypted. Only those are ever encrypted in the background. What a server puts
 * there later, or changes, would otherwise come out as written by the person.
 *
 * No text is ever encrypted for a public key the server named: the library works it out from the private key. holdKey()
 * is called with that same key, for its hash alone. The private key, which writing needs too, this file never keeps: it
 * is given to each call, and a lock takes it away.
 *
 * Uses eccLib() of app.js at call time; loaded before it.
 */
'use strict';

const EncryptedNotes = (() => {
    const SEEN_KEY = 'dv-note-revisions:';
    const SEEN_MOST = 5000;         // notes; those last used least recently go first
    const YES_KEY = 'dv-note-yes:';
    const MARK_DIGITS = 32;         // what is remembered of a hash: 16 bytes
    const AT_ONCE = 8;
    const TITLE_MOST = 255;

    let account = null;             // the id of the person whose notes these are
    let keyHash = '';               // the SHA-384 of their public key in hex, by which the server says which key a
                                    // note is for; '' until the first unlock
    let turn = 0;                   // raised by every forget(): work begun before it drops what it finds
    // note id -> {revision, wrap, from, hash, title, body, savedAt} or {revision, wrap, from, failed: code}. `wrap`,
    // the note's wrapped key, is another one at each save; `hash` is of the encrypted text; `from` is the id of who
    // sent it, '' for one's own.
    const opened = new Map();

    // The rows of the list of what others sent: by the list they came in, not by a word of the server's in them. A
    // copy somebody made is never shown as one's own words, nor one's own as somebody else's.
    const received = new WeakSet();
    const sentToMe = (rows) => rows.forEach((row) => received.add(row));
    const isSent = (note) => received.has(note);
    const senderOf = (note) => (isSent(note) ? note.sent_from_user_id || 'nobody' : '');

    // Whose notes these are, also before the first unlock.
    let person = '';
    const me = () => {
        const id = account || (typeof currentUser !== 'undefined' && currentUser && currentUser.id);
        if (id) person = String(id);
        return person;
    };

    // Whether the rows of a list, or of an answer, name notes and links as this browser remembers them: a UUID has
    // small letters. The library opens one in capitals all the same, so by another spelling a note would be one never
    // seen, and an older version of it, or a readable one, would come without a word.
    const orderly = (rows) => rows.every((row) => !!row && typeof row.id === 'string' && !!row.id
        && row.id === row.id.toLowerCase());

    // ---- the revisions this browser has seen ------------------------------------------------------------------

    function readSeen(who) {
        try {
            const kept = JSON.parse(localStorage.getItem(SEEN_KEY + who));
            return new Map((Array.isArray(kept) ? kept : []).filter((one) => Array.isArray(one)
                && typeof one[0] === 'string' && Number.isInteger(one[1]) && typeof one[2] === 'string')
                .map(([id, revision, mark, readable]) => [id, { revision, mark, readable: !!readable }]));
        } catch (_) {
            return new Map();       // no storage, or not ours: nothing is remembered
        }
    }

    // Read again before each write: another tab writes here too.
    function changeSeen(change, who = me()) {
        if (!who) return;
        seenCache = null;
        const seen = readSeen(who);
        change(seen);
        try {
            const rows = Array.from(seen, ([id, one]) => [id, one.revision, one.mark, ...(one.readable ? [1] : [])])
                .slice(-SEEN_MOST);
            if (rows.length) localStorage.setItem(SEEN_KEY + who, JSON.stringify(rows));
            else localStorage.removeItem(SEEN_KEY + who);
        } catch (_) { /* full or refused: the next one may fit */ }
    }

    // `anyway`: also a lower number, or another text under the same one. A note the person made readable is known as
    // encrypted again by a later number alone: a list from before still has it encrypted, and it is opened from there.
    function sawAll(rows, anyway = false) {
        if (rows.length) {
            changeSeen((seen) => rows.forEach(([id, revision, hash]) => {
                const mark = hash.slice(0, MARK_DIGITS);
                const last = seen.get(id);
                seen.delete(id);            // the last used stay longest
                seen.set(id, anyway || !last || revision > last.revision ? { revision, mark } : last);
            }));
        }
    }

    // A note that the server sends readable, and that this browser opened encrypted or saved so.
    const staysEncrypted = (one) => !!one && !one.readable;
    const wasEncrypted = (note) => !note.encrypted && staysEncrypted(seenNow().get(note.id));

    // What this browser knows as encrypted, to be asked for before a request; came() is then given it with the rows of
    // the answer. A readable row that this browser did not know as encrypted when it was asked for was sent rightly:
    // the note became encrypted since, here or in another tab.
    const known = () => new Set([...readSeen(me())].filter(([, one]) => staysEncrypted(one)).map(([id]) => id));
    const sentBefore = new WeakSet();
    function came(rows, before) {
        rows.forEach((row) => { if (!row.encrypted && !before.has(row.id)) sentBefore.add(row); });
        return rows;
    }
    // Whether an answer is from before a note in it became encrypted here: its text would stand readable on the page,
    // also after a lock.
    const cameLate = (rows, before) => rows.some((row) => !before.has(row.id) && wasEncrypted(row));
    // The readable rows of a list that became encrypted here after it was asked for.
    const late = (rows) => rows.filter((row) => sentBefore.has(row) && wasEncrypted(row));
    // Where that is kept: the browser tells every other tab when one writes there.
    const seenKey = () => SEEN_KEY + me();
    // The server took the encryption off, or lost it: the person is told.
    const lostIt = (note) => wasEncrypted(note) && !sentBefore.has(note);

    // ---- the person's yes --------------------------------------------------------------------------------------

    let yesHere = null;             // {who, yes}, where the browser keeps nothing: it holds for this page

    // {old: id -> the hash of the words, later: what was put off}, or null where they did not say yes here.
    function readYes() {
        const who = me();
        if (yesHere && yesHere.who === who) return yesHere.yes;
        try {
            const kept = JSON.parse(localStorage.getItem(YES_KEY + who));
            return kept && Array.isArray(kept.old) ? { old: new Map(kept.old), later: kept.later || '' } : null;
        } catch (_) {
            return null;
        }
    }

    function writeYes(yes) {
        const who = me();
        if (!who) return;
        yesHere = null;
        try {
            if (yes) localStorage.setItem(YES_KEY + who, JSON.stringify({ old: [...yes.old], later: yes.later }));
            else localStorage.removeItem(YES_KEY + who);
        } catch (_) {
            yesHere = { who, yes };
        }
    }

    // Those of `notes` that the person said yes to and that are still readable.
    function toDo(notes) {
        const yes = readYes();
        return yes ? notes.filter((n) => !n.encrypted && yes.old.has(n.id) && !wasEncrypted(n)) : [];
    }

    // Nobody is signed in on this page: no hash of anybody's words stays, also of a session that ended while no page
    // was open. That they said yes does.
    function nobodyHere() {
        try {
            Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i))
                .filter((key) => key && key.startsWith(YES_KEY))
                .forEach((key) => localStorage.setItem(key, JSON.stringify({ old: [], later: '' })));
        } catch (_) { /* this browser keeps nothing */ }
    }

    const hashOfWords = (text) => digest('SHA-256', new TextEncoder().encode(text));
    const wordsOf = (note) => hashOfWords(JSON.stringify([note.title || '', note.body || '']));

    // Their notes are to be encrypted, `notes` among them: readable ones as they were shown or counted to the person.
    async function sayYes(notes) {
        const rows = await Promise.all(notes.map(async (note) => [note.id, await wordsOf(note)]));
        const { old } = readYes() || { old: new Map() };
        rows.forEach(([id, words]) => old.set(id, words));
        writeYes({ old, later: '' });
    }

    const sayNo = () => writeYes(null);
    const saidYes = () => !!readYes();

    // Those of `notes` that may be encrypted without another question: they were there at the person's yes, with these
    // very words, and were never encrypted since.
    async function agreed(notes) {
        const yes = readYes();
        if (!yes) return [];
        const may = await Promise.all(notes.map(async (note) => !wasEncrypted(note) && yes.old.has(note.id)
            && yes.old.get(note.id) === await wordsOf(note)));
        return notes.filter((_, at) => may[at]);
    }

    // Of what was there at the yes, only these notes are still to be encrypted.
    function stillOld(ids) {
        const yes = readYes();
        if (!yes) return;
        const left = [...yes.old].filter(([id]) => ids.has(id));
        if (left.length !== yes.old.size) writeYes({ ...yes, old: new Map(left) });
    }

    // The person was asked about these very notes and put it off.
    const allOf = async (notes) => hashOfWords((await Promise.all(notes.map(
        async (note) => note.id + (await wordsOf(note))))).sort().join());
    async function putOff(notes) {
        const later = await allOf(notes);
        writeYes({ ...(readYes() || { old: new Map() }), later });
    }
    async function wasPutOff(notes) {
        const yes = readYes();
        return !!yes && yes.later === await allOf(notes);
    }

    // ---- keys ---------------------------------------------------------------------------------------------------

    // `pem`: the public key, as the unlock worked it out from the private key it opened.
    async function holdKey(pem, accountId) {
        const key = await eccLib().importPublicKeyPEM(pem);
        const hash = await digest('SHA-384', await crypto.subtle.exportKey('raw', key));
        if (account !== String(accountId)) opened.clear();
        account = String(accountId);
        keyHash = hash;
    }

    // Whether a public key is that of the account key last opened here since the sign-in, also while it is locked. Null
    // where none was opened. It asks nobody for anything.
    async function isOwnKey(pem, accountId) {
        const own = account === String(accountId) ? keyHash : '';
        if (!own) return null;
        return await nameOfPoint(await crypto.subtle.exportKey('raw', await eccLib().importPublicKeyPEM(pem))) === own;
    }

    // How the server names the key that a wrap was made for (`key_sha384`): by the public half of the private key that
    // made it, whatever key the page holds by then.
    async function nameOf(privateKey) {
        return nameOfPoint(await crypto.subtle.exportKey('raw', eccLib().ownPublicKey(privateKey)));
    }

    const nameOfPoint = (point) => digest('SHA-384', point);

    // The key was locked: nothing that was opened stays.
    function forget() {
        turn += 1;
        opened.clear();
    }

    // The yes stays, without the hashes of what is readable: a short text could be guessed from its hash by whoever
    // uses the browser next. What was still to be encrypted is asked for again.
    function signedOut() {
        forget();
        stillOld(new Set());
        yesHere = null;
        keyHash = person = '';
        account = null;
    }

    // ---- what a note shows --------------------------------------------------------------------------------------

    function heldFor(note) {
        const one = opened.get(note.id);
        return one && one.revision === note.revision && one.wrap === wrapOf(note) && one.from === senderOf(note)
            ? one : null;
    }

    const wrapOf = (note) => (note.sealed && note.sealed.key) || '';

    // The note as it is to be drawn. `sealedState`: '' (readable, or open), 'closed', or 'failed' with `failed`, the
    // library's code, and `otherKey` where the server says the note was encrypted for another key than the person's.
    // `keyNamed` where it says for which key at all.
    // `older`: 'older' where this browser has seen a later revision than the one the server sent, 'other' where it has
    // seen another text under the same number, 'readable' where it has seen the note encrypted and the server sent it
    // without, '' where all is well.
    // `sent`: somebody sent it, and `sent_from` is their name from the same look at them as the key that opened it.
    // One that does not open names nobody.
    function view(note) {
        if (!note) return { sealedState: '', older: '' };
        if (!note.encrypted) return { ...note, sealedState: '', older: lostIt(note) ? 'readable' : '' };
        const one = heldFor(note);
        const nothing = { ...note, title: '', body: '', older: '', ...(isSent(note) ? { sent: true } : {}) };
        if (!one) return { ...nothing, sealedState: 'closed' };
        if (one.failed) {
            return { ...nothing, ...(nothing.sent ? { sent_from: null, sent_from_user_id: null } : {}),
                sealedState: 'failed', failed: one.failed, otherKey: isForAnother(note),
                keyNamed: !!note.sealed && !!note.sealed.key_sha384 };
        }
        const last = seenNow().get(note.id);
        const older = !last || last.revision < note.revision ? '' : last.revision > note.revision ? 'older'
            : one.hash.startsWith(last.mark) ? '' : 'other';
        const { title, body, savedAt, hash } = one;
        return { ...nothing, ...(nothing.sent ? { sent_from: one.name } : {}), title, body, savedAt, hash,
            sealedState: '', older };
    }

    // One reading for all the rows of a drawing.
    let seenCache = null;
    function seenNow() {
        if (!seenCache) {
            seenCache = readSeen(me());
            Promise.resolve().then(() => { seenCache = null; });
        }
        return seenCache;
    }

    const isForAnother = (note) => !!(note.sealed && note.sealed.key_sha384 && keyHash
        && note.sealed.key_sha384 !== keyHash);

    // The person took what the server sent, knowing that it is an older or another version, or not encrypted any more.
    function accept(note) {
        if (!note.encrypted) {
            changeSeen((seen) => seen.delete(note.id));
            return;
        }
        const one = heldFor(note);
        if (one && !one.failed) sawAll([[note.id, note.revision, one.hash]], true);
    }

    // `sealed: null`: encrypted here, and its text is not in the page yet (app.js, loadNotes).
    const isClosed = (note) => !!note && !!note.encrypted && note.sealed !== null && !heldFor(note);

    // ---- opening ------------------------------------------------------------------------------------------------

    function bytesOf(base64) {
        const text = atob(base64);
        const out = new Uint8Array(text.length);
        for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
        return out;
    }

    function base64Of(bytes) {
        let text = '';
        for (let i = 0; i < bytes.length; i += 32768) {
            text += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
        }
        return btoa(text);
    }

    async function digest(name, bytes) {
        const got = new Uint8Array(await crypto.subtle.digest(name, bytes));
        return Array.from(got, (byte) => byte.toString(16).padStart(2, '0')).join('');
    }

    // What the library makes of the note's sealed parts, or its error, with the hash of the encrypted text. Bytes that
    // are no base64 are no note. `sender`: the public key of whoever sent it, null where they have none, and left out
    // for one's own.
    async function openParts(sealed, id, revision, privateKey, sender) {
        let sealedText;
        try {
            sealedText = bytesOf(sealed.text);
        } catch (_) {
            throw Object.assign(new Error('not base64'), { code: 'CONTENT_INVALID' });
        }
        // The suite the wrap names: one this page has no key for is a later page's, and is said to be that.
        const suiteId = eccLib().noteWrapSuite(sealed.key) || undefined;
        const parts = { sealedKey: sealed.key, sealedText };
        const place = { noteId: id, ownerId: account, revision };
        const read = sender === undefined ? await eccLib().openNote(parts, place, { privateKey, suiteId })
            : await eccLib().openNoteCopy(parts, place, { privateKey, suiteId }, sender);
        const hash = await digest('SHA-256', sealedText);
        return { title: read.title, body: read.text, savedAt: read.savedAt, hash };
    }

    // An error that says something of the note, not of this browser or of the moment.
    const ABOUT_THE_NOTE = ['WRAP_UNSUPPORTED', 'WRAP_INVALID', 'WRAP_FAILED', 'CONTENT_INVALID', 'CONTENT_UNSUPPORTED',
        'CONTENT_AUTH_FAILED'];

    // Open the closed ones of `notes`, in their order, some at a time. `each(ids)` is told of what was opened (or found
    // not to open) a few at a time, so that a list fills in as it goes. Ends at once when the key is locked meanwhile.
    // Rejects where the browser itself could not: then nothing is said of the notes. So it does where the senders of
    // copies could not be looked up (`error.lookUp`): those stay closed, and one's own notes open all the same.
    async function open(notes, privateKey, each) {
        const mine = turn;
        const todo = notes.filter(isClosed);
        const saw = [];
        let fresh = [];
        let next = 0;
        let trouble = null;
        let told = Date.now();
        const from = todo.filter((note) => isSent(note) && note.sent_from_user_id);
        let missing = null;
        const senders = !from.length ? new Map() : SentNotes.look(from.map((note) => note.sent_from_user_id))
            .catch((error) => { missing = Object.assign(error, { lookUp: true }); return null; });
        const tell = () => {
            if (fresh.length && turn === mine && each) each(fresh);
            fresh = [];
            told = Date.now();
        };
        async function worker() {
            while (next < todo.length && turn === mine && !trouble) {
                const place = next++;
                const note = todo[place];
                const { id, revision } = note;
                const its = { revision, wrap: wrapOf(note), from: senderOf(note) };
                const people = isSent(note) ? await senders : null;
                if (isSent(note) && !people) continue;
                // Without the sender's key there is nothing to check it with: the library refuses it.
                const { point = null, name = null } = (people && people.get(note.sent_from_user_id)) || {};
                let one;
                try {
                    one = { ...its, name, ...await openParts(note.sealed || {}, id, revision, privateKey,
                        people ? point : undefined) };
                } catch (error) {
                    if (!error || !ABOUT_THE_NOTE.includes(error.code)) {
                        trouble = trouble || error;
                        return;
                    }
                    one = { ...its, failed: error.code };
                }
                if (turn !== mine) return;
                opened.set(id, one);
                if (!one.failed) saw[place] = [id, revision, one.hash];
                fresh.push(id);
                if (Date.now() - told > 50) tell();
            }
        }
        await Promise.all(Array.from({ length: Math.min(AT_ONCE, todo.length) }, worker));
        if (turn !== mine) return;
        sawAll(saw.filter(Boolean).reverse());          // the first of the list are the last to be forgotten
        tell();
        if (trouble || missing) throw trouble || missing;
    }

    // ---- writing ------------------------------------------------------------------------------------------------

    // Half of a character's pair, as a text cut in the middle leaves it, becomes the usual mark for a lost one.
    function wholeCharacters(text) {
        return new TextDecoder('utf-8', { ignoreBOM: true }).decode(new TextEncoder().encode(text));
    }

    const lengthOf = (text) => {
        let count = 0;
        for (const _ of text) count += 1;       // characters, as the server counts them
        return count;
    };

    // The title and the text as a readable note would keep them, or an Error with what the server would have said.
    function cleaned(title, body, most) {
        // eslint-disable-next-line no-control-regex
        const name = wholeCharacters(String(title || '')).trim().replace(/[\u0000-\u001f\u007f]/g, '');
        const text = wholeCharacters(String(body || ''));
        if (!name && !text) throw new Error('A note needs a title or some text');
        if (lengthOf(name) > TITLE_MOST) throw new Error(`Title is too long (max ${TITLE_MOST} characters)`);
        if (most && lengthOf(text) > most) throw new Error(`Note is too long (max ${most} characters)`);
        return { title: name, body: text };
    }

    const canSeal = () => !!keyHash;

    // The note encrypted by its owner for themselves as revision `revision`: `sealed`, {key, text, key_sha384} for a
    // request, and `hash`, of the encrypted text. The library has opened it again and found the same words
    // (sealNote); where it could not, this rejects and there is nothing to send. `savedAt`: when the words were
    // written, now where it is left out.
    async function seal({ title, body }, id, revision, privateKey, savedAt) {
        if (!keyHash || !privateKey) throw new Error('Unlock your encryption key first.');
        const mine = turn;
        const made = await eccLib().sealNote({ title, text: body },
            { noteId: id, ownerId: account, revision, savedAt }, { privateKey });
        return { sealed: { key: made.sealedKey, text: base64Of(made.sealedText), key_sha384: await nameOf(privateKey) },
            hash: await digest('SHA-256', made.sealedText), turn: mine };
    }

    // What was just saved, so that it need not be opened: `made` by seal(), and the revision it was made for, never the
    // one an answer names. It is the last one seen, whatever number was there: after a restored backup the numbers go
    // on from a lower one. Locked since, the words are not kept. `made.savedAt`, where it is not now.
    function saved(id, revision, made, { title, body }) {
        const { hash, sealed } = made;
        if (made.turn === turn) {
            const savedAt = made.savedAt || Date.now();
            opened.set(id, { revision, wrap: sealed.key, from: '', hash, title, body, savedAt });
        } else {
            opened.delete(id);
        }
        sawAll([[id, revision, hash]], true);
    }

    // The hash of a note's encrypted text as the server sent it.
    const hashOf = async (note) => digest('SHA-256', bytesOf(note.sealed.text));

    // Deleted by the person, or perhaps made readable: said with the account, as the key can be locked.
    function deleted(id, accountId) {
        opened.delete(id);
        changeSeen((seen) => seen.delete(id), String(accountId));
    }

    // Made readable by the person, from the note as view() showed it: that it comes readable now is no surprise, also
    // where a list from before still has it encrypted and it is opened once more.
    function madeReadable({ id, revision, hash }, accountId) {
        opened.delete(id);
        changeSeen((seen) => {
            seen.delete(id);
            seen.set(id, { revision, mark: hash.slice(0, MARK_DIGITS), readable: true });
        }, String(accountId));
    }

    return Object.freeze({
        orderly,
        holdKey, isOwnKey, forget, signedOut, view, isClosed, open, openParts, cleaned, canSeal, seal, saved, deleted,
        madeReadable, accept,
        hashOf, bytesOf, base64Of, wholeCharacters, nameOf, nameOfPoint, sentToMe, account: () => account,
        wasEncrypted, known, came, cameLate, late, seenKey, lostIt, wordsOf, toDo, nobodyHere, sayYes, sayNo, saidYes,
        agreed, stillOld, putOff, wasPutOff,
    });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = EncryptedNotes;
