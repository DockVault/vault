/*
 * The notes a person had before they chose to encrypt them: read, encrypted in this browser and kept beside the
 * readable text, read back and opened, and only then the readable text is given up. The task "notes.encrypt"
 * (static/js/client_tasks.js, app/core/note_takeover.py) runs it in the background after an unlock.
 *
 * A note that is refused, or that does not come back as it was, is left readable and the others go on; the Notes page
 * says which (leftOut()).
 *
 * Broken off anywhere, a note is readable as before or its encrypted version was opened here and found to hold the
 * same words. A note changed meanwhile, on this page or another device, is left to the next round.
 *
 * Only what was there when the person said yes in this browser is taken, with the very words it had then
 * (EncryptedNotes.agreed): encrypted, a note counts as written by them. The rest waits for another yes, which
 * static/js/notes-encrypted-page.js asks for, with their number.
 *
 * Loaded with the notes page's modules, before app.js, whose key it uses at call time.
 */
'use strict';

const NotesTakeOver = (() => {
    const ROUNDS = 3;               // over the notes: those changed while one went on come again
    // The server's word that there is nothing to do here any more: turned off, or the person thought better of it.
    const ENDED = ['notes_encryption_off', 'notes_encryption_not_chosen', 'no_encryption_key'];
    // Of one note: it is another one by now, or encrypted, or gone.
    const MOVED_ON = ['note_changed', 'note_already_encrypted', 'beside_changed', 'nothing_beside'];

    // What went wrong with this one note: the others go on. A lost session, another key, a server that is busy: not so.
    const OF_ONE = /^(?:readback\.failed|notes\.unreadable|notes\.refused-(?!401|429|503)\d+)$/;

    class Ended extends Error { }

    let out = new Map();            // note id -> 'unreadable' or 'refused', of the last run

    // Only notes with ids as this browser remembers them.
    function rowsOf(ctx, answer) {
        if (answer.status !== 200 || !answer.data || !Array.isArray(answer.data.notes)) {
            ctx.fail(`notes.refused-${answer.status}`);
        }
        if (!EncryptedNotes.orderly(answer.data.notes)) ctx.fail('notes.disorderly');
        return answer.data.notes;
    }

    // The milliseconds of a time the server wrote, which is UTC where it names no zone; now where it is none.
    function timeOf(text) {
        const zoned = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(text || '');
        const time = Date.parse(zoned ? text : `${text}Z`);
        return time >= 0 ? time : Date.now();
    }

    // What an answer to a request about one note means: true, or false where the note moved on.
    function went(ctx, answer) {
        if (answer.status === 200) return true;
        const reason = (answer.data && answer.data.reason) || '';
        if (ENDED.includes(reason)) throw new Ended(reason);
        if (answer.status === 404 || MOVED_ON.includes(reason)) return false;
        if (reason === 'note_unreadable') ctx.fail('notes.unreadable');
        return ctx.fail(reason === 'note_key_changed' ? 'notes.other-key' : `notes.refused-${answer.status}`);
    }

    /** One note: true when it is encrypted, false when it was changed meanwhile and may come again. */
    async function one(ctx, note, counts) {
        const { id, revision } = note;
        const words = { title: note.title || '', body: note.body || '' };
        const savedAt = timeOf(note.updated_at);
        let moved = false;
        let read = null;
        const made = await EncryptedNotes.seal(words, id, revision, zkState.privateKey, savedAt);
        const wordsHash = await EncryptedNotes.wordsOf(note);
        // The runner tells no more of a step than whether it held: what the server said is kept here.
        const said = (answer) => {
            if (went(ctx, answer)) return;
            moved = true;
            throw new Error('the note moved on');
        };
        try {
            await ctx.item({
                write: async () => {
                    said(await ctx.call('PUT', `/notes/${note.id}/beside`,
                        { revision, words_sha256: wordsHash, sealed: made.sealed }));
                },
                readBack: async () => {
                    const answer = await ctx.call('GET', `/notes/${note.id}/beside`);
                    said(answer);
                    const there = answer.data;
                    if (there.revision !== revision) {
                        moved = true;
                        return false;
                    }
                    read = { sealed: there.sealed, turn: made.turn,
                        ...await EncryptedNotes.openParts(there.sealed, id, revision, zkState.privateKey) };
                    return read.title === words.title && read.body === words.body && read.savedAt === savedAt;
                },
                giveUpOld: async () => {
                    said(await ctx.call('POST', `/notes/${note.id}/beside/confirm`, { revision, sha256: read.hash }));
                },
                itemsDone: counts.done + 1, itemsTotal: counts.total,
            });
        } catch (error) {
            if (moved) return false;
            throw error;
        }
        // The page's own row in the same step: it would otherwise look like one the server took the encryption off.
        EncryptedNotes.saved(id, revision, read, words);
        NotesPage.tookOne(id, revision, read.sealed);
        return true;
    }

    async function run(ctx) {
        const before = ctx.task.itemsDone || 0;
        let done = 0;
        let broken = null;          // the first note that did not come back as it was: the others go on
        const failed = new Set();
        out = new Map();
        let left = 0;               // of the last round: changed meanwhile
        let others = [];            // and those nobody said yes to
        let readableIds = [];
        let noKey = false;          // reset on another device: the notes wait for the next one
        try {
            for (let round = 0; round < ROUNDS; round++) {
                const listed = rowsOf(ctx, await ctx.call('GET', '/notes'));
                NotesPage.asListed(listed.filter((n) => n.encrypted));
                const readable = listed.filter((n) => !n.encrypted);
                const todo = (await EncryptedNotes.agreed(readable)).filter((n) => !failed.has(n.id));
                others = readable.filter((n) => !todo.includes(n));
                left = 0;
                readableIds = readable.map((n) => n.id);
                EncryptedNotes.stillOld(new Set(readableIds));
                if (!todo.length) break;
                const total = before + done + todo.length + failed.size;
                for (const note of todo) {
                    try {
                        if (await one(ctx, note, { done: before + done, total })) done += 1;
                        else left += 1;
                    } catch (error) {
                        if (!error || !OF_ONE.test(error.code)) throw error;
                        broken = broken || error;
                        failed.add(note.id);
                        out.set(note.id, error.code === 'notes.unreadable' ? 'unreadable' : 'refused');
                    }
                }
            }
            // Those with other words than at the yes are asked for: it is over for them.
            const notTheirs = new Set(others.filter((n) => !failed.has(n.id)).map((n) => n.id));
            EncryptedNotes.stillOld(new Set(readableIds.filter((id) => !notTheirs.has(id))));
        } catch (error) {
            if (!(error instanceof Ended)) throw error;
            left = 0;
            others = [];
            noKey = error.message === 'no_encryption_key';
        } finally {
            NotesPage.tookOver();
        }
        if (broken) throw broken;
        if (left) ctx.fail('notes.changing');       // the next unlock goes on
        if (others.length || noKey) await ctx.leave();
    }

    return Object.freeze({ run, leftOut: () => out });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = NotesTakeOver;
