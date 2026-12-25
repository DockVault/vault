/*
 * Public links to notes, for the person who makes them: the copy is encrypted here, and the key that opens it stands in
 * the link's address after the # (docs/design/vault-note-encryption-v1.md, section 6). The server is never sent it. It
 * keeps the key wrapped for the owner, so that their list can show the title and the address again.
 *
 * What was opened of the list is kept here by the link's id, and view() lays it over the row the server sent.
 *
 * Uses EncryptedNotes and eccLib() at call time; loaded before app.js. The page a visitor opens is note-link.js.
 */
'use strict';

const EncryptedLinks = (() => {
    const MESSAGE_MOST = 500;
    const TITLE_MOST = 255;

    let turn = 0;                   // raised by forget(): work begun before it drops what it finds
    // link id -> {wrap, title, body, message, key} or {wrap, failed: code}; `key` is what follows the # of the address.
    const opened = new Map();

    const wrapOf = (link) => (link.sealed && link.sealed.key) || '';

    function heldFor(link) {
        const one = opened.get(link.id);
        return one && one.wrap === wrapOf(link) ? one : null;
    }

    const isClosed = (link) => !!link && !!link.encrypted && !heldFor(link);

    // The link as it is to be drawn. `sealedState`: '' (readable, or open), 'closed' or 'failed'.
    function view(link) {
        if (!link || !link.encrypted) return { ...link, sealedState: '' };
        const one = heldFor(link);
        if (!one || one.failed) {
            return { ...link, title: '', body: '', message: null, sealedState: one ? 'failed' : 'closed',
                failed: one ? one.failed : '' };
        }
        return { ...link, title: one.title, body: one.body, message: one.message, sealedState: '' };
    }

    // Open the closed ones of `links`, and say so to `each` when all are through. An error of the browser itself is
    // thrown: it says nothing of the links.
    async function open(links, privateKey, each) {
        const mine = turn;
        const ids = [];
        for (const link of links.filter(isClosed)) {
            const wrap = wrapOf(link);
            let one;
            try {
                one = { wrap, ...await openOne(link, privateKey) };
            } catch (error) {
                if (!error || !/^(WRAP|CONTENT)_/.test(error.code || '')) throw error;
                one = { wrap, failed: error.code };
            }
            if (turn !== mine) return;
            opened.set(link.id, one);
            ids.push(link.id);
        }
        if (ids.length && each) each(ids);
    }

    async function openOne(link, privateKey) {
        const lib = eccLib();
        let text;
        try {
            text = EncryptedNotes.bytesOf(link.sealed.text);
        } catch (_) {
            throw Object.assign(new Error('not base64'), { code: 'CONTENT_INVALID' });
        }
        const key = await lib.openNoteLinkKey(link.sealed.key, await lib.noteTextHash(text),
            { linkId: link.id, ownerId: EncryptedNotes.account() },
            { privateKey, suiteId: lib.noteWrapSuite(link.sealed.key) || undefined });
        const read = await lib.openNoteLink(text, key, { linkId: link.id });
        return { title: read.title, body: read.text, message: read.message, key };
    }

    // The message as the server keeps one that is not encrypted, or an Error with what it would have said.
    function cleaned(message) {
        // eslint-disable-next-line no-control-regex
        const text = EncryptedNotes.wholeCharacters(String(message || '')).replace(/[\u0000-\u0009\u000b-\u001f]/g, '')
            .trim();
        if (Array.from(text).length > MESSAGE_MOST) {
            throw new Error(`The message can be at most ${MESSAGE_MOST} characters.`);
        }
        return text;
    }

    // `note` ({title, body}, as it is shown) encrypted for a link: `id` and `sealed` go into the request, `key` into
    // the address and nowhere else.
    async function make(note, message, privateKey) {
        const id = crypto.randomUUID();
        const copy = { title: Array.from(note.title || '').slice(0, TITLE_MOST).join(''), text: note.body || '',
            message: cleaned(message) };
        const made = await eccLib().sealNoteLink(copy, { linkId: id, ownerId: EncryptedNotes.account() },
            { privateKey });
        return { id, key: made.key, sealed: { key: made.ownerKey, text: EncryptedNotes.base64Of(made.sealedText),
            key_sha384: await EncryptedNotes.nameOf(privateKey) } };
    }

    // What follows the # in the address of an open link of one's own, or ''.
    const keyOf = (link) => (heldFor(link) || {}).key || '';

    function forget() {
        turn += 1;
        opened.clear();
    }

    return Object.freeze({ view, isClosed, open, make, keyOf, forget });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = EncryptedLinks;
