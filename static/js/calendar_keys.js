/*
 * Seals and opens the calendar's texts: the block (calendar_text.js) under a key of its own, made here for this one
 * save, and that key for each person it is for (docs/design/vault-calendar-encryption-v1.md, sections 2 and 4).
 *
 *     const keys = CalendarKeys.make({ lib, me, privateKey, fingerprint });
 *     await keys.own()                      { point, sha384 } of the reader's own key, or null while it is not open
 *                                           (or where the browser cannot work out its public half)
 *     await keys.seal(kind, words, place)   { text, sha384, keys, key }
 *     await keys.open(kind, item, place)    { words, copies, savedAt, sha384 }
 *     await keys.fromLater(kind, item, place)   whether a wrap that is not for the reader's key is a newer page's
 *
 * `lib` is the vault's own library (ecc_crypto.js), `privateKey()` gives the reader's private key while it is open,
 * `fingerprint(pem)` is the security code of a key, as "Encryption key" shows it. `place` says what a text is bound
 * to: { owner, subject, number }, for sealing also { copies, savedAt, people }, each { id, point }.
 *
 * The public half of the reader's own key is worked out from the private one and never taken from the server. What is
 * sealed is opened again before it is handed over: a save takes the place of what was there.
 *
 * An Error's `why` is 'locked' (no key is open), 'later' (a newer page wrote it) or 'damaged' (it does not open: it was
 * changed, or was made for something else).
 */
(function () {
    'use strict';

    const WRAP = { event: 'event', note: 'answer', own: 'book', list: 'roster' };      // the library's kinds
    const KEY_BYTES = 32;
    // How a sealed text begins: content format version 2, in chunks of 1 MiB, so that each text is one.
    const CONTENT = [0x44, 0x56, 0x5a, 0x32, 2, 4, 0, 0, 0, 0x10, 0, 0];

    function base64(bytes) {
        let text = '';
        for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
        return btoa(text);
    }
    const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
    async function sha384(bytes) {
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-384', bytes));
        return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    }
    function problem(why, cause) {
        const error = new Error(why, { cause });
        error.why = why;
        return error;
    }
    // A browser that has no cryptography to offer is no damage of the text.
    function judged(error) {
        if (error.why || /UNAVAILABLE/.test(error.code || '')) return error;
        return problem(/UNSUPPORTED/.test(error.code || '') ? 'later' : 'damaged', error);
    }

    function make({ lib, me, privateKey, fingerprint }) {
        // A private key -> what own() worked out from it. Held no longer than the key itself: a lock need not tell.
        const halves = new WeakMap();

        async function own() {
            const key = privateKey();
            const half = key && lib.ownPublicKey(key);
            if (!half) return null;
            if (!halves.has(key)) {
                const point = new Uint8Array(await lib._crypto().kem('key').publicToRaw(half));
                halves.set(key, { point, sha384: await sha384(point) });
            }
            return halves.get(key);
        }
        async function opened() {
            const has = await own();
            if (!has) throw problem('locked');
            return has;
        }

        // The reader's private key for one use of it. It may have been locked since the work began.
        function unlocked() {
            const key = privateKey();
            if (!key) throw problem('locked');
            return { privateKey: key };
        }

        const slots = ({ owner, subject, number }) => ({ vaultId: owner, objectId: subject, dekEpoch: number });
        const contentKey = (raw) => lib._crypto().aead('name').importRaw(raw, true, ['encrypt', 'decrypt']);

        // Both state whose key stands at the other end, the reader's own where they are that person: the library takes
        // no point left out for one's own.
        const wrap = async (kind, raw, sealed, { subject, number }, id, point) => lib.wrapKeyFor(WRAP[kind], raw,
            sealed, { subjectId: subject, recipientId: id, revision: number }, unlocked(), point);
        const unwrap = async (kind, item, sealed, { subject, number }) => {
            const point = item.sender ? fromBase64(item.sender) : (await opened()).point;
            return lib.unwrapKeyFrom(WRAP[kind], item.key, sealed,
                { subjectId: subject, recipientId: me, revision: number }, unlocked(), point);
        };

        async function read(kind, raw, sealed, place) {
            const other = CONTENT.findIndex((byte, i) => sealed[i] !== byte);
            if (other >= 0) throw problem(other === 4 && sealed[4] > CONTENT[4] ? 'later' : 'damaged');
            const block = new Uint8Array(await lib.decryptFileV2(sealed, await contentKey(raw), slots(place)));
            try {
                return { ...window.CalendarText.read(kind, block), sha384: await sha384(sealed) };
            } finally {
                block.fill(0);
            }
        }

        async function wrapped(kind, raw, sealed, place, people) {
            const has = await opened();
            const out = {};
            await Promise.all(people.map(async (person) => {
                const point = person.id === me ? has.point : person.point;
                out[person.id] = {
                    key: await wrap(kind, raw, sealed, place, person.id, point),
                    key_sha384: person.id === me ? has.sha384 : await sha384(point),
                };
            }));
            return out;
        }

        // `words` sealed for `people`, one of whom is the reader. `key` is the text's own key for the server, and only
        // there where the text says that the server has one.
        async function seal(kind, words, place) {
            await opened();
            const block = window.CalendarText.block(kind, words, place);
            const meant = JSON.stringify(window.CalendarText.read(kind, block).words);
            const raw = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
            try {
                const sealed = (await lib.encryptFileV2(block, await contentKey(raw), slots(place))).bytes;
                const keys = await wrapped(kind, raw, sealed, place, place.people);
                const again = await open(kind, { text: base64(sealed), key: keys[me].key }, place);
                if (JSON.stringify(again.words) !== meant || again.copies !== place.copies) throw problem('damaged');
                return {
                    text: base64(sealed), sha384: again.sha384, keys, key: place.copies === 1 ? base64(raw) : null,
                };
            } finally {
                raw.fill(0);
                block.fill(0);
            }
        }

        // `item`: { text, key, sender }, the reader's wrap and the public key it was made with; no sender where the
        // reader made it. With { text, copy } the text is opened with the key the server handed out.
        async function open(kind, item, place) {
            let raw = null;
            try {
                const sealed = fromBase64(item.text);
                if (item.copy) {
                    raw = fromBase64(item.copy);
                } else {
                    await opened();
                    raw = await unwrap(kind, item, sealed, place);
                }
                return await read(kind, raw, sealed, place);
            } catch (error) {
                throw judged(error);
            } finally {
                if (raw) raw.fill(0);
            }
        }

        // A wrap for another key than the reader's P-384 one says so by the hash beside it. A newer page may have made
        // it for a newer kind of key the same person has, which its first bytes tell: then nothing is lost, and the
        // person is to load the page again. The library looks at them before anything else.
        async function fromLater(kind, item, place) {
            try {
                (await unwrap(kind, item, fromBase64(item.text), place)).fill(0);
            } catch (error) {
                return judged(error).why === 'later';
            }
            return false;
        }

        // The key of a text the reader has a wrap of, wrapped for more people: over the very text it opens here.
        async function again(kind, item, place, people) {
            let raw = null;
            try {
                const sealed = fromBase64(item.text);
                await opened();
                raw = await unwrap(kind, item, sealed, place);
                await read(kind, raw, sealed, place);
                return await wrapped(kind, raw, sealed, place, people);
            } catch (error) {
                throw judged(error);
            } finally {
                if (raw) raw.fill(0);
            }
        }

        // Somebody's public key as the server gave it, looked at: its hash, and the security code its owner sees under
        // "Encryption key", worked out from the very key that will be used.
        async function look(point64) {
            try {
                const point = fromBase64(point64);
                const pem = await lib.exportPublicKeyPEM(await lib._crypto().kem('key').publicFromRaw(point));
                return { point, sha384: await sha384(point), fingerprint: await fingerprint(pem) };
            } catch (error) {
                throw judged(error);                // no key this page can use: that event's trouble alone
            }
        }

        const hashOf = (text) => sha384(new TextEncoder().encode(text));

        return { own, seal, open, fromLater, again, look, hashOf };
    }

    window.CalendarKeys = Object.freeze({ make });
}());
