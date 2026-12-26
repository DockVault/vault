/**
 * The steps the web app takes with a person's post-quantum (hybrid) key and with the envelope that holds it.
 *
 * The key's 32-byte seed is stored in the account's key envelope (version 2), which only the person's passphrase opens.
 * The server keeps the public key as a component of the account, "waiting" until the browser has shown that it holds
 * the private half, and "active" from then on. This module decides what is sent and in which order: set-up, a changed
 * passphrase, a recovery kit, a restore from one, and what an unlock finds. The page (app.js) asks the questions and
 * shows the answers; the cryptography is ecc_crypto.js. It is here, apart and free of the page, so that every order of
 * answers a server can give is tested off the browser (tests/js/zk_hybrid_keys.js).
 *
 * The rules it keeps:
 *  - nothing is stored for a new key before the page has seen that it can take every step to it;
 *  - the envelope with a new seed is stored, and read back, before the server hears of the key;
 *  - a write names the envelope it replaces and the keys the new one holds, so two tabs cannot undo each other;
 *  - a key is given up only by name, and one that is in use only after the person has confirmed what is lost;
 *  - what is written stands on a look taken after the person's last answer, which may have taken them minutes;
 *  - whatever a write is answered, what is stored says whether it was carried out;
 *  - it decides on a refusal's `reason`, never on its sentence, and tries at most three times;
 *  - once the server has a key and the envelope holds its seed, a step that fails without a reason is tried again.
 * See docs/design/vault-private-key-envelope-v2.md (sections 8 to 10) and docs/design/vault-zk-key-proof-v1.md
 * (section 14).
 */
'use strict';

const ZkHybridKeys = (() => {
    // What this page opens of the newer formats, as the X-DV-Crypto header of its requests names it: the version-2
    // private-key envelope. A format joins the list with the code that opens it, never before.
    const READS = '0x0503';
    const TRIES = 3;
    const LONGEST_WAIT_MS = 30000;
    // Before the second and the third try to show a stored key, where what failed gives no reason.
    const BREATHS_MS = [300, 1000];
    const LONGEST_COUNT_MS = 30000;
    // PBKDF2 iterations of a new envelope: never below the first, and an answer above the second is not followed.
    const COST_FLOOR = 600000;
    const COST_CEILING = 10000000;
    // The server reads no longer request about keys. Nothing bounds how many vaults a write may have to name as lost.
    const LONGEST_BODY = 1048576;

    // Refusals that say the page's picture is out of date: read it again and go on from there.
    const LOOK_AGAIN = new Set(['zk-key-proof-failed', 'envelope-differs', 'pop-challenge-unavailable', 'expired',
        'key-check-failed', 'active-exists', 'waiting-exists', 'envelope-changed', 'components-not-kept',
        'key-retired', 'generation-not-next', 'component-not-found', 'loss-list-differs', 'loss-confirmation-required',
        'key-in-use', 'gives-up-not-in-use']);
    // Refusals an older copy of the page gets.
    const RELOAD = new Set(['zk-key-proof-malformed', 'zk-key-proof-required', 'zk-envelope-client-too-old',
        'replaces-required', 'not-own-component']);

    // The server takes no first post-quantum key, and no first envelope of the newer format, from this person now.
    const NONE_NOW = new Set(['pq-key-waiting', 'pq-key-writes-off']);

    const SAYS = {
        noKey: 'Open your account menu, choose "Encryption key" and follow the steps, then try again.',
        unreadable: 'This page sent a request the server could not read. Reload the page and try again.',
        reload: 'Reload the page and try again.',
        library: 'This page could not load a part it needs for encryption. Check your connection, reload the page and '
            + 'try again. Nothing was changed.',
        cost: 'The server asked for a setting this page does not follow, so your encryption key was not saved. Ask '
            + 'your administrator to check DockVault\'s encryption settings.',
        elsewhere: 'Your encryption key was changed in another tab or on another device at the same time. Unlock it '
            + 'again before you change anything. If the passphrase was changed there, it is the one to use.',
        unconfirmed: 'DockVault could not check that the change to your encryption key was saved. Reload the page and '
            + 'unlock your key. If you were changing your passphrase and the new one is refused, use the one from '
            + 'before. Keep your recovery files.',
        lossUnknown: 'DockVault could not find out what you would lose without your post-quantum key, so nothing was '
            + 'changed. Try again later.',
        restoreLosesTooMany: 'This restore would lose more vaults than one confirmation can name. Nothing was saved. '
            + 'Leave or delete the vaults you will not need again, or ask the people who manage them to open them, so '
            + 'that fewer are lost, and try again.',
        changeLosesTooMany: 'This change would lose more vaults than one confirmation can name. Nothing was saved. '
            + 'Leave or delete the vaults you will not need again, or ask the people who manage them to open them, so '
            + 'that fewer are lost, and try again.',
        keysUnknown: 'DockVault could not find out about your post-quantum key, so nothing was changed. Check your '
            + 'connection and try again.',
        notUnderstood: 'This page could not read the server\'s answer about your post-quantum key. Reload the page and '
            + 'try again.',
        locked: 'Your encryption key was locked before this was finished. Unlock it and try again.',
        putBack: 'Your encryption key was not stored as it was sent, so DockVault put the one from before back. '
            + 'Nothing has changed.',
        putBackWithout: 'Your encryption key was not stored as it was sent, so DockVault put the one from before back. '
            + 'Your passphrase is the one from before. The post-quantum key you gave up stays given up; a new one is '
            + 'made when you unlock your key.',
        cannotMake: 'A part it needs does not work here, so nothing was changed. Try another browser, or ask your '
            + 'administrator to update DockVault.',
        notFinished: 'Your post-quantum key is not finished yet, so nothing was changed. Reload the page and unlock '
            + 'your encryption key, which finishes it. Then try again.',
        notPrepared: 'DockVault could not prepare your encryption key for storing, so nothing was changed. Try again.',
        notStored: 'Your encryption key was not stored as it was sent. Try the restore again, and keep your recovery '
            + 'file.',
    };

    const KEYS = '/ecc/keys/hybrid';
    const cancelled = () => new Error('Cancelled.');

    /** An error with a sentence for the person, and what the caller may branch on. */
    function problem(what, extra = {}) {
        return Object.assign(new Error(SAYS[what]), { problem: what }, extra);
    }

    const bytesOf = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
    const base64Of = bytes => btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));

    /** Whether the server asked for a wait: it did nothing then. A 503 that names no wait is no such answer. */
    function waits(e) {
        return !!e && (e.status === 429
            || (e.status === 503 && (e.reason === 'busy' || Number.isFinite(e.retryAfterMs))));
    }
    /**
     * No answer of the server's own (a lost connection, a proxy's error page), or the server's word that it lost its
     * database while it saved and cannot tell whether it did: it may have carried the request out.
     */
    function unknown(e) {
        return !!e && !e.problem && !e.isCryptoError
            && (e.status === undefined || e.status === 408 || (e.status >= 500 && e.status !== 503)
                || (e.status === 503 && e.reason === 'database-unsure'));
    }
    /**
     * Showing a stored key failed, and no answer of the server says why: a step of the browser's own cryptography, a
     * lost connection, an error page of something in between. It may pass, and a further try does nothing the next
     * unlock would not do. Not so where the server could not read the request (422), or is busy or out of service
     * (429, 503).
     */
    const mayPass = e => !!e && !e.problem
        && (unknown(e) || (e.reason === undefined && ![422, 429, 503].includes(e.status)));
    /** Thrown by a flow whose question was answered: it starts again from what is stored now. */
    const ANSWERED = new Error('answered');

    /** The envelope change's own proof refused, which has no reason: a fresh challenge may mend it. */
    const challengeSpent = e => !!e && e.status === 400 && e.reason === undefined
        && /proof.of.possession/i.test(String(e.message));

    /**
     * The work factor of a new envelope: the server's own setting where it names one, never below the floor. A number
     * that is no work factor, or beyond what readers open, stops the write; it is never brought into range.
     */
    function iterations(wait) {
        const asked = wait ? wait.envelope_kdf_cost : undefined;
        if (asked === undefined || asked === null) return COST_FLOOR;
        if (!Number.isInteger(asked) || asked < 1 || asked > COST_CEILING) throw problem('cost');
        return Math.max(COST_FLOOR, asked);
    }

    /** What a person who has no post-quantum key yet is told of the wait for one, a sentence each. */
    function aboutTheWait(wait, day) {
        if (!wait || wait.state !== 'waiting') return [];
        const said = [];
        if (wait.wait_ends_at) {
            said.push(`Your post-quantum key can be made on ${day(wait.wait_ends_at)} at the earliest.`);
        } else if (wait.first_fetch_at) {
            said.push('Your post-quantum key waits for an app that cannot open it yet.');
        }
        for (const client of wait.clients || []) {
            if (client.reads_new_format) continue;
            said.push(`${client.name || 'An app without a name'} cannot open it yet. It last used your key on `
                + `${day(client.last_fetch_at)}.`);
        }
        return said;
    }

    /**
     * The flows of one page.
     *
     * @param {object} page
     *   lib       the ECCCryptoLibrary instance
     *   request   (path, options) => the answer; a refusal is an Error with `status`, `reason` and `retryAfterMs`, and
     *             a request that got no answer is a TypeError. It never settles once the person has signed out.
     *   pause     (ms) => a promise, on the same terms: a wait the server asked for, of which the page may tell
     *   breathe   (ms) => a promise: a short wait of this module's own, of which nobody is told
     *   release   () => asks for the emailed code that releases a held envelope
     *   ask       the questions about a key that would be given up, each a promise. `about` is { kitSavedAt, madeAt }:
     *             of a restore, newerKit(about), knowsPassphrase(about) and newPassphrase(the recovery passphrase);
     *             of a new passphrase, goOnWithout(about); of both, loss({ ...about, vaults, links_lost, identityPem,
     *             fromFile })
     *   making    called where setUp() begins to make a key, or to finish one
     *   server    what is known of the server, for as long as the person is signed in: { makes }, whether it makes
     *             post-quantum keys. null until it has given an answer this page understands
     */
    function create({ lib, request, pause, release, ask, making = () => {}, server = { makes: null },
        breathe = ms => new Promise((resolve) => { setTimeout(resolve, ms); }) }) {
        // The private keys these flows hold. A sign-out leaves a flow where it stood, so what it held is overwritten
        // from outside: forgetAll().
        const alive = new Set();
        // The seeds of every envelope opened here, until they are overwritten.
        const seeds = new Set();
        // What an unlock found, until afterUnlock() has looked at it: { hybridKeys, text }.
        let found = null;
        let ended = false;

        /** Keep a key while a flow runs: `mine` is the flow's own set, which it gives up when it ends. */
        function hold(key, mine) {
            alive.add(key);
            if (mine) mine.add(key);
            if (ended) forget([key]);
            return key;
        }

        function forget(keys) {
            for (const key of keys) {
                if (!alive.delete(key)) continue;
                Promise.resolve(lib.forgetHybridKey(key)).catch(() => {});
            }
        }

        /** At a sign-out or a lock. The flows still running end without their keys; new ones start with create(). */
        function forgetAll() {
            ended = true;
            found = null;
            forget([...alive]);
            wipe([...seeds]);
        }

        /** An envelope opened. Its seeds are this module's to overwrite: wipe(). */
        async function openEnvelope(text, passphrase, pem) {
            const opened = await lib.openPrivateEnvelope(text, passphrase, pem);
            for (const one of opened.hybridKeys) seeds.add(one);
            if (ended) wipe(opened.hybridKeys);
            return opened;
        }

        function wipe(hybridKeys) {
            for (const one of hybridKeys) seeds.delete(one);
            lib.forgetEnvelopeKeys(hybridKeys);
        }

        // --- Requests -----------------------------------------------------------------------------------------------

        /** The error a person sees for what a request or the library threw. */
        function said(e) {
            if (!e || e.problem) return e;
            if (e.isCryptoError) return e.operation === 'provider.load' ? problem('library') : e;
            if (e.status === 422) return problem('unreadable', { status: 422 });
            if (RELOAD.has(e.reason) && !/reload/i.test(e.message)) e.message = `${e.message} ${SAYS.reload}`;
            return e;
        }

        async function afterTheWait(e, attempt) {
            if (!waits(e) || attempt >= TRIES - 1 || e.retryAfterMs > LONGEST_WAIT_MS) return false;
            await pause(e.retryAfterMs || 2000 * 2 ** attempt);
            return true;
        }

        /** A request that may be sent again after a wait the server asks for. `options` may be made for each try. */
        async function send(path, options) {
            for (let attempt = 0; ; attempt++) {
                try {
                    return await request(path, typeof options === 'function' ? options() : options);
                } catch (e) {
                    if (!await afterTheWait(e, attempt)) throw e;
                }
            }
        }

        const post = (path, body) => send(path, {
            method: 'POST', body: body === undefined ? undefined : JSON.stringify(body),
        });

        /** The list of keys, checked before anything is decided on it. */
        function checkedList({ components, next_generation: next }) {
            const suite = `0x${lib.V3_HYBRID_KEY.toString(16).padStart(4, '0')}`;
            if (components.some(c => c && typeof c.key_suite === 'string' && c.key_suite !== suite)) {
                // Its secret is in the envelope under a type this page does not know, so it cannot speak for it.
                throw Object.assign(new Error('a key of another type'), {
                    isCryptoError: true, code: 'ENVELOPE_UNSUPPORTED', operation: 'components' });
            }
            if (!Number.isInteger(next) || next < 1 || !components.every(c => c && c.key_suite === suite
                && ['active', 'pending-pop'].includes(c.status) && Number.isInteger(c.generation)
                && typeof c.component_id === 'string' && typeof c.public_key === 'string')) {
                throw problem('notUnderstood');
            }
        }

        /** The answer of a route an older server does not have, or null there. Errors carry `ofKeys`. */
        async function newer(path, by = send) {
            let answer = null;
            try {
                answer = await by(path);
                if (!answer || !(path === KEYS ? Array.isArray(answer.components) : typeof answer.state === 'string')) {
                    throw problem('notUnderstood');
                }
                if (path === KEYS) {
                    server.makes = true;
                    checkedList(answer);
                }
            } catch (e) {
                if (!e || e.status !== 404 || e.reason !== undefined) {
                    throw e && typeof e === 'object' ? Object.assign(e, { ofKeys: !e.isCryptoError }) : e;
                }
                if (path === KEYS && server.makes === null) server.makes = false;
            }
            return answer;
        }

        /**
         * The server's list of keys, for what goes on beside the person's work, or null. A server that has said it
         * makes none is not asked again, and until one has said that it does, nothing is waited for or tried again.
         */
        async function listBeside() {
            if (server.makes) return newer(KEYS);
            if (server.makes === null && !server.asking) {
                server.asking = newer(KEYS, request).catch(() => null).then((answer) => {
                    server.asking = null;
                    return answer;
                });
            }
            return server.asking;
        }

        /** Find out whether the server makes such keys (`server.makes`), once and without a wait. */
        async function learn() {
            if (server.makes === null) await listBeside();
        }

        /**
         * A write with a proof over a challenge: asked for anew after a wait, and once where the proof was refused.
         * `mayStand` on its error says that the write was sent at least once.
         */
        async function proved(askFor, write) {
            let mayStand = false;
            try {
                for (let attempt = 0, refused = false; ; attempt++) {
                    const { path, options } = await write(await askFor());
                    mayStand = true;
                    try {
                        return await request(path, options);
                    } catch (e) {
                        if (await afterTheWait(e, attempt)) continue;
                        if (refused || !challengeSpent(e)) throw e;
                        refused = true;
                    }
                }
            } catch (e) {
                throw mayStand ? Object.assign(e, { mayStand }) : e;
            }
        }

        /**
         * Run a flow, and again from a fresh look when an answer says that what it stood on has changed, or when the
         * person has answered a question. Only the first counts as a try. A stored key that could not be shown has
         * tries of its own: another tab that sets up at the same moment may need the others.
         */
        async function rounds(flow) {
            for (let round = 0, breaths = 0; ;) {
                const mine = new Set();
                try {
                    return await flow(mine);
                } catch (e) {
                    if (ended && !(e && e.problem)) throw problem('locked', { cause: e });
                    if (e === ANSWERED) continue;
                    if (e && e.passes && breaths < BREATHS_MS.length) {
                        await breathe(BREATHS_MS[breaths]);
                        if (ended) throw problem('locked', { cause: e });
                        breaths += 1;
                        continue;
                    }
                    if (round < TRIES - 1 && e && (LOOK_AGAIN.has(e.reason) || e.again)) {
                        round += 1;
                        continue;
                    }
                    throw said(e);
                } finally {
                    forget(mine);
                }
            }
        }

        // --- What is stored -----------------------------------------------------------------------------------------

        /** The stored envelope and its name. While the server holds it back, its name alone if `heldIsEnough`. */
        async function stored(heldIsEnough = false) {
            for (let asked = false; ; asked = true) {
                try {
                    const got = await send('/ecc/keys/private');
                    const text = (got && got.encrypted_private_key) || null;
                    return { text, sha256: text === null ? null : await lib.envelopeDigest(text) };
                } catch (e) {
                    if (!e || e.reason !== 'zk-envelope-hold') throw e;
                    if (heldIsEnough) return { text: null, sha256: e.envelopeSha256 || null };
                    if (asked) throw e;
                    await release();
                }
            }
        }

        /** Everything a flow decides on. `known` is false on a server without post-quantum keys. */
        async function look({ heldIsEnough = false } = {}) {
            const registered = await send('/ecc/keys/public');
            if (!registered || !registered.has_keypair || !registered.public_key) throw problem('noKey');
            const envelope = await stored(heldIsEnough);
            if (envelope.sha256 === null && !heldIsEnough) throw problem('noKey');
            const own = await newer(KEYS);
            const wait = own && await newer('/ecc/keys/envelope-wait');
            const components = own ? own.components : [];
            return {
                known: !!(own && wait), wait, components, next: own ? own.next_generation : null, envelope,
                pem: registered.public_key, userId: registered.user_id, fingerprint: registered.fingerprint || null,
                active: components.find(c => c.status === 'active') || null,
            };
        }

        /**
         * What was found missing is missing only if the envelope it was looked for in is still the one stored: another
         * tab may have stored the key between the two reads of a look.
         */
        async function stillStored(account) {
            if ((await stored(true)).sha256 !== account.envelope.sha256) throw problem('elsewhere', { again: true });
        }

        const formatOf = text => (text === null ? null : lib.parsePrivateEnvelope(text).format);

        /** Whether a text is an envelope of the format this module writes. A damaged one is not. */
        function newest(text) {
            try {
                return formatOf(text) === 'v2';
            } catch {
                return false;
            }
        }

        /**
         * An envelope opened, with its hybrid keys told apart: `held` by component id, each checked against the public
         * key the server lists; `missing`, the components it has no key for; `rest`, the numbers of the keys no
         * component has. `count` is how many it held. The seeds are overwritten.
         */
        async function open(account, envelope, passphrase, mine) {
            const opened = await openEnvelope(envelope, passphrase, account.pem);
            const held = new Map();
            const rest = [];
            try {
                for (const one of opened.hybridKeys) {
                    const component = account.components.find(c => c.generation === one.generation);
                    if (!component) {
                        rest.push(one.generation);
                        continue;
                    }
                    try {
                        held.set(component.component_id,
                            hold(await lib.hybridKeyOfEnvelope(one, bytesOf(component.public_key)), mine));
                    } catch (e) {
                        if (!e || e.code !== 'KEY_MISMATCH') throw e;   // the number is right and the key is not
                    }
                }
            } finally {
                wipe(opened.hybridKeys);
            }
            const missing = account.components.filter(c => !held.has(c.component_id));
            return { pem: opened.pem, held, missing, rest, count: opened.hybridKeys.length };
        }

        /** The stored envelope, by a passphrase that opened it a moment ago: where it does not now, it was changed. */
        const openAgain = (account, passphrase, mine) => open(account, account.envelope.text, passphrase, mine)
            .catch((e) => { throw e && e.code === 'AUTH_FAILED' ? problem('elsewhere', { cause: e }) : e; });

        const ids = components => components.map(c => c.component_id);

        /**
         * The numbers of the seeds that never belonged to a key the server listed. Whoever knew an earlier passphrase
         * may have put them there, so no key is made from one, and a new envelope leaves them out.
         */
        const strays = (account, opened) => opened.rest.filter(n => n >= account.next);

        /**
         * The numbers to leave out so that one more key fits: an envelope holds a limited number of records, and the
         * oldest seeds of keys given up go first. What was sealed to such a key was deleted when it was given up.
         */
        function toMakeRoom(account, opened) {
            const stray = strays(account, opened);
            const over = 1 + opened.count - stray.length + 1 - lib.PRIV_ENVELOPE_V2_MAX_RECORDS;
            const givenUp = opened.rest.filter(n => n < account.next).sort((a, b) => a - b);
            return [...stray, ...givenUp.slice(0, Math.max(0, over))];
        }

        // --- Writes -------------------------------------------------------------------------------------------------

        /** The proof-bound replacement of the envelope whose name is `replaces`: null, and not sent, where none is. */
        async function put(account, identity, text, { replaces, keeps, retires, lostVaults, givesUp, restores }) {
            if (retires.length) {
                // The server refuses to remove a key in use that `gives_up` does not name.
                const body = JSON.stringify({ encrypted_private_key: text, replaces, keeps, retires,
                    lost_vaults: lostVaults, gives_up: givesUp });
                if (new TextEncoder().encode(body).length > LONGEST_BODY) {
                    throw problem(restores ? 'restoreLosesTooMany' : 'changeLosesTooMany');
                }
                return proved(() => post('/ecc/account/challenge', { op: 'envelope_retire' }), async challenge => ({
                    path: '/ecc/keys/private',
                    options: { method: 'PUT', body, headers: { 'X-ZK-Key-Proof': await lib.computeAccountProof({
                        op: 'envelope_retire', challenge, userId: account.userId, identityPem: account.pem,
                        bodyString: body }, identity) } },
                })).catch((e) => {
                    // A server without this write names the fields it misses, which says nothing to a person.
                    if (!e || e.status !== 400 || e.reason !== undefined || givesUp) throw e;
                    throw problem(restores ? 'unreadable' : 'notFinished', { cause: e, mayStand: e.mayStand });
                });
            }
            return proved(() => post('/ecc/keys/private/challenge'), async challenge => ({
                path: '/ecc/keys/private',
                options: { method: 'PUT', body: JSON.stringify({
                    encrypted_private_key: text,
                    pop: { challenge_id: challenge.challenge_id, mac: await lib.computeKeyUpdatePoP(
                        challenge.server_ephemeral_public_key, challenge.nonce, challenge.challenge_id,
                        account.userId, account.pem, text, identity) },
                    replaces: replaces || undefined, keeps,
                }) },
            }));
        }

        /**
         * Store a written envelope (it was opened again before it came here), and read back what is stored: that, and
         * not the answer to the write, says whether it was carried out. The one before is given up only then. Where the
         * server says it stored other bytes than were sent, the one before is put back, or this one is sent again where
         * the one before is of an older format: no server lets that format replace this one. Where the server does not
         * name the bytes that are stored now, somebody may have changed the key since, and theirs stays.
         *
         * `givesUp` is the id of the key in use that the person agreed to lose, or null.
         */
        async function replace(account, identityPem, written,
            { keeps, retires = [], lostVaults = [], givesUp = null, restores = false }) {
            const identity = await lib.importPrivateKeyPEM(identityPem, false);
            let answer = null;
            let failed = null;
            try {
                answer = await put(account, identity, written.text, {
                    replaces: account.envelope.sha256, keeps, retires, lostVaults, givesUp, restores }) || {};
            } catch (e) {
                // Nothing was stored at the look, and something is now: not the page is too old, its look is.
                if (e && e.reason === 'replaces-required' && account.envelope.sha256 === null) {
                    throw problem('elsewhere', { again: true, cause: e });
                }
                if (!e || !e.mayStand) throw e;
                failed = e;
            }
            let now;
            try {
                now = await stored(true);
            } catch (e) {
                throw problem('unconfirmed', { cause: e });
            }
            if (now.sha256 === written.sha256 && (now.text === null || now.text === written.text)) return;
            if (failed !== null) {
                if (!unknown(failed)) throw failed;
                // It is not stored, and may still arrive.
                throw problem(now.sha256 === account.envelope.sha256 ? 'unconfirmed' : 'elsewhere', { cause: failed });
            }
            if (now.sha256 === null || answer.envelope_sha256 !== now.sha256) throw problem('elsewhere');
            if (account.envelope.text === null) throw problem('notStored');
            const again = !newest(account.envelope.text);
            try {
                await put(account, identity, again ? written.text : account.envelope.text, {
                    replaces: now.sha256, retires: [],
                    keeps: again ? keeps : ids(account.components).filter(id => !retires.includes(id)) });
                now = await stored(true);
            } catch (e) {
                throw problem('unconfirmed', { cause: e });
            }
            if (again && now.sha256 === written.sha256) return;
            if (now.sha256 !== account.envelope.sha256) throw problem('unconfirmed');
            throw problem(givesUp ? 'putBackWithout' : 'putBack');
        }

        /** An account statement, signed with the account key. */
        async function state(account, identityPem, statement) {
            const identity = await lib.importPrivateKeyPEM(identityPem, false);
            const body = JSON.stringify(statement);
            return proved(() => post('/ecc/account/challenge', { op: 'account_statement' }), async challenge => ({
                path: '/ecc/account/statements',
                options: { method: 'POST', body, headers: { 'X-ZK-Key-Proof': await lib.computeAccountProof({
                    op: 'account_statement', challenge, userId: account.userId, identityPem: account.pem,
                    bodyString: body }, identity) } },
            }));
        }

        // --- Set-up -------------------------------------------------------------------------------------------------

        /** Nothing, or what stops this page before the key is there. A library that did not arrive says so itself. */
        const mustBeAbleTo = () => lib.readyForHybridKey().catch((e) => {
            throw e && e.isCryptoError && e.operation !== 'provider.load' ? problem('cannotMake', { cause: e }) : e;
        });

        /** Whether the person may be offered the key now, by saying that they use DockVault in the browser alone. */
        async function mayChooseEarly() {
            const own = await newer(KEYS);
            const wait = own && await newer('/ecc/keys/envelope-wait');
            // An envelope the server holds back would ask for a code in the middle of the set-up.
            if (!wait || wait.web_only_offered !== true || (await stored(true)).text === null) return false;
            await mustBeAbleTo().catch((e) => { throw said(e); });
            return true;
        }

        /** The person's own choice to have the key now: they use DockVault in the browser alone. */
        async function chooseEarly(passphrase) {
            return rounds(async (mine) => {
                const account = await look();
                const opened = await openAgain(account, passphrase, mine);
                try {
                    await state(account, opened.pem, { statement: 'web-only' });
                } catch (e) {
                    if (!e || !e.mayStand) throw e;
                    const wait = await newer('/ecc/keys/envelope-wait');
                    if (!wait || !wait.web_only_chosen_at) throw e;
                }
            });
        }

        /** An answer that does not say what became of the key is none: what the server holds is read again. */
        function saysOf(answer, ...statuses) {
            if (answer && typeof answer.component_id === 'string' && statuses.includes(answer.status)) return answer;
            throw new Error(SAYS.notUnderstood);
        }

        /** Tell the server of a key whose seed the stored envelope holds, and get the component's id and status. */
        const register = async (key, sha256) => saysOf(await post('/ecc/keys/hybrid', {
            public_key: base64Of(key.publicKey), generation: key.generation, envelope_sha256: sha256 }),
        'pending-pop', 'active');

        /** Show the server that this browser holds the key: it opens a challenge sealed to it. */
        async function possess(account, identityPem, component, key, sha256) {
            const identity = await lib.importPrivateKeyPEM(identityPem, false);
            return proved(() => post('/ecc/keys/hybrid/challenge', { component_id: component }), async challenge => {
                const answer = await lib.answerPossession({
                    sealedChallenge: challenge.sealed_challenge, challengeId: challenge.challenge_id,
                    expiry: challenge.expires_at, personId: account.userId, componentId: component,
                    generation: key.generation, privateKey: key.privateKey });
                const body = JSON.stringify({
                    component_id: component, challenge_id: challenge.challenge_id, answer, envelope_sha256: sha256 });
                return { path: '/ecc/keys/hybrid/pop', options: { method: 'POST', body, headers: {
                    'X-ZK-Key-Proof': await lib.computeAccountProof({
                        op: 'hybrid_key', challenge, userId: account.userId, identityPem: account.pem,
                        bodyString: body,
                        component: { id: component, generation: key.generation, publicKey: key.publicKey },
                    }, identity) } } };
            });
        }

        /**
         * Make the person's post-quantum key, or finish what an earlier try left. Every step reads what is stored
         * first, so a set-up that broke off anywhere is finished by the next one, and two tabs end with one key: the
         * server takes a key only by the name of the envelope it stores, so the one whose text was replaced is
         * refused and looks again. `passphrase` is one that has just opened the envelope.
         *
         * @returns {Promise<{state: string, made?: boolean, kitSavedAt?: string|null}>} `state` is 'none' on an older
         *   server, 'waiting' or 'off' where the server makes none now, 'held' where it holds the envelope back (the
         *   next unlock asks for the code, not this), and 'active' once there is one; `made` tells
         *   that this call finished it. Without `kitSavedAt` a recovery kit is owed. An error with `begun` leaves open
         *   whether there is a key: the next set-up reads it and finishes what is left
         */
        async function setUp(passphrase) {
            const shown = new Set();   // the keys this call has begun to show: an answer may be lost
            let first = true;
            return rounds(async (mine) => {
                const account = await look({ heldIsEnough: first });
                first = false;
                if (!account.known) return { state: 'none' };
                if (account.active) {
                    return { state: 'active', made: shown.has(account.active.component_id),
                        kitSavedAt: account.active.kit_acknowledged_at || null };
                }
                if (!['ready', 'converted'].includes(account.wait.state)) {
                    return { state: account.wait.state };
                }
                if (account.envelope.text === null) return { state: 'held' };
                await mustBeAbleTo();
                making();
                const opened = await openAgain(account, passphrase, mine);
                const unanswered = e => Object.assign(e, unknown(e) ? { again: true } : {});
                let { sha256 } = account.envelope;
                let component = account.components.find(c => opened.held.has(c.component_id));
                let key;
                if (component) {
                    key = { generation: component.generation, publicKey: bytesOf(component.public_key),
                        privateKey: opened.held.get(component.component_id) };
                } else {
                    const written = await lib.writePrivateEnvelope(account.envelope.text, passphrase, account.pem, {
                        newHybridKey: account.next, withoutHybridKeys: toMakeRoom(account, opened),
                        iterations: iterations(account.wait) });
                    key = written.newKey;
                    hold(key.privateKey, mine);
                    ({ sha256 } = written);
                    // A key still waiting whose seed is nowhere opens nothing: it goes, by name.
                    // Another tab may set up at the same moment and write over this one: then its key is looked at.
                    await replace(account, opened.pem, written, { keeps: [], retires: ids(opened.missing) })
                        .catch(e => { throw e.problem === 'elsewhere' ? Object.assign(e, { again: true }) : e; });
                    component = await register(key, sha256).catch(e => { throw unanswered(e); });
                }
                shown.add(component.component_id);
                if (component.status !== 'active') {
                    await possess(account, opened.pem, component.component_id, key, sha256)
                        .then(answer => saysOf(answer, 'active'))
                        .catch(e => { throw mayPass(e) ? Object.assign(e, { passes: true }) : e; });
                }
                return { state: 'active', made: true, kitSavedAt: null };
            }).catch((e) => {
                throw shown.size && (unknown(e) || waits(e)) ? Object.assign(e, { begun: true }) : e;
            });
        }

        // --- The passphrase, the recovery kit and the restore -------------------------------------------------------

        /**
         * Whether a change of the envelope goes through this module: the page's older writer knows no keys in it.
         * `known` is false on an older server, to which the newer format is never sent.
         */
        async function concerns(kitFormat = null) {
            const account = await look({ heldIsEnough: kitFormat !== null }).catch((e) => {
                throw e && e.ofKeys && e.reason !== 'crypto-unavailable' ? problem('keysUnknown', { cause: e }) : e;
            });
            let format = null;
            try {
                format = formatOf(account.envelope.text);
            } catch (e) {
                // A stored envelope that is damaged is what a recovery kit is for.
                if (kitFormat === null || !e || e.code === 'ENVELOPE_UNSUPPORTED') throw e;
            }
            return {
                known: account.known, sha256: account.envelope.sha256,
                here: format === 'v2' || account.components.length > 0 || kitFormat === 'v2'
                    || !!(account.wait && account.wait.state === 'converted'),
            };
        }

        /**
         * What goes on in an envelope under another passphrase: the key in use, and the seeds of keys given up. A key
         * that still waits does not, nor does a stray seed: whoever knew the passphrase before may have made it, and
         * the next set-up draws a new one. `leaves` is for the writer; `keeps` and `retires` are for the server.
         */
        function whatGoesOn(account, opened) {
            const waiting = account.components.filter(c => c.status !== 'active' && opened.held.has(c.component_id));
            const gone = [...opened.missing, ...waiting];
            return {
                leaves: [...strays(account, opened), ...waiting.map(c => c.generation)],
                keeps: [...opened.held.keys()].filter(id => !gone.some(c => c.component_id === id)),
                retires: ids(gone),
            };
        }

        /**
         * The person's consent to giving up the key in use, asked once for a key and again where it would lose more:
         * (key, the account key) => { lostVaults, answered }. `first` asks what comes before the vaults it loses.
         */
        function consentTo(first, fromFile) {
            let asked = null;
            let confirmed = null;
            return async (inUse, identityPem) => {
                const about = { kitSavedAt: inUse.kit_acknowledged_at || null, madeAt: inUse.created_at || null };
                let answered = false;
                if (asked !== inUse.component_id) {
                    if (!await first(about)) throw cancelled();
                    asked = inUse.component_id;
                    answered = true;
                }
                const loss = await lossOfGivingUp(asked, fromFile);
                // The write names as lost what the server listed for this question. Nothing is worked out here.
                const lostVaults = loss.vaults.map(({ vault_id: id, lost }) => ({ vault_id: id, ...lost }))
                    .sort((a, b) => (a.vault_id < b.vault_id ? -1 : 1));
                // Files come and go while the person reads. That some are now lost for everybody, or that nobody can
                // tell any more, is asked again.
                const what = JSON.stringify([asked, lostVaults, loss.vaults.map(v => [
                    v.vault_id, v.whole, v.files === null ? null : v.files > 0]).sort(), loss.links_lost]);
                if ((lostVaults.length || loss.links_lost) && what !== confirmed) {
                    if (!await ask.loss({ ...about, ...loss, identityPem, fromFile })) throw cancelled();
                    confirmed = what;
                    answered = true;
                }
                return { lostVaults, answered };
            };
        }

        /**
         * Seal the keys under a new passphrase, which `askNext` asks for, once, when the current one has opened them.
         * Where the stored envelope lacks the key in use, the person may give that key up here: with no file that holds
         * it there is no other way on. `unlocksDropped`: other ways of unlocking must be set up again.
         */
        async function changePassphrase(current, askNext) {
            const consent = consentTo(about => ask.goOnWithout(about), false);
            const sent = new Map();   // what each envelope sent comes to: one may arrive after the page has looked
            let opens = false;
            let next = null;
            return rounds(async (mine) => {
                const account = await look();
                if (!account.known) throw tooNew();
                if (sent.has(account.envelope.sha256)) return sent.get(account.envelope.sha256);
                const opened = await (opens ? openAgain(account, current, mine)
                    : open(account, account.envelope.text, current, mine));
                opens = true;
                const inUse = opened.missing.find(c => c.status === 'active');
                let given = { lostVaults: [], answered: false };
                if (inUse) {
                    await stillStored(account);
                    given = await consent(inUse, opened.pem);
                }
                if (next === null) {
                    next = await askNext();
                    given.answered = true;
                }
                if (given.answered) throw ANSWERED;
                const { leaves, ...goesOn } = whatGoesOn(account, opened);
                const written = await lib.writePrivateEnvelope(account.envelope.text, current, account.pem, {
                    newPassword: next, withoutHybridKeys: leaves, iterations: iterations(account.wait) });
                const result = { pem: opened.pem, passphrase: next, unlocksDropped: written.droppedUnlocks,
                    gaveUp: !!inUse };
                sent.set(written.sha256, result);
                await replace(account, opened.pem, written, {
                    ...goesOn, lostVaults: given.lostVaults, givesUp: inUse ? inUse.component_id : null });
                return result;
            });
        }

        // An older server ignores what a write says of the keys: this format is not written to it.
        const tooNew = () => Object.assign(new Error('no route for this format'), {
            isCryptoError: true, code: 'ENVELOPE_UNSUPPORTED', operation: 'server' });

        /** A recovery kit's text under the passphrase `askRecovery` asks for, with the components it can bring back. */
        async function kit(current, askRecovery) {
            let opens = false;
            let recovery = null;
            return rounds(async (mine) => {
                const account = await look();
                const { active } = account;
                const opened = await (opens ? openAgain(account, current, mine)
                    : open(account, account.envelope.text, current, mine));
                opens = true;
                const holds = !!active && opened.held.has(active.component_id);
                if (active && !holds) await stillStored(account);
                if (recovery === null) {
                    recovery = await askRecovery();
                    throw ANSWERED;
                }
                const written = await lib.writeRecoveryKit(account.envelope.text, current, account.pem, recovery,
                    { userId: account.userId, fingerprint: account.fingerprint || '' }, iterations(account.wait));
                return {
                    text: written.text, fingerprint: account.fingerprint, lacksKeyInUse: !!active && !holds,
                    saved: holds ? () => rounds(() => noteTheKit(account, opened.pem)) : null,
                };
            });
        }

        /** Note on the server that the person saved a kit with the key in use. */
        async function noteTheKit(account, identityPem) {
            const { component_id: id, kit_acknowledged_at: before } = account.active;
            try {
                await state(account, identityPem, { statement: 'kit-acknowledged', component_ids: [id] });
            } catch (e) {
                if (!e || !e.mayStand) throw e;
                const own = await newer(KEYS).catch(() => null);
                const now = own && own.components.find(c => c.component_id === id);
                if (!now || !now.kit_acknowledged_at || now.kit_acknowledged_at === before) throw e;
            }
        }

        /** The versions of a vault's key that go, as the server lists them, or null where it does not say. */
        function versionsLost(vault) {
            const lists = ['epochs', 'generations'].filter(name => vault && vault[name] !== undefined);
            const list = lists.length === 1 && vault[lists[0]];
            const whole = n => Number.isInteger(n) && n >= 1;
            if (!Array.isArray(list) || !list.length || !list.every((n, i) => whole(n) && (!i || n > list[i - 1]))) {
                return null;
            }
            return { [lists[0]]: list };
        }

        /**
         * What giving up the key in use loses: vaults: [{ vault_id, whole, files, lost }] and links_lost. `files`
         * counts what nobody at all could open then, and is null where the server did not count. `lost` names the
         * versions of the vault's key that go: { epochs } or, in a vault with a team key, { generations }, never both.
         * Without an answer the key is not given up: nobody is asked to give up something this page cannot name. The
         * server may also say, in place of the vaults, that they are too many for one request to name.
         */
        async function lossOfGivingUp(component, fromFile) {
            // Each try has its own time: the server may have asked for a wait before it.
            const inTime = () => ({ signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout
                ? AbortSignal.timeout(LONGEST_COUNT_MS) : undefined });
            let loss;
            try {
                loss = await send('/ecc/keys/loss?for=restore', inTime);
            } catch (e) {
                throw ended || LOOK_AGAIN.has(e && e.reason) ? e : problem('lossUnknown', { cause: e });
            }
            if (loss && loss.too_long === true && loss.vaults === undefined) {
                throw problem(fromFile ? 'restoreLosesTooMany' : 'changeLosesTooMany');
            }
            if (!loss || loss.too_long || !Array.isArray(loss.vaults)
                || !Number.isInteger(loss.links_lost) || loss.links_lost < 0
                || !loss.vaults.every(v => v && typeof v.vault_id === 'string' && typeof v.whole === 'boolean'
                    && versionsLost(v))
                || new Set(loss.vaults.map(v => v.vault_id)).size !== loss.vaults.length
                || ![undefined, component].includes(loss.component_id)) throw problem('lossUnknown');
            const counted = n => (Number.isInteger(n) && n >= 0 ? n : null);
            return { links_lost: loss.links_lost, vaults: loss.vaults.map(v => (
                { vault_id: v.vault_id, whole: v.whole, files: counted(v.files), lost: versionsLost(v) })) };
        }

        /**
         * The account key alone under `passphrase`, in the format from before post-quantum keys: `{ text, sha256 }`,
         * as writePrivateEnvelope gives them, and opened again like it.
         */
        async function inTheOlderFormat(pem, passphrase) {
            const text = JSON.stringify(await (lib.PRIV_ENVELOPE_WRITE_V1 ? lib.encryptPrivateKeyV1(pem, passphrase)
                : lib.encryptPrivateKey(pem, passphrase)));
            if (await lib.decryptPrivateEnvelope(text, passphrase) !== pem) throw problem('notPrepared');
            return { text, sha256: await lib.envelopeDigest(text) };
        }

        /**
         * Whether the server takes no envelope of the newer format from this person now: it has never given them a
         * key, and lets nobody, or not them yet, have a first one. An older backup of the server does not know the
         * keys a newer kit holds.
         */
        const takesNoneYet = account => account.next === 1 && !account.components.length
            && ['waiting', 'off'].includes(account.wait.state);

        /** Whether the newer format would be this person's first, on a page that cannot make the key it is for. */
        const wouldStopHalfWay = async account => account.next === 1 && !account.components.length
            && account.wait.state === 'ready' && !await lib.readyForHybridKey().then(() => true, () => false);

        /**
         * Restore from a recovery kit's envelope. Where the server takes no envelope of the newer format now, or this
         * page could not go on from it, the account key goes in alone, in the older one. `leftOut` tells that the kit's
         * other keys are left out because the server does not know them: nothing it has is sealed to them. A key in use
         * that the kit lacks is given up only after the person has said that they have neither the newer kit nor their
         * passphrase, and has confirmed the vaults it loses.
         */
        async function restore(envelope, recovery) {
            const consent = consentTo(async about => (!about.kitSavedAt || await ask.newerKit(about))
                && !await ask.knowsPassphrase(about), true);
            const sent = new Map();
            let next = null;
            let older = false;
            return rounds(async (mine) => {
                const account = await look({ heldIsEnough: true });
                if (!account.known) throw tooNew();
                older = older || takesNoneYet(account) || await wouldStopHalfWay(account);
                if (sent.has(account.envelope.sha256)) return sent.get(account.envelope.sha256);
                const opened = await open(account, envelope, recovery, mine);
                const inUse = opened.missing.find(c => c.status === 'active');
                const given = inUse ? await consent(inUse, opened.pem) : { lostVaults: [], answered: false };
                if (next === null) {
                    next = await ask.newPassphrase(recovery);
                    given.answered = true;
                }
                if (given.answered) throw ANSWERED;
                const { leaves, ...goesOn } = whatGoesOn(account, opened);
                const written = older ? await inTheOlderFormat(opened.pem, next)
                    : await lib.writePrivateEnvelope(envelope, recovery, account.pem, {
                        newPassword: next, fromKit: true, withoutHybridKeys: leaves,
                        iterations: iterations(account.wait) });
                const result = { pem: opened.pem, passphrase: next, gaveUp: !!inUse,
                    leftOut: (older || account.next === 1) && opened.count > 0 };
                sent.set(written.sha256, result);
                await replace(account, opened.pem, written, {
                    ...goesOn, lostVaults: given.lostVaults, givesUp: inUse ? inUse.component_id : null,
                    restores: true,
                }).catch((e) => {
                    // Changed since the look. Only a person without any key is told this, so nothing is given up.
                    if (older || account.components.length || !NONE_NOW.has(e && e.reason)) throw e;
                    older = true;
                    throw ANSWERED;
                });
                return result;
            });
        }

        // --- An unlock ----------------------------------------------------------------------------------------------

        /** Open the envelope of any version and give the account key. The seeds beside it stay here. */
        async function unlock(envelope, passphrase, pem) {
            const opened = await openEnvelope(envelope, passphrase, pem);
            if (found) wipe(found.hybridKeys);
            found = ended ? null : { hybridKeys: opened.hybridKeys, text: envelope };
            return opened.pem;
        }

        /**
         * The keys the unlock found, held against the server's list. `state` is
         *   'none' or 'waiting'   no key is in use; `ready` tells that setUp() can make or finish one now
         *   'held'                with the component and its private key, which the caller gives to forget()
         *   'missing'             the key in use is not in the stored envelope
         *   'changed'             it is not in the one opened, which is no longer the one stored
         *   'locked'              a lock came first
         * Everything it does not hand out is overwritten, at a lock and at a sign-out too.
         */
        async function afterUnlock() {
            if (found === null) return { state: 'locked' };
            const { hybridKeys, text } = found;
            found = null;
            try {
                // Seeds in the envelope belong to a key the server must know of. Without any, it may be an older one.
                const own = await (hybridKeys.length ? newer(KEYS) : listBeside());
                const components = own ? own.components : [];
                const active = components.find(c => c.status === 'active');
                if (!active) {
                    const wait = own && await newer('/ecc/keys/envelope-wait');
                    return { state: components.length ? 'waiting' : 'none',
                        ready: !!wait && ['ready', 'converted'].includes(wait.state) };
                }
                let given = null;
                for (const one of hybridKeys) {
                    if (ended) break;
                    if (one.generation !== active.generation) continue;
                    try {
                        given = hold(await lib.hybridKeyOfEnvelope(one, bytesOf(active.public_key)));
                    } catch (e) {
                        if (!e || e.code !== 'KEY_MISMATCH') throw e;
                    }
                }
                if (ended) return { state: 'locked' };
                if (given !== null) return { state: 'held', component: active, privateKey: given };
                if ((await stored(true)).sha256 !== await lib.envelopeDigest(text)) return { state: 'changed' };
                return { state: 'missing', kitSavedAt: active.kit_acknowledged_at || null,
                    madeAt: active.created_at || null };
            } catch (e) {
                throw said(e);
            } finally {
                wipe(hybridKeys);
            }
        }

        /** What the person's key window says: the component in use, if any, and the wait for one. */
        async function status() {
            const own = await listBeside();
            const wait = own && await newer('/ecc/keys/envelope-wait');
            return { active: (own && own.components.find(c => c.status === 'active')) || null, wait: wait || null };
        }

        return Object.freeze({
            mayChooseEarly, chooseEarly, setUp, concerns, changePassphrase, kit, restore, unlock, afterUnlock, status,
            learn, forget: key => forget([key]), forgetAll,
        });
    }

    return Object.freeze({ READS, create, iterations, aboutTheWait });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = ZkHybridKeys;
