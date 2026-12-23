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
 *  - the envelope with a new seed is stored, and read back, before the server hears of the key;
 *  - a write names the envelope it replaces and the keys the new one holds, so two tabs cannot undo each other;
 *  - a key is given up only by name, and one that is in use only after the person has confirmed what is lost;
 *  - nothing that may have been carried out is sent again before the page has read what is stored;
 *  - it decides on a refusal's `reason`, never on its sentence, and tries at most three times.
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
    const LONGEST_COUNT_MS = 30000;
    // PBKDF2 iterations of a new envelope: never below the first, and an answer above the second is not followed.
    const COST_FLOOR = 600000;
    const COST_CEILING = 10000000;

    // Refusals that say the page's picture is out of date: read it again and go on from there.
    const LOOK_AGAIN = new Set(['zk-key-proof-failed', 'envelope-differs', 'pop-challenge-unavailable', 'expired',
        'key-check-failed', 'active-exists', 'envelope-changed', 'components-not-kept', 'key-retired',
        'generation-not-next', 'component-not-found', 'loss-list-differs', 'loss-confirmation-required']);
    // Refusals an older copy of the page gets.
    const RELOAD = new Set(['zk-key-proof-malformed', 'zk-key-proof-required', 'zk-envelope-client-too-old',
        'replaces-required', 'not-own-component']);

    const SAYS = {
        noKey: 'No encryption key is set up for your account.',
        unreadable: 'This page sent a request the server could not read. Reload the page and try again.',
        reload: 'Reload the page and try again.',
        library: 'This page could not load a part it needs for encryption. Check your connection, reload the page and '
            + 'try again. Nothing was changed.',
        missing: 'Your stored encryption key no longer holds your post-quantum key. Restore it from your newest '
            + 'recovery key file first. Nothing was changed.',
        cost: 'The server asked for a setting this page does not follow, so your encryption key was not saved. Ask '
            + 'your administrator to check DockVault\'s encryption settings.',
        elsewhere: 'Your encryption key was changed in another tab or on another device at the same time. Unlock it '
            + 'again before you change anything.',
        unconfirmed: 'DockVault could not check that the change to your encryption key was saved. Reload the page and '
            + 'unlock your key. If you were changing your passphrase and the new one is refused, use the one from '
            + 'before.',
        lossUnknown: 'DockVault could not find out what you would lose with this recovery key, so nothing was changed. '
            + 'Try again later.',
        locked: 'Your encryption key was locked before this was finished. Unlock it and try again.',
        putBack: 'Your encryption key was not stored as it was sent, so DockVault put the one from before back. '
            + 'Nothing has changed.',
        notStored: 'Your encryption key was not stored as it was sent. Try the restore again, and keep your recovery '
            + 'key file.',
    };

    const cancelled = () => new Error('Cancelled.');

    /** An error with a sentence for the person, and what the caller may branch on. */
    function problem(what, extra = {}) {
        return Object.assign(new Error(SAYS[what]), { problem: what }, extra);
    }

    const bytesOf = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
    const base64Of = bytes => btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));

    /** Whether the server asked for a wait: it did nothing then. */
    function waits(e) {
        return !!e && (e.status === 429 || e.status === 503);
    }
    /** No answer of the server's own (a lost connection, a proxy's error page): it may have carried the request out. */
    const unknown = e => e instanceof TypeError || !!(e && e.status >= 500 && e.status !== 503);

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
                + `${day(client.last_fetch_at)}${client.signed_out ? ' and is signed out' : ''}.`);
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
     *   pause     (ms) => a promise, on the same terms
     *   release   () => asks for the emailed code that releases a held envelope
     *   ask       the questions of a restore, each a promise: newerKit(date), knowsPassphrase(), loss(answer),
     *             newPassphrase()
     */
    function create({ lib, request, pause, release, ask }) {
        // The private keys these flows hold. A sign-out leaves a flow where it stood, so what it held is overwritten
        // from outside: forgetAll().
        const alive = new Set();
        // The seeds an unlock found, until afterUnlock() has looked at them.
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
            forget([...alive]);
            lib.forgetEnvelopeKeys(taken());
        }

        /** The seeds the last unlock found, which nobody else gets then. */
        function taken() {
            const seeds = found || [];
            found = null;
            return seeds;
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

        /** A request that may be sent again after a wait the server asks for. */
        async function send(path, options) {
            for (let attempt = 0; ; attempt++) {
                try {
                    return await request(path, options);
                } catch (e) {
                    if (!await afterTheWait(e, attempt)) throw e;
                }
            }
        }

        const post = (path, body) => send(path, {
            method: 'POST', body: body === undefined ? undefined : JSON.stringify(body),
        });

        /** The answer of a route an older server does not have, or null there. */
        async function newer(path) {
            try {
                return await send(path);
            } catch (e) {
                if (e && e.status === 404 && e.reason === undefined) return null;
                throw e;
            }
        }

        /** A write with a proof over a challenge: asked for anew after a wait, and once where the proof was refused. */
        async function proved(askFor, write) {
            for (let attempt = 0, refused = false; ; attempt++) {
                const { path, options } = await write(await askFor());
                try {
                    return await request(path, options);
                } catch (e) {
                    if (await afterTheWait(e, attempt)) continue;
                    if (refused || !challengeSpent(e)) throw e;
                    refused = true;
                }
            }
        }

        /** Run a flow, and once more from a fresh look when an answer says that what it stood on has changed. */
        async function rounds(flow) {
            for (let round = 0; ; round++) {
                const mine = new Set();
                try {
                    return await flow(mine);
                } catch (e) {
                    if (ended && !(e && e.problem)) throw problem('locked', { cause: e });
                    if (round < TRIES - 1 && e && (LOOK_AGAIN.has(e.reason) || e.again)) continue;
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
            const own = await newer('/ecc/keys/hybrid');
            const wait = own && await newer('/ecc/keys/envelope-wait');
            const components = own ? own.components : [];
            const suite = `0x${lib.V3_HYBRID_KEY.toString(16).padStart(4, '0')}`;
            if (components.some(c => c.key_suite !== suite)) {
                // Its secret is in the envelope under a type this page does not know, so it cannot speak for it.
                throw Object.assign(new Error('a key of another type'), {
                    isCryptoError: true, code: 'ENVELOPE_UNSUPPORTED', operation: 'components' });
            }
            return {
                known: !!(own && wait), wait, components, next: own ? own.next_generation : null, envelope,
                pem: registered.public_key, userId: registered.user_id, fingerprint: registered.fingerprint || null,
                active: components.find(c => c.status === 'active') || null,
            };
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
         * key the server lists; `missing`, the components it has no key for; `rest`, the keys no component has.
         */
        async function open(account, envelope, passphrase, mine) {
            const opened = await lib.openPrivateEnvelope(envelope, passphrase, account.pem);
            const held = new Map();
            const rest = [];
            try {
                for (const one of opened.hybridKeys) {
                    const component = account.components.find(c => c.generation === one.generation);
                    if (!component) {
                        rest.push(one);
                        continue;
                    }
                    try {
                        held.set(component.component_id,
                            hold(await lib.hybridKeyOfEnvelope(one, bytesOf(component.public_key)), mine));
                    } catch (e) {
                        if (!e || e.code !== 'KEY_MISMATCH') throw e;   // the number is right and the key is not
                    }
                }
            } catch (e) {
                lib.forgetEnvelopeKeys(opened.hybridKeys);
                throw e;
            }
            const missing = account.components.filter(c => !held.has(c.component_id));
            return { format: opened.format, pem: opened.pem, held, missing, rest };
        }

        const ids = components => components.map(c => c.component_id);

        /**
         * The numbers of the seeds that never belonged to a key the server listed. Whoever knew an earlier passphrase
         * may have put them there, so no key is made from one, and a new envelope leaves them out.
         */
        const strays = (account, opened) => opened.rest.map(one => one.generation).filter(n => n >= account.next);

        // --- Writes -------------------------------------------------------------------------------------------------

        /** The proof-bound replacement of the envelope whose name is `replaces`. */
        async function put(account, identity, text, { replaces, keeps, retires, lostVaults }) {
            if (retires.length) {
                const body = JSON.stringify({
                    encrypted_private_key: text, replaces, keeps, retires, lost_vaults: lostVaults });
                return proved(() => post('/ecc/account/challenge', { op: 'envelope_retire' }), async challenge => ({
                    path: '/ecc/keys/private',
                    options: { method: 'PUT', body, headers: { 'X-ZK-Key-Proof': await lib.computeAccountProof({
                        op: 'envelope_retire', challenge, userId: account.userId, identityPem: account.pem,
                        bodyString: body }, identity) } },
                }));
            }
            return proved(() => post('/ecc/keys/private/challenge'), async challenge => ({
                path: '/ecc/keys/private',
                options: { method: 'PUT', body: JSON.stringify({
                    encrypted_private_key: text,
                    pop: { challenge_id: challenge.challenge_id, mac: await lib.computeKeyUpdatePoP(
                        challenge.server_ephemeral_public_key, challenge.nonce, challenge.challenge_id,
                        account.userId, account.pem, text, identity) },
                    replaces, keeps,
                }) },
            }));
        }

        /**
         * Store a written envelope (it was opened again before it came here), and read back what is stored. The one
         * before is given up only then. Where the server says it stored other bytes than were sent, the one before is
         * put back, or this one is sent again where the one before is of an older format: no server lets that format
         * replace this one. Where it stored them and shows others, somebody changed the key since, and theirs stays.
         */
        async function replace(account, identityPem, written, { keeps, retires = [], lostVaults = [] }) {
            const identity = await lib.importPrivateKeyPEM(identityPem, false);
            let answer = null;
            let lost = null;
            try {
                answer = await put(account, identity, written.text, {
                    replaces: account.envelope.sha256, keeps, retires, lostVaults }) || {};
            } catch (e) {
                if (!unknown(e)) throw e;
                lost = e;
            }
            let now;
            try {
                now = await stored(true);
            } catch (e) {
                throw problem('unconfirmed', { cause: e });
            }
            if (now.sha256 === written.sha256 && (now.text === null || now.text === written.text)) return;
            if (lost !== null) {
                if (now.sha256 === account.envelope.sha256) throw lost;   // it never arrived: nothing changed
                throw problem('elsewhere');
            }
            if (answer.envelope_sha256 === written.sha256) throw problem('elsewhere');
            if (account.envelope.text === null) throw problem('notStored');
            const again = !newest(account.envelope.text);
            try {
                await put(account, identity, again ? written.text : account.envelope.text, {
                    replaces: now.sha256, retires: [], lostVaults: [],
                    keeps: again ? keeps : ids(account.components).filter(id => !retires.includes(id)) });
                now = await stored(true);
            } catch (e) {
                throw problem('unconfirmed', { cause: e });
            }
            if (again && now.sha256 === written.sha256) return;
            throw problem(now.sha256 === account.envelope.sha256 ? 'putBack' : 'unconfirmed');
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

        /** Whether the person may be offered the key now, by saying that they use DockVault in the browser alone. */
        async function mayChooseEarly() {
            const own = await newer('/ecc/keys/hybrid');
            const wait = own && await newer('/ecc/keys/envelope-wait');
            return !!wait && wait.state === 'waiting' && wait.web_only_offered === true;
        }

        /** The person's own choice to have the key now: they use DockVault in the browser alone. */
        async function chooseEarly(passphrase) {
            return rounds(async (mine) => {
                const account = await look();
                const opened = await open(account, account.envelope.text, passphrase, mine);
                lib.forgetEnvelopeKeys(opened.rest);
                try {
                    await state(account, opened.pem, { statement: 'web-only' });
                } catch (e) {
                    if (!unknown(e)) throw e;
                    const wait = await newer('/ecc/keys/envelope-wait');
                    if (!wait || !wait.web_only_chosen_at) throw e;
                }
            });
        }

        /** Tell the server of a key whose seed the stored envelope holds, and get the component's id and status. */
        const register = (key, sha256) => post('/ecc/keys/hybrid', {
            public_key: base64Of(key.publicKey), generation: key.generation, envelope_sha256: sha256 });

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
         * refused and looks again.
         *
         * @returns {Promise<{state: string, wait?: object, made?: boolean}>} `state` is 'none' on an older server,
         *   'waiting' or 'off' where the server makes none now, and 'active' once there is one; `made` tells that
         *   this call finished it, so a recovery kit is owed
         */
        async function setUp(passphrase) {
            return rounds(async (mine) => {
                const account = await look();
                if (!account.known) return { state: 'none' };
                if (account.active) return { state: 'active', made: false };
                if (!['ready', 'converted'].includes(account.wait.state)) {
                    return { state: account.wait.state, wait: account.wait };
                }
                const opened = await open(account, account.envelope.text, passphrase, mine);
                const unanswered = e => Object.assign(e, unknown(e) ? { again: true } : {});
                try {
                    let { sha256 } = account.envelope;
                    let component = account.components.find(c => opened.held.has(c.component_id));
                    let key;
                    if (component) {
                        key = { generation: component.generation, publicKey: bytesOf(component.public_key),
                            privateKey: opened.held.get(component.component_id) };
                    } else {
                        const written = await lib.writePrivateEnvelope(
                            account.envelope.text, passphrase, account.pem, {
                                newHybridKey: account.next, withoutHybridKeys: strays(account, opened),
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
                    if (component.status !== 'active') {
                        await possess(account, opened.pem, component.component_id, key, sha256)
                            .catch(e => { throw unanswered(e); });
                    }
                    return { state: 'active', made: true };
                } finally {
                    lib.forgetEnvelopeKeys(opened.rest);
                }
            });
        }

        // --- The passphrase, the recovery kit and the restore -------------------------------------------------------

        /**
         * Whether a change of the envelope goes through this module: the page's older writer knows no keys in it.
         * `known` is false on an older server, to which the newer format is never sent.
         */
        async function concerns(kitFormat = null) {
            const account = await look({ heldIsEnough: kitFormat !== null });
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
         * Seal the keys under a new passphrase, which `askNext` asks for, once, when the current one has opened them.
         * `unlocksDropped`: other ways of unlocking must be set up again.
         */
        async function changePassphrase(current, askNext) {
            let next = null;
            return rounds(async (mine) => {
                const account = await look();
                if (!account.known) throw tooNew();
                const opened = await open(account, account.envelope.text, current, mine);
                lib.forgetEnvelopeKeys(opened.rest);
                // Without the key in use there is nothing right to write.
                if (opened.missing.some(c => c.status === 'active')) throw problem('missing');
                const { leaves, ...goesOn } = whatGoesOn(account, opened);
                if (next === null) next = await askNext();
                const written = await lib.writePrivateEnvelope(account.envelope.text, current, account.pem, {
                    newPassword: next, withoutHybridKeys: leaves, iterations: iterations(account.wait) });
                await replace(account, opened.pem, written, goesOn);
                return { pem: opened.pem, unlocksDropped: written.droppedUnlocks };
            });
        }

        // An older server ignores what a write says of the keys: this format is not written to it.
        const tooNew = () => Object.assign(new Error('no route for this format'), {
            isCryptoError: true, code: 'ENVELOPE_UNSUPPORTED', operation: 'server' });

        /** A recovery kit's text under the passphrase `askRecovery` asks for, with the components it can bring back. */
        async function kit(current, askRecovery) {
            let recovery = null;
            return rounds(async (mine) => {
                const account = await look();
                const opened = await open(account, account.envelope.text, current, mine);
                lib.forgetEnvelopeKeys(opened.rest);
                if (recovery === null) recovery = await askRecovery();
                const written = await lib.writeRecoveryKit(account.envelope.text, current, account.pem, recovery,
                    { userId: account.userId, fingerprint: account.fingerprint || '' }, iterations(account.wait));
                const active = account.active && opened.held.has(account.active.component_id);
                return {
                    text: written.text, fingerprint: account.fingerprint, lacksKeyInUse: !!account.active && !active,
                    saved: active ? () => rounds(() => state(account, opened.pem, {
                        statement: 'kit-acknowledged', component_ids: [account.active.component_id] })) : null,
                };
            });
        }

        /**
         * What a restore without the key in use loses: vaults: [{ vault_id, whole, files }] and links_lost. `files`
         * counts what nobody at all could open then, and is null where the server did not count. Without an answer
         * there is no restore: nobody is asked to give up something this page cannot name.
         */
        async function lossOfRestore() {
            const inTime = typeof AbortSignal !== 'undefined' && AbortSignal.timeout
                ? AbortSignal.timeout(LONGEST_COUNT_MS) : undefined;
            let loss;
            try {
                loss = await send('/ecc/keys/loss?for=restore', { signal: inTime });
            } catch (e) {
                throw ended || LOOK_AGAIN.has(e && e.reason) ? e : problem('lossUnknown', { cause: e });
            }
            if (!loss || !Array.isArray(loss.vaults) || !Number.isInteger(loss.links_lost)) {
                throw problem('lossUnknown');
            }
            const counted = n => (Number.isInteger(n) && n >= 0 ? n : null);
            return { links_lost: loss.links_lost, vaults: loss.vaults.map(v => (
                { vault_id: v.vault_id, whole: v.whole, files: counted(v.files) })) };
        }

        /**
         * Restore from a recovery kit's envelope. A key in use that the kit lacks is given up only after the person
         * has said that they have neither the newer kit nor their passphrase, and has confirmed the vaults it loses.
         */
        async function restore(envelope, recovery) {
            let next = null;
            let asked = false;
            let confirmed = null;
            return rounds(async (mine) => {
                const account = await look({ heldIsEnough: true });
                if (!account.known) throw tooNew();
                const opened = await open(account, envelope, recovery, mine);
                lib.forgetEnvelopeKeys(opened.rest);
                const inUse = opened.missing.find(c => c.status === 'active');
                let lostVaults = [];
                if (inUse) {
                    if (!asked) {
                        if (inUse.kit_acknowledged_at && !await ask.newerKit(inUse.kit_acknowledged_at)) {
                            throw cancelled();
                        }
                        if (await ask.knowsPassphrase()) throw cancelled();
                        asked = true;
                    }
                    const loss = await lossOfRestore();
                    lostVaults = loss.vaults.map(v => v.vault_id).sort();
                    // Files come and go while the person reads. That some are now lost for everybody, or that nobody
                    // can tell any more, is asked again.
                    const what = JSON.stringify([loss.vaults.map(v => [
                        v.vault_id, v.whole, v.files === null ? null : v.files > 0]).sort(), loss.links_lost]);
                    if ((lostVaults.length || loss.links_lost) && what !== confirmed) {
                        if (!await ask.loss({ ...loss, kitSavedAt: inUse.kit_acknowledged_at })) throw cancelled();
                        confirmed = what;
                    }
                }
                if (next === null) next = await ask.newPassphrase();
                const { leaves, ...goesOn } = whatGoesOn(account, opened);
                const written = await lib.writePrivateEnvelope(envelope, recovery, account.pem, {
                    newPassword: next, fromKit: true, withoutHybridKeys: leaves,
                    iterations: iterations(account.wait) });
                await replace(account, opened.pem, written, { ...goesOn, lostVaults });
                return { pem: opened.pem, passphrase: next, gaveUp: !!inUse };
            });
        }

        // --- An unlock ----------------------------------------------------------------------------------------------

        /** Open the envelope of any version and give the account key. The seeds beside it stay here. */
        async function unlock(envelope, passphrase, pem) {
            const opened = await lib.openPrivateEnvelope(envelope, passphrase, pem);
            lib.forgetEnvelopeKeys(taken());
            if (ended) lib.forgetEnvelopeKeys(opened.hybridKeys);
            else found = opened.hybridKeys;
            return opened.pem;
        }

        /**
         * The keys the unlock found, held against the server's list: `state` is 'none', 'held' (with the component
         * and its private key, which the caller gives to forget()), 'waiting', 'missing' where the key in use is not
         * in the envelope, or 'locked' where a lock came first. Everything it does not hand out is forgotten.
         */
        async function afterUnlock() {
            if (found === null) return { state: 'locked' };
            const hybridKeys = taken();
            let given = null;
            try {
                const own = await newer('/ecc/keys/hybrid');
                const components = own ? own.components : [];
                const active = components.find(c => c.status === 'active');
                if (!active) return { state: components.length ? 'waiting' : 'none' };
                for (const one of hybridKeys) {
                    if (one.generation !== active.generation) continue;
                    try {
                        given = hold(await lib.hybridKeyOfEnvelope(one, bytesOf(active.public_key)));
                    } catch (e) {
                        if (!e || e.code !== 'KEY_MISMATCH') throw e;
                    }
                }
                if (given === null) return { state: 'missing', kitSavedAt: active.kit_acknowledged_at || null };
                return { state: 'held', component: active, privateKey: given };
            } catch (e) {
                throw said(e);
            } finally {
                lib.forgetEnvelopeKeys(hybridKeys);
            }
        }

        /** What the person's key window says: the component in use, if any, and the wait for one. */
        async function status() {
            const own = await newer('/ecc/keys/hybrid');
            const wait = own && await newer('/ecc/keys/envelope-wait');
            return { active: (own && own.components.find(c => c.status === 'active')) || null, wait: wait || null };
        }

        return Object.freeze({
            mayChooseEarly, chooseEarly, setUp, concerns, changePassphrase, kit, restore, unlock, afterUnlock, status,
            forget: key => forget([key]), forgetAll,
        });
    }

    return Object.freeze({ READS, create, iterations, aboutTheWait });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = ZkHybridKeys;
