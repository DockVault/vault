/*
 * Copying and moving files where a zero-knowledge vault is on either side: out of one, into one, from one to another,
 * and a copy inside one. The server cannot do it, since it cannot read what such a vault holds, so the browser does: it
 * reads the file from the one vault, a stretch at a time, and sends it to the other through the uploader, which asks
 * about a taken name, shows how far it is, and pauses, as it does for a file from the computer (static/js/app.js,
 * uploadManager).
 *
 *   BetweenVaults.needed(entry, vault)   -> whether this staged file has to go through the browser to reach ``vault``.
 *   BetweenVaults.refusal(entry, vault)  -> why it cannot go there, as far as the page knows, or null.
 *   BetweenVaults.learn()                -> asks the server what it allows, once a minute at most.
 *   BetweenVaults.ask(entries, into)     -> which of them may go, after the question where files leave a zero-knowledge
 *                                           vault for an ordinary one; answers {going, failures}.
 *   BetweenVaults.bring(going, into, settled) -> brings those; answers {begun, failures}. ``settled(entry, file)`` is
 *                                           called for each once it is stored and, for a move, gone where it was.
 *   BetweenVaults.locked()               -> the zero-knowledge vaults were locked: a question that names a file of one
 *                                           goes off the screen, answered with no.
 *   BetweenVaults.RemoteFile             -> a file of another vault, read as the uploader reads one from the computer.
 *
 * What holds whatever happens in between: the original stays until the server has the whole copy and says that both are
 * equally long, and that the original still has the name the copy got. A closed tab, a lost connection or a phone put
 * to sleep leaves the original, or both, never neither.
 *
 * The rules (who may take a file, where it may go, whether files may leave a zero-knowledge vault for an ordinary one)
 * are the server's: POST /vaults/{id}/files/{id}/carry before, and .../carried after.
 */
(function () {
    'use strict';

    const MIB = 1024 * 1024;
    // How much of a file one request asks for. Asked for in stretches and never as one long answer: a browser that
    // cannot hold a stream back would take the whole file into memory, and a paused copy would keep a place at the
    // server that somebody else's download waits for.
    const STRETCHES = [[512 * MIB, 8 * MIB], [8 * 1024 * MIB, 32 * MIB], [Infinity, 64 * MIB]];
    // The waits before a read is tried again after the connection was lost (a phone that slept, a tunnel): about two
    // minutes in all, and at once when the browser says that it is back online.
    const WAITS_MS = [1000, 2000, 4000, 8000, 15000, 30000, 60000];
    // An answer that breaks off at about the same place this often, while other requests are answered: not the line.
    const BROKEN_MOST = 3;
    const SAME_PLACE = 256 * 1024;
    const STALLED_MS = 60 * 1000;         // nothing arrived for this long: the answer is taken for lost
    const BUSY_MOST = 6;                  // how often "too many requests" is waited for
    const LEARNED_MS = 60 * 1000;

    const isZk = (vault) => !!vault && vault.type === 'zero_knowledge';
    const quoted = (name) => `"${name}"`;

    // An error whose sentence is for the person, and that trying again does not help. ``isTransportError``, here and
    // below: the reading of the bytes failed, which says nothing about them, and ecc_crypto.js passes it on as it is.
    function final(sentence) {
        return Object.assign(new Error(sentence), { final: true, isTransportError: true });
    }

    function stopped() {
        return Object.assign(new Error('The copy was stopped.'), { name: 'AbortError', isTransportError: true });
    }

    // An answer that broke off after ``at`` bytes.
    const cutAt = (at) => Object.assign(new Error('short'), { shortAt: at });

    // How long an answer that says "too many" or "busy" asks to wait, in ms; 0 for any other.
    function busyFor(resp) {
        const busy = resp.status === 429 || resp.status === 503;
        return busy ? _retryAfterMs(resp.headers.get('Retry-After')) || 5000 : 0;
    }

    function pause(ms, signal) {
        return new Promise((resolve, reject) => {
            let timer = null;
            const over = (then) => {
                clearTimeout(timer);
                window.removeEventListener('online', back);
                if (signal) signal.removeEventListener('abort', gone);
                then();
            };
            const back = () => over(resolve);
            const gone = () => over(() => reject(stopped()));
            if (signal && signal.aborted) { reject(stopped()); return; }
            timer = setTimeout(back, ms);
            window.addEventListener('online', back);
            if (signal) signal.addEventListener('abort', gone);
        });
    }

    /**
     * A file in a vault, with what the uploader asks of one picked from the computer: name, type, size, and slice()
     * with arrayBuffer(), or whole() for its bytes as one body to send. Nothing is read before the first slice is, and
     * nothing is kept but the stretch being read.
     *
     * ``of`` is what downloadHeaders() and zkResolveKey() take: {vault, key, keyVersion}; ``stored`` is how long it is
     * as the server keeps it, ``size`` as a person knows it, both as the server said. ``askAgain`` asks the person for
     * the vault's password and answers the vault's key (vault-receipts.js), or rejects with what to say: used when the
     * vault asked for it again meanwhile.
     */
    class RemoteFile {
        constructor({ of, id, name, type, size, stored, askAgain = null }) {
            this.remote = true;
            this.of = of;
            this.id = id;
            this.name = name;
            this.type = type || '';
            this.size = size;
            this.stored = stored;
            this.lastModified = Date.now();
            this.problem = null;          // the sentence of the last read that failed, for the uploader's row
            this.said = (sentence) => sentence;      // what the row says of a refusal of the uploader's (begin)
            this._askAgain = askAgain;
            this._refusedByVault = false; // its vault asks for the password again: so does the next read
            this._stretch = STRETCHES.find(([most]) => stored <= most)[1];
            this._turn = Promise.resolve();
            this._stop = new AbortController();
            this._forget();
        }

        slice(from, to) {
            const a = Math.min(Math.max(0, from || 0), this.size);
            const b = Math.min(Math.max(a, to === undefined ? this.size : to), this.size);
            const arrayBuffer = () => this._inTurn(() => this._read(a, b));
            return { size: b - a, type: this.type, arrayBuffer, whole: async () => new Blob([await arrayBuffer()]) };
        }

        arrayBuffer() { return this.slice(0, this.size).arrayBuffer(); }

        // The copy was cancelled, or is over: a read on its way ends and what is held goes.
        stop() {
            this._stop.abort();
            this._forget();
        }

        // It goes on after all: the server did not confirm the cancel, and Resume is offered.
        again() { if (this._stop.signal.aborted) this._stop = new AbortController(); }

        _forget() {
            this._held = null;            // {start, bytes}: the stretch read last, as stored
            this._piece = null;           // {i, bytes}: the piece opened last
            this._opened = null;          // how to open its pieces (ecc_crypto.js openContentV2), {plain} or {whole}
            this._etag = null;
        }

        // One read after the other: they share the stretch that is held.
        _inTurn(read) {
            const mine = this._turn.then(async () => {
                try {
                    const bytes = await read();
                    this.problem = null;
                    return bytes.byteLength === bytes.buffer.byteLength ? bytes.buffer : bytes.slice().buffer;
                } catch (e) {
                    if (e && e.name === 'AbortError') throw e;
                    this.problem = this._sentence(e);
                    throw Object.assign(new Error(this.problem), { isTransportError: true });
                }
            });
            this._turn = mine.catch(() => {});
            return mine;
        }

        _sentence(e) {
            if (e && e.final) return e.message;
            if (e && e.userMessage) return e.userMessage;
            if (isCodedCryptoError(e)) {
                return e.code === 'CONTENT_AUTH_FAILED' || e.code === 'CONTENT_INVALID'
                    ? `${quoted(this.name)} is damaged where it is now, so it was not copied.`
                    : safeMessageForCode(e.code, 'unlock');
            }
            if (e && e.lost) {
                return `The connection was lost while ${quoted(this.name)} was being read. It is still where it was. `
                    + 'Press Resume to go on.';
            }
            return (e && e.message) || `${quoted(this.name)} could not be read. It is still where it was.`;
        }

        async _read(a, b) {
            const zk = isZk(this.of.vault);
            if (!zk && this.size === 0) return new Uint8Array(0);
            if (!this._opened) this._opened = zk ? await this._open() : { plain: true };
            if (this._opened.plain) {
                const bytes = await this._bytes(a, b);
                return bytes.slice();
            }
            if (this._opened.whole) return this._opened.whole.slice(a, b);
            const how = this._opened;
            const out = new Uint8Array(b - a);
            for (let at = a; at < b;) {
                const i = Math.floor(at / how.chunkSize);
                const piece = await this._openPiece(how, i);
                const from = at - i * how.chunkSize;
                const part = piece.subarray(from, Math.min(piece.length, from + (b - at)));
                out.set(part, at - a);
                at += part.length;
            }
            return out;
        }

        async _openPiece(how, i) {
            if (this._piece && this._piece.i === i) return this._piece.bytes;
            const { start, end } = how.range(i);
            const bytes = await how.open(i, await this._bytes(start, end));
            this._piece = { i, bytes };
            return bytes;
        }

        async _open() {
            const lib = eccLib();
            const { dek, context } = await zkResolveKey(this.of.vault, this.of.keyVersion, this.id);
            const head = await this._bytes(0, Math.min(28, this.stored));
            if (typeof lib.refuseNewerContent === 'function') lib.refuseNewerContent(head);
            if (lib._inspectV2Header(head) === 'UNSUPPORTED') {
                const how = await lib.openContentV2(this.stored, dek, context, (start, end) => this._bytes(start, end));
                if (how.totalPlaintext !== this.size) throw this._changed();
                return how;
            }
            // The older kind, which opens only as a whole.
            if (this.stored > MAX_BUFFERED_DOWNLOAD_BYTES) throw this._tooLarge();
            const all = await this._bytes(0, this.stored);
            const whole = new Uint8Array(await lib.decryptFile(all.slice().buffer, dek, context));
            this._held = null;
            if (whole.length !== this.size) throw this._changed();
            return { whole };
        }

        _changed() {
            return final(`${quoted(this.name)} was changed while it was being copied, so it was left where it is. `
                + 'Copy it again.');
        }

        _tooLarge() {
            return final(`${quoted(this.name)} is too large to copy from here. Download it, then upload it to the `
                + 'other vault.');
        }

        // The bytes [start, end) as the server keeps them, from the stretch that is held or a new one.
        async _bytes(start, end) {
            const held = this._held;
            if (held && start >= held.start && end <= held.start + held.bytes.length) {
                return held.bytes.subarray(start - held.start, end - held.start);
            }
            let to = Math.min(this.stored, Math.max(end, start + this._stretch));
            const how = this._opened;
            if (how && how.range && to < this.stored) {
                // To the end of a piece, so that none is asked for twice.
                const first = how.range(0);
                const each = first.end - first.start;
                to = Math.max(end, first.start + Math.floor((to - first.start) / each) * each);
            }
            // The last piece of a large file is read before its first (openContentV2): it alone, beside what is held.
            const aside = !!held && !how && start > 0 && end === this.stored;
            if (!aside) this._held = null;                       // two stretches at once are never held
            const got = await this._ask(start, aside ? end : to);
            if (!aside) this._held = got;
            return got.bytes.subarray(start - got.start, end - got.start);
        }

        // Answers {start, bytes}: from ``start``, or the whole file from its beginning where the server sends no part.
        async _ask(start, end) {
            const signal = this._stop.signal;
            let busy = 0;
            const broken = { at: null, times: 0 };
            for (let tries = 0; ;) {
                if (signal.aborted) throw stopped();
                try {
                    return await this._askOnce(start, end);
                } catch (e) {
                    if (signal.aborted) throw stopped();
                    if (e.final) throw e;
                    if (e.wait && busy < BUSY_MOST) {
                        busy += 1;
                        await pause(e.wait, signal);
                        continue;
                    }
                    if (await this._brokenHere(e, broken)) {
                        throw final(`${quoted(this.name)} is damaged where it is now, so it was not copied.`);
                    }
                    if (signal.aborted) throw stopped();
                    if (tries >= WAITS_MS.length) {
                        throw Object.assign(new Error('The connection was lost.'),
                            { lost: true, isTransportError: true });
                    }
                    await pause(WAITS_MS[tries], signal);
                    tries += 1;
                }
            }
        }

        // Whether it is the file and not the line: the server ends its answer where it cannot read on.
        async _brokenHere(e, broken) {
            const same = e.shortAt !== undefined && broken.at !== null
                && Math.abs(e.shortAt - broken.at) <= SAME_PLACE;
            broken.times = e.shortAt === undefined ? 0 : same ? broken.times + 1 : 1;
            broken.at = e.shortAt === undefined ? null : e.shortAt;
            if (broken.times < BROKEN_MOST) return false;
            try {
                await apiRequest('/zk-enabled', { silent: true });
                return true;
            } catch (_) {
                return false;
            }
        }

        async _askOnce(start, end) {
            const signal = this._stop.signal;
            // Refused before, and Resume was pressed: whoever pressed it is there to be asked.
            if (this._refusedByVault) {
                if (!this.of.key.value && this._askAgain) this.of.key = await this._askAgain();
                if (signal.aborted) throw stopped();
                this._refusedByVault = false;
            }
            const had = !!this.of.key.value;
            const mine = new AbortController();
            const stop = () => mine.abort();
            signal.addEventListener('abort', stop);
            try {
                const url = `${API_BASE}/vaults/${this.of.vault.id}/files/${this.id}/download`;
                const send = () => _fetchWhenFree(url, {
                    cache: 'no-store', signal: mine.signal,
                    // The server has it that the file is read for this (/carry), so a piece gets no row of its own.
                    headers: { ...downloadHeaders(this.of), 'X-Carried-File': '1', Range: `bytes=${start}-${end - 1}`,
                               ...(this._etag ? { 'If-Range': this._etag } : {}) },
                });
                const sentToken = authToken;
                let resp = await send();
                // Refused for a session that another tab renewed since: once more with that one, as uploads do.
                if (resp.status === 401 && sentToken && window.SessionWatch && SessionWatch.carriesOn
                        && await SessionWatch.carriesOn(sentToken) && !mine.signal.aborted) resp = await send();
                if (resp.status !== 206 && resp.status !== 200) throw await this._refused(resp, had);
                if (resp.status === 206) {
                    const said = (resp.headers.get('Content-Range') || '').match(/^bytes (\d+)-(\d+)\/(\d+)$/);
                    if (!said || Number(said[1]) !== start || Number(said[2]) !== end - 1
                            || Number(said[3]) !== this.stored) { stop(); throw this._changed(); }
                    this._etag = resp.headers.get('ETag') || this._etag;
                    return { start, bytes: await this._body(resp, end - start, stop) };
                }
                // The whole file, asked for or not. After a part of it, that is the answer to If-Range: another file
                // stands there by now. At first, it is one the server only ever sends whole.
                if (this._etag) { stop(); throw this._changed(); }
                if (this.stored > MAX_BUFFERED_DOWNLOAD_BYTES) { stop(); throw this._tooLarge(); }
                return { start: 0, bytes: await this._body(resp, this.stored, stop) };
            } finally {
                signal.removeEventListener('abort', stop);
            }
        }

        async _body(resp, length, stop) {
            const reader = resp.body.getReader();
            const bytes = new Uint8Array(length);
            let at = 0;
            for (;;) {
                let clock;
                const late = new Promise((_, reject) => {
                    clock = setTimeout(() => { reject(new Error('stalled')); stop(); }, STALLED_MS);
                });
                const next = reader.read().catch(() => { throw cutAt(at); });
                const { done, value } = await Promise.race([next, late]).finally(() => clearTimeout(clock));
                if (done) break;
                if (at + value.length > length) { stop(); throw this._changed(); }
                bytes.set(value, at);
                at += value.length;
            }
            if (at !== length) throw cutAt(at);                                 // asked again
            return bytes;
        }

        // ``had``: something for the vault's password went with the request.
        async _refused(resp, had) {
            const said = await resp.json().catch(() => null);
            const detail = said && typeof said.detail === 'string' ? said.detail : '';
            const wait = busyFor(resp);
            if (wait) return Object.assign(new Error(detail || 'busy'), { wait });
            if (resp.status >= 500) return new Error(detail || 'no answer');
            if (resp.status === 404) {
                return final(`${quoted(this.name)} is not in its vault any more, so it was not copied.`);
            }
            if (resp.status === 416) return this._changed();
            if (resp.status === 401 && VAULT_PASSWORD_REFUSED.test(detail)) {
                // What was refused is sent no more; what the vault gives when it is opened next is (downloadHeaders),
                // also where it had no password before.
                this._refusedByVault = true;
                this.of.vault = { ...this.of.vault, has_password: true };
                const again = had && said.reason !== 'password_changed';
                return final(`The password of the vault ${quoted(this.name)} is in ${again ? 'is needed again'
                    : 'was changed'}. Press Resume, and you are asked for it.`);
            }
            return final(detail ? `${quoted(this.name)} could not be read: ${detail}`
                : `${quoted(this.name)} could not be read. It is still where it was.`);
        }
    }

    // ---- What the server allows, and the words for it ----------------------------------------------------------

    const UNKNOWN = { at: 0, mayLeave: true, service: false };
    let rule = UNKNOWN;

    async function learn() {
        if (Date.now() - rule.at < LEARNED_MS) return rule;
        try {
            const f = await apiRequest('/zk-enabled', { silent: true });
            rule = { at: Date.now(), mayLeave: !(f && f.files_may_leave_zero_knowledge === false),
                     service: !!(f && f.run_as_a_service) };
        } catch (_) { /* the server decides when it is asked for the file */ }
        return rule;
    }

    // The server refused somebody something the page thought was allowed: what it knew may be a minute old.
    async function learnAgain() {
        rule = { ...rule, at: 0 };
        await learn();
        if (_ciPanelOpen()) renderCopiedItems();
    }

    const leaves = (entry, vault) => isZk(entry.sourceVault) && !isZk(vault);

    function needed(entry, vault) {
        const from = entry.sourceVault;
        if (!isZk(from) && !isZk(vault)) return false;
        // Another folder of the same vault: the server moves it there without reading it.
        return !(entry.action === 'move' && from && vault && String(from.id) === String(vault.id));
    }

    function refusal(entry, vault) {
        if (!needed(entry, vault)) return null;
        // Its vault was locked when it was picked: the copy would be called what the list showed instead of the name.
        if (entry.locked) return 'its name was hidden when you picked it. Unlock its vault, then pick it again.';
        if (entry.type === 'folder') {
            return 'folders cannot go into or out of a zero-knowledge vault yet. Copy or move the files in it.';
        }
        if (leaves(entry, vault) && !rule.mayLeave) {
            return `files of a zero-knowledge vault may not go to an ordinary one here, where ${
                lookers().replace(/^./, (c) => c.toLowerCase())} could open them.`;
        }
        return null;
    }

    const lookers = () => (rule.service ? 'The people who run this service' : 'Administrators');

    // The question before files leave a zero-knowledge vault: who will be able to look at them.
    function warning(entries, vault) {
        const one = entries.length === 1;
        const them = one ? 'it' : 'them';
        const moves = entries.some((e) => e.action === 'move');
        const copies = entries.some((e) => e.action === 'copy');
        const verb = moves && copies ? 'Copy and move' : moves ? 'Move' : 'Copy';
        const vaults = new Set(entries.map((e) => String(e.sourceVaultId))).size;
        return {
            title: `${lookers()} will be able to see ${one ? 'this file' : `these ${entries.length} files`}`,
            message: `${quoted(vaultDisplayName(vault))} is an ordinary vault. ${lookers()} can open the files in it. `
                + `Where the ${one ? 'file is' : 'files are'} now, only the people in ${vaults === 1 ? 'its vault'
                    : 'their vaults'} can open ${them}. Moving ${them} back later does not undo this.`,
            button: `${verb} ${them} anyway`,
        };
    }

    // Ordinary to zero-knowledge: what a move does not change, once for the files of one paste.
    let told = 0;
    function tellOnce() {
        const lately = Date.now() - told < 10 * 1000;
        told = Date.now();
        if (lately) return;
        showInfo(`${lookers()} could open what you moved until now. Copies made before today, such as backups, are not `
            + 'changed by the move.');
    }

    // ---- Bringing them -----------------------------------------------------------------------------------------

    // What a paste knows of the vaults it is about, by vault: ``key``, what opens it (vault-receipts.js), which is
    // empty where nobody has one; how often a wrong password was typed (``wrong``); ``over``, the sentence once nobody
    // is asked any more; ``free``, that it has no password any more. No password is in it: what is typed is given to
    // the vault at once, for a receipt, and forgotten.
    function known(held, vaultId) {
        const id = String(vaultId);
        if (!held.has(id)) held.set(id, { key: null, wrong: 0, over: null, free: false, asking: null });
        return held.get(id);
    }

    // The key somebody on the page has for the vault, else one by what the tab keeps for it, else an empty one.
    async function keyFor(vaultId, held) {
        const its = known(held, vaultId);
        its.key = VaultReceipts.keyOf(vaultId);
        if (!its.key.value) its.key = await vaultKeyFor(vaultId) || its.key;
        return its.key;
    }

    // What opens the vault a file comes from and the one it goes to, where they have a password: ``headers`` for a
    // request about both, ``from`` for reading the file. Asked for each request, since a password can change, and a
    // receipt run out, while a copy runs.
    async function keysOf(entry, into, held) {
        const from = await keyFor(entry.sourceVaultId, held);
        const to = await keyFor(into.vault.id, held);
        return { from, headers: { ...from.headers(), ...to.headers(true) } };
    }

    // How often a wrong password is taken in one paste. The server refuses everybody who was wrong five times.
    const WRONG_MOST = 3;
    // How often the vaults may ask for one again after they took one, before that is the answer.
    const AGAIN_MOST = 3;

    // Does ``run`` with the keys of both vaults. Where one is missing or is good no longer, the person is asked for the
    // password and it goes on by itself.
    async function withKeys(entry, into, held, run) {
        const source = { ...entry.sourceVault, id: entry.sourceVaultId, name: entry.sourceVaultName };
        for (let again = 0; ;) {
            const keys = await keysOf(entry, into, held);
            if (source.has_password && !keys.from.value && !known(held, source.id).free) {
                await askFor(source, into, held);
                continue;
            }
            try {
                return await run(keys);
            } catch (e) {
                if (!e || e.unanswered || !VAULT_PASSWORD_REFUSED.test(e.message) || ++again > AGAIN_MOST) throw e;
                await askFor(e.vaultId === into.vault.id ? into.vault : source, into, held);
            }
        }
    }

    // Asks for the password of ``vault`` and has its key in ``held``; rejects with what to say where none is given.
    // Asked for once in a paste, however many files wait for it, and again where it was not the right one, or where the
    // vault asks for it again.
    function askFor(vault, into, held) {
        const its = known(held, vault.id);
        its.free = false;
        its.asking = its.asking || askOnce(vault, into, its).finally(() => { its.asking = null; });
        return its.asking;
    }

    async function askOnce(vault, into, its) {
        const name = quoted(vault.name || 'the vault');
        const ended = _sessionsEnded;
        const still = () => ended === _sessionsEnded;
        let wrong = false;
        for (;;) {
            // Given meanwhile, somewhere else on the page. What the vault refused is in no key any more.
            const living = VaultReceipts.keyOf(vault.id);
            if (living.value) { its.key = living; return; }
            if (its.over) throw final(its.over);
            if (its.wrong >= WRONG_MOST) {
                its.over = `That was not the password of ${name}, so the file was left where it is.`;
                continue;
            }
            if (document.querySelector('.modal.active')) {        // never in place of another question
                throw final(`Another window was open when the password of ${name} was needed. Try again.`);
            }
            const given = await showPrompt(vault.id === into.vault.id
                ? `The files go to ${name}. Enter its password to go on.`
                : `The files are in ${name}. Enter its password to go on.`,
            `Password of ${name}`, { password: true, placeholder: 'Vault password', confirmLabel: 'Go on',
                problem: wrong ? VAULT_PASSWORD_WRONG : null });
            if (!still()) throw stopped();
            if (!given) {
                its.over = `The password of ${name} was not given, so the file was left where it is.`;
                continue;
            }
            const open = isOpenVault(vault);
            try {
                its.key = await vaultKeyFrom(vault.id, { password: given }, { store: open, still });
            } catch (e) {
                if (!still()) throw stopped();
                wrong = VAULT_PASSWORD_REFUSED.test((e && e.message) || '');
                if (wrong) its.wrong += 1;
                else its.over = (e && !e.unanswered && e.message) || 'The vault did not answer. Try again.';
                continue;
            }
            if (!still()) throw stopped();
            its.wrong = 0;
            its.free = !its.key.value;                            // it was taken off meanwhile
            // The vault that is open is covered since it asked for the password again: it opens with this one.
            if (state.vaultCovered && isOpenVault(vault)) await openCoveredVault();
            return;
        }
    }

    const NOT_OPEN = { name: null, why: 'the folder they were going to is no longer open, so they were not copied. '
        + 'Open it and paste them again.' };
    const stillOpen = (into) => isOpenVault(into.vault) && (state.currentFolderId || null) === (into.folderId || null);

    // Whether the entries may go, and the question before some of them leave: before anything of the paste is done.
    // Answers those that go, and {name, why} of those that cannot (``name`` null: of all).
    async function ask(entries, into) {
        const failures = [];
        let going = [];
        await learn();
        for (const entry of entries) {
            const why = refusal(entry, into.vault);
            if (why) failures.push({ name: entry.name, why });
            else going.push(entry);
        }
        const seen = going.filter((e) => leaves(e, into.vault));
        if (seen.length) {
            const without = () => going.filter((e) => !seen.includes(e));
            // While that was learned, the person went elsewhere or began something: no question over it.
            if (!stillOpen(into)) return { going: [], failures: [...failures, NOT_OPEN] };
            if (document.querySelector('.modal.active')) {
                failures.push({ name: null, why: 'another window was open when you had to be asked about them. '
                    + 'Paste again.' });
                return { going: without(), failures };
            }
            const words = warning(seen, into.vault);
            if (!await showConfirm(words.message, words.title, null, words.button)) going = without();
        }
        return { going, failures };
    }

    async function bring(going, into, settled, underWay = () => {}) {
        const failures = [];
        const files = [];
        const held = new Map();                       // what is known of the vaults' passwords (known)
        for (const entry of going) {
            if (!stillOpen(into)) break;
            try {
                files.push(await begin(entry, into, settled, held));
            } catch (e) {
                if (e && e.status === 403) await learnAgain();
                failures.push({ name: entry.name, why: (e && e.message) || 'failed' });
            }
        }
        if (going.length && !stillOpen(into)) return { begun: 0, failures: [...failures, NOT_OPEN] };
        const kept = await askAboutEnds(files, failures);
        if (kept.length && !stillOpen(into)) return { begun: 0, failures: [...failures, NOT_OPEN] };
        if (kept.length) underWay();                   // allowed and begun; the answer comes once they are through
        return { begun: kept.length ? await uploadFiles(kept) : 0, failures };
    }

    // One question before a move when something that hangs on a file ends with it: its end date, or a share or link of
    // it. Answers the files that go.
    async function askAboutEnds(files, failures) {
        const ending = files.filter((f) => f.ends.length);
        if (!ending.length) return files;
        const others = files.filter((f) => !ending.includes(f));
        if (document.querySelector('.modal.active')) {
            failures.push({ name: null, why: 'another window was open when you had to be asked about them. '
                + 'Paste again.' });
            return others;
        }
        const names = ending.slice(0, 3).map((f) => quoted(f.name)).join(', ');
        const has = (what) => ending.some((f) => f.ends.includes(what));
        const what = [has('shared') ? 'shared' : '', has('end_date') ? 'set to be deleted on a date' : '']
            .filter(Boolean);
        const one = ending.length === 1;
        const message = one ? `${names} is ${what.join(' and ')}. That ends with the move.`
            : `${names}${ending.length > 3 ? ` and ${ending.length - 3} more` : ''} are ${what.join(' or ')}. `
                + 'That ends with the move.';
        naming = ending.some((f) => isZk(f.of.vault));
        const go = await showConfirm(message, one ? 'Move this file?' : `Move these ${ending.length} files?`, null,
            one ? 'Move it' : 'Move them');
        naming = false;
        if (!go) return others;
        // Only now is it recorded that they are read: the server waited for this answer.
        const agreed = new Set();
        for (const f of ending) {
            try {
                await f.agree();
                agreed.add(f);
            } catch (e) {
                failures.push({ name: f.name, why: (e && e.message) || 'failed' });
            }
        }
        return files.filter((f) => agreed.has(f) || !ending.includes(f));
    }

    let naming = false;                 // that question is open, and names a file of a zero-knowledge vault

    function locked() { if (naming) settleConfirmModal(); }

    async function begin(entry, into, settled, held) {
        const move = entry.action === 'move';
        let from = null;
        const asking = (agreed) => withKeys(entry, into, held, (keys) => {
            from = keys.from;
            return _pasteOne(entry.name, `/vaults/${entry.sourceVaultId}/files/${entry.id}/carry`,
                { dest_vault_id: into.vault.id, dest_folder_id: into.folderId || null, action: entry.action, agreed },
                keys.headers);
        });
        const answer = await asking(false);
        if (!answer.size && !isZk(into.vault)) {        // an upload of nothing is refused there, in program words
            throw final('the file is empty, and an ordinary vault takes no empty files.');
        }
        const name = await nameNow(entry, answer);
        const file = new RemoteFile({
            of: { vault: from.value ? { ...entry.sourceVault, has_password: true } : entry.sourceVault, key: from,
                  item: null, keyVersion: answer.key_version },
            id: entry.id, name, type: answer.mime_type || entry.mime || '',
            size: answer.size, stored: answer.stored_size,
            askAgain: async () => {
                askAnew(held);
                await askFor({ id: entry.sourceVaultId, name: entry.sourceVaultName }, into, held);
                return known(held, entry.sourceVaultId).key;
            },
        });
        // The staged one may be pasted again, or changed, before this is through.
        const staged = { ...entry, name, nameMark: answer.name_mark };
        file.doing = move ? 'Moving' : 'Copying';
        file.finishing = move ? 'Removing the original…' : 'Finalising…';
        file.asked = 0;
        file.unsure = false;
        file.ends = move ? answer.ends_with_it || [] : [];
        file.agree = () => asking(true);
        // Its own limit counts both files until the original is gone.
        const mine = !entry.sourceVault.owner_id || String(entry.sourceVault.owner_id) === String(currentUser.id);
        file.said = (sentence) => (move && mine && /^Your storage limit /.test(sentence)
            ? `${sentence} A move keeps both until it is through, so it needs room for the file twice.`
            : /^File would exceed the vault size limit/.test(sentence)
                ? `There is no room for it in ${quoted(vaultDisplayName(into.vault))}, so it was not ${
                    move ? 'moved' : 'copied'}. The file is still where it was.` : sentence);
        // Called by the uploader once the copy is stored. Answers null when all is done, or what is left to say
        // ({left, again}): ``again`` when removing the original may be tried once more. ``cancelled``: the person took
        // it back while the copy was being stored, so that a move leaves the original where it is.
        file.whenStored = async (committed, cancelled) => {
            file.stop();
            const left = await settle(cancelled ? { ...staged, action: 'copy' } : staged, into, file, committed, held);
            if (cancelled && !left) {
                return move ? { left: `Copied before you cancelled, so it was not removed from ${
                    quoted(staged.sourceVaultName || 'its vault')}.`, again: !!(committed && committed.id) }
                    : { left: `Copied before you cancelled. The copy is in ${quoted(into.vault.name)}. Delete it there `
                        + 'if you do not want it.', again: false };
            }
            if (!left) {
                settled(entry, committed);
                if (move && leaves({ sourceVault: into.vault }, staged.sourceVault)) tellOnce();
            }
            return left;
        };
        return file;
    }

    // What the file is called now: it may have been renamed since it was picked, and a copy that got the old name would
    // be all that is left of a moved one.
    async function nameNow(entry, answer) {
        if (!answer.enc_name) return answer.name || entry.name;
        const { id } = entry.sourceVault;
        try {
            const dek = await zkGetVaultDek(id, answer.key_version);
            return await eccLib().decryptName(answer.enc_name, dek, id, 'name', answer.key_version, entry.id);
        } catch (_) {
            throw final('its name could not be read, so it was left where it is. Unlock its vault, then paste again.');
        }
    }

    // Somebody pressed a button for it: they are asked, also where they gave no password before.
    function askAnew(held) {
        for (const its of held.values()) Object.assign(its, { wrong: 0, over: null });
    }

    // The reasons with which the server says what became of the copy and the original (app/core/carried_files.py).
    const LOOKED = new Set(['sizes_differ', 'original_changed', 'renamed', 'copy_gone', 'both_gone']);

    async function settle(entry, into, file, committed, held) {
        const move = entry.action === 'move';
        const where = quoted(entry.sourceVaultName || 'its vault');
        const newId = committed && committed.id;
        // What to say when the last step did not go through. A copy is done all the same: said only where the server
        // refused, since the person may not want it to stay then. Once an answer was lost, a later refusal does not
        // tell whether the original went with the first try.
        const kept = (why, again, refused = false) => (!move ? (refused ? { left: `Copied into ${quoted(into.vault.name)
            }. ${why} Delete the copy there if it should not stay.`, again: false } : null) : { left: `${file.unsure
            ? `Copied. It is not known whether it was removed from ${where}.`
            : `Copied, but not removed from ${where}.`} ${why}`, again });
        if (!newId) return kept('See that the copy is there, then remove the file yourself.', false);
        // The first time nobody pressed anything, and no question comes up out of nowhere: the row says what is
        // missing.
        const pressed = file.asked > 0;
        if (pressed) askAnew(held);
        let sent = false;                              // the server was asked, not only for a key
        const tell = (keys) => {
            file.asked += 1;
            sent = true;
            return _pasteOne(entry.name, `/vaults/${entry.sourceVaultId}/files/${entry.id}/carried`,
                { dest_vault_id: into.vault.id, new_file_id: newId, size: file.size, action: entry.action,
                  name_mark: entry.nameMark },
                keys.headers);
        };
        for (let tries = 0; ; tries++) {
            sent = false;
            try {
                const done = pressed ? await withKeys(entry, into, held, tell)
                    : await tell(await keysOf(entry, into, held));
                // The last of an ended upload link's files: the server deleted its vault, and the link with it.
                if (done && done.source_vault_deleted) showInfo(LINK_VAULT_DELETED);
                if (move && done && done.already_gone && file.asked === 1) {
                    showInfo(`${quoted(entry.name)} was gone from ${where} by the time it was copied. Somebody else `
                        + 'may have moved or deleted it.');
                }
                return null;
            } catch (e) {
                const status = e && e.status;
                file.unsure = file.unsure || (sent && !!(e && e.unanswered));
                if (e && (e.unanswered || status === 503) && tries < 3) {
                    await pause(WAITS_MS[tries + 1]);
                    continue;
                }
                // The server looked, and its sentence says what is there now.
                if (status === 409 && LOOKED.has(e.reason)) return { left: e.message, again: false };
                // The vault it came from: the server says it of the other one in a sentence of its own.
                if (status === 404 && e.reason === 'vault_gone') {
                    return { left: `Copied. ${where} was deleted meanwhile, and the original with it.`, again: false };
                }
                const refused = !!e && !e.unanswered && status >= 400 && status < 500 && status !== 429;
                if (e && !e.unanswered && VAULT_PASSWORD_REFUSED.test(e.message)) {
                    // What the page had for the password ran out: nothing that speaks against the copy.
                    if (!move && e.reason && e.reason !== 'password_changed') return null;
                    return kept(move ? 'The password of a vault is needed again. Press Remove the original, and you '
                        + 'are asked for it.' : 'The password of a vault was changed meanwhile.', true, refused);
                }
                if (status === 403) await learnAgain();
                // Files may not go there any more: no second press would remove it.
                const never = status === 403 && leaves(entry, into.vault) && !rule.mayLeave;
                return kept((e && !e.unanswered && e.message) || 'The connection was lost.',
                    status !== 409 && !never, refused);
            }
        }
    }

    function reset() {
        rule = UNKNOWN;
        told = 0;
    }

    window.BetweenVaults = { needed, refusal, learn, ask, bring, warning, locked, RemoteFile, reset };
})();
