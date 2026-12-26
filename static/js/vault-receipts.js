/*
 * What the page has in place of a vault's password: the receipts the vault gave for it (app/core/vault_receipts.py).
 *
 * The password is typed, given once (app.js vaultKeyFrom) and forgotten. For it the page has a Key, in memory alone,
 * whose open receipt goes with each request into the vault; and, where the password may be remembered, a stored receipt
 * in the tab's store, which opens the vault again after a reload and does nothing else. A sign-in that gets no receipts
 * (it carries no id of its own) has the password in its Key, and nothing in the store.
 *
 * One Key for one vault. The page of the open vault has it, and so has whatever is under way for that vault: an upload
 * that waits for its turn, a download, a message being written. So each of them sends the newest receipt there is, also
 * when the password was typed again meanwhile, and an upload goes on when its vault is left. When nobody has it any
 * more it is gone.
 *
 * What stays in the store has its end beside it, by the clock of this computer: static/js/tab-store.js puts it away
 * when that is over, on every page of the vault. Whether a receipt is good is for the vault to say.
 */
const VaultReceipts = (() => {
    'use strict';
    const KEPT = 'dv_vault_receipts';
    const PASSWORDS = 'dv_remembered';          // up to 0.41 the passwords themselves were kept, under this name
    const MINUTE = 60000;

    const keys = new Map();                     // vault id -> WeakRef to its Key, while somebody has it
    let kept = {};                              // vault id -> {receipt, since, expiresAt}: what the tab's store holds
    let timer = null;
    let lookedAt = 0;

    class Key {
        constructor(vaultId) {
            this.vaultId = vaultId;
            this.clear();
        }

        clear() {
            this.receipt = null;
            this.password = null;
            this.endsAt = 0;                    // when the password is asked for again (0: not known)
            this.hours = null;                  // how long that is after it was typed
        }

        // What goes with a request; null: there is nothing any more, and the vault asks for the password.
        get value() { return this.receipt || this.password; }

        // Whether it is worth sending, by the clock of this computer.
        get good() { return !!this.value && (!this.receipt || Date.now() < this.endsAt); }

        // As the header it goes in; `other`: of a copy or a move, the vault it goes into.
        headers(other) {
            if (!this.value) return {};
            return { [`X-${other ? 'Dest-' : ''}Vault-${this.receipt ? 'Receipt' : 'Password'}`]: this.value };
        }
    }

    function living(vaultId) {
        const ref = keys.get(String(vaultId));
        return (ref && ref.deref()) || null;
    }

    function keyOf(vaultId) {
        let key = living(vaultId);
        if (!key) {
            key = new Key(String(vaultId));
            keys.set(key.vaultId, new WeakRef(key));
        }
        return key;
    }

    // The vault's answer to a password, or to a stored receipt. `password`: the one typed, which stays only where no
    // receipt came for it and the vault has a password (it may have been taken off). `store`: false where the vault is
    // not opened by it (a file in a chat): nothing is stored.
    function take(vaultId, answer, { password = null, store = true } = {}) {
        const key = keyOf(vaultId), now = Date.now();
        key.clear();
        if (answer.open) Object.assign(key, { receipt: answer.open, endsAt: now + answer.open_seconds * 1000,
            hours: answer.hours });
        else if (answer.has_password !== false) key.password = password;
        if (store) {
            delete kept[key.vaultId];
            if (answer.stored) {
                kept[key.vaultId] = { receipt: answer.stored, since: now,
                    expiresAt: now + answer.stored_seconds * 1000 };
            }
        }
        persist();
        return key;
    }

    // Whether its time is over. A clock that was set back does not make it longer: it was given before now, but for the
    // minute by which a clock is put right. The same in static/js/tab-store.js.
    function isOver(held, now) { return !(held.expiresAt > now) || held.since > now + MINUTE; }

    // The stored receipt of a vault, while its time lasts.
    function stored(vaultId) {
        const held = kept[String(vaultId)];
        return held && !isOver(held, Date.now()) ? held.receipt : null;
    }

    function forget(vaultId) {
        delete kept[String(vaultId)];
        persist();
    }

    // "Never remember": what the tab keeps goes. What is open stays open.
    function forgetAll() {
        kept = {};
        persist();
    }

    // The vault refused `value`. Whoever has it has nothing any more, and it opens nothing again. False: another one
    // was given since, which this answer says nothing about.
    function refused(vaultId, value) {
        const key = living(vaultId);
        if (!key || !value || key.value !== value) return false;
        key.clear();
        forget(vaultId);
        return true;
    }

    // While its vault is open the stored receipt is given for a new one at half its time, so that a reload in the
    // middle of work does not ask, and "remember" counts from when the vault is left. In how many milliseconds; null:
    // there is none, or it lasts as long as any can.
    function renewIn(vaultId) {
        const held = kept[String(vaultId)], key = living(vaultId);
        if (!held || !key || !key.receipt || held.expiresAt >= key.endsAt - 1000) return null;
        return held.since + (held.expiresAt - held.since) / 2 - Date.now();
    }

    // The session is over: nobody has anything any more, also not what is still under way.
    function endOfSession() {
        for (const id of keys.keys()) living(id)?.clear();
        keys.clear();
        forgetAll();
        passwordsKeptBefore();              // also those nobody signed in to give any more
    }

    function persist() {
        try {
            if (Object.keys(kept).length) sessionStorage.setItem(KEPT, JSON.stringify(kept));
            else sessionStorage.removeItem(KEPT);
        } catch (_) { /* storage blocked: this page alone has them */ }
        wait();
    }

    // A minute at most: a timer stands still while the computer sleeps, and the clock may be set meanwhile.
    function wait() {
        clearTimeout(timer);
        const ends = Object.values(kept).map((held) => held.expiresAt);
        timer = ends.length
            ? setTimeout(dropOverdue, Math.min(Math.max(Math.min(...ends) - Date.now(), 0), MINUTE)) : null;
    }

    // By that timer, and when the page is seen again.
    function dropOverdue() {
        const now = Date.now();
        const setBack = now < lookedAt - MINUTE;             // how long each was kept, nobody can say any more
        lookedAt = now;
        for (const id of Object.keys(kept)) if (setBack || isOver(kept[id], now)) delete kept[id];
        persist();
    }

    function read(name) {
        try { return JSON.parse(sessionStorage.getItem(name) || 'null'); } catch (_) { return null; }
    }

    // What the tab kept before this page was loaded.
    function load() {
        const before = read(KEPT);
        kept = {};
        for (const id of Object.keys(before || {})) {
            if (before[id] && typeof before[id].receipt === 'string') kept[id] = before[id];
        }
        dropOverdue();
    }

    // The passwords an earlier version of the page kept, by vault, to be given for receipts once. They are out of the
    // store with this, whatever comes of it.
    function passwordsKeptBefore() {
        const before = read(PASSWORDS), out = {}, now = Date.now();
        try { sessionStorage.removeItem(PASSWORDS); } catch (_) { /* storage blocked: there were none */ }
        for (const id of Object.keys(before || {})) {
            if (before[id] && before[id].password && !isOver(before[id], now)) out[id] = before[id].password;
        }
        return out;
    }

    load();
    window.addEventListener('focus', dropOverdue);
    window.addEventListener('pageshow', dropOverdue);
    document.addEventListener('visibilitychange', dropOverdue);

    return { keyOf, take, stored, forget, forgetAll, refused, renewIn, endOfSession, passwordsKeptBefore };
})();
