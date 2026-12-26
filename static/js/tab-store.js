/**
 * What a tab keeps for a reload (its sessionStorage: what an ordinary vault gave for its password, the place in the
 * vault, the chat and the room that were open) belongs to one sign-in, and what a vault gave to its time.
 *
 * A browser gives the store back with a closed tab that is opened again, also after the sign-out and when somebody
 * else has signed in meanwhile. And every page of the vault opened in that tab has the same store, so this runs first
 * in each of them (index.html, and the pages of the links and of the records), before any other script reads it. The
 * sign-in it was kept in is written beside it; a page that loads with another sign-in, or none, empties it here.
 * Everything goes but what STAYS names; a key somebody adds later goes too.
 *
 * The place in the vault alone is carried over, for the same account: a browser puts the tabs of a night away, and in
 * the morning each opens where it was once the person has signed in again. As ids, and in the note that a session's end
 * leaves (static/js/session-tabs.js, which gives it back). A sign-in of anybody else drops it unread.
 *
 * On the main page app.js sees to it from then on. The other pages have no app, so here they look again themselves:
 * when somebody signs in or out in another tab, when they are shown again, and while a vault
 * can be opened with what is kept.
 */
var DockVaultTab = (function () {
    'use strict';
    var OWNER = 'dv_kept_by';
    // what vaults gave for their passwords (static/js/vault-receipts.js), and the passwords the page kept up to 0.41
    var TIMED = ['dv_vault_receipts', 'dv_remembered'];
    var PLACE = 'dv_nav';
    var ENDED = 'dv_ended_as';
    var LOOK_MS = 60000;
    var STAYS = [
        // the session itself, where the browser gives the page no local storage
        'authToken', 'authTokenAt', 'authRenewalRefused', 'currentUser', 'userPermissions', 'isScopedTemp',
        // why the sign-in screen is shown, where the tab was (ids), and a sign-in under way at a provider
        'dv_signed_out_reason', 'dv_signed_out_told', 'dv_ended_as', 'dv_sso_flow', 'dv_sso_finishing',
        // a session ended in this tab, so nobody is signed in by itself here (static/js/quiet-sign-in.js); it says
        // no more than that, and the next sign-in removes it
        'dv_quiet_ended',
        // the page-files notice's loop guard: its only use, telling a reload from a first load, is of this tab,
        // not of one sign-in, so it stays when another sign-in's data goes
        'dockvault.page_files'];

    // Of a session's marker: the sign-in it is of, which stays the same when the session is renewed, and its account
    // ('' for a temporary credential, which is nobody else's to go on from). Never the session's own id: with the
    // browser's cookie that one opens the session, and this is written into the tab's store.
    function whoseIs(marker) {
        try {
            var claims = JSON.parse(atob(String(marker).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
            if (!claims.sign_in_id) return '';
            return claims.sign_in_id + ' ' + (claims.is_temporary ? '' : claims.sub || '');
        } catch (e) { return ''; }
    }

    function accountOf(whose) { return whose.split(' ')[1] || ''; }

    // From now on what the tab keeps is of the sign-in of `marker`: a sign-in on this page, or a later one of the same
    // person that the page goes on with.
    function keepFor(marker) {
        try {
            var whose = whoseIs(marker);
            if (whose) sessionStorage.setItem(OWNER, whose);
            else sessionStorage.removeItem(OWNER);
        } catch (e) { /* storage blocked: nothing is kept */ }
    }

    // Whether the time of a kept one ({since, expiresAt}) is over. A clock set back does not make it longer: it was
    // given before now, but for the minute by which a clock is put right.
    function isOver(held, now) {
        return !held || !(held.expiresAt > now) || held.since > now + LOOK_MS;
    }

    // Those whose time is over go. Whether any is left.
    function dropOverdue() {
        return TIMED.map(dropOverdueOf).indexOf(true) >= 0;
    }

    function dropOverdueOf(name) {
        var text = sessionStorage.getItem(name);
        if (!text) return false;
        var kept = {}, left = 0, gone = 0, now = Date.now();
        try {
            var all = JSON.parse(text) || {};
            Object.keys(all).forEach(function (id) {
                if (isOver(all[id], now)) gone += 1;
                else { kept[id] = all[id]; left += 1; }
            });
        } catch (e) { left = 0; }
        if (!left) sessionStorage.removeItem(name);
        else if (gone) sessionStorage.setItem(name, JSON.stringify(kept));
        return left > 0;
    }

    function read(key) {
        try { return JSON.parse(sessionStorage.getItem(key)); } catch (e) { return null; }
    }

    // The place kept under the sign-in `before`, as ids: no name of a folder, and nothing else that stood there.
    function placeOf(before) {
        var nav = read(PLACE), who = accountOf(before), place = {};
        if (!who || !nav || typeof nav !== 'object') return null;
        ['section', 'vaultId', 'folderId', 'from'].forEach(function (key) {
            if (typeof nav[key] === 'string') place[key] = nav[key];
        });
        if (Array.isArray(nav.path)) place.path = nav.path.map(function (one) { return { id: one && one.id }; });
        return { who: who, name: null, putAway: true, place: { nav: place, hash: '' } };
    }

    // What was kept under another sign-in goes. `whose` is signed in now ('': nobody).
    function empty(whose) {
        var place = placeOf(sessionStorage.getItem(OWNER) || '');
        var keys = [];
        for (var i = 0; i < sessionStorage.length; i++) keys.push(sessionStorage.key(i));
        keys.forEach(function (key) { if (STAYS.indexOf(key) < 0) sessionStorage.removeItem(key); });
        if (place) sessionStorage.setItem(ENDED, JSON.stringify(place));
        var ended = read(ENDED);
        if (whose && ended && ended.who !== accountOf(whose)) sessionStorage.removeItem(ENDED);
    }

    function look() {
        var stored = null;
        try { stored = localStorage.getItem('authToken'); } catch (e) { /* blocked */ }
        try {
            stored = stored || sessionStorage.getItem('authToken');
            var whose = whoseIs(stored);
            if (!whose || sessionStorage.getItem(OWNER) !== whose) empty(whose);
            keepFor(stored);
            return dropOverdue();
        } catch (e) { return false; /* blocked: nothing is kept */ }
    }

    var kept = look();
    if (document.documentElement.hasAttribute('data-no-app')) {
        var timer = null;
        var again = function () {
            clearTimeout(timer);
            if (look()) timer = setTimeout(again, LOOK_MS);
        };
        window.addEventListener('storage', function (e) { if (!e.key || e.key === 'authToken') again(); });
        window.addEventListener('pageshow', again);
        window.addEventListener('focus', again);
        document.addEventListener('visibilitychange', again);
        if (kept) timer = setTimeout(again, LOOK_MS);
    }
    return { keepFor: keepFor };
})();
