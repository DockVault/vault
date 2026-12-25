/**
 * What a tab keeps for a reload (its sessionStorage: the unlocked password of an ordinary vault, the place in the
 * vault, the chat and the room that were open) belongs to one sign-in, and a password to its time.
 *
 * A browser gives the store back with a closed tab that is opened again, also after the sign-out and when somebody
 * else has signed in meanwhile. And every page of the vault opened in that tab has the same store, so this runs first
 * in each of them (index.html, and the pages of the links and of the records), before any other script reads it. The
 * sign-in it was kept in is written beside it; a page that loads with another sign-in, or none, empties it here.
 * Everything goes but what STAYS names; a key somebody adds later goes too.
 *
 * On the main page app.js sees to it from then on. The other pages have no app, so here they look again themselves:
 * when somebody signs in or out in another tab, when they are shown again, and while a password is kept.
 */
var DockVaultTab = (function () {
    'use strict';
    var OWNER = 'dv_kept_by';
    var PASSWORDS = 'dv_remembered';
    var LOOK_MS = 60000;
    var STAYS = [
        // the session itself, where the browser gives the page no local storage
        'authToken', 'authTokenAt', 'authRenewalRefused', 'currentUser', 'userPermissions', 'isScopedTemp',
        // why the sign-in screen is shown, where the tab was (ids), and a sign-in under way at a provider
        'dv_signed_out_reason', 'dv_signed_out_told', 'dv_ended_as', 'dv_sso_flow', 'dv_sso_finishing'];

    // The sign-in a session's marker is of. It stays the same when the session is renewed. Never the session's own id:
    // with the browser's cookie that one opens the session, and this is written into the tab's store.
    function signInOf(marker) {
        try {
            var claims = JSON.parse(atob(String(marker).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
            return String(claims.sign_in_id || '');
        } catch (e) { return ''; }
    }

    // From now on what the tab keeps is of the sign-in of `marker`: a sign-in on this page, or a later one of the same
    // person that the page goes on with.
    function keepFor(marker) {
        try {
            var whose = signInOf(marker);
            if (whose) sessionStorage.setItem(OWNER, whose);
            else sessionStorage.removeItem(OWNER);
        } catch (e) { /* storage blocked: nothing is kept */ }
    }

    // Whether the time of a kept password ({since, expiresAt}) is over. A clock set back does not make it longer: the
    // password was typed before now, but for the minute by which a clock is put right.
    function isOver(held, now) {
        return !held || !(held.expiresAt > now) || held.since > now + LOOK_MS;
    }

    // The passwords whose time is over go. Whether any is left.
    function dropOverdue() {
        var text = sessionStorage.getItem(PASSWORDS);
        if (!text) return false;
        var kept = {}, left = 0, gone = 0, now = Date.now();
        try {
            var all = JSON.parse(text) || {};
            Object.keys(all).forEach(function (id) {
                if (isOver(all[id], now)) gone += 1;
                else { kept[id] = all[id]; left += 1; }
            });
        } catch (e) { left = 0; }
        if (!left) sessionStorage.removeItem(PASSWORDS);
        else if (gone) sessionStorage.setItem(PASSWORDS, JSON.stringify(kept));
        return left > 0;
    }

    function look() {
        var stored = null;
        try { stored = localStorage.getItem('authToken'); } catch (e) { /* blocked */ }
        try {
            stored = stored || sessionStorage.getItem('authToken');
            var whose = signInOf(stored);
            if (!whose || sessionStorage.getItem(OWNER) !== whose) {
                var keys = [];
                for (var i = 0; i < sessionStorage.length; i++) keys.push(sessionStorage.key(i));
                keys.forEach(function (key) { if (STAYS.indexOf(key) < 0) sessionStorage.removeItem(key); });
            }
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
