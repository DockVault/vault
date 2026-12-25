/**
 * DockVault auth boot — runs synchronously in <head>, before first paint.
 *
 * Decides the FIRST-PAINT screen from whether a session token is cached, so the
 * app never flashes the wrong screen on load:
 *   - token present -> mark <html data-auth="pending">; CSS (theme.css) shows the
 *     neutral #boot-screen splash instead of the default-active login screen.
 *     app.js then verifies the token with the server (GET /users/me) and either
 *     reveals the dashboard or routes to login on 401 — so an EXPIRED token never
 *     flashes the app shell before bouncing to login.
 *   - no token      -> do nothing; the default #login-screen paints immediately.
 *
 * What is stored is the session's marker, not its token (the token is in an
 * httpOnly cookie no script reads; see app.js). The marker lives in localStorage
 * OR sessionStorage (the app.js storage helper
 * falls back to sessionStorage in private mode), so check both. Mirrors the
 * pre-paint pattern of ui-boot.js; app.js clears data-auth once it routes.
 *
 * It also stops the browser from ever sending a form of this page itself. Every form
 * is sent by app.js (or activity.js) with fetch, but app.js loads at the end of
 * <body>: on a slow load the sign-in screen is on screen and usable before its
 * handlers are bound, and pressing Enter there made the browser send the form on
 * its own, as a GET that put the typed username and password in the address (and
 * so in the history and in a reverse proxy's access log). This guard is installed
 * first, on the document in the capture phase, for every load; preventDefault()
 * stops only the browser's own sending, so the forms' handlers still run. The
 * forms also say method="post", so with scripts off nothing goes into an address.
 *
 * A sign-in sent before the page can sign in (app.js marks <html data-sign-in-ready>
 * once every script has run) is held instead of lost: it goes no further, the form
 * is marked data-sign-in-queued, and the note under the button says the page is
 * still loading. app.js sends a held sign-in once, when it is ready, with what the
 * fields hold then. Until then the button itself says the page is loading.
 */
(function () {
    'use strict';
    document.addEventListener('submit', function (e) {
        e.preventDefault();
        try {
            var form = e.target;
            if (!form || form.id !== 'login-form' || document.documentElement.hasAttribute('data-sign-in-ready')) {
                return;
            }
            // Not to the form's own handler either: one bound before the page is ready sends it then.
            e.stopImmediatePropagation();
            form.setAttribute('data-sign-in-queued', '1');
            var note = document.getElementById('login-loading-note');
            if (note) {
                note.style.marginTop = 'var(--space-sm)';
                note.textContent = 'The page is still loading. You will be signed in as soon as it is ready.';
            }
        } catch (err) { /* the browser's own sending is stopped above whatever happens here */ }
    }, true);
})();

// What this tab keeps for a reload (its sessionStorage: the unlocked password of an ordinary vault, the place in the
// vault, the chat and the room that were open) belongs to one sign-in. A browser gives it back with a closed tab that
// is opened again, also after the sign-out and when somebody else has signed in meanwhile. So the sign-in it was kept
// in is written beside it, and a page that loads with another sign-in, or none, empties it here, before any other
// script reads it. Everything goes but what STAYS names; a key somebody adds later goes too.
var DockVaultTab = (function () {
    'use strict';
    var OWNER = 'dv_kept_by';
    var STAYS = [
        // the session itself, where the browser gives the page no local storage
        'authToken', 'authTokenAt', 'authRenewalRefused', 'currentUser', 'userPermissions', 'isScopedTemp',
        // why the sign-in screen is shown, where the tab was (ids), and a sign-in under way at a provider
        'dv_signed_out_reason', 'dv_signed_out_told', 'dv_ended_as', 'dv_sso_flow', 'dv_sso_finishing'];

    // The sign-in a session's marker is of. It stays the same when the session is renewed.
    function signInOf(marker) {
        try {
            var claims = JSON.parse(atob(String(marker).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
            return String(claims.sign_in_id || claims.sid || '');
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
    } catch (e) { /* blocked: nothing is kept */ }
    return { keepFor: keepFor };
})();

// A browser remembers what is typed into a page with its tab, on the disk: after a sign-out too, and Chromium puts it
// back by the order of the fields, so half a private note can come back as the message of a public link. A field that
// says autocomplete="off", or one of a form that does, is not remembered. Firefox obeys the field alone. Chrome on
// Android takes the keyboard's suggestions away from a field that says it itself, so there a text has only its form
// say it. Which field is remembered and which is not: tests/test_what_the_browser_remembers.py.
DockVaultTab.notKept = (function () {
    'use strict';
    var agent = String((typeof navigator !== 'undefined' && navigator.userAgent) || '');
    var formAlone = /Android/.test(agent) && !/Firefox\//.test(agent);

    // A text area a script makes, outside any form.
    function notKept(field) {
        field.setAttribute('form', 'not-kept');
        if (!formAlone) field.setAttribute('autocomplete', 'off');
    }
    if (formAlone) {
        document.addEventListener('DOMContentLoaded', function () {
            document.querySelectorAll('textarea[autocomplete="off"]').forEach(function (field) {
                var form = field.form;
                if (form && form.getAttribute('autocomplete') === 'off') field.removeAttribute('autocomplete');
            });
        });
    }
    return notKept;
})();

(function () {
    'use strict';
    try {
        // An invitation-acceptance link takes precedence over any cached session: an anonymous
        // visitor opening /?invite=... must land on the accept screen, never the app shell or a
        // stale login. Set data-invite pre-paint (CSS hides login/boot, shows #invite-screen).
        if (/[?&](invite|room_invitation)=/.test(location.search)) {
            document.documentElement.setAttribute('data-invite', '1');
            return;
        }
        // A password-reset link (/?reset=...) likewise takes precedence over any cached session: the
        // visitor must land on the set-new-password screen, not the app shell or a stale login.
        if (/[?&]reset=/.test(location.search)) {
            document.documentElement.setAttribute('data-reset', '1');
            return;
        }
        var t = localStorage.getItem('authToken') || sessionStorage.getItem('authToken');
        if (t) document.documentElement.setAttribute('data-auth', 'pending');
    } catch (e) { /* storage blocked -> treat as logged out (login screen shows) */ }
})();

// A sign-in through the organisation's sign-in that goes on from this page: the provider's answer to a sign-in this
// tab started (#sso=<code>, with the tab's flow that static/js/sso.js keeps), or a link an organisation hands out
// (/?sso=<provider>) opened with no session stored. <html data-sign-in-hold> ('back' or 'out') makes the sign-in
// screen say so in place of its forms from the first paint (theme.css): the password form was on screen for a second
// or two before, and read as a request for a password. app.js keeps it while the sign-in goes on and takes it away
// when the sign-in ends on this page; it acts on what Back or Forward brings, and on the links' own screens, never.
(function () {
    'use strict';
    try {
        var search = String(location.search || '');
        if (/[?&](invite|reset)=/.test(search)) return;
        try {
            var nav = performance.getEntriesByType('navigation')[0];
            if (nav && nav.type === 'back_forward') return;
        } catch (e) { /* no timing to read: a load as any other */ }
        var hold = '';
        if (/^#sso=[A-Za-z0-9._~-]{1,200}(?:&return_to=[A-Za-z0-9_/-]{1,40})?$/.test(String(location.hash || ''))) {
            // Only a sign-in this tab began (sso.js's flow, as recall() takes it) is finished here.
            var flow = JSON.parse(sessionStorage.getItem('dv_sso_flow') || 'null');
            if (flow && flow.purpose === 'sign_in' && typeof flow.verifier === 'string' && typeof flow.at === 'number'
                    && Date.now() - flow.at <= 15 * 60 * 1000) {
                hold = 'back';
            }
        } else {
            var handOut = search.match(/[?&]sso=([^&#]*)/);
            var stored = localStorage.getItem('authToken') || sessionStorage.getItem('authToken');
            if (handOut && /^[0-9a-f-]{36}$/.test(handOut[1]) && !stored) hold = 'out';
        }
        if (hold) document.documentElement.setAttribute('data-sign-in-hold', hold);
    } catch (e) { /* storage blocked or a flow that is not ours: the sign-in screen as it is */ }
})();
