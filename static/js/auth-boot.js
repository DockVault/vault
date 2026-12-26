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
 * fields hold then. Until then the button itself says the page is loading. Where the browser blocks the page's
 * storage it never is ready, and the note says that instead.
 *
 * What the tab kept is seen to before this: static/js/tab-store.js. Where that file did not come (a proxy's error, a
 * blocked request), nobody can tell whose it is: the passwords, the place and the choices of uploads go here, and the
 * rest of the page finds a stand-in.
 */
var DockVaultTab = typeof DockVaultTab !== 'undefined' ? DockVaultTab : (function () {
    'use strict';
    ['dv_vault_receipts', 'dv_remembered', 'dv_nav', 'dv_upload_choices', 'dv_kept_by'].forEach(function (key) {
        try { sessionStorage.removeItem(key); } catch (e) { /* storage blocked: nothing is kept */ }
    });
    return { keepFor: function () {} };
})();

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
            say(blocked ? BLOCKED : 'The page is still loading. You will be signed in as soon as it is ready.');
        } catch (err) { /* the browser's own sending is stopped above whatever happens here */ }
    }, true);

    function say(text) {
        var note = document.getElementById('login-loading-note');
        if (!note) return;
        note.style.marginTop = 'var(--space-sm)';
        note.textContent = text;
    }

    // Where the browser gives the page no storage at all, app.js stops as it loads: nobody can sign in here, and the
    // page would say "Loading" for ever.
    var BLOCKED = 'This browser blocks what the vault needs to keep you signed in. Allow cookies and site data for this '
        + 'address, then load the page again.';
    var blocked = false;
    try {
        localStorage.getItem('authToken');
        sessionStorage.getItem('authToken');
    } catch (e) {
        blocked = true;
        document.addEventListener('DOMContentLoaded', function () {
            say(BLOCKED);
            var button = document.getElementById('login-submit'), label = document.getElementById('login-submit-label');
            if (button) button.disabled = true;
            if (label) label.textContent = 'Sign in';
        });
    }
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
// tab started (#sso=<code>, with the tab's flow that static/js/sso.js keeps), a link an organisation hands out
// (/?sso=<provider>) opened with no session stored, or a browser that is about to ask by itself with none stored
// (static/js/quiet-sign-in.js, may, which decides it). <html data-sign-in-hold> ('back' or 'out') makes the sign-in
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
            var kept = function (key) { return localStorage.getItem(key) || sessionStorage.getItem(key); };
            if (!handOut && !stored && kept('dv_quiet_note') && !/[?&]room_invitation=/.test(search)
                    && !/^#(sso|reset)/.test(String(location.hash || ''))
                    && !kept('dv_quiet_never') && !kept('dv_quiet_ended')
                    && !/"open":true/.test(kept('dv_quiet_try') || '')
                    && sessionStorage.getItem('dv_signed_out_reason') === null) {
                hold = 'out';
            }
        }
        if (hold) document.documentElement.setAttribute('data-sign-in-hold', hold);
    } catch (e) { /* storage blocked or a flow that is not ours: the sign-in screen as it is */ }
})();

// A browser remembers what is typed into a page with its tab, on the disk: after a sign-out too, and Chromium puts it
// back by the order of the fields, so half a private note can come back as the message of a public link. A field that
// says autocomplete="off", or one of a form that does, is not remembered. Firefox obeys the field alone. Chrome on
// Android takes the keyboard's suggestions away from a field that says it itself, so there a text has only its form
// say it. Which field is remembered and which is not: tests/test_what_the_browser_remembers.py.
(function () {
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
    DockVaultTab.notKept = notKept;      // static/js/tab-store.js, or its stand-in above
})();
