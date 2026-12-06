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

(function () {
    'use strict';
    try {
        // An invitation-acceptance link takes precedence over any cached session: an anonymous
        // visitor opening /?invite=... must land on the accept screen, never the app shell or a
        // stale login. Set data-invite pre-paint (CSS hides login/boot, shows #invite-screen).
        if (/[?&]invite=/.test(location.search)) {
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
