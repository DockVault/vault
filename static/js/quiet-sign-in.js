/*
 * The organisation's sign-in by itself. Somebody who opens the vault with no session running, in a browser whose last
 * sign-in came through an identity provider, is taken to that provider and back with nothing pressed, where an
 * administrator allows it for the provider (Settings, Single sign-on) and the provider still knows the person. The
 * provider is asked to show nothing (POST /auth/sso/{provider}/quiet, app/services/quiet_sign_in.py); where it cannot
 * let them in, the ordinary sign-in page appears, without a word.
 *
 * What the browser keeps for it, none of it a secret and none of it good for opening anything:
 *
 *   dv_quiet_note   the note of the last sign-in through a provider, asked of the server once the app is shown and the
 *                   server says that there is one (GET /auth/session): without it there is no try. A press on "Sign out"
 *                   removes it before anything else happens, whether or not the vault can be reached, and so does an end
 *                   that says something about the person or the way they sign in, a sign-in made another way, and one try
 *                   that did not let them in. What comes back from the provider for a note that is gone by then lets
 *                   nobody in. The server ends it too, at the sign-out and at the next sign-in it made.
 *   dv_quiet_try    a try, written before the page leaves. Until a sign-in has finished in this browser, there is no
 *                   second: a provider that cannot be reached leaves the person on the browser's own error page once,
 *                   and the vault opened again shows its sign-in page. It also keeps several tabs opened at once to one
 *                   try: the others follow the one that signs in (static/js/session-tabs.js).
 *   dv_quiet_ended  this tab's session ended on a page that showed the app: it stays closed, through a reload and in a
 *                   tab the browser brings back, until somebody signs in. The provider's button then says "Continue
 *                   with ...", and waits. In the tab's own storage.
 *   dv_quiet_never  "Do not sign me in automatically on this computer" (Your account). Kept in a cookie as well, which says
 *                   nothing but that: a refusal of any session clears the storage of the whole address. Its name carries
 *                   the port, as the session cookie's does: a browser keeps one cookie jar for every vault of a host.
 *   dv_quiet_told   the person was told once that this browser does it.
 *
 * Uses app.js's authToken, apiRequest, storage, showToast, _tokenClaims, _signInHold and _signInHoldEnd, and sso.js.
 */
(function () {
    'use strict';

    const NOTE_KEY = 'dv_quiet_note';
    const TRY_KEY = 'dv_quiet_try';
    const ENDED_KEY = 'dv_quiet_ended';
    const NEVER_KEY = 'dv_quiet_never';
    const TOLD_KEY = 'dv_quiet_told';
    const BETWEEN_MS = 60 * 1000;          // from one try to the next, whatever became of the first
    const LEAVES_MS = 10 * 1000;           // how long the screen says where it goes, for a provider that does not answer
    // The ends that say nothing about the person: time ran out, the vault could not be reached in time, or this tab was
    // told of the end by another.
    const KEEPS = new Set(['ran_out', 'not_reached', 'renewal_limit', 'ended', 'told']);

    const local = () => localStorage;
    const tab = () => sessionStorage;

    function read(area, key) {
        try { return area().getItem(key); } catch (_) { return null; }
    }
    // Whether it is kept: a browser that stores nothing makes no try.
    function write(area, key, value) {
        try { area().setItem(key, value); return area().getItem(key) === value; } catch (_) { return false; }
    }
    function drop(area, key) {
        try { area().removeItem(key); } catch (_) {}
    }
    function parsed(area, key) {
        try { return JSON.parse(read(area, key) || 'null'); } catch (_) { return null; }
    }

    // { provider, label, note, of }: `of` is the sign-in it was written for (its id).
    function note() {
        const kept = parsed(local, NOTE_KEY);
        return kept && /^[0-9a-f-]{36}$/.test(kept.provider) && typeof kept.note === 'string' && kept.note
            && typeof kept.label === 'string' ? kept : null;
    }

    function forget() { drop(local, NOTE_KEY); }

    // ---- never on this computer ------------------------------------------------------------------------------------

    const neverCookie = () => `dv_quiet_never${location.port ? `_${location.port}` : ''}=1`;

    function never() {
        let cookie = false;
        try { cookie = document.cookie.split('; ').includes(neverCookie()); } catch (_) {}
        return cookie || read(local, NEVER_KEY) === '1';
    }

    function setNever(on) {
        const secure = location.protocol === 'https:' ? '; Secure' : '';
        try {
            document.cookie = `${neverCookie()}; Path=/; SameSite=Strict; Max-Age=${on ? 400 * 24 * 3600 : 0}${secure}`;
        } catch (_) {}
        if (on) { write(local, NEVER_KEY, '1'); forget(); return; }
        drop(local, NEVER_KEY);
        keepNote().catch(() => {});
    }

    // ---- signed in, and signed out ---------------------------------------------------------------------------------

    let offeredTo = null;                  // the sign-in the server has a note for (sessionKnown)

    // The claims of the session this page shows, where a provider's sign-in made it: the web page's own session (its
    // marker), for an app that holds a token signs in its own way.
    function throughAProvider() {
        const claims = String(authToken || '').startsWith('session.') ? _tokenClaims(authToken) : null;
        return claims && claims.idp && !claims.is_temporary ? claims : null;
    }

    // The app is shown: the browser is somebody's again. A note of an earlier sign-in, perhaps somebody else's, goes.
    function signedIn() {
        const before = parsed(local, TRY_KEY);
        if (before) write(local, TRY_KEY, JSON.stringify({ at: before.at, open: false }));
        drop(tab, ENDED_KEY);
        const claims = throughAProvider();
        if (!claims || never() || (note() || {}).of !== claims.sign_in_id) forget();
    }

    // What the server says of the session (GET /auth/session, asked by app.js at each load anyway): only where it has a
    // note for it is one asked for, and once for each sign-in.
    function sessionKnown(access) {
        const claims = throughAProvider();
        offeredTo = claims && access && access.quiet_sign_in === true ? claims.sign_in_id : null;
        if (!offeredTo) { forget(); return; }
        keepNote().catch(() => {});
    }

    async function keepNote() {
        const claims = throughAProvider();
        if (!claims || never() || claims.sign_in_id !== offeredTo) return;
        const had = note();
        if (had && had.of === claims.sign_in_id) return;
        let answer = null;
        try { answer = await apiRequest('/auth/sso/quiet', { silent: true }); } catch (_) { return; }
        // Signed out meanwhile, here or in another tab, or signed in as somebody else: nobody's any more.
        const same = (held) => ((held && _tokenClaims(held)) || {}).sign_in_id === claims.sign_in_id;
        if (!same(authToken) || !same(storage.getItem('authToken')) || never()) return;
        if (!answer || !answer.provider || typeof answer.note !== 'string') return;
        const label = String(answer.label || '').trim().slice(0, 100);
        const kept = write(local, NOTE_KEY, JSON.stringify({ provider: answer.provider, label, note: answer.note,
            of: claims.sign_in_id }));
        if (!kept || read(local, TOLD_KEY)) return;
        write(local, TOLD_KEY, '1');
        showToast(`From now on this browser signs you in through ${label || 'your organisation'} automatically when you `
            + 'open the vault. Do other people use this computer? Then turn that off in Your account, under Sign-in.',
            'info', 20000);
    }

    // A session ends in this tab (app.js logout, before it asks the server anything). `asked`: the person pressed "Sign
    // out"; `reason` and its `code`, as the sign-in screen says it; `shown`: on a page that showed the app.
    function ended(asked, reason, code, shown) {
        if (asked || (reason && !KEEPS.has(code))) forget();
        if (asked) drop(local, TOLD_KEY);           // the next person here is told again
        if (shown) write(tab, ENDED_KEY, '1');
    }

    // ---- the sign-in screen ----------------------------------------------------------------------------------------

    // The whole tab, and not the installed app: its window has no way back from a page that cannot be reached.
    function inATab() {
        try {
            return window.top === window && navigator.standalone !== true
                && !['standalone', 'minimal-ui', 'window-controls-overlay']
                    .some((mode) => window.matchMedia(`(display-mode: ${mode})`).matches);
        } catch (_) { return false; }
    }

    function tried() {
        const last = parsed(local, TRY_KEY);
        return !!last && (last.open !== false || Math.abs(Date.now() - last.at) < BETWEEN_MS);
    }

    // Whether this page, just loaded with no session running, may ask by itself. What brought the page here (Back, a link
    // of an invitation, a provider's answer, a session that ended a moment ago) is app.js's to know.
    function may() {
        return !!note() && !never() && !tried() && !read(tab, ENDED_KEY) && inATab()
            && !!window.Sso && Sso.available();
    }

    // One tab of the browser at a time: whichever comes second finds the first one's try.
    function inTurn(work) {
        const locks = typeof navigator !== 'undefined' && navigator.locks;
        return locks ? locks.request('dockvault.quiet-sign-in', { ifAvailable: true }, (turn) => (turn ? work() : false))
            : work();
    }

    // Ask the provider. The page leaves, or the sign-in screen is as it always is, with nothing said either way; so it is
    // where another tab has the turn, and this one opens the session that tab brings back.
    async function go(returnTo) {
        let left = false;
        _signInHold('out', (note() || {}).label);          // before the form is drawn
        try { left = await inTurn(() => ask(returnTo)); } catch (_) {}
        if (!left) { _signInHoldEnd(); return; }
        // Nobody pressed anything, so nobody waits for a provider that does not answer: the page stays, with its form.
        setTimeout(() => { window.stop(); _signInHoldEnd(); }, LEAVES_MS);
    }

    async function ask(returnTo) {
        if (authToken || !may() || !write(local, TRY_KEY, JSON.stringify({ at: Date.now(), open: true }))) return false;
        const answer = await Sso.startQuiet(note(), returnTo, () => !authToken && !!note());
        // The vault does not know the note any more, or does not offer this: nothing to keep. One that is busy, or does
        // not answer, says nothing about it.
        if (answer.status >= 400 && answer.status < 500 && answer.status !== 429) forget();
        return answer.left;
    }

    // What came back to the page (Sso.takeReturn) is a "no" to a try of its own: the note goes, and nothing is said. So
    // it is with a yes for a note that is not the browser's any more. The tab may have stood at the provider for days, on
    // the browser's error page, say; meanwhile the person signed out, or somebody else signed in.
    function refused(back) {
        if (!back) return false;
        if (!back.flow || back.flow.quiet !== true) return back.kind === 'sso-quiet';
        const still = !never() && !!back.flow.of && (note() || {}).of === back.flow.of;
        if (back.kind === 'sso' && still) return false;
        if (still) forget();
        return true;
    }

    // Whether the button of `provider` goes on with a session that ended in this tab.
    function goesOn(provider) {
        const kept = read(tab, ENDED_KEY) && !never() ? note() : null;
        return !!kept && kept.provider === provider;
    }

    window.addEventListener('dockvault:signed-in', signedIn);

    window.QuietSignIn = { sessionKnown, ended, forget, may, go, refused, goesOn, never, setNever };
})();
