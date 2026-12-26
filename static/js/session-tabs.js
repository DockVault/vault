// One browser, several tabs, one session: what a tab does when another tab of it signs in.
//
// The tabs share the session's cookie, so they share its marker ('authToken' in storage; static/js/app.js). A session
// that ends leaves every tab on the sign-in screen, and a person who then signs in in one of them has signed in in
// the browser. So:
//
// - a tab on the sign-in screen opens the session by itself, with nothing asked and whatever is typed in its form, at
//   the place where it was when its own session ended (look, place): a new page opens it, as after a sign-in on it. A
//   tab nobody looks at does so when it is shown;
// - a tab still signed in when the same person signs in again elsewhere (a second step finished late, a tab that
//   slept) takes the new session's marker and carries on, its upload included. The sign-in has ended the session it
//   replaced, and says so in storage (OVER_KEY), so that the tab can tell it from a sign-in made after a sign-out,
//   which this tab has to learn of as a sign-out (follows, asked by static/js/session-watch.js).
//
// - a page that could not ask the vault about its session as it started (a restart, a lost network) is on the sign-in
//   screen though nobody signed out. The screen says so, with "Try again" and "Sign out", and the page asks again by
//   itself (unanswered).
//
// Only ever as the same person. A tab whose session was another account's keeps its sign-in screen and its words, and
// so does one of a temporary credential: that is another person than the account it was made from, both ways.
//
// A tab learns of a sign-in from the storage event, and when it is shown again (a phone may have put it to sleep). A
// refusal may reach it first, while the other tab's sign-in, or its "Stay signed in", is still on its way: that tab
// says when it sends one (sending), and a refused tab waits for it (underWay) before it signs out.
//
// What is kept in this tab's sessionStorage after a session has ended (ENDED_KEY): the account's id, which session it
// was (nameOf), and where the tab was, as ids only: no name of a vault, a folder or a person. It opens nothing and is
// read once. static/js/tab-store.js leaves the same for a tab the browser had put away while its session ended
// (`putAway`): that one stays while the sign-in screen is shown, as the browser may put the tab away once more.
(function () {
    'use strict';

    const ENDED_KEY = 'dv_ended_as';
    const OVER_KEY = 'dv_sign_in_over';       // {id, over: [...]}: the sign-in stored now, and those it replaced
    const OVER_MOST = 8;
    const UNDER_WAY_MS = 15000;               // a sign-in said to be on its way is waited for this long at most
    const STORING_MS = 1000;                  // and this long once it is answered, for its tab to store the marker

    // Of the session that ended in this tab: { who, name, place, unsent, unsaved, passed }. `passed` is the sign-in
    // that was stored when the person pressed Sign out here: not one to open by itself.
    let ended = null;
    let onSignInScreen = false;               // this page is, or was left by its session on, the sign-in screen
    let unknown = false;                      // a session ended in this tab and whose is not known any more

    const claimsOf = (marker) => (marker ? _tokenClaims(marker) : null);
    const running = (claims) => !!(claims && claims.exp && claims.exp * 1000 > Date.now());
    const samePerson = (a, b) => !!a && !!b && !!a.sub && a.sub === b.sub && a.username === b.username
        && !a.is_temporary && !b.is_temporary;

    const signInOf = (claims) => claims.sign_in_id || null;

    // Which session it is: the sign-in it is of and the second it began, which a renewal changes. Never the session's
    // own id: with the browser's cookie, which outlives a sign-out the vault did not hear of, that opens the session.
    const nameOf = (claims) => `${claims.sign_in_id || ''} ${claims.iat || ''}`;

    // Whether the session of `stored` is running and of the same person as that of `marker`.
    const samePersonRunning = (marker, stored) => {
        const theirs = claimsOf(stored);
        return running(theirs) && samePerson(claimsOf(marker), theirs);
    };

    function readMarker() {
        try { return storage.getItem('authToken'); } catch (_) { return null; }
    }

    function read(area, key) {
        try { return JSON.parse(area().getItem(key) || 'null'); } catch (_) { return null; }
    }
    const local = () => localStorage;
    const tab = () => sessionStorage;

    // ---- the tab's own end, and its place ------------------------------------------------------------------------

    // Where the tab stands, for the page that opens the next session: what a reload of it would restore, without
    // the names, and of the Activity page's address nothing that was typed into its filters.
    function place() {
        const nav = getNavState();
        if (nav && Array.isArray(nav.path)) nav.path = navPathForStorage(nav.path, true);
        let hash = _hashForSignIn || '';
        if (!hash && /^#activity/.test(location.hash)) hash = '#activity';
        return { nav: nav || null, hash };
    }

    // The session of `marker` is ending in this tab (logout, before it clears anything); `asked`: the person signs out.
    function sessionEnded(marker, asked) {
        onSignInScreen = true;
        const claims = claimsOf(marker);
        if (!claims) return;
        ended = { who: claims.is_temporary ? null : (claims.sub || null), name: nameOf(claims), place: place() };
        const stored = asked ? claimsOf(readMarker()) : null;
        if (stored && nameOf(stored) !== ended.name) ended.passed = signInOf(stored);
    }

    // For the page that replaces this one (_writeSignedOutKeys: a refusal may clear the tab's storage in between).
    // Also whether a message half written was lost with it, or something that was being saved (app.js): the sign-in
    // screen says so, and a tab that opens by itself may leave that screen before anybody has read it.
    function write() {
        if (ended && _endedUnsent) ended.unsent = true;
        if (ended && _endedUnsaved) ended.unsaved = true;
        try { if (ended) sessionStorage.setItem(ENDED_KEY, JSON.stringify(ended)); } catch (_) {}
    }

    // ---- opening the session another tab opened -------------------------------------------------------------------

    // Whether this tab may open the session `marker` names by itself: a person's own, running, and the person whose
    // session ended here last, if one did. Not the very session this tab has left (a check that went unanswered
    // signs out one tab alone and leaves the session to the others), nor one that was there already when the person
    // pressed Sign out here: a tab that slept through a sign-out and a sign-in opens nothing against that.
    function mayOpen(marker) {
        const claims = claimsOf(marker);
        if (!running(claims) || claims.is_temporary || !claims.sub) return false;
        if (!ended || (ended.putAway && ended.who !== claims.sub)) return !unknown;
        return !!ended.who && ended.who === claims.sub && ended.name !== nameOf(claims)
            && !(ended.passed && ended.passed === signInOf(claims));
    }

    const shown = (id) => { const e = document.getElementById(id); return !!e && e.style.display !== 'none'; };

    // Somebody is in the middle of something here that is not signing in to this account: a sign-in under way (its
    // second step included), an account being made, a reset link being asked for, what was being written as the
    // session ended still shown (static/js/kept-text.js).
    function occupied() {
        return _signingIn || _signInsSending > 0 || shown('signup-form') || shown('forgot-form') || shown('kept-text');
    }

    const opensNow = (stored) => !!stored && !authToken && onSignInScreen && !occupied() && mayOpen(stored);
    let asking = false;                       // the server is being asked before this page is replaced
    let again = null;                         // the next look, when it did not answer

    // The page is replaced only once the server answers, as after a sign-out (app.js, _replacePageAfterSignOut): a tab
    // that wakes before the network is back would be left on the browser's own error page. Until then the sign-in
    // screen stays, and the tab looks again: in a moment, when it is shown, and when the network is back.
    async function look() {
        const stored = readMarker();
        if (still) {
            if (heldStill()) { check(); return; }
            over();                           // signed out in another tab, or another session by now
        }
        if (!stored) { _dropReasonNote(STILL_SIGNED_IN_ELSEWHERE); return; }
        if (authToken) {
            if (stored !== authToken && window.SessionWatch) SessionWatch.takeToldRenewal(stored);
            return;
        }
        // Ten tabs at the back that all opened at once would load ten pages over the browser's few connections, and
        // what the person does in the tab in front would wait behind them.
        if (asking || document.visibilityState !== 'visible' || !opensNow(stored)) return;
        if (again) { clearTimeout(again); again = null; }
        asking = true;
        let answers = false;
        try { answers = await _serverAnswers(); } finally { asking = false; }
        const now = readMarker();             // what is stored and typed by now: a sign-in may have begun here
        if (!opensNow(now)) return;
        if (!answers) { again = setTimeout(() => { again = null; look(); }, REPLACE_RETRY_MS); return; }
        open(now);
    }

    function open(stored) {
        const to = ended && !(ended.putAway && ended.who !== claimsOf(stored).sub) ? ended.place : place();
        if (_hashForSignIn) to.hash = _hashForSignIn;
        ended = { who: claimsOf(stored).sub, name: null, place: to, unsent: !!(ended && ended.unsent),
            unsaved: !!(ended && ended.unsaved) };
        write();
        _signingIn = true;                    // a replacement put off by the sign-out does not come between
        _replaceAfterSignIn();
    }

    // ---- the vault did not answer as the page started ---------------------------------------------------------------

    const CHECK_FIRST_MS = 3000;
    const CHECK_MOST_MS = 30000;
    const CHECK_TAKES_MS = 8000;
    let still = null;                         // { wait, before, timer, byHand, pressed } while the screen says so
    let checking = false;
    const byId = (id) => document.getElementById(id);

    // The session this page left without an answer, when the browser still holds it: its marker, else null.
    function heldStill() {
        const stored = readMarker();
        const claims = claimsOf(stored);
        return still && !authToken && ended && running(claims) && nameOf(claims) === ended.name ? stored : null;
    }

    function over() {
        if (still) clearTimeout(still.timer);
        still = null;
        const box = byId('login-still');
        if (box) box.hidden = true;
    }

    // From the page's start (app.js, enterAuthedSession), after this tab alone was signed out. `resp`: an answer that
    // says nothing of the session, if there was one; `said`: the vault's own sentence in it, which the screen shows.
    function unanswered(resp, said) {
        still = { wait: CHECK_FIRST_MS / 2, before: 0, timer: null, byHand: false, pressed: false };
        if (!heldStill()) { still = null; return; }
        const box = byId('login-still');
        if (box) {
            box.hidden = false;
            sayStill(said ? '' : 'The vault did not answer. ');
        }
        checkLater(resp);
    }

    function sayStill(first) { byId('login-still-text').textContent = first + 'This browser is still signed in.'; }

    // After twice as long as the last time, and not before the vault said (Retry-After).
    function checkLater(resp) {
        const asks = (resp && _retryAfterMs(resp.headers.get('Retry-After'))) || 0;
        still.wait = Math.min(still.wait * 2, CHECK_MOST_MS);
        still.before = Date.now() + asks;
        clearTimeout(still.timer);
        if (!still.byHand) still.timer = setTimeout(check, Math.max(still.wait, asks));
    }

    // Something else is to be read on that screen first, or somebody is typing there, perhaps to sign in as another
    // person: the page does not go under their hands. It asks only when "Try again" is pressed.
    function byHand() {
        if (!still) return;
        still.byHand = true;
        clearTimeout(still.timer);
    }

    // The page opens again once the vault has answered, whatever it says: the new page shows the vault, or that the
    // session has ended.
    async function check(pressed) {
        const marker = heldStill();
        if (!marker) { over(); look(); return; }
        const button = byId('login-still-again');
        if (pressed === true) {
            still.pressed = true;
            button.disabled = true;
        } else if (still.byHand || Date.now() < still.before) {
            return;
        }
        if (checking) return;
        checking = true;
        clearTimeout(still.timer);
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), CHECK_TAKES_MS);
        let resp = null;
        let answered = false;
        try {
            resp = await fetch(`${API_BASE}/users/me`, { headers: { ...authHeaders(marker) }, cache: 'no-store',
                signal: stop.signal });
            answered = resp.ok || await _refusesTheSession(resp);
        } catch (_) { resp = null; }
        clearTimeout(timer);
        checking = false;
        if (button) button.disabled = false;
        const now = heldStill();
        if (!now) { over(); look(); return; }
        if (answered && !occupied()) { open(now); return; }
        if (still.pressed && !answered) {
            sayStill('The vault still does not answer. ');
            if (document.activeElement === document.body) button.focus();
        }
        still.pressed = false;
        checkLater(resp);
    }

    function signOutStill() {
        const marker = heldStill();
        over();
        if (window.QuietSignIn) QuietSignIn.ended(true);         // a press on "Sign out" as any other
        if (marker) _signOutWhatIsHeld(marker);
    }

    // Now, or once the tab is looked at: what is said in a tab at the back is gone before anybody reads it.
    function whenSeen(say) {
        if (document.visibilityState === 'visible') { say(); return; }
        document.addEventListener('visibilitychange', function seen() {
            if (document.visibilityState !== 'visible') return;
            document.removeEventListener('visibilitychange', seen);
            say();
        });
    }

    // The page starts (app.js, after the invitation's and the reset link's own pages). `signedOut`: it replaces a
    // page on which a session ended. Returns whether it opens the stored session all the same: another tab has
    // signed the same person in meanwhile. The place is given back only to the person who was there.
    function atLoad(signedOut, cameBack) {
        ended = read(tab, ENDED_KEY);
        if (!ended || typeof ended !== 'object') ended = null;
        unknown = signedOut && !ended;
        const opens = !!authToken && (!signedOut || mayOpen(authToken));
        try { if (opens || !(ended && ended.putAway)) sessionStorage.removeItem(ENDED_KEY); } catch (_) {}
        if (!opens) { onSignInScreen = true; return false; }
        const claims = claimsOf(authToken);
        const theirs = !!ended && !!claims && !claims.is_temporary && ended.who === claims.sub;
        const to = theirs ? ended.place : null;
        const lost = theirs ? _withWhatWasLost('', ended.unsent, false, ended.unsaved) : '';
        if (lost) whenSeen(() => showToast(lost, 'warning', 15000));
        ended = null;
        if (to && !cameBack) {
            try {
                if (to.nav && typeof to.nav === 'object' && !getNavState()) saveNavState(to.nav);
                if (typeof to.hash === 'string' && to.hash[0] === '#' && !location.hash) {
                    history.replaceState(dvHistoryState(null), '', location.pathname + location.search + to.hash);
                }
            } catch (_) { /* the dashboard, then */ }
        }
        return true;
    }

    // ---- a sign-in of this tab ------------------------------------------------------------------------------------

    let channel = null;
    try {
        if (typeof BroadcastChannel === 'function') channel = new BroadcastChannel('dockvault-sign-in');
    } catch (_) { /* the storage event alone, then */ }
    let until = 0;                            // when to stop waiting for another tab's sign-in
    const tell = (word, more) => {
        try { if (channel) channel.postMessage({ type: word, ...more }); } catch (_) {}
    };

    function sending(on) { tell(on ? 'signing-in' : 'answered'); }

    // Whether another tab of this browser has sent a sign-in, or a renewal of its session, that is not over yet.
    function underWay() { return Date.now() < until; }

    if (channel) {
        channel.addEventListener('message', (event) => {
            const word = event && event.data && event.data.type;
            if (word === 'signing-in') until = Date.now() + UNDER_WAY_MS;
            else if (word === 'answered' && underWay()) until = Math.min(until, Date.now() + STORING_MS);
            // Stored, but maybe not shown to this tab yet, which still reads the marker it holds: a browser may bring
            // the message first. Waited for only where the same person signed in again: anybody else's sign-in ends
            // this tab's session, and at once.
            else if (word === 'signed-in') {
                until = event.data.again === true && readMarker() === authToken ? Date.now() + STORING_MS : 0;
                look();
            }
        });
    }

    // A sign-in of this tab has opened the session of `marker`: stored for every tab of the browser, with the
    // sign-ins of the same person it replaced while they were running. That goes first: the other tabs read it as
    // the marker reaches them.
    function signedIn(marker) {
        const before = claimsOf(storage.getItem('authToken'));
        const now = claimsOf(marker);
        const again = running(before) && samePerson(before, now) && !!before.sign_in_id && !!now.sign_in_id;
        try {
            if (again) {
                const kept = read(local, OVER_KEY);
                const earlier = kept && kept.id === before.sign_in_id && Array.isArray(kept.over) ? kept.over : [];
                localStorage.setItem(OVER_KEY, JSON.stringify(
                    { id: now.sign_in_id, over: earlier.concat(before.sign_in_id).slice(-OVER_MOST) }));
            } else {
                localStorage.removeItem(OVER_KEY);
            }
        } catch (_) {}
        const its = ended && ended.putAway && !!now && !now.is_temporary && ended.who === now.sub;
        carried = its ? ended.place.nav : null;
        ended = null;
        try { sessionStorage.removeItem(ENDED_KEY); } catch (_) {}
        storage.setItem('authToken', marker);
        tell('signed-in', { again });
    }

    // After a sign-in in two steps the page opens as a reload does (app.js, finishSecondFactorLogin): there the tab
    // that was put away finds its place too. After a password alone the page opens on the dashboard, as ever.
    let carried = null;
    function placeBack() {
        if (carried && !getNavState()) saveNavState(carried);
        carried = null;
    }

    // Whether the sign-in of `theirs` (claims) was made over that of `mine` while it was running, by the same person.
    function follows(mine, theirs) {
        if (!samePerson(mine, theirs) || !mine.sign_in_id || !theirs.sign_in_id) return false;
        const kept = read(local, OVER_KEY);
        return !!kept && kept.id === theirs.sign_in_id && Array.isArray(kept.over)
            && kept.over.includes(mine.sign_in_id);
    }

    window.SessionTabs = { sessionEnded, write, atLoad, look, sending, underWay, signedIn, follows, samePersonRunning,
        unanswered, byHand, placeBack };

    const wire = () => {
        if (!byId('login-still')) return;
        byId('login-still-again').addEventListener('click', () => { check(true); });
        byId('login-still-out').addEventListener('click', signOutStill);
        byId('login-form').addEventListener('keydown', (e) => { if (e.target.tagName === 'INPUT') byHand(); });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();
    window.addEventListener('storage', (event) => { if (!event.key || event.key === 'authToken') look(); });
    window.addEventListener('online', look);
    window.addEventListener('focus', look);
    window.addEventListener('pageshow', look);
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') look(); });
})();
