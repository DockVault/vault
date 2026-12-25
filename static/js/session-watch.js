// A minute before the signed-in session ends, the page keeps whoever works in the vault signed in, and asks everybody
// else whether to stay (static/js/session-watch.js).
//
// Whoever works in it: a hand did something in this tab within the last minutes, and the tab shows and has the keys
// (static/js/live.js, working), or that is so in another tab of the same sign-in (askElsewhere). The session is then
// renewed without a word, by one tab for all of them: at the first hand once half of its time is over (early), so that
// it ends between half of its time and the whole of it after the last use, never minutes after it, and at the warning
// point where that did not succeed. A page that is only open, plays, rings or asks the server something renews
// nothing: there the dialog below opens, and the session ends when nobody answers it. Nothing of
// this changes how long one sign-in may be kept going: the server renews by the same rules, and some minutes before
// that limit the page says when the sign-in ends (limitNear), so that what is being written can be saved. After a
// question for more proof (a password, a second factor) that was not answered, the page asks too (proofAsked).
//
// It reads the session's marker, never its token: the token is in an httpOnly cookie the page cannot read, and the
// page keeps the marker where it kept the token (authToken, 'authToken' in storage; static/js/app.js). The marker
// carries the token's times (iat, exp, auth_time), who it is for and whether it is a temporary credential's, none
// of it secret, and is read as a token was, so "token" below means the marker. A request of the session sends
// sessionHeaders(marker): the session's id and X-DV-Client, the cookie going along on its own.
//
// The session's end is measured on this device's own clock: the token's lifetime (exp - iat) counted
// from the moment the token arrived here, which is kept in storage so a reload measures the same way.
// A token with no stored arrival (one that just arrived, or one held from before the arrival was kept)
// is armed at once as if it had just arrived, then corrected from the server: the time it has left is
// read on the server's clock (the token's exp against the Date of a /users/me answer), carried onto
// this device's clock, and the arrival that implies is stored. The server's clock and this device's may
// differ, so the device never ends a session on its own: when the count reaches zero the page asks the
// server, and signs out only when the server refuses the token. Where nobody works, a dialog with a count-down ring
// opens above everything else sixty seconds before the end (half of the session's time, where that is shorter: a
// warning as long as the session would never stop). It does not focus a button, so a key pressed by accident
// (Enter, Space) chooses nothing. Closing it with
// Escape, the x or a click beside it counts as "stay": a person who dismisses the warning is present. Closed by
// anything else it opens again, and the count goes on: that says nothing about anybody being there.
// "Stay signed in" asks the server for a new token (POST /auth/session/extend); the server ends the old
// session at once, so the request cannot be replayed, and the page stores the new token and arms itself
// again. A refusal (the sign-in's renewal limit reached, a second factor now required, a temporary
// credential) signs out with the server's sentence. A temporary credential's session is never renewed:
// its warning is timed to whichever ends first, the token or the credential, and offers only "Sign out".
// Another request of the session refused for it (a poll's answer may come before the warning's own check)
// signs out the same way, once, and the sign-in screen says why (refusedSession, called by apiRequest).
// During a call the vault keeps you signed in, up to the sign-in's limit (warn).
// All text is written with textContent.
(function () {
    'use strict';

    const WARN_SECONDS = 60;
    const LIMIT_NOTICE_MS = 10 * 60 * 1000;      // how long before a sign-in cannot be kept going the page says so
    const RING = 2 * Math.PI * 52;   // the ring's circumference (r=52 in a 120-unit box)
    const ARRIVAL_KEY = 'authTokenAt';   // "<ms the token arrived>:<the token's tail>", beside the token; a
                                         // leading "~" marks a guess the server has not confirmed yet

    let deadline = null;             // ms on this device's clock at which the session ends
    let timer = null;                // opens the dialog WARN_SECONDS before the deadline
    let ticker = null;               // redraws the count while the dialog is armed
    let busy = false;
    let checking = false;
    let temporary = false;           // a temporary credential's session: no renewal offered
    let refusal = null;              // a quiet renewal refused: { token, sentence } (quietRefused)
    let quietTries = 0;              // quiet renewals tried again after a failure, this warning (quietFailed)
    let endTimer = null;             // the session's end, kept apart from the warning's timer (armEnd)
    let hangUpTimer = null;          // after a refusal in a call: ends the call just before the session (quietRefused)
    let limitTimer = null;           // says that the sign-in nears its limit (limitNear)
    let limitSaid = '';              // the sign-in, and the limit, it was said of (limitKey)
    let unanswered = null;           // { token, late }: a renewal of it got no answer (noAnswer)
    let counting = false;            // the dialog is meant to be open: only this module and the person close it
    let armedFor = null;             // the token whose own arming is in force (its tail); null once anything
                                     // else armed: a correction from the server applies only while it is
    const askedFor = new Set();      // tokens (tails) whose arrival this load has asked the server about

    function claimsOf(token) {
        try {
            return JSON.parse(atob(String(token).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
        } catch (_) { return null; }
    }

    function el(id) { return document.getElementById(id); }

    // The headers a request of the session sends, as app.js's authHeaders (kept here too, so this file needs nothing
    // of app.js to send one): for the session's marker, the session's id and X-DV-Client, the cookie going along
    // on its own; for any other token, a Bearer header.
    function sessionHeaders(token) {
        const headers = { 'X-DV-Client': 'page' };
        if (typeof token === 'string' && token.startsWith('session.')) {
            const sid = token.slice(token.lastIndexOf('.') + 1);
            if (sid) headers['X-DV-Session'] = sid;
        } else if (token) {
            headers['Authorization'] = `Bearer ${token}`;
        }
        return headers;
    }

    function tailOf(token) { return String(token).slice(-24); }

    // When this token arrived on this device, as stored for the same token: { ms, guessed } (guessed: the
    // server has not confirmed it yet); null when none is stored.
    function storedArrival(token) {
        let stored = null;
        try { stored = storage.getItem(ARRIVAL_KEY); } catch (_) {}
        if (stored) {
            const guessed = stored.charAt(0) === '~';
            const text = guessed ? stored.slice(1) : stored;
            const at = text.indexOf(':');
            const ms = Number(text.slice(0, at));
            if (at > 0 && Number.isFinite(ms) && text.slice(at + 1) === tailOf(token)) return { ms, guessed };
        }
        return null;
    }

    function rememberArrival(token, ms, guessed) {
        try { storage.setItem(ARRIVAL_KEY, (guessed ? '~' : '') + Math.round(ms) + ':' + tailOf(token)); } catch (_) {}
    }

    // What a refusal says ended the session, as the sign-in screen's sentence ('' for nothing; static/js/app.js).
    const whyEnded = (res) => (typeof _whySessionEnded === 'function' ? _whySessionEnded(res) : '');

    // Ask the server for the account, for the Date of its answer only. The answer's body is read to its end
    // and dropped: a body nobody reads keeps its request open in the browser for as long as the page lives.
    // An answer that has not come within CHECK_TIMEOUT_MS is given up (the caller asks again later), so a hung
    // request never leaves the count standing at zero. Returns the answer and, for a refusal, its sentence.
    const CHECK_TIMEOUT_MS = 15000;
    async function askTheServer(token) {
        const stop = typeof AbortController === 'function' ? new AbortController() : null;
        const timer = stop ? setTimeout(() => stop.abort(), CHECK_TIMEOUT_MS) : null;
        try {
            const res = await fetch(`${API_BASE}/users/me`, {
                headers: sessionHeaders(token), ...(stop ? { signal: stop.signal } : {}),
            });
            let detail = '';
            try {
                const text = await res.text();
                if (!res.ok) {
                    const body = JSON.parse(text);
                    if (body && typeof body.detail === 'string') detail = body.detail;
                }
            } catch (_) { /* no body, or not one with a sentence */ }
            return { res, detail, why: whyEnded(res) };
        } finally {
            if (timer) clearTimeout(timer);
        }
    }

    // A token with no stored arrival: the time it has left as the server counts it, carried onto this
    // device's clock, as expire() does. Its arrival is stored from that, so a reload agrees. When the server
    // does not answer, the local arming stands.
    async function correctFromServer(token, claims) {
        const tail = tailOf(token);
        try {
            const { res } = await askTheServer(token);
            const serverNow = Date.parse(res.headers.get('Date') || '');
            if (!res.ok || !Number.isFinite(serverNow)) return;
            if (armedFor !== tail || authToken !== token) return;   // armed since from something else
            // The Date header counts whole seconds and was written before the answer travelled here: the
            // server's clock now is at least a second past it. Taking that later moment ends the count a
            // little early, never after the token itself has run out.
            const serverNowLatest = serverNow + 1000;
            const issuedMs = (claims.iat || claims.exp) * 1000;
            rememberArrival(token, Date.now() - (serverNowLatest - issuedMs));
            armAt(Date.now() + (claims.exp * 1000 - serverNowLatest));
            armedFor = tail;
        } catch (_) { /* the local arming stands */ }
    }

    function forgetArrival() {
        try { storage.removeItem(ARRIVAL_KEY); } catch (_) {}
    }

    // A renewal refused by a rule of the sign-in (refused), kept beside the token for the tabs opened or reloaded
    // after it: { t: the token's tail, s: the vault's sentence }. Removed when the session is (disarm).
    const REFUSED_KEY = 'authRenewalRefused';
    function rememberRefusal(token, sentence) {
        try { storage.setItem(REFUSED_KEY, JSON.stringify({ t: tailOf(token), s: String(sentence) })); } catch (_) {}
    }

    // The sentence of a refusal kept for `token` (rememberRefusal), or ''. Any page of this origin can write the
    // storage: only a sentence the page knows for a rule of the sign-in counts (static/js/app.js).
    function storedRefusal(token) {
        let kept = null;
        try { kept = JSON.parse(storage.getItem(REFUSED_KEY) || 'null'); } catch (_) { return ''; }
        if (!kept || !token || kept.t !== tailOf(token) || typeof kept.s !== 'string') return '';
        return typeof _refusedByARenewalRule === 'function' && _refusedByARenewalRule(kept.s) === true ? kept.s : '';
    }

    // Arm from a token: its lifetime, counted from its arrival on this device. False when the token says
    // nothing about its end.
    function armFromToken(token) {
        if (refusal && refusal.token !== token) {   // the refused session is no longer this tab's
            refusal = null;
            hideNotice();
        }
        const claims = token ? claimsOf(token) : null;
        if (!claims || !claims.exp) { disarm(); return false; }
        if (limitSaid && limitSaid !== limitKey(claims)) {   // another sign-in, or its limit was moved: not so any more
            limitSaid = '';
            hideNotice();
        }
        temporary = !!claims.is_temporary;
        const lifetimeMs = (claims.exp - (claims.iat || claims.exp)) * 1000;
        const stored = storedArrival(token);
        let arrival;
        if (stored) arrival = stored.ms;
        else {
            // Armed at once as if it had just arrived, stored as a guess, then corrected from the server. Until
            // the server has confirmed it, a later load asks again; this load asks once.
            arrival = Date.now();
            rememberArrival(token, arrival, true);
        }
        const armed = armAt(lifetimeMs > 0 ? arrival + lifetimeMs : Date.now());
        const tail = tailOf(token);
        armedFor = tail;
        if ((!stored || stored.guessed) && lifetimeMs > 0 && !askedFor.has(tail)) {
            askedFor.add(tail);
            correctFromServer(token, claims);
        }
        return armed;
    }

    // A temporary credential's session: timed to whichever ends first, the token or the credential
    // (``endsAt``: the server's ISO time of the credential's end), and never renewed.
    function armTemporary(endsAt) {
        temporary = true;
        const credentialEnd = endsAt ? Date.parse(endsAt) : NaN;
        if (Number.isFinite(credentialEnd) && (!deadline || credentialEnd < deadline)) {
            // Read on the server's clock; the shorter reading wins, and the server has the last word at zero.
            armAt(credentialEnd);
        } else if (deadline) {
            draw();
        }
        return true;
    }

    // Arm for a deadline on this device's clock. The kind of session (a temporary credential's, which is
    // never renewed) is kept: only a sign-out, or a token of another kind, changes it. `opts.keepTries`: armed again
    // by the warning's own check at the end (expire), the quiet renewals tried this warning still count (quietFailed).
    function armAt(ms, opts) {
        disarm({ keepKind: true });
        if (!(opts && opts.keepTries)) quietTries = 0;
        deadline = Number(ms);
        if (!Number.isFinite(deadline)) { deadline = null; return false; }
        openTabs();
        schedule();
        scheduleLimit();
        return true;
    }

    // How long the session of the token held lasts, in ms; 0 when it does not say.
    function lasts() {
        const claims = claimsOf(authToken) || {};
        return Math.max(0, (claims.exp - claims.iat) * 1000) || 0;
    }

    // How long before the end the warning comes: never more than half of the session's time.
    function warnsMs() {
        const half = temporary ? 0 : lasts() / 2;
        return half ? Math.min(WARN_SECONDS * 1000, half) : WARN_SECONDS * 1000;
    }

    // A browser's timer takes at most 2^31-1 ms (24.8 days): a longer wait is taken in steps, re-armed from the
    // deadline each time (a session may last up to 30 days).
    const LONGEST_TIMER_MS = 2147483647;
    function schedule() {
        const wait = Math.max(0, deadline - Date.now() - warnsMs());
        if (wait > LONGEST_TIMER_MS) { timer = setTimeout(schedule, LONGEST_TIMER_MS); return; }
        timer = setTimeout(warn, wait);
    }

    // ---- the limit of one sign-in ----------------------------------------------------------------------------------
    //
    // The marker says until when renewals may keep its sign-in going (stay_until, app/api/api_server.py: what the
    // server knew as it made the token; it decides again at every renewal). Some minutes before, a line at the top of
    // the page says so, in every tab and whoever works there: what is being written can be saved, and nothing is lost
    // under the person's hands. The token that reaches that end is the last one: it is not renewed again, and no
    // dialog offers it.

    // How long after the token's own end its sign-in must end, in ms; null when the token does not say.
    function beyond(claims) {
        if (!claims || claims.is_temporary || !claims.exp || !Number.isFinite(claims.stay_until)) return null;
        return Math.max(0, (claims.stay_until - claims.exp) * 1000);
    }

    // Whether no renewal can move the end of `token` any more.
    function isLast(token) {
        const more = beyond(claimsOf(token));
        return more !== null && more < 5000;
    }

    function scheduleLimit() {
        const claims = claimsOf(authToken);
        const more = temporary ? null : beyond(claims);
        if (more === null || limitSaid === limitKey(claims)) return;
        // A sign-in that is short as a whole (a run of the administration on demand) is told in its last third.
        const whole = (claims.stay_until - (claims.auth_time || claims.iat || 0)) * 1000;
        const wait = deadline + more - Date.now() - Math.min(LIMIT_NOTICE_MS, whole / 3);
        limitTimer = wait > LONGEST_TIMER_MS ? setTimeout(scheduleLimit, LONGEST_TIMER_MS)
            : setTimeout(limitNear, Math.max(0, wait));
    }

    function limitNear() {
        limitTimer = null;
        const claims = claimsOf(authToken);
        const more = beyond(claims);
        if (!deadline || more === null || (refusal && refusal.token === authToken)) return;
        limitSaid = limitKey(claims);
        const at = clockTime(deadline + more);
        showNotice(`Your sign-in ends${at && ` at ${at}`} and cannot be kept going longer. Save what you are writing before `
            + 'then, and sign in again.', true);
    }

    function limitKey(claims) { return `${signInKey(claims)}:${claims.stay_until}`; }

    function clockTime(ms) {
        try { return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); } catch (_) { return ''; }
    }

    // ---- somebody works in the vault -------------------------------------------------------------------------------

    // The tabs of one sign-in ask each other. A tab in which nobody works asks the others at its warning point; the one
    // somebody works in answers, and renews at its own; the others wait for its word that it did (static/js/app.js,
    // the sign-out channel), and ask again until then, so the dialog still opens where the answers stop.
    const WORD_MS = 300;             // how long a tab waits for the others' word
    const ASK_AGAIN_MS = 5000;
    const WORKED_MS = 3 * 60 * 1000; // how long their word stands for somebody being there (attended)
    let elsewhereAt = 0;             // when another tab last said that somebody works in it
    let tabs = null;

    function openTabs() {            // with the first session armed
        if (tabs || !window.Live || typeof BroadcastChannel !== 'function') return;
        try {
            tabs = new BroadcastChannel('dockvault-at-work');
            tabs.addEventListener('message', heard);
        } catch (_) { /* each tab knows of itself, then */ }
    }

    function heard(event) {
        const told = event && event.data;
        if (!told || !authToken || temporary || told.signIn !== signInKey(claimsOf(authToken))) return;
        if (told.type === 'who-works') { if (deadline && working()) tell('works-here'); }
        else if (told.type === 'works-here') elsewhereAt = Date.now();
    }

    function tell(type) {
        try { if (tabs) tabs.postMessage({ type, signIn: signInKey(claimsOf(authToken)) }); } catch (_) {}
    }

    // Which sign-in a token belongs to: its id, or the person and the time of it for one from before the id.
    function signInKey(claims) {
        return claims ? String(claims.sign_in_id || `${claims.sub}:${signedInAt(claims)}`) : '';
    }

    // A hand counts for a quarter of the session's time at most: not one of its first half at the warning point (early,
    // below), so that a short session's time too is one on not using the vault.
    function working() {
        if (!authToken || temporary || proofOwed()) return false;
        try { return !!(window.Live && typeof Live.working === 'function' && Live.working(lasts() / 4)); } catch (_) { return false; }
    }

    // A hand in the vault (static/js/live.js) once half of the session's time is over renews it there and then, so that
    // the time is one on not using the vault: at the warning point alone, a session used four minutes before it would
    // run out over somebody who is reading. And a vault that does not answer for a minute is asked again in time.
    // Nothing is said of what becomes of it: where it does not succeed, a later hand asks again, and the warning point
    // stands. A rule of the sign-in that refuses it is that point's to deal with: until then it may be met again.
    // Only for a token armed by itself (armedFor): what the server said of its end meanwhile stands on its own.
    // Asked a moment after the hand, not to end the session under the request that its press has just sent.
    const EARLY_WAIT_MS = 2000;
    const EARLY_AGAIN_MS = 60 * 1000;
    let earlyTimer = null;
    let earlyAt = 0;                 // when a hand last asked for it
    let earlyRefused = null;         // the token it was refused for
    function isEarly() {
        const since = Date.now() - earlyAt;
        if (!deadline || busy || counting || temporary || !authToken || (since >= 0 && since < EARLY_AGAIN_MS)) return false;
        const left = deadline - Date.now();
        return armedFor === tailOf(authToken) && left <= lasts() / 2 && left > warnsMs() && !isLast(authToken)
            && earlyRefused !== authToken && !(refusal && refusal.token === authToken) && working();
    }

    // Told of each hand by static/js/live.js.
    function atHand() {
        if (earlyTimer || !isEarly()) return;
        earlyTimer = setTimeout(() => {
            earlyTimer = null;
            if (!isEarly()) return;
            earlyAt = Date.now();
            stay({ quiet: true, early: true });
        }, EARLY_WAIT_MS);
    }

    // Nobody works in this tab: does somebody in another one of this sign-in? The session's end is armed meanwhile.
    function askElsewhere() {
        if (!tabs) { show(); return; }
        const asked = Date.now();
        armEnd();
        tell('who-works');
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
            timer = null;
            if (working()) warn();
            else if (elsewhereAt >= asked) timer = setTimeout(warn, ASK_AGAIN_MS);
            else show();
        }, WORD_MS);
    }

    // Whether somebody was in the vault a moment ago, here or in another tab of this sign-in: for the end of the session
    // (static/js/kept-text.js).
    function attended() {
        const since = Date.now() - elsewhereAt;
        if (since >= 0 && since < WORKED_MS) return true;
        try { return !!(window.Live && typeof Live.handLately === 'function' && Live.handLately()); } catch (_) { return false; }
    }

    // The page asked for more proof (a password, a second factor: static/js/app.js, requestStepUpReceipt), and got it or
    // not. Until it does, only a person's own press keeps this session going: whoever sits at somebody else's desk and
    // cannot answer is not kept signed in for being busy there. Kept beside the token, for every tab of the browser and
    // the pages loaded since, and by the sign-in: a renewal nobody pressed for (a call's) pays nothing of it. It goes
    // with the proof, or with a press on "Stay signed in" (stay).
    const OWED_KEY = 'authProofOwed';
    function proofOwed() {
        const mine = signInKey(claimsOf(authToken));
        try { return !!mine && storage.getItem(OWED_KEY) === mine; } catch (_) { return false; }
    }
    function proofAsked() {
        const mine = signInKey(claimsOf(authToken));
        try { if (mine) storage.setItem(OWED_KEY, mine); } catch (_) {}
    }
    function proofGiven() {
        try { if (proofOwed()) storage.removeItem(OWED_KEY); } catch (_) {}
    }

    // Whoever works in the vault is kept signed in (above), and so is whoever is in a call, up to the sign-in's limit:
    // at the warning point, a page somebody works in, or one in a call that is going (a two-person call answered and
    // connected, or a group call this tab has its place in with someone else connected to it: each script says so
    // through its connected(), static/js/calls.js and static/js/group_calls.js) renews the session as "Stay signed in"
    // does, with no dialog. Ringing alone, or a group call of one, does not count. A temporary credential's session is
    // never renewed. Anywhere else the dialog opens. A renewal refused for the sign-in (its limit reached, a second
    // factor now needed) cuts nobody off: a notice says when the sign-in ends and why, and the session runs to its own
    // end (quietRefused). Any other failure is tried again before the end, then the dialog opens with the server's
    // words (quietFailed).
    function inCall() {
        const going = (calls) => {
            try {
                return !!(calls && typeof calls.connected === 'function' && calls.connected());
            } catch (_) {
                return false;
            }
        };
        return going(window.Calls) || going(window.GroupCalls);
    }

    let warnWaits = false;           // the warning point came while a renewal was on its way: once it is over (stay)

    function warn() {
        if (busy) { warnWaits = true; return; }
        // A renewal of this token was refused by a rule of the sign-in, in this tab or another (refused), also before
        // this tab was opened or reloaded (kept in the storage the token is in): "Stay signed in" would be refused the
        // same way, so the session runs to its end with no dialog.
        if (!temporary && !(refusal && refusal.token === authToken)) {
            const said = storedRefusal(authToken);
            if (said) refused(authToken, said, isLast(authToken));
        }
        if (refusal && refusal.token === authToken) { armEnd(); return; }
        // The sign-in's limit is this token's own end: said again, with the reason, and the session runs to it.
        if (!temporary && isLast(authToken)) {
            refused(authToken, LIMIT_REACHED, true);
            return;
        }
        // Quiet renewals that failed this warning as often as they may (quietFailed): the dialog, with no request.
        if (temporary || quietTries > QUIET_TRIES) show();
        else if (inCall() || working()) stay({ quiet: true });
        else askElsewhere();
    }

    function disarm(opts) {
        if (timer) clearTimeout(timer);
        if (ticker) clearInterval(ticker);
        if (endTimer) clearTimeout(endTimer);
        if (hangUpTimer) clearTimeout(hangUpTimer);
        if (limitTimer) clearTimeout(limitTimer);
        if (earlyTimer) clearTimeout(earlyTimer);
        timer = ticker = endTimer = hangUpTimer = limitTimer = earlyTimer = null;
        deadline = null;
        armedFor = null;
        if (!(opts && opts.keepKind)) {
            temporary = false;
            refusal = null;
            limitSaid = '';
            try { storage.removeItem(REFUSED_KEY); } catch (_) {}
            hideNotice();
        }
        hide();
    }

    // A quiet renewal was refused by a rule of the sign-in (a 403: its limit reached, a second factor now
    // needed; byARenewalRule), and the token sent is not spent. Being cut out of the call a minute early is worse than
    // the dialog, and so is losing what is being written: a notice over the call, or over the page somebody works in,
    // says when the sign-in ends and the server's reason, and the session runs to
    // its own end, where the warning's own check signs out with that reason on the sign-in screen (sentenceFor401),
    // not as one that nobody chose to keep. A refusal of the account itself (locked, made inactive) signs out at once,
    // in a call or not.
    function quietRefused(token, sentence) {
        // A call that ended while the renewal was on its way gets no notice: the session runs to its end all the same.
        refused(token, sentence);
        // The other tabs of this session are told (static/js/app.js, the sign-out channel), with the sentence.
        if (typeof _tellOtherTabsRefused === 'function') _tellOtherTabsRefused(token, sentence);
    }

    // Another tab of this session had its renewal refused by a rule of the sign-in (static/js/app.js, the sign-out
    // channel, which passes on only a sentence it knows for such a rule): this tab's own "Stay signed in" would be
    // refused the same way, so its dialog closes, or never opens, and the session runs to its end, where the
    // warning's own check signs out with the vault's sentence, as in the tab that was refused.
    function toldRefused(sentence) {
        if (!authToken || !deadline || temporary || typeof sentence !== 'string' || !sentence) return false;
        refused(authToken, sentence);
        return true;
    }

    // Whether this tab is in a call at all (ringing, alone in a group call, or connected), for the notice over it.
    function inACall() {
        const there = (calls) => {
            try {
                return !!(calls && typeof calls.inCall === 'function' && calls.inCall());
            } catch (_) {
                return false;
            }
        };
        return there(window.Calls) || there(window.GroupCalls);
    }

    // The renewal of `token` refused by a rule of the sign-in: no warning or dialog any more, the session's end armed,
    // and the call this tab is in ended just before it. A notice says when and why: over a call, and to whoever works in
    // this tab; ``always``: whoever is there.
    function refused(token, sentence, always) {
        refusal = { token, sentence };
        rememberRefusal(token, sentence);
        if (timer) clearTimeout(timer);
        if (ticker) clearInterval(ticker);
        timer = ticker = null;
        hide();
        if (!deadline) return;
        const stays = !!always || working();
        if (stays || inACall()) {
            const at = clockTime(deadline);
            showNotice(at ? `Your sign-in ends at ${at}: ${sentence}` : sentence, stays);
        }
        // The other tabs of the sign-in learn that somebody is here, or say so: what is written is shown at the end.
        tell(working() ? 'works-here' : 'who-works');
        armEnd();
    }

    // The vault's sentence for the session of `token` as it ends, when a renewal of it was refused by a rule of the
    // sign-in (refused): told by another tab that it signed the session out at its end, this tab says the same.
    function refusalFor(token) {
        return refusal && token && refusal.token === token && endsWithin(token, 5000) ? refusal.sentence : '';
    }

    // A few seconds before a refused session ends, its call is ended while the token still works. Ended by the
    // sign-out itself, its end (or its leave) would go with a token that has run out and be refused, and the other
    // side would be left on a call nobody is in until it went silent. Only the call: what the page knows of calls
    // (whether they are on, the calls going in its conversations) stays until the sign-out, which the server may
    // put off by a few seconds when this device's clock runs ahead. The session itself still ends at its end. The
    // notice over the call stays until the sign-out, which gives the same reason on the sign-in screen: the call
    // gone, it is the one word of why in those seconds, so the call's end no longer takes it away.
    const HANG_UP_BEFORE_MS = 5000;
    function hangUpBeforeTheEnd(token) {
        hangUpTimer = null;
        if (!refusal || refusal.token !== token || authToken !== token) return;
        if (noticeWatch) clearInterval(noticeWatch);
        noticeWatch = null;
        for (const calls of [window.Calls, window.GroupCalls]) {
            try {
                if (calls && typeof calls.end === 'function') calls.end();
            } catch (_) { /* the sign-out ends it at the latest */ }
        }
    }

    // The session's end, armed apart from the warning's timer while a quiet renewal is on its way or tried again,
    // and after one was refused: whatever becomes of the renewal (an answer that never comes, a retry), the warning's
    // own check runs at the end, and the server decides there. After a refusal of the token held, the call this tab is
    // in is ended just before that end (hangUpBeforeTheEnd), each time the end is armed: when the check at the end
    // finds the token still accepted and arms again for the server's end, a call joined or answered in the seconds
    // left is ended before it too, while the token still works.
    function armEnd() {
        if (endTimer) clearTimeout(endTimer);
        endTimer = deadline ? setTimeout(expire, Math.max(0, deadline - Date.now())) : null;
        if (hangUpTimer) clearTimeout(hangUpTimer);
        hangUpTimer = null;
        if (deadline && refusal && refusal.token === authToken) {
            const token = refusal.token;
            hangUpTimer = setTimeout(() => hangUpBeforeTheEnd(token),
                                     Math.max(0, deadline - Date.now() - HANG_UP_BEFORE_MS));
        }
    }

    // Whether a renewal's 403 refuses it by a rule of the sign-in or of renewing it (static/js/app.js,
    // _refusedByARenewalRule: the limit, a second factor now needed, the sign-in's other rules), not the account
    // itself. An answer that clears the site's data, as a refusal of the account does, never is.
    function byARenewalRule(sentence, res) {
        let clears = false;
        try { clears = !!(res && res.headers && res.headers.get('Clear-Site-Data')); } catch (_) {}
        return !clears && typeof _refusedByARenewalRule === 'function' && _refusedByARenewalRule(sentence) === true;
    }

    // A quiet renewal failed otherwise (the vault busy, a limit on requests, no answer): this page holds no new token,
    // so it is asked again, up to QUIET_TRIES times QUIET_RETRY_MS apart while the count runs; after that
    // the dialog opens with the server's words, as for Stay. Each try is a new warning: with nobody there by then, it is
    // the dialog. A try that could be left unanswered until the session's end (one that hangs is given up after
    // CHECK_TIMEOUT_MS) is not made: the dialog opens instead, so that no renewal is on its way when the warning's own
    // check runs at the end.
    const QUIET_TRIES = 2;
    const QUIET_RETRY_MS = 15000;
    function quietFailed(said) {
        // Signed out meanwhile (the answer came late): nothing to say on the sign-in screen.
        if (!deadline) return;
        // Refused meanwhile by a rule of the sign-in, in another tab of the session (refused): Stay would be refused the
        // same way, so neither the dialog nor another try; the session runs to its end.
        if (refusal && refusal.token === authToken) { armEnd(); return; }
        if (quietTries < QUIET_TRIES && deadline - Date.now() >= QUIET_RETRY_MS + CHECK_TIMEOUT_MS) {
            quietTries += 1;
            if (timer) clearTimeout(timer);
            timer = setTimeout(warn, QUIET_RETRY_MS);
            return;
        }
        // Given up for this warning: a warning armed again by the check at the end (expire) opens the dialog with no
        // request of its own (warn), rather than three more and the same words again.
        quietTries = QUIET_TRIES + 1;
        if (typeof showError === 'function') {
            showError(said || 'Could not extend the session right now. Try again, or sign in again when it ends.');
        }
        show();
    }

    // The notice of a sign-in that ends (static/index.html, #session-call-notice): a line, never a dialog. Its x hides
    // it; shown for a call alone, the call's end does too (checked each second while it shows).
    let noticeWired = false;
    let noticeWatch = null;
    function showNotice(text, stays) {
        const box = el('session-call-notice');
        const line = el('session-call-notice-text');
        if (!box || !line) return;
        line.textContent = text;
        const close = el('session-call-notice-close');
        if (close && !noticeWired) {
            noticeWired = true;
            close.addEventListener('click', hideNotice);
        }
        box.hidden = false;
        if (noticeWatch) clearInterval(noticeWatch);
        noticeWatch = stays ? null : setInterval(() => { if (!inACall()) hideNotice(); }, 1000);
    }

    function hideNotice() {
        if (noticeWatch) clearInterval(noticeWatch);
        noticeWatch = null;
        const box = el('session-call-notice');
        if (box) box.hidden = true;
    }

    function remaining() {
        if (!deadline) return 0;
        return Math.max(0, Math.round((deadline - Date.now()) / 1000));
    }

    function show() {
        if (!deadline) return;
        const modal = el('session-expiry-modal');
        if (!modal) return;
        wire();
        draw();
        counting = true;
        modal.classList.add('active');
        if (!ticker) ticker = setInterval(tick, 250);
    }

    function hide() {
        counting = false;
        const modal = el('session-expiry-modal');
        if (modal) modal.classList.remove('active');
    }

    function draw() {
        const s = remaining();
        const number = el('session-expiry-seconds');
        if (number) number.textContent = String(s);
        const fill = el('session-ring-fill');
        if (fill) {
            fill.style.strokeDasharray = String(RING);
            fill.style.strokeDashoffset = String(RING * (1 - Math.min(1, s / (warnsMs() / 1000))));
        }
        const stayBtn = el('session-stay');
        if (stayBtn) stayBtn.hidden = temporary;
        const text = el('session-expiry-text');
        if (!text) return;
        const seconds = `${s} second${s === 1 ? '' : 's'}`;
        if (temporary) {
            text.textContent = s > 0
                ? `Your temporary access ends in ${seconds}. This credential cannot be used again; ask for a new one if you need more time.`
                : 'Your temporary access has ended.';
        } else {
            text.textContent = s > 0
                ? `Your session ends in ${seconds}. Stay signed in, or sign out now. Closing this counts as staying; if you do nothing, you are signed out when the count reaches zero.`
                : 'Your session has ended.';
        }
    }

    function tick() {
        if (!deadline) return;
        draw();
        if (remaining() <= 0) expire();
    }

    // What the sign-in screen says when a session is over: it ran out (a temporary credential's, or one nobody
    // chose to keep), or it ended otherwise.
    const RAN_OUT = 'Your session ended because nobody chose to stay signed in. Sign in again.';
    const TEMPORARY_RAN_OUT = 'Your temporary access ended. Ask for a new credential if you need more time.';
    const NOT_REACHED = 'Your session ended because the vault could not be reached to keep it going. Sign in again.';
    const ENDED = 'Your session has ended. Sign in again.';
    // As the server says it (_renewal_terms in app/api/api_server.py): the sign-in is as old as this vault allows.
    const LIMIT_REACHED = 'You have been signed in for as long as this vault allows at a stretch; sign in again.';

    // The server's sentences for a session it ended itself (signed out, ended by an administrator, by a password
    // change, revoked; a temporary credential deactivated or released; the account deleted): such a 401 never
    // reads as one that ran out.
    const ENDED_ON_THE_SERVER = /terminated|deactivated|has ended|user not found/i;

    // Why a 401 of `token` ended its session: that it ran out only when its end has passed or is two seconds away
    // (the count may end a second after the token does, since the server's clock is read in whole seconds) and the
    // server did not say that it ended the session itself; else that it has ended.
    // A session whose quiet renewal was refused (quietRefused) ran out for that reason: the server's sentence. One whose
    // renewal got no answer ended for that: the vault had put another in its place, and the answer that carried it was
    // lost on the way; or it ran out while the page could not reach the vault to keep it (noAnswer).
    // ``why``: what the answer says ended it (static/js/app.js, _whySessionEnded), which goes before all of these.
    function sentenceFor401(token, detail, why) {
        if (why) return why;
        const ended = typeof detail === 'string' && ENDED_ON_THE_SERVER.test(detail);
        if (unanswered && unanswered.token === token && !(refusal && refusal.token === token)
            && (ended || unanswered.late)) return NOT_REACHED;
        if (ended) return ENDED;
        if (!endsWithin(token, 2000)) return ENDED;
        if (refusal && refusal.token === token) return refusal.sentence;
        return temporary ? TEMPORARY_RAN_OUT : RAN_OUT;
    }

    // The count reached zero on this device's clock: the server decides. Refused: signed out, with the
    // reason on the sign-in screen. Still accepted (this device's clock runs ahead of the server's): armed
    // again from the server's own reading of the time left, and the dialog waits for the real end.
    async function expire() {
        if (checking) return;
        checking = true;
        if (ticker) clearInterval(ticker);
        ticker = null;
        const token = authToken;
        try {
            const { res, detail, why } = await askTheServer(token);
            if (res.status === 401) {
                // Another tab of this browser may have renewed the sign-in in its last second: its token is taken.
                // Else signed out, unless a refusal of another request of this session has done it first.
                if (!await takeNewerToken(token)) signOutWithNote(sentenceFor401(token, detail, why), token);
                return;
            }
            if (res.status === 403 && detail) {
                // Refused for the account (locked, made inactive): signed out with the server's sentence, rather
                // than asked again every thirty seconds for ever.
                refusedSession(token, 403, detail);
                return;
            }
            const claims = claimsOf(authToken);
            const serverNow = Date.parse(res.headers.get('Date') || '');
            if (res.ok && claims && claims.exp && Number.isFinite(serverNow)) {
                // The token's end as the server counts it, carried onto this device's clock.
                const left = claims.exp * 1000 - serverNow;
                if (left > 0) { armAt(Date.now() + left, { keepTries: true }); return; }
            }
            // No answer to go by: asked again shortly; the server, not this clock, ends the session.
            armAt(Date.now() + 30000, { keepTries: true });
        } catch (_) {
            armAt(Date.now() + 30000, { keepTries: true });
        } finally {
            checking = false;
        }
    }

    // Sign out the session of `token` and say why on the sign-in screen. Once per session: when the tab no longer
    // holds that token (signed out already, by this or by another refusal, or signed in again) nothing is done,
    // so a second refusal of the same session neither signs out twice nor writes over the first reason. True when
    // this call signed the tab out.
    function signOutWithNote(sentence, token) {
        if (!token || authToken !== token) return false;
        disarm();
        forgetArrival();
        // The sign-in screen says why: this page's, and the page's that replaces it after the sign-out.
        if (typeof logout === 'function') logout(undefined, sentence);
        return true;
    }

    // When the sign-in a token belongs to happened: its auth_time once renewed, its iat before that; 0 when unknown.
    const signedInAt = (claims) => Number(claims.auth_time || claims.iat) || 0;

    // Whether the token `theirs` renews the sign-in of `mine` (both as claims), so that a tab holding `mine` may
    // take it: the same person's full sign-in, not the token of another account signed in since in another tab,
    // never a temporary credential's (it carries its owner's id as sub), still running, and the same sign-in, or one
    // the same person made over it while it was running (static/js/session-tabs.js, follows). Not one made after it
    // had ended: a tab signed out and never told signs out, and opens the new session as a new page. The same
    // sign-in is told by the id the server gives every sign-in and keeps through its renewals (sign_in_id); a token
    // from before that id, by the time of the sign-in.
    function renewsSignIn(mine, theirs) {
        if (!mine || !theirs) return false;
        if (theirs.sub !== mine.sub || theirs.username !== mine.username) return false;
        if (theirs.is_temporary || mine.is_temporary) return false;
        if (!theirs.exp || theirs.exp * 1000 <= Date.now()) return false;
        if (mine.sign_in_id || theirs.sign_in_id) {
            if (mine.sign_in_id && theirs.sign_in_id === mine.sign_in_id) return true;
            return !!window.SessionTabs && SessionTabs.follows(mine, theirs);
        }
        return !!signedInAt(mine) && signedInAt(theirs) === signedInAt(mine);
    }

    // Another tab of this browser renewed this sign-in first, so the token sent is spent (the server answered it
    // with a 401): the renewed one, which that tab stored for the browser, is taken instead, when it renews this
    // tab's sign-in (renewsSignIn). True when the tab now holds such a token.
    function takeRenewedToken(sent) {
        if (authToken && authToken !== sent) {                                          // taken already
            if (!renewsSignIn(claimsOf(sent), claimsOf(authToken))) return false;
            armFromToken(authToken);
            return true;
        }
        if (authToken !== sent) return false;                                          // signed out since
        let stored = null;
        try { stored = storage.getItem('authToken'); } catch (_) {}
        if (!stored || stored === sent || !renewsSignIn(claimsOf(sent), claimsOf(stored))) return false;
        return adopt(stored);
    }

    // takeRenewedToken, waiting first for a renewal on its way in another tab (turnsOver; not in this tab's own turn,
    // `ownTurn`) and for a sign-in another tab has sent (static/js/session-tabs.js, underWay): the server ends the
    // session it replaces before that tab has its answer, so the refusal can be here first.
    async function takeNewerToken(sent, ownTurn) {
        if (takeRenewedToken(sent)) return true;
        if (!ownTurn && authToken === sent) await turnsOver();
        while (!takeRenewedToken(sent)) {
            if (authToken !== sent || !window.SessionTabs || !SessionTabs.underWay()) return false;
            await new Promise((resolve) => setTimeout(resolve, 100));
        }
        return true;
    }

    // Whether the tab holds, or now takes, a token that carries the sign-in of `sent` on: for a request refused for its
    // session outside apiRequest (a piece of an upload). Stay signed in, on its way in this tab, ends the old session
    // before its answer is here, so it is waited for.
    async function carriesOn(sent) {
        if (renewing && renewing.token === sent) await renewing.done;
        return takeNewerToken(sent);
    }

    // Another tab told this one that it renewed the session this tab holds, and stored `stored`, the token its
    // message names (static/js/app.js, the sign-out channel). Taken only when it renews this tab's sign-in
    // (renewsSignIn): a tab the browser froze gets its messages when it wakes, by which time the token stored may
    // be the next sign-in's. Otherwise nothing is taken, and the tab's next request, refused, signs it out.
    function takeToldRenewal(stored) {
        if (!authToken || !stored || stored === authToken) return false;
        if (!renewsSignIn(claimsOf(authToken), claimsOf(stored))) return false;
        return adopt(stored);
    }

    // A session renewed for a tab that has signed out, or signed in again, while the answer was on its way: it is
    // nobody's now, and it is ended on the server rather than left open.
    function endUnwantedSession(token) {
        try {
            _callSignOut({ method: 'POST', headers: sessionHeaders(token) })
                .then((r) => r.text()).catch(() => {});
        } catch (_) {}
    }

    // A renewal on its way: the token it was asked for, and what settles once its answer has been dealt with
    // (refusedSession waits for it).
    let renewing = null;

    // One tab of this browser renews at a time: the server ends the old session before its answer is here, so a second
    // tab that asked with the same token meanwhile would be refused, and find no newer one yet. It waits for its turn
    // (Web Locks), and then finds the first one's token in the storage. Without them (a page not served over https) the
    // server's refusal and that storage decide.
    const RENEWS = 'dockvault.renewal';
    const locks = () => (typeof navigator !== 'undefined' && navigator.locks) || null;
    function inTurn(signal, work) {
        return locks() ? locks().request(RENEWS, signal ? { signal } : {}, () => work(true)) : work(false);
    }

    // Until no other tab is renewing, at most CHECK_TIMEOUT_MS.
    async function turnsOver() {
        if (!locks() || typeof AbortController !== 'function') return;
        const stop = new AbortController();
        const giveUp = setTimeout(() => stop.abort(), CHECK_TIMEOUT_MS);
        try {
            await locks().request(RENEWS, { mode: 'shared', signal: stop.signal }, () => {});
        } catch (_) { /* it takes too long: what is stored now decides */ }
        clearTimeout(giveUp);
    }

    // A renewal of `token` got no answer the vault gave: it may have ended the session all the same, and put another in
    // its place that no page was told of. `late`: it was the one asked for as the session ran low.
    function noAnswer(token, late) {
        unanswered = { token, late: late || !!(unanswered && unanswered.token === token && unanswered.late) };
    }

    // The renewal itself, in its turn: `sent` for a new token. `waited`: another tab may have had its turn before.
    async function renew(sent, { quiet, early, stop, waited }) {
        // Renewed by another tab while this one waited for its turn, or signed out.
        if (waited && (authToken !== sent || takeRenewedToken(sent))) return;
        // Asked directly rather than through apiRequest: a refusal here is this dialog's to explain. Through
        // apiRequest a 401, or a 403 that names the account, signs the tab out before the answer is read,
        // a 401 even when another tab of this browser has just renewed the sign-in.
        let res;
        let body = null;
        // As a sign-in is told to the other tabs: a refusal that reaches them first waits for the new marker.
        if (window.SessionTabs) SessionTabs.sending(true);
        try {
            res = await fetch(`${API_BASE}/auth/session/extend`, {
                method: 'POST', headers: sessionHeaders(sent), ...(stop ? { signal: stop.signal } : {}),
            });
            try { body = await res.json(); } catch (_) {}
        } finally {
            if (window.SessionTabs) SessionTabs.sending(false);
        }
        if (res.status === 401 || res.status === 403) {
            // A 401: the token sent is spent, perhaps by another tab's renewal of this sign-in, whose token is
            // then taken. A 403: the server refused this renewal (its limit, a second factor now required, the
            // account locked or made inactive) and the token is not spent: nothing is taken. Otherwise the
            // session is over, and the sign-in screen says why.
            if (res.status === 401 && await takeNewerToken(sent, waited)) return;
            const detail = body && typeof body.detail === 'string' ? body.detail : '';
            const refused = detail || 'This session could not be renewed. Sign in again.';
            // Asked by nobody, a 403 by a rule of the sign-in lets the session run to its end (quietRefused).
            if (res.status === 403 && quiet && authToken === sent && byARenewalRule(refused, res)) {
                if (early) earlyRefused = sent; else quietRefused(sent, refused);
                return;
            }
            const lost = unanswered && unanswered.token === sent;
            signOutWithNote(res.status === 403 ? refused : (whyEnded(res) || (lost ? NOT_REACHED : ENDED)), sent);
            return;
        }
        if (!res.ok) {
            // Any other refusal (the vault busy with this account, a limit) is said in the server's words, and
            // the warning stays for the person to try again: a renewal mints a new token, so it is never sent
            // again behind their back. Refused so, no token was made: a quiet one is asked again (quietFailed).
            const said = body && typeof body.detail === 'string' ? body.detail : '';
            // An error page of what stands before the vault (a proxy that waited in vain) says nothing of what the
            // vault did.
            if (res.status >= 500 && !said) noAnswer(sent, !early);
            if (quiet) { if (!early) quietFailed(said); return; }
            if (typeof showError === 'function') {
                showError(said || 'Could not extend the session right now. Try again, or sign in again when it ends.');
            }
            show();
            return;
        }
        // The renewed session is in the cookie the answer set; the answer carries its marker.
        if (!body || !body.session) throw new Error('no session');
        if (authToken !== sent) { endUnwantedSession(body.session); return; }
        // Another tab signed in while the answer was on its way: its session is the browser's now, and this one is
        // ended instead of being written over it. The same person's is taken over; another person's signs this tab
        // out. A store that is empty, or holds one that has run out, names nobody else.
        let stored = null;
        try { stored = storage.getItem('authToken'); } catch (_) {}
        const theirs = stored && stored !== sent ? claimsOf(stored) : null;
        if (theirs && theirs.exp && theirs.exp * 1000 > Date.now()) {
            endUnwantedSession(body.session);
            if (!renewsSignIn(claimsOf(sent), theirs)) { signOutWithNote(ENDED, sent); return; }
            adopt(stored);                     // hides the dialog and arms for that session
            if (renewing) renewing.renewed = stored;
            return;
        }
        authToken = body.session;
        if (renewing) renewing.renewed = authToken;
        try { storage.setItem('authToken', authToken); } catch (_) {}
        armFromToken(authToken);   // hides the dialog and arms for the new expiry
        // The other tabs of this browser hold the old token, which is dead now: told which token replaced it,
        // they take that one from the shared storage and carry on (static/js/app.js, the sign-out channel).
        if (typeof _tellOtherTabsRenewed === 'function') _tellOtherTabsRenewed(sent, authToken);
    }

    // `opts.quiet`: renewed for whoever works here, or for a call going (warn): no word of it when it succeeds, and a
    // refusal answered as quietRefused and quietFailed say. `opts.early`: long before the end (early), where neither is
    // called for.
    async function stay(opts) {
        if (busy || temporary) return;
        const quiet = !!(opts && opts.quiet === true);
        const early = quiet && opts.early === true;
        if (!quiet) proofGiven();
        busy = true;
        const btn = el('session-stay');
        if (btn) btn.disabled = true;
        const sent = authToken;
        let settled;
        // `renewed`: the token this renewal produced, once taken (refusedSession carries on only with it).
        renewing = { token: sent, renewed: null, done: new Promise((resolve) => { settled = resolve; }) };
        // Nobody is watching a count: the session's end is armed before the renewal goes, and a renewal with no answer
        // within CHECK_TIMEOUT_MS is given up, as a request that failed (quietFailed).
        if (quiet && !early) armEnd();
        const stop = quiet && typeof AbortController === 'function' ? new AbortController() : null;
        const giveUp = stop ? setTimeout(() => stop.abort(), CHECK_TIMEOUT_MS) : null;
        try {
            await inTurn(stop && stop.signal, (waited) => renew(sent, { quiet, early, stop, waited }));
        } catch (e) {
            noAnswer(sent, !early);
            if (quiet) { if (authToken === sent && !early) quietFailed(''); return; }
            if (typeof showError === 'function') showError('Could not extend the session right now. Try again, or sign in again when it ends.');
            show();
        } finally {
            if (giveUp) clearTimeout(giveUp);
            busy = false;
            if (btn) btn.disabled = false;
            renewing = null;
            settled();
            const waits = warnWaits;
            warnWaits = false;
            if (waits && deadline && authToken === sent) warn();
        }
    }

    function signOut() {
        disarm();
        forgetArrival();
        // 'asked': the person chose to sign out (app.js, SIGN_OUT_ASKED).
        if (typeof logout === 'function') logout('asked');
    }

    // Whether the session of `token` ends within `ms` (or has ended): by this device's count when it is armed for
    // that token, which is measured on this device's clock from the token's arrival; else by the token's own exp.
    function endsWithin(token, ms) {
        if (deadline && authToken === token) return deadline - Date.now() <= ms;
        const claims = claimsOf(token);
        return !!(claims && claims.exp && claims.exp * 1000 - Date.now() <= ms);
    }

    // A request of this tab's own session was refused for the session (apiRequest: a 401, or a 403 that names
    // the account), perhaps before this warning's own check at the end of the count. A 403 signs out with the
    // server's own sentence. A 401 first takes the token of another tab's renewal of this sign-in, when there is
    // one (the session renewed in its last second); else it signs out, saying that the session ran out or that it
    // has ended (sentenceFor401, by the answer's own sentence). Once per session (signOutWithNote). A renewal of
    // this token on its way (Stay pressed in this tab) ends the old session at once, so a request sent meanwhile is
    // refused: the refusal waits for the renewal's answer and is weighed again with what the tab holds then. Resolves
    // true when the tab carries on with a renewed token or was signed out by this call; after a renewal of its own,
    // only when the tab holds the token that renewal produced (not that of a sign-in made on the page since).
    async function refusedSession(token, status, detail, why) {
        if (status === 403) return signOutWithNote((typeof detail === 'string' && detail) || ENDED, token);
        if (renewing && renewing.token === token) {
            const own = renewing;
            await own.done;
            if (own.renewed && authToken === own.renewed) return true;
        }
        if (await takeNewerToken(token)) return true;
        return signOutWithNote(sentenceFor401(token, detail, why), token);
    }

    // The server closed this tab's live connection for its session (static/js/app.js, appSocketSessionEnded). The code
    // of a close is not an answer about the session: the server is asked, and only its refusal signs the tab out, as
    // the refusal of any other request does. Resolves true when the tab was signed out, or carries on with a renewed
    // token; false when the session stands, or the server could not say.
    async function endedElsewhere(token) {
        if (!token || authToken !== token) return false;
        const { res, detail, why } = await askTheServer(token);
        if (authToken !== token) return false;
        if (res.status === 401) return refusedSession(token, 401, detail, why);
        if (res.status === 403 && detail) return refusedSession(token, 403, detail);
        return false;
    }

    // The dialog closed by the person (Escape, the x, a click beside it) while the count still ran: they
    // are present, so that is "stay". A temporary credential's dialog closes and its count goes on.
    function closedByPerson() {
        hide();
        if (deadline && !temporary) stay();
    }

    let wired = false;
    function wire() {
        if (wired) return;
        wired = true;
        const modal = el('session-expiry-modal');
        const stayBtn = el('session-stay');
        const outBtn = el('session-signout');
        if (stayBtn) stayBtn.addEventListener('click', stay);
        if (outBtn) outBtn.addEventListener('click', signOut);
        // The x closes this dialog alone, whatever else is open under it: it gets its own listener in
        // place of the page-wide one that closes every dialog.
        const x = modal ? modal.querySelector('.close-modal-btn') : null;
        if (x) {
            const own = x.cloneNode(true);
            x.replaceWith(own);
            own.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopImmediatePropagation();
                closedByPerson();
            });
        }
        // Escape and a click beside it, which static/js/dialogs.js answers for every dialog: here they close it as the
        // x does.
        if (modal && window.Dialogs) window.Dialogs.guard(modal, () => { closedByPerson(); return true; });
        // The page closes every dialog when something else is through (closeModal), in a tab nobody looks at too. That
        // is nobody's answer: it neither renews the session nor takes the count out of sight.
        if (modal && typeof MutationObserver === 'function') {
            new MutationObserver(() => {
                if (counting && !modal.classList.contains('active')) modal.classList.add('active');
            }).observe(modal, { attributes: true, attributeFilter: ['class'] });
        }
        // A tab that slept past the warning draws the truth when it wakes.
        document.addEventListener('visibilitychange', () => { if (!document.hidden && deadline) tick(); });
    }

    // Another tab renewed the session this tab shares: take the new token from storage and arm for it.
    function adopt(token) {
        if (!token) return false;
        authToken = token;
        if (window.DockVaultTab) DockVaultTab.keepFor(token);
        armFromToken(token);
        return true;
    }

    window.SessionWatch = { armFromToken, armTemporary, armAt, disarm, show, remaining, adopt, forgetArrival,
                            refusedSession, endedElsewhere, takeToldRenewal, toldRefused, refusalFor,
                            isTemporary: () => temporary, WARN_SECONDS,
                            atHand, carriesOn, attended, proofAsked, proofGiven,
                            // Whether the token `held` renews the sign-in of the token `sent` (renewsSignIn).
                            renews: (sent, held) => renewsSignIn(claimsOf(sent), claimsOf(held)),
                            REASONS: { ran_out: RAN_OUT, temporary_ran_out: TEMPORARY_RAN_OUT, not_reached: NOT_REACHED } };
})();
