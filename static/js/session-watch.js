// A minute before the signed-in session ends, the page asks whether to stay (static/js/session-watch.js).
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
// server, and signs out only when the server refuses the token. Sixty seconds before the end, a dialog
// with a count-down ring opens above everything else. It does not focus a button, so a key pressed by accident (Enter, Space) chooses nothing. Closing it with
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
    const RING = 2 * Math.PI * 52;   // the ring's circumference (r=52 in a 120-unit box)
    const ARRIVAL_KEY = 'authTokenAt';   // "<ms the token arrived>:<the token's tail>", beside the token; a
                                         // leading "~" marks a guess the server has not confirmed yet

    let deadline = null;             // ms on this device's clock at which the session ends
    let timer = null;                // opens the dialog WARN_SECONDS before the deadline
    let ticker = null;               // redraws the count while the dialog is armed
    let busy = false;
    let checking = false;
    let temporary = false;           // a temporary credential's session: no renewal offered
    let refusal = null;              // a renewal in a call refused: { token, sentence } (callRefused)
    let quietTries = 0;              // renewals in a call tried again after a failure, this warning (callFailed)
    let endTimer = null;             // the session's end, kept apart from the warning's timer (armEnd)
    let hangUpTimer = null;          // after a refusal in a call: ends the call just before the session (callRefused)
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
            hideCallNotice();
        }
        const claims = token ? claimsOf(token) : null;
        if (!claims || !claims.exp) { disarm(); return false; }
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
    // by the warning's own check at the end (expire), the renewals in a call tried this warning still count
    // (callFailed).
    function armAt(ms, opts) {
        disarm({ keepKind: true });
        if (!(opts && opts.keepTries)) quietTries = 0;
        deadline = Number(ms);
        if (!Number.isFinite(deadline)) { deadline = null; return false; }
        schedule();
        return true;
    }

    // A browser's timer takes at most 2^31-1 ms (24.8 days): a longer wait is taken in steps, re-armed from the
    // deadline each time (a session may last up to 30 days).
    const LONGEST_TIMER_MS = 2147483647;
    function schedule() {
        const wait = Math.max(0, deadline - Date.now() - WARN_SECONDS * 1000);
        if (wait > LONGEST_TIMER_MS) { timer = setTimeout(schedule, LONGEST_TIMER_MS); return; }
        timer = setTimeout(warn, wait);
    }

    // During a call the vault keeps you signed in, up to the sign-in's limit: at the warning point, a page in a call
    // that is going (a two-person call answered and connected, or a group call this tab has its place in with someone
    // else connected to it: each script says so through its connected(), static/js/calls.js and
    // static/js/group_calls.js) renews the session as "Stay signed in" does, with no dialog. Ringing alone, or a
    // group call of one, does not count. A temporary credential's session is never
    // renewed. Out of a call the dialog opens as before. A renewal refused for the sign-in (its limit reached, a second
    // factor now needed) does not cut the person out of the call: a notice over the call says when the sign-in ends
    // and why, and the session runs to its own end (callRefused). Any other failure is tried again before the end,
    // then the dialog opens with the server's words (callFailed).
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

    function warn() {
        // A renewal of this token was refused by a rule of the sign-in, in this tab or another (refused), also before
        // this tab was opened or reloaded (kept in the storage the token is in): "Stay signed in" would be refused the
        // same way, so the session runs to its end with no dialog.
        if (!temporary && !(refusal && refusal.token === authToken)) {
            const said = storedRefusal(authToken);
            if (said) refused(authToken, said, inACall());
        }
        if (refusal && refusal.token === authToken) { armEnd(); return; }
        // Renewals in a call that failed this warning as often as they may (callFailed): the dialog, with no request.
        if (!temporary && inCall() && quietTries <= QUIET_TRIES) stay({ quiet: true });
        else show();
    }

    function disarm(opts) {
        if (timer) clearTimeout(timer);
        if (ticker) clearInterval(ticker);
        if (endTimer) clearTimeout(endTimer);
        if (hangUpTimer) clearTimeout(hangUpTimer);
        timer = ticker = endTimer = hangUpTimer = null;
        deadline = null;
        armedFor = null;
        if (!(opts && opts.keepKind)) {
            temporary = false;
            refusal = null;
            try { storage.removeItem(REFUSED_KEY); } catch (_) {}
            hideCallNotice();
        }
        hide();
    }

    // The renewal in a call was refused by a rule of the sign-in (a 403: its limit reached, a second factor now
    // needed; byARenewalRule), and the token sent is not spent. Being cut out of the call a minute early is worse than
    // the dialog: a notice over the call says when the sign-in ends and the server's reason, and the session runs to
    // its own end, where the warning's own check signs out with that reason on the sign-in screen (sentenceFor401),
    // not as one that nobody chose to keep. A refusal of the account itself (locked, made inactive) signs out at once,
    // in a call or not.
    function callRefused(token, sentence) {
        // A call that ended while the renewal was on its way gets no notice: the session runs to its end all the same.
        refused(token, sentence, inACall());
        // The other tabs of this session are told (static/js/app.js, the sign-out channel), with the sentence.
        if (typeof _tellOtherTabsRefused === 'function') _tellOtherTabsRefused(token, sentence);
    }

    // Another tab of this session had its renewal refused by a rule of the sign-in (static/js/app.js, the sign-out
    // channel, which passes on only a sentence it knows for such a rule): this tab's own "Stay signed in" would be
    // refused the same way, so its dialog closes, or never opens, and the session runs to its end, where the
    // warning's own check signs out with the vault's sentence, as in the tab that was refused.
    function toldRefused(sentence) {
        if (!authToken || !deadline || temporary || typeof sentence !== 'string' || !sentence) return false;
        refused(authToken, sentence, inACall());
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
    // and the call this tab is in ended just before it; `notice`: a notice over that call says when and why.
    function refused(token, sentence, notice) {
        refusal = { token, sentence };
        rememberRefusal(token, sentence);
        if (timer) clearTimeout(timer);
        if (ticker) clearInterval(ticker);
        timer = ticker = null;
        hide();
        if (!deadline) return;
        if (notice) {
            let at = '';
            try {
                at = new Date(deadline).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            } catch (_) {}
            showCallNotice(at ? `Your sign-in ends at ${at}: ${sentence}` : sentence);
        }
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

    // The session's end, armed apart from the warning's timer while a renewal in a call is on its way or tried again,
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

    // The renewal in a call failed otherwise (the vault busy, a limit on requests, no answer): no token was
    // produced, so it is asked again, up to QUIET_TRIES times QUIET_RETRY_MS apart while the count runs; after that
    // the dialog opens with the server's words, as for Stay. Each try is a new warning: out of a call by then, it is
    // the dialog. A try that could be left unanswered until the session's end (one that hangs is given up after
    // CHECK_TIMEOUT_MS) is not made: the dialog opens instead, so that no renewal is on its way when the warning's own
    // check runs at the end.
    const QUIET_TRIES = 2;
    const QUIET_RETRY_MS = 15000;
    function callFailed(said) {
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

    // The notice over a call (static/index.html, #session-call-notice): a line, never a dialog; its x hides it, and
    // so does the call's end (checked each second while it shows).
    let noticeWired = false;
    let noticeWatch = null;
    function showCallNotice(text) {
        const box = el('session-call-notice');
        const line = el('session-call-notice-text');
        if (!box || !line) return;
        line.textContent = text;
        const close = el('session-call-notice-close');
        if (close && !noticeWired) {
            noticeWired = true;
            close.addEventListener('click', hideCallNotice);
        }
        box.hidden = false;
        if (noticeWatch) clearInterval(noticeWatch);
        noticeWatch = setInterval(() => { if (!inACall()) hideCallNotice(); }, 1000);
    }

    function hideCallNotice() {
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
            fill.style.strokeDashoffset = String(RING * (1 - Math.min(1, s / WARN_SECONDS)));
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
    const ENDED = 'Your session has ended. Sign in again.';

    // The server's sentences for a session it ended itself (signed out, ended by an administrator, by a password
    // change, revoked; a temporary credential deactivated or released; the account deleted): such a 401 never
    // reads as one that ran out.
    const ENDED_ON_THE_SERVER = /terminated|deactivated|has ended|user not found/i;

    // Why a 401 of `token` ended its session: that it ran out only when its end has passed or is two seconds away
    // (the count may end a second after the token does, since the server's clock is read in whole seconds) and the
    // server did not say that it ended the session itself; else that it has ended.
    // A session whose renewal in a call was refused (callRefused) ran out for that reason: the server's sentence.
    // ``why``: what the answer says ended it (static/js/app.js, _whySessionEnded), which goes before all of these.
    function sentenceFor401(token, detail, why) {
        if (why) return why;
        if (typeof detail === 'string' && ENDED_ON_THE_SERVER.test(detail)) return ENDED;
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

    // takeRenewedToken, waiting first for a sign-in another tab has sent (static/js/session-tabs.js, underWay): the
    // server ends the session it replaces before that tab has its answer, so the refusal can be here first.
    async function takeNewerToken(sent) {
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

    // `opts.quiet`: renewed for a call going (warn): no word of it when it succeeds, and a refusal answered as
    // callRefused and callFailed say.
    async function stay(opts) {
        if (busy || temporary) return;
        const quiet = !!(opts && opts.quiet === true);
        busy = true;
        const btn = el('session-stay');
        if (btn) btn.disabled = true;
        const sent = authToken;
        let settled;
        // `renewed`: the token this renewal produced, once taken (refusedSession carries on only with it).
        renewing = { token: sent, renewed: null, done: new Promise((resolve) => { settled = resolve; }) };
        // In a call nobody is watching the count: the session's end is armed before the renewal goes, and a renewal
        // with no answer within CHECK_TIMEOUT_MS is given up, as a request that failed (callFailed).
        if (quiet) armEnd();
        const stop = quiet && typeof AbortController === 'function' ? new AbortController() : null;
        const giveUp = stop ? setTimeout(() => stop.abort(), CHECK_TIMEOUT_MS) : null;
        try {
            // Asked directly rather than through apiRequest: a refusal here is this dialog's to explain. Through
            // apiRequest a 401, or a 403 that names the account, signs the tab out before the answer is read,
            // a 401 even when another tab of this browser has just renewed the sign-in.
            let res;
            let body = null;
            // As a sign-in is told to the other tabs: a refusal that reaches them first waits for the new marker.
            if (window.SessionTabs) SessionTabs.sending(true);
            try {
                res = await fetch(`${API_BASE}/auth/session/extend`, {
                    method: 'POST', headers: sessionHeaders(sent),
                    ...(stop ? { signal: stop.signal } : {}),
                });
                try { body = await res.json(); } catch (_) {}
            } finally {
                if (giveUp) clearTimeout(giveUp);
                if (window.SessionTabs) SessionTabs.sending(false);
            }
            if (res.status === 401 || res.status === 403) {
                // A 401: the token sent is spent, perhaps by another tab's renewal of this sign-in, whose token is
                // then taken. A 403: the server refused this renewal (its limit, a second factor now required, the
                // account locked or made inactive) and the token is not spent: nothing is taken. Otherwise the
                // session is over, and the sign-in screen says why.
                if (res.status === 401 && await takeNewerToken(sent)) return;
                const detail = body && typeof body.detail === 'string' ? body.detail : '';
                const refused = detail || 'This session could not be renewed. Sign in again.';
                // In a call, a 403 by a rule of the sign-in lets the session run to its end (callRefused).
                if (res.status === 403 && quiet && authToken === sent && byARenewalRule(refused, res)) {
                    callRefused(sent, refused);
                    return;
                }
                signOutWithNote(res.status === 403 ? refused : (whyEnded(res) || ENDED), sent);
                return;
            }
            if (!res.ok) {
                // Any other refusal (the vault busy with this account, a limit) is said in the server's words, and
                // the warning stays for the person to try again: a renewal mints a new token, so it is never sent
                // again behind their back. Refused so, no token was made: in a call it is asked again (callFailed).
                const said = body && typeof body.detail === 'string' ? body.detail : '';
                if (quiet) { callFailed(said); return; }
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
        } catch (e) {
            if (quiet) { callFailed(''); return; }
            if (typeof showError === 'function') showError('Could not extend the session right now. Try again, or sign in again when it ends.');
            show();
        } finally {
            busy = false;
            if (btn) btn.disabled = false;
            renewing = null;
            settled();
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
                            carriesOn,
                            // Whether the token `held` renews the sign-in of the token `sent` (renewsSignIn).
                            renews: (sent, held) => renewsSignIn(claimsOf(sent), claimsOf(held)),
                            REASONS: { ran_out: RAN_OUT, temporary_ran_out: TEMPORARY_RAN_OUT } };
})();
