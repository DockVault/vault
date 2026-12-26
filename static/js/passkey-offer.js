/**
 * "Sign in with one touch next time": the card under the top bar after a sign-in with the password, which offers to
 * make a passkey on this device (static/css/passkey-offer.css; the server's side is app/core/passkey_offer.py), and
 * the same with one press under Your account, for whoever put the card away.
 *
 * The page asks once for each sign-in, and only where it could work: this device has a fingerprint, a face or a PIN of
 * its own, and this person used no passkey in this browser yet. The server says whether there is an offer, to whom and
 * how often, and gives a ticket that stands in for the password: it was typed a moment ago. The ticket is in this
 * page's memory only.
 *
 * A passkey made here may be used and is not asked for after the password. A card that was on the screen, "Not now" and
 * "Don't ask again" are kept with the account, so they hold on the person's other devices.
 *
 * The card is no window: it takes no focus and lies over nothing. It comes into the page's flow, so it must not come
 * under a hand that is on its way: whoever pressed or typed since the sign-in sees it after another one, and a press
 * in its first moment does nothing. It waits while a dialog, a call, a file or a conversation is open, while a text
 * field has the cursor, and while What's new or a notice to read stands there. It pushes the page down, the side
 * menu with it: not while the pointer is on that (static/js/side-menu.js). One ask at a time: it takes the place of
 * the line about the encryption key, which comes at every sign-in, and that line stays away until the next. A screen
 * reader says once that it came. It counts as shown from when it is in view: a page may stand lower than its own
 * top.
 *
 * PasskeyOffer.afterSignIn()  a session has just begun on this page, or the page was loaded again.
 * PasskeyOffer.reset()        the session ended.
 * PasskeyOffer.canSetUpHere() whether a passkey can be made for this device: it checks its owner, and this person has
 *                             used none in this browser.
 * PasskeyOffer.setUpHere()    makes one, from Your account.
 */
window.PasskeyOffer = (function () {
    'use strict';

    const ADDRESS = '/users/me/passkeys/offer';
    const FRESH_SECONDS = 600;              // the server says a minute; a device's clock may be wrong by some
    const COMES_AFTER_MS = 2000;            // the page stands, and the welcome tour has opened if it is to
    const LOOKS_AGAIN_MS = 1000;
    const SETTLES_MS = 700;                 // a press this soon was meant for what stood there before
    const TICKET_MS = 29 * 60 * 1000;       // the server's thirty minutes
    // What the card waits for: a dialog, a call on or ringing, What's new, a notice.
    const IN_THE_WAY = '.modal.active, .call-root[class*="is-"], #call-incoming-stack > *, '
        + '#whats-new-card:not([hidden]), .notice-banners:not(:empty)';
    // The same where it can be seen: an open file, a conversation, whose message field the card would push off a phone.
    const OPEN = '[aria-modal="true"]:not(.modal), .chat-composer';
    const NOT_TYPED_IN = ['button', 'checkbox', 'color', 'file', 'image', 'radio', 'range', 'reset', 'submit'];
    const CAME = 'New at the top of the page: sign in with one touch next time.';
    const NEXT_TIME = 'Next time press "Sign in with a passkey".';
    const $ = (id) => document.getElementById(id);

    let turn = 0;                           // the sign-in this page asked for; whatever comes late for another is dropped
    let session = 0;                        // the same for what is made under Your account, which outlasts the card
    let coming = false;                     // asked for, and not on the screen yet
    let came = 0;                           // when it came on the screen
    let offer = null;                       // {ticket, until, started}
    let waiting = null;
    let watching = null;                    // looks whether the card is in view

    // A sign-in that has just ended: by its session's own times, with room for this device's clock.
    function fresh() {
        try {
            const claims = _tokenClaims(authToken);
            return !!claims && !claims.is_temporary && !!claims.sign_in_id
                && Math.abs(Date.now() / 1000 - Number(claims.auth_time)) < FRESH_SECONDS;
        } catch (_) { return false; }
    }

    // Whether this device checks its owner by itself: a fingerprint, a face or a PIN. The answer stays here.
    async function checksItsOwner() {
        const P = window.PublicKeyCredential;
        if (!(window.Passkeys && Passkeys.supported())
                || typeof P.isUserVerifyingPlatformAuthenticatorAvailable !== 'function') return false;
        try { return (await P.isUserVerifyingPlatformAuthenticatorAvailable()) === true; } catch (_) { return false; }
    }

    async function canSetUpHere() { return _myPasskeyHere() === null && await checksItsOwner(); }

    async function afterSignIn() {
        reset();
        const mine = turn;
        // Not in a tab nobody looks at: another tab of the same sign-in asks, and the server answers one of them.
        if (!$('passkey-offer') || document.hidden || !fresh()) return;
        coming = true;
        if (!await canSetUpHere() || mine !== turn) return;
        let answer = null;
        try { answer = await apiRequest(ADDRESS, { method: 'POST', silent: true }); } catch (_) { return; }
        // A passkey belongs to the vault's address: opened at another one, the browser would refuse.
        if (mine !== turn || !answer || answer.offer !== true || !answer.ticket
                || answer.origin !== location.origin) return;
        offer = { ticket: answer.ticket, until: Date.now() + TICKET_MS, started: null };
        waiting = setTimeout(draw, COMES_AFTER_MS);
    }

    function somethingInTheWay() {
        if (document.hidden || document.querySelector(IN_THE_WAY)) return true;
        if (window.WelcomeTour && WelcomeTour.isOpen()) return true;
        const at = document.activeElement;
        if (at && (at.isContentEditable || at.localName === 'textarea'
            || (at.localName === 'input' && !NOT_TYPED_IN.includes(at.type)))) return true;
        return Array.from(document.querySelectorAll(OPEN)).some((node) => node.getClientRects().length > 0);
    }

    function draw() {
        clearTimeout(waiting);
        waiting = null;
        if (!offer || !$('passkey-offer').hidden) return;
        if (Date.now() > offer.until) { offer = null; return; }     // the next sign-in asks again
        if (somethingInTheWay()) { waiting = setTimeout(draw, LOOKS_AGAIN_MS); return; }
        SideMenu.above('passkey-offer', come);
    }

    // The way is free, and the pointer is not on the side menu. It may have been there for a while: looked at again.
    function come() {
        if (!offer || !$('passkey-offer').hidden) return;
        if (Date.now() > offer.until || somethingInTheWay()) { draw(); return; }
        coming = false;
        came = Date.now();
        $('passkey-offer').hidden = false;
        if ($('passkey-offer-came')) $('passkey-offer-came').textContent = CAME;
        if (window.KeyReminder) KeyReminder.giveWay();
        if (typeof IntersectionObserver !== 'function') { seen(); return; }
        // Half of it, or half of the window where the letters are that large.
        watching = new IntersectionObserver((looks) => {
            const look = looks[looks.length - 1];
            if (look.intersectionRatio >= 0.5
                || (look.rootBounds && look.intersectionRect.height * 2 >= look.rootBounds.height)) seen();
        }, { threshold: [0, 0.1, 0.2, 0.3, 0.4, 0.5] });
        watching.observe($('passkey-offer'));
    }

    // In view: from here the ticket ends sooner, and the card counts as put off until something is pressed.
    function seen() {
        unwatch();
        if (!offer) return;
        came = Date.now();
        apiRequest(ADDRESS, { method: 'PUT', silent: true, body: JSON.stringify({ became: 'shown', ticket: offer.ticket }) })
            .catch(() => {});
    }

    function unwatch() { if (watching) watching.disconnect(); watching = null; }

    // The person is at work already: the card would move the page under their hand. The next sign-in asks again.
    function atWork() { if (coming) putAway(); }

    function putAway() {
        const card = $('passkey-offer');
        const hadFocus = !!card && card.contains(document.activeElement);
        turn += 1;
        clearTimeout(waiting);
        waiting = null;
        unwatch();
        coming = false;
        offer = null;
        busy(false);
        say('');
        if ($('passkey-offer-came')) $('passkey-offer-came').textContent = '';
        if (card) card.hidden = true;
        return hadFocus;
    }

    function reset() { session += 1; putAway(); }

    // Put away by the person: the focus goes to the account button, where the passkeys are. `hadFocus`: it was in the
    // card before its buttons were turned off, which takes it from them.
    function answered(hadFocus) {
        if ((putAway() || hadFocus) && $('profile-btn')) $('profile-btn').focus({ preventScroll: true });
    }

    function busy(on) {
        ['passkey-offer-set-up', 'passkey-offer-not-now', 'passkey-offer-never'].forEach((id) => {
            if ($(id)) $(id).disabled = on;
        });
    }

    function say(words) {
        if ($('passkey-offer-said')) $('passkey-offer-said').textContent = words;
    }

    function keep(became) {
        answered();
        // Not kept (offline, say): asked again at the next sign-in.
        apiRequest(ADDRESS, { method: 'PUT', silent: true, body: JSON.stringify({ became }) }).catch(() => {});
        if (became === 'never') {
            showToast('You will not be asked again. You can set one up any time under Your account, Passkeys.', 'info');
        }
    }

    // A name to tell the key apart by, under Your account: the kind of device it was made on, as it reads on any other.
    // The server numbers a second one.
    function deviceName() {
        const by = navigator.userAgent || '';
        if (/Macintosh/.test(by) && navigator.maxTouchPoints > 1) return 'iPad';        // it calls itself a Mac
        const kinds = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android device'],
            [/Windows/, 'Windows computer'], [/Macintosh|Mac OS X/, 'Mac'], [/CrOS/, 'Chromebook'],
            [/Linux/, 'Linux computer']];
        const found = kinds.find(([pattern]) => pattern.test(by));
        return found ? found[1] : null;
    }

    function options(body) {
        return apiRequest('/users/me/passkeys/register/options',
            { method: 'POST', silent: true, body: JSON.stringify(body) });
    }

    function password() {
        return showPrompt('Enter your account password to set up your passkey.', 'Confirm it is you', { password: true });
    }

    // The registration's options: with the ticket, or with the password where the ticket is over. What was begun and
    // then cancelled in the browser's own window is begun again with the same options while they last.
    async function begin() {
        if (offer.started && Date.now() < offer.started.until) return offer.started;
        const body = { offer_ticket: offer.ticket };
        for (;;) {
            try {
                const started = await options(body);
                started.until = Date.now() + Math.max(30, (Number(started.expires_in) || 300) - 30) * 1000;
                return started;
            } catch (e) {
                if (body.current_password || !/password is required/i.test((e && e.message) || '')) throw e;
                body.current_password = await password();
                if (!body.current_password) return null;
            }
        }
    }

    // The device makes the passkey and the vault keeps it. Answers {done} (what to say, and to put away what asked) or
    // {said} (why there is none), or nothing where the session is no longer the one that asked (`still`). `keep`: for a
    // press that has to be made again (static/js/passkeys.js).
    async function make(started, still, keep) {
        let credential;
        try { credential = await Passkeys.create(started.options, { keep }); }
        catch (e) {
            if (!still()) return null;
            if (e && e.name === 'InvalidStateError') {
                // This device holds one already, so the sign-in page can offer it here.
                _markPasskeyUsedHere();
                return { done: Passkeys.failureText(e) + ' ' + NEXT_TIME };
            }
            return { said: Passkeys.cancelled(e) ? 'No passkey was made.' : Passkeys.failureText(e) };
        }
        if (!still()) return null;
        started.until = 0;                  // the vault takes an answer once
        const kept = await apiRequest('/users/me/passkeys/register/verify', { method: 'POST', silent: true,
            body: JSON.stringify({ challenge_id: started.challenge_id, credential, label: deviceName() }) });
        if (!still()) return null;
        _markPasskeyUsedHere(kept && kept.id);
        return { done: NEXT_TIME };
    }

    function whyNot(e) {
        return (e && e.unanswered ? 'The vault did not answer. The passkey may have been made: look for it under Your '
            + 'account.' : e && e.message) || 'No passkey can be made right now.';
    }

    async function setUp() {
        if (!offer) return;
        const mine = turn;
        const still = () => mine === turn;
        const hadFocus = $('passkey-offer').contains(document.activeElement);
        busy(true);
        say('');
        try {
            const started = await begin();
            if (!still() || !started) return;
            offer.started = started;
            const got = await make(started, still);
            if (got && got.done) { answered(hadFocus); showSuccess(got.done); }
            else if (got) say(got.said);
        } catch (e) {
            if (still()) say(whyNot(e));
        } finally {
            if (still()) {
                busy(false);
                // The button lost the focus while it was off.
                if (hadFocus && document.activeElement === document.body) {
                    $('passkey-offer-set-up').focus({ preventScroll: true });
                }
            }
        }
    }

    // From Your account: the same passkey, with the password typed again, as the sign-in was a while ago.
    async function setUpHere() {
        const mine = session;
        const still = () => mine === session;
        let started = Passkeys.kept('here');         // the password was typed for it a moment ago
        const typed = started ? '' : await password();
        if (!(started || typed) || !still()) return;
        try {
            started = started
                || await options({ current_password: typed, asked_after_password: false, this_device: true });
            const got = still() ? await make(started, still, { place: 'here', answer: started }) : null;
            if (got && got.done) { putAway(); showSuccess(got.done); }
            else if (got) showError(got.said);
        } catch (e) {
            if (still()) showError(whyNot(e));
        }
    }

    if ($('passkey-offer')) {
        const pressed = (then) => () => { if (Date.now() - came >= SETTLES_MS) then(); };
        $('passkey-offer-set-up').addEventListener('click', pressed(setUp));
        $('passkey-offer-not-now').addEventListener('click', pressed(() => keep('later')));
        $('passkey-offer-never').addEventListener('click', pressed(() => keep('never')));
        ['pointerdown', 'keydown', 'wheel'].forEach((kind) =>
            document.addEventListener(kind, atWork, { capture: true, passive: true }));
    }

    return { afterSignIn: () => { afterSignIn().catch(() => {}); }, reset, canSetUpHere, setUpHere };
})();
