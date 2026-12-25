/**
 * "Sign in with one touch next time": the card under the top bar after a sign-in with the password, which offers to
 * make a passkey on this device (static/css/passkey-offer.css; the server's side is app/core/passkey_offer.py).
 *
 * The page asks once for each sign-in, and only where it could work: this device has a fingerprint, a face or a PIN of
 * its own, and no passkey was used in this browser yet. The server says whether there is an offer, to whom and how
 * often, and gives a ticket that stands in for the password: it was typed a moment ago. The ticket is in this page's
 * memory only.
 *
 * A passkey made here may be used and is not asked for after the password. "Not now" and "Don't ask again" are kept
 * with the account, so they hold on the person's other devices.
 *
 * The card is no window: it takes no focus and lies over nothing. It waits while a dialog, a call or a file is open,
 * behind the welcome tour, and while What's new, the line about the encryption key or a notice to read stands there.
 *
 * PasskeyOffer.afterSignIn()  a session has just begun on this page, or the page was loaded again.
 * PasskeyOffer.reset()        the session ended.
 */
window.PasskeyOffer = (function () {
    'use strict';

    const ADDRESS = '/users/me/passkeys/offer';
    const FRESH_SECONDS = 600;              // the server says a minute; a device's clock may be wrong by some
    const COMES_AFTER_MS = 2000;            // the page stands, and the welcome tour has opened if it is to
    const LOOKS_AGAIN_MS = 1000;
    const TICKET_MS = 29 * 60 * 1000;       // the server's thirty minutes
    // What the card waits for: a dialog, a call on or ringing, What's new, the encryption key's line, a notice.
    const IN_THE_WAY = '.modal.active, .call-root[class*="is-"], #call-incoming-stack > *, '
        + '#whats-new-card:not([hidden]), #key-line:not([hidden]), .notice-banners:not(:empty)';
    const $ = (id) => document.getElementById(id);

    let turn = 0;                           // the sign-in this page asked for; whatever comes late for another is dropped
    let offer = null;                       // {ticket, until, started}
    let waiting = null;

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

    async function afterSignIn() {
        reset();
        const mine = turn;
        // Not in a tab nobody looks at: another tab of the same sign-in asks, and the server answers one of them.
        if (!$('passkey-offer') || document.hidden || !fresh() || _passkeyUsedHere()) return;
        if (!await checksItsOwner() || mine !== turn) return;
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
        return Array.from(document.querySelectorAll('[aria-modal="true"]:not(.modal)'))
            .some((node) => node.getClientRects().length > 0);
    }

    function draw() {
        clearTimeout(waiting);
        waiting = null;
        if (!offer || !$('passkey-offer').hidden) return;
        if (Date.now() > offer.until) { offer = null; return; }     // the next sign-in asks again
        if (somethingInTheWay()) { waiting = setTimeout(draw, LOOKS_AGAIN_MS); return; }
        $('passkey-offer').hidden = false;
        // From here the ticket ends sooner.
        apiRequest(ADDRESS, { method: 'PUT', silent: true, body: JSON.stringify({ became: 'shown', ticket: offer.ticket }) })
            .catch(() => {});
    }

    function putAway() {
        const card = $('passkey-offer');
        const hadFocus = !!card && card.contains(document.activeElement);
        turn += 1;
        clearTimeout(waiting);
        waiting = null;
        offer = null;
        busy(false);
        say('');
        if (card) card.hidden = true;
        return hadFocus;
    }

    function reset() { putAway(); }

    // Put away by the person: the focus goes to the account button, where the passkeys are.
    function answered() {
        if (putAway() && $('profile-btn')) $('profile-btn').focus({ preventScroll: true });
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
    }

    // A name to tell the key apart by, under Your account: the kind of device it was made on.
    function deviceName() {
        const by = navigator.userAgent || '';
        const kinds = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'],
            [/Macintosh|Mac OS X/, 'Mac'], [/CrOS/, 'Chromebook'], [/Linux/, 'Linux']];
        const found = kinds.find(([pattern]) => pattern.test(by));
        return found ? 'This ' + (found[1] === 'Windows' || found[1] === 'Linux' ? found[1] + ' computer'
            : found[1] === 'Android' ? 'Android device' : found[1]) : null;
    }

    // The registration's options: with the ticket, or with the password where the ticket is over. What was begun and
    // then cancelled in the browser's own window is begun again with the same options while they last.
    async function begin() {
        if (offer.started && Date.now() < offer.started.until) return offer.started;
        let password = null;
        for (;;) {
            const body = { offer_ticket: offer.ticket };
            if (password) body.current_password = password;
            try {
                const started = await apiRequest('/users/me/passkeys/register/options',
                    { method: 'POST', silent: true, body: JSON.stringify(body) });
                started.until = Date.now() + Math.max(30, (Number(started.expires_in) || 300) - 30) * 1000;
                return started;
            } catch (e) {
                if (password || !/password is required/i.test((e && e.message) || '')) throw e;
                password = await showPrompt('Enter your account password to set up your passkey.', 'Confirm it is you',
                    { password: true });
                if (!password) return null;
            }
        }
    }

    async function setUp() {
        if (!offer) return;
        const mine = turn;
        busy(true);
        say('');
        try {
            const started = await begin();
            if (mine !== turn || !started) return;
            offer.started = started;
            let credential;
            try { credential = await Passkeys.create(started.options); }
            catch (e) {
                if (mine !== turn) return;
                if (e && e.name === 'InvalidStateError') {
                    // This device holds one already, so the sign-in page can offer it here.
                    _markPasskeyUsedHere();
                    answered();
                    showSuccess(Passkeys.failureText(e));
                    return;
                }
                say(Passkeys.cancelled(e) ? 'No passkey was made.' : Passkeys.failureText(e));
                return;
            }
            if (mine !== turn) return;
            offer.started = null;
            await apiRequest('/users/me/passkeys/register/verify', { method: 'POST', silent: true,
                body: JSON.stringify({ challenge_id: started.challenge_id, credential, label: deviceName() }) });
            if (mine !== turn) return;
            _markPasskeyUsedHere();
            answered();
            showSuccess('Next time press "Sign in with a passkey" on the sign-in page.');
        } catch (e) {
            if (mine !== turn) return;
            say((e && e.unanswered ? 'The vault did not answer. The passkey may have been made: look for it under Your '
                + 'account.' : e && e.message) || 'No passkey can be made right now.');
        } finally {
            if (mine === turn) {
                busy(false);
                // The button lost the focus while it was off.
                if (document.activeElement === document.body && $('passkey-offer-set-up')) {
                    $('passkey-offer-set-up').focus({ preventScroll: true });
                }
            }
        }
    }

    if ($('passkey-offer')) {
        $('passkey-offer-set-up').addEventListener('click', setUp);
        $('passkey-offer-not-now').addEventListener('click', () => keep('later'));
        $('passkey-offer-never').addEventListener('click', () => keep('never'));
    }

    return { afterSignIn: () => { afterSignIn().catch(() => {}); }, reset };
})();
