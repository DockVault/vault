/**
 * "Your encryption key is not set up yet": the marks on the account button and on "Encryption key" in its menu, and
 * the line under the top bar (static/css/key-reminder.css).
 *
 * Only for a person who can use zero-knowledge vaults here and has no key: the server decides (app/core/
 * key_notice.py) and says so in GET /zk-enabled, which the page asks at every sign-in and reload. An administrator
 * may allow such vaults later, and the key may be set up on another device: until the page knows of a key, the
 * request it makes once a minute anyway (the bell's unread count) asks for the same answer.
 *
 * KeyReminder.update(answer)  what the server said: 'set', 'missing', 'not_offered', or nothing at all.
 * KeyReminder.calendar(there) whether this person has a calendar, which needs the key too: the line says so.
 * KeyReminder.asks()          whether the page still has to ask.
 * KeyReminder.giveWay()       something else was asked in this sign-in: the line stays away until the next.
 * KeyReminder.reset()         the session ended.
 *
 * "Not now" hides the line for this sign-in, in every tab of it and after a reload; the marks stay. The next sign-in
 * shows it again. The line waits while a dialog, a call or a file is open, so nothing on the screen moves under one,
 * and while a notice the person has to read stands there. In a low window (a phone) it waits over an open conversation
 * too.
 */
window.KeyReminder = (function () {
    'use strict';

    const HIDDEN_KEY = 'dv_key_line_hidden';      // the sign-in "Not now" was pressed in
    const $ = (id) => document.getElementById(id);
    let state = null;
    let session = '';                             // the sign-in the answer was for
    let hiddenHere = false;                       // for a browser that keeps nothing
    let waiting = null;

    // The sign-in this page belongs to: the same through a session's renewals, another one after signing in again.
    function signIn() {
        try {
            const claims = _tokenClaims(authToken);
            return claims ? String(claims.sign_in_id || claims.auth_time || '') : '';
        } catch (_) { return ''; }
    }

    function putAside() {
        if (hiddenHere) return true;
        const mine = signIn();
        try { return !!mine && localStorage.getItem(HIDDEN_KEY) === mine; } catch (_) { return false; }
    }

    // A dialog, a call on the whole window or an open file (a dialog too).
    function somethingOpen() {
        if (document.querySelector('.modal.active, .call-stage:not(.is-mini)')) return true;
        return Array.from(document.querySelectorAll('[aria-modal="true"]:not(.modal)'))
            .some((node) => node.getClientRects().length > 0);
    }

    function draw(now = false) {
        clearTimeout(waiting);
        waiting = null;
        const missing = state === 'missing';
        ['profile-key-mark', 'encryption-key-mark'].forEach((id) => { if ($(id)) $(id).hidden = !missing; });
        const words = $('profile-btn-words');      // read after the initials on the button
        if (words) {
            words.textContent = missing ? 'Account menu. Your encryption key is not set up yet.' : 'Account menu';
        }
        const line = $('key-line');
        if (!line) return;
        const wanted = missing && !putAside();
        if (wanted && line.hidden && somethingOpen()) {
            waiting = setTimeout(() => draw(), 1000);
            return;
        }
        // It pushes the page down, the side menu with it: not while the pointer is on that (static/js/side-menu.js).
        SideMenu.above('key-line', () => { line.hidden = !wanted; measure(); }, { now });
    }

    // A page that fills the window (the chat) leaves what stands under the bar its height: this line, or the offer of
    // a passkey (static/js/passkey-offer.js).
    function measure() {
        const height = ['key-line', 'passkey-offer'].reduce((sum, id) => sum + ($(id) ? $(id).offsetHeight : 0), 0);
        document.documentElement.style.setProperty('--key-line-height', height + 'px');
    }

    // Whether a chat or a room's channel is open on the page in front: a low window has no height for the line then
    // (key-reminder.css). Said by a class: a style rule that found it out by itself would search the whole page at
    // every press.
    function overConversation() {
        const chats = $('chats-section'), rooms = $('rooms-section'), head = $('chat-main-head');
        const chat = chats.classList.contains('active') && !!head && !head.hidden;
        const channel = rooms.classList.contains('active')
            && !!rooms.querySelector('.rooms-split.is-picked .chat-conv');
        $('key-line').classList.toggle('over-conversation', chat || channel);
    }

    // Also called by the card that offers a passkey: whoever answers that is not asked again right after it.
    function giveWay() {
        const mine = signIn();
        hiddenHere = true;
        try { if (mine) localStorage.setItem(HIDDEN_KEY, mine); } catch (_) { /* this page only */ }
        draw(true);
    }

    function notNow() {
        giveWay();
        // The line is gone with the button that had the focus: the account button has the mark, and the menu.
        if ($('profile-btn')) $('profile-btn').focus({ preventScroll: true });
    }

    function setUp() {
        // The dialog gives the focus back to what had it, and the line is gone by then.
        if ($('profile-btn')) $('profile-btn').focus({ preventScroll: true });
        if (typeof openKeySetUp === 'function') openKeySetUp();
    }

    function update(answer) {
        const mine = signIn();
        if (mine !== session) { session = mine; state = null; hiddenHere = false; }
        // A key is never taken back, so an answer from before it was made, which comes late, changes nothing.
        if (state === 'set') return;
        state = typeof answer === 'string' ? answer : null;
        draw();
    }

    function calendar(there) {
        if ($('key-line-calendar')) $('key-line-calendar').hidden = !there;
    }

    function reset() {
        // Another tab may have stored the next sign-in's choice already.
        try { if (localStorage.getItem(HIDDEN_KEY) === session) localStorage.removeItem(HIDDEN_KEY); } catch (_) {}
        session = '';
        state = null;
        hiddenHere = false;
        calendar(false);
        draw(true);
    }

    if ($('key-line-set-up')) $('key-line-set-up').addEventListener('click', setUp);
    if ($('key-line-not-now')) $('key-line-not-now').addEventListener('click', notNow);
    window.addEventListener('storage', (e) => { if (e.key === HIDDEN_KEY && state === 'missing') draw(); });
    if (window.ResizeObserver) {
        const sizes = new ResizeObserver(measure);
        ['key-line', 'passkey-offer'].forEach((id) => { if ($(id)) sizes.observe($(id)); });
    }
    if ($('key-line') && $('chats-section') && $('rooms-section')) {
        const opened = new MutationObserver(overConversation);
        ['chats-section', 'rooms-section'].forEach((id) => opened.observe($(id),
            { attributes: true, attributeFilter: ['class', 'hidden'], childList: true, subtree: true }));
    }

    return { update, calendar, asks: () => state !== 'set', giveWay, reset };
})();
