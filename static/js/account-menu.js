/**
 * The account menu in the top bar: what it says of itself to a screen reader, its keys, and Appearance.
 *
 * Appearance is one row that opens a panel with the four looks (accent, background, interface, density): beside the
 * menu on a wide screen, under its row on a phone (static/css/account-menu.css). What a look does and where it is
 * kept stays with theme.js and tables.js. The panel is folded again whenever the menu closes.
 *
 * app.js opens and closes the menu by the class "active", and so does every script that opens something from it, so
 * the state said here is read from the class, whoever changed it.
 *
 * No entry moves while the menu is open. Some are the person's or not by an answer that comes after the sign-in (My
 * plan, Contacts, My photo, the tour); shown as they came, each pushed down what stood below it, and a press on Logout
 * landed on the entry above. So an entry nobody has decided yet keeps an empty row in its own place, with nothing in it
 * to press, to reach with the keyboard or to hear with a screen reader. A yes puts the entry into that row. After a no
 * the row stays empty, and it closes with the menu. An entry that comes or goes later does so when the menu is closed;
 * one that is gone cannot be pressed from then on.
 *
 *   AccountMenu.close()        closes it for a dialog opened from it: the item pressed is hidden then, so its button
 *                              takes the focus and has it back when the dialog closes
 *   AccountMenu.show(id, on)   the one way an entry of this kind comes or goes
 *   AccountMenu.hold()         somebody signs in: none of them is decided
 */
(function () {
    'use strict';

    const menu = document.querySelector('.profile-menu');
    const button = document.getElementById('profile-btn');
    const row = document.getElementById('appearance-btn');
    const panel = document.getElementById('appearance-panel');
    if (!menu || !button || !row || !panel) return;

    const isOpen = () => menu.classList.contains('active');

    // ---- the entries an answer decides: those the page is delivered without ----------------------------------------

    const ROW_KEPT_MS = 20 * 1000;      // after a sign-in: an answer later than this is not coming, and gets no row
    const byAnswer = Array.from(menu.querySelectorAll('.profile-dropdown-item[hidden]'));
    const decided = new Map();          // entry -> the person's or not, as last said since the sign-in
    let signedInAt = performance.now();
    let stands = false;                 // the menu is open, and its rows are laid out

    function put(item) {
        item.removeAttribute('data-row');
        item.hidden = !decided.get(item);
    }

    // 'waits' for an answer, or a 'gap' the entry has left.
    function empty(item, kind) {
        if (document.activeElement === item) button.focus();
        item.hidden = false;
        item.setAttribute('data-row', kind);
    }

    // The menu was opened or closed, by whichever script.
    function layOut() {
        if (stands === isOpen()) return;
        stands = isOpen();
        if (!stands) { byAnswer.forEach(put); return; }
        if (performance.now() - signedInAt > ROW_KEPT_MS) return;
        byAnswer.filter((item) => !decided.has(item)).forEach((item) => empty(item, 'waits'));
    }

    function show(id, on) {
        const item = document.getElementById(id);
        if (!item) return;
        layOut();
        decided.set(item, !!on);
        if (!stands || (on && item.hasAttribute('data-row'))) put(item);
        else if (!on && !item.hidden) empty(item, 'gap');
    }

    function hold() {
        decided.clear();
        signedInAt = performance.now();
        byAnswer.forEach(put);
        stands = false;
        layOut();
    }

    function showAppearance(on) {
        panel.hidden = !on;
        row.setAttribute('aria-expanded', on ? 'true' : 'false');
        // Under its row the panel may reach past the menu's end (a phone): brought into view.
        if (on) panel.scrollIntoView({ block: 'nearest' });
    }

    row.addEventListener('click', () => showAppearance(panel.hidden));

    new MutationObserver(() => {
        layOut();
        button.setAttribute('aria-expanded', isOpen() ? 'true' : 'false');
        if (!isOpen() && !panel.hidden) showAppearance(false);
    }).observe(menu, { attributes: true, attributeFilter: ['class'] });

    // Escape goes back one step, and the focus with it: from the panel to its row, from the menu to its button.
    menu.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape' || e.defaultPrevented || !isOpen()) return;
        e.preventDefault();
        if (!panel.hidden) {
            showAppearance(false);
            row.focus();
            return;
        }
        menu.classList.remove('active');
        button.focus();
    });

    function close() {
        if (!isOpen()) return;
        menu.classList.remove('active');
        button.focus();
    }

    // Privacy opens in a tab of its own: whoever comes back finds the menu closed, as after any other entry.
    const privacy = document.getElementById('recording-notice-link');
    if (privacy) privacy.addEventListener('click', close);

    window.AccountMenu = { close, show, hold };
})();
