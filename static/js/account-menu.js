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
 *   AccountMenu.close()   closes it for a dialog opened from it: the item pressed is hidden then, so its button takes
 *                         the focus and has it back when the dialog closes
 */
(function () {
    'use strict';

    const menu = document.querySelector('.profile-menu');
    const button = document.getElementById('profile-btn');
    const row = document.getElementById('appearance-btn');
    const panel = document.getElementById('appearance-panel');
    if (!menu || !button || !row || !panel) return;

    const isOpen = () => menu.classList.contains('active');

    function showAppearance(on) {
        panel.hidden = !on;
        row.setAttribute('aria-expanded', on ? 'true' : 'false');
        // Under its row the panel may reach past the menu's end (a phone): brought into view.
        if (on) panel.scrollIntoView({ block: 'nearest' });
    }

    row.addEventListener('click', () => showAppearance(panel.hidden));

    new MutationObserver(() => {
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

    window.AccountMenu = { close };
})();
