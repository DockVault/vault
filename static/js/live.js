/*
 * What live updates show outside the page they are about: the numbers in the side menu, and one short line for
 * something new. The pages that count (static/js/chat.js, static/js/rooms.js, static/js/compliance.js) say what the
 * server last answered; nothing here counts by itself, and nothing here asks the server.
 */
(function () {
    'use strict';

    const MOST = 99;

    // What a number is written as, everywhere one is shown.
    function written(n) { return n > MOST ? `${MOST}+` : String(n); }

    // The number beside ``section`` in the side menu (#nav-<section>-count), 0 for none. ``title`` explains it.
    function setCount(section, n, title) {
        const count = Math.max(0, Math.floor(Number(n) || 0));
        const at = document.getElementById(`nav-${section}-count`);
        if (!at) return;
        at.hidden = !count;
        at.textContent = count ? written(count) : '';
        at.title = count && title ? title : '';
    }

    // A number at the end of ``host`` (a card's head, a channel's row), or none: put there, changed or taken away.
    function badge(host, n, cls) {
        const there = host.querySelector(`:scope > .${cls}`);
        if (!n) { if (there) there.remove(); return; }
        if (there) { if (there.textContent !== written(n)) there.textContent = written(n); return; }
        const made = document.createElement('span');
        made.className = cls;
        made.textContent = written(n);
        host.appendChild(made);
    }

    // Something new that the person is not looking at: one line.
    function news(text) {
        if (typeof showToast === 'function') showToast(text, 'info');
    }

    window.Live = { setCount, badge, news };
})();
