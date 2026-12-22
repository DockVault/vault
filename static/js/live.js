/*
 * What live updates show outside the page they are about: the numbers in the side menu, their sum where the menu does
 * not show, and one short line for something new. The pages that count (static/js/chat.js, static/js/rooms.js, static/js/compliance.js) say what the
 * server last answered; nothing here counts by itself, and nothing here asks the server.
 */
(function () {
    'use strict';

    const MOST = 99;
    const counts = {};          // by section, as last set

    // What a number is written as, everywhere one is shown.
    function written(n) { return n > MOST ? `${MOST}+` : String(n); }

    // The number beside ``section`` in the side menu (#nav-<section>-count), 0 for none. ``title`` explains it.
    function setCount(section, n, title) {
        const count = Math.max(0, Math.floor(Number(n) || 0));
        counts[section] = count;
        const at = document.getElementById(`nav-${section}-count`);
        if (at) {
            at.hidden = !count;
            at.textContent = count ? written(count) : '';
            at.title = count && title ? title : '';
        }
        drawTotal();
    }

    function total() { return Object.values(counts).reduce((sum, n) => sum + n, 0); }

    // Where the menu does not show its numbers: a dot on each button that opens it or leads back to it (.menu-dot),
    // whose spoken name says the sum (named), and the sum before the tab's title.
    function drawTotal() {
        const n = total();
        document.querySelectorAll('.menu-dot').forEach((dot) => { dot.hidden = !n; });
        drawTitle();
        window.dispatchEvent(new CustomEvent('dockvault:counts'));
    }

    // The spoken name of such a button.
    function named(label) {
        const n = total();
        return n ? `${label}, ${written(n)} new` : label;
    }

    // Signed out: nothing is new to nobody.
    function reset() {
        Object.keys(counts).forEach((section) => setCount(section, 0));
        flash(null);
    }

    // ------------------------------------------------------------------ the tab's title

    // Written here only, as "(3) Name". The name is what the page's title says when somebody else sets it (the brand,
    // static/js/brand.js): seen by its text being none that was written here.
    const T = { name: document.title, wrote: document.title, text: null, on: false, timer: null };

    function drawTitle() {
        const n = total();
        const title = T.text && T.on ? T.text : (n ? `(${written(n)}) ${T.name}` : T.name);
        if (document.title === title) { T.wrote = title; return; }
        T.wrote = title;
        document.title = title;
        T.wrote = document.title;           // as the browser keeps it: runs of spaces are one
    }

    // ``text`` (a call that rings) in turn with the title, second by second; null ends it.
    function flash(text) {
        clearInterval(T.timer);
        T.timer = null;
        T.text = text || null;
        T.on = false;
        if (T.text) T.timer = setInterval(() => { T.on = !T.on; drawTitle(); }, 1000);
        drawTitle();
    }

    const titled = document.querySelector('title');
    if (titled) {
        new MutationObserver(() => {
            if (document.title === T.wrote) return;
            T.name = document.title;
            drawTitle();
        }).observe(titled, { childList: true, characterData: true, subtree: true });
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

    window.Live = { setCount, named, badge, news, flash, reset };
})();
