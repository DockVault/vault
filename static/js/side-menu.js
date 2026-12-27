/*
 * The side menu stands still: it appears once, complete, and no entry moves under a pointer.
 *
 * Which entries a person has is known from several answers of the vault (their rights, the upload links, the chats, the
 * rooms, the calendar, compliance). Shown as they came, each pushed down what stood below it: a mouse went down on
 * Settings, the menu moved, the mouse came up on another entry, and the press was lost.
 *
 * So from a sign-in on the menu's place is held: its column stands there, empty, with nothing in it to press, to reach
 * with the keyboard or to hear with a screen reader. Once every entry is decided the menu appears. What is still being
 * decided is the page's to say (navDeciding, static/js/app.js).
 *
 * An answer that is late (a busy vault): LATE_MS after the page has shown, the menu appears with what is known, in its
 * usual order. An entry not decided yet keeps an empty row in its own place (data-row). A yes puts the entry into that
 * row. After a no the row stays empty, and it closes when nobody can be pressing: the phone's drawer is closed, the
 * window is in the background, or the page is loaded again.
 *
 * Later an entry comes or goes only when what the person may do changes. It does so at once where nobody is in the
 * menu, otherwise when they have left it: the mouse, the finger, the keyboard, or the open drawer. An entry that waits
 * to go is refused already (hidden), so a press on it does not open its page.
 *
 * What comes above the menu (a notice to read, the offer of a passkey, the line about the encryption key) pushes the
 * whole menu down. It waits for the pointer too. Not for the keyboard: nothing goes from under that, and the notice has
 * to be read. A notice does not wait for a pointer that only rests there: once it has neither moved nor pressed for
 * RESTS_MS, the notice comes.
 *
 * show(name, on) is the one way an entry comes or goes; above(name, change, how) the one for what stands above it.
 */
(function () {
    'use strict';

    const LATE_MS = 1000;
    const FINGER_MS = 400;      // a finger that has gone up may still press: its click comes a little later
    const RESTS_MS = 10 * 1000;
    const PHONE = window.matchMedia('(max-width: 860px)');

    // 'off': nobody's page is shown, an entry changes at once. 'held': its place is held. 'stands': it is shown.
    let state = 'off';
    let lateTimer = null;
    let late = false;
    const waiting = new Map();   // name -> shown or not: a change that waits until nobody is in the menu
    const waitingAbove = new Map();      // name -> { change, notice }: what is to change above the menu, and waits
    let restTimer = null;
    let mouseOver = false;
    let mouseDown = false;
    let mouseAt = '';           // where it is, and the buttons that are down
    let mouseUsedAt = 0;        // when that last changed
    let finger = false;
    let fingerTimer = null;

    const rail = () => document.getElementById('sidebar');
    const itemOf = (name) => document.querySelector(`.sidebar-item[data-section="${name}"]`);
    const rows = (kind) => Array.from(document.querySelectorAll(`.sidebar-item[data-row${kind ? `="${kind}"` : ''}]`));
    // What is still being decided, by the entry's name where it is of one: whether temporary credentials are offered at
    // all decides an entry that the person's rights show.
    const undecided = () => Array.from(navDeciding.keys())
        .map((name) => (name === 'offered' ? 'temp-creds' : name));

    function drawerOpen() {
        const menu = rail();
        return !!menu && menu.classList.contains('mobile-open');
    }

    // Whether somebody may be about to press in the menu, or goes through it with the keyboard. The keyboard's place is
    // kept also while the window is in the background: whoever comes back stands where they were.
    function inUse() {
        const menu = rail(), at = document.activeElement;
        if (menu && at && menu.contains(at) && at.matches(':focus-visible')) return true;
        if (document.hidden) return false;
        return PHONE.matches ? drawerOpen() : mouseOver || finger;
    }

    // Whether the pointer is on the menu beside the page. The phone's drawer lies over the page: nothing pushes it.
    function pointed() {
        return state === 'stands' && !document.hidden && !PHONE.matches && (mouseOver || finger);
    }

    // Whether that pointer is only lying there.
    function rests() {
        return !finger && !mouseDown && performance.now() - mouseUsedAt >= RESTS_MS;
    }

    function nobodyCanPress() {
        return document.hidden || (PHONE.matches && !drawerOpen());
    }

    function put(item, on) {
        item.removeAttribute('data-row');
        item.style.display = on ? 'flex' : 'none';
    }

    // The headings over the groups, and the foot of the menu, go by the entries that are left under them.
    function settleAround() {
        if (typeof reconcileNavGroupLabels === 'function') reconcileNavGroupLabels();
        const foot = document.getElementById('nav-foot');
        const last = foot && foot.querySelector('.sidebar-item');
        if (last) foot.hidden = last.style.display === 'none';
    }

    // The entry `name` is this person's (on) or not.
    function show(name, on) {
        const item = itemOf(name);
        if (!item) return;
        waiting.delete(name);
        const stood = item.style.display !== 'none' && !item.hasAttribute('data-row');
        if (state !== 'stands') { put(item, on); return; }
        if (item.hasAttribute('data-row')) {
            if (on || nobodyCanPress()) put(item, on);
            else item.setAttribute('data-row', 'gap');
        } else if (stood === !!on) return;
        else if (inUse()) { waiting.set(name, !!on); return; }
        else put(item, on);
        settleAround();
    }

    // Whether an entry is one the person does not have: not shown, an empty row, or waiting to go.
    function hidden(item) {
        if (!item) return true;
        const name = item.getAttribute('data-section');
        if (waiting.has(name)) return !waiting.get(name);
        return item.hasAttribute('data-row') || getComputedStyle(item).display === 'none';
    }

    // `change()` puts something above the menu or takes it away: when the pointer has left the menu, a `notice` also
    // when it only rests there, and at once (`now`) what the person did themselves and a sign-out. Of two under one
    // name the later one counts.
    function above(name, change, { now = false, notice = false } = {}) {
        waitingAbove.delete(name);
        if (now || !pointed() || (notice && rests())) { change(); return; }
        waitingAbove.set(name, { change, notice });
        if (notice) lookForRest();
    }

    // The notices that wait come once the pointer rests. Looked at when it will have rested long enough.
    function lookForRest() {
        clearTimeout(restTimer);
        const until = finger || mouseDown ? RESTS_MS : Math.max(0, mouseUsedAt + RESTS_MS - performance.now());
        restTimer = setTimeout(() => {
            const notices = Array.from(waitingAbove).filter(([, one]) => one.notice);
            if (!notices.length) return;
            if (!rests()) { lookForRest(); return; }
            notices.forEach(([name, one]) => { waitingAbove.delete(name); one.change(); });
        }, until);
    }

    // What waited for the menu to be left, once it is; and the empty rows, once nobody can be pressing.
    function left() {
        if (state !== 'stands') return;
        if (waitingAbove.size && !pointed()) {
            const changes = Array.from(waitingAbove.values());
            waitingAbove.clear();
            changes.forEach((one) => one.change());
        }
        if (waiting.size && !inUse()) {
            const changes = Array.from(waiting);
            waiting.clear();
            changes.forEach(([name, on]) => { const item = itemOf(name); if (item) put(item, on); });
            settleAround();
        }
        const gaps = nobodyCanPress() ? rows('gap') : [];
        gaps.forEach((item) => put(item, false));
        if (gaps.length) settleAround();
    }

    // ---- the place held, and the menu in it ----------------------------------------------------------------------

    // Somebody signs in: their menu is not known yet.
    function hold() {
        reset();
        state = 'held';
        const menu = rail();
        if (menu) menu.classList.add('menu-held');
    }

    // Their page shows now. From here on the menu is waited for LATE_MS at most.
    function pageShown() {
        if (state !== 'held' || lateTimer !== null || late) return;
        lateTimer = setTimeout(() => { lateTimer = null; late = true; decided(); }, LATE_MS);
    }

    // For whom nothing in the menu is certain before one answer has come: a temporary login goes by the pages it was
    // given ('session'), and somebody from outside may have the rooms alone.
    function nothingIsCertain(open) {
        const outside = typeof currentUser !== 'undefined' && currentUser && currentUser.role === 'external';
        return open.includes('session') || (outside && open.includes('rooms'));
    }

    // An entry was decided, or the time is up.
    function decided() {
        const open = undecided();
        if (state === 'held') {
            if (open.length && (!late || nothingIsCertain(open))) return;
            open.map(itemOf).forEach((item) => {
                if (!item) return;
                item.style.display = 'flex';
                item.setAttribute('data-row', 'waits');
            });
            appear();
            return;
        }
        // Decided without a word on whether it is shown: it is not.
        rows('waits').forEach((item) => {
            const name = item.getAttribute('data-section');
            if (!open.includes(name)) show(name, false);
        });
    }

    function appear() {
        clearTimeout(lateTimer);
        lateTimer = null;
        state = 'stands';
        settleAround();
        const menu = rail();
        if (!menu) return;
        menu.classList.remove('menu-held');
        // A drawer opened before there was anything in it: the focus goes where opening it would have put it.
        const at = document.activeElement;
        if (drawerOpen() && !menu.contains(at) && typeof window.focusNavDrawer === 'function') window.focusNavDrawer();
    }

    // Nobody is signed in any more.
    function reset() {
        clearTimeout(lateTimer);
        lateTimer = null;
        late = false;
        waiting.forEach((_on, name) => { const item = itemOf(name); if (item) put(item, false); });
        waiting.clear();
        waitingAbove.clear();       // of the person who is gone
        clearTimeout(restTimer);
        rows().forEach((item) => put(item, false));
        clearTimeout(fingerTimer);
        mouseOver = false;          // the menu goes from under the pointer, which need not say that it has left
        mouseDown = false;
        finger = false;
        state = 'off';
        const menu = rail();
        if (menu) menu.classList.remove('menu-held');
    }

    // ---- who is in the menu --------------------------------------------------------------------------------------

    function wire() {
        const menu = rail();
        if (!menu) return;
        const touch = (e) => e.pointerType === 'touch';
        menu.addEventListener('pointerenter', (e) => { if (!touch(e)) mouseOver = true; });
        const used = (e) => {
            const at = `${e.clientX} ${e.clientY} ${e.buttons}`;
            // A browser tells of a move also when the page has moved under a mouse that lies still.
            if (touch(e) || at === mouseAt) return;
            mouseAt = at;
            mouseDown = e.buttons !== 0;
            mouseUsedAt = performance.now();
        };
        ['pointerenter', 'pointermove', 'pointerdown', 'pointerup'].forEach((n) => menu.addEventListener(n, used));
        menu.addEventListener('pointerleave', (e) => { if (!touch(e)) { mouseOver = false; left(); } });
        menu.addEventListener('pointerdown', (e) => {
            if (!touch(e)) return;
            clearTimeout(fingerTimer);
            finger = true;
        });
        const up = (e) => {
            if (!touch(e) || !finger) return;
            clearTimeout(fingerTimer);
            fingerTimer = setTimeout(() => { finger = false; left(); }, FINGER_MS);
        };
        document.addEventListener('pointerup', up, true);
        document.addEventListener('pointercancel', up, true);
        menu.addEventListener('focusout', () => setTimeout(left, 0));
        document.addEventListener('visibilitychange', left);
        // The drawer opened or closed, or the window became as wide or as narrow as the other kind of menu.
        new MutationObserver(left).observe(menu, { attributes: true, attributeFilter: ['class'] });
        PHONE.addEventListener('change', left);
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();

    window.SideMenu = { show, hidden, above, hold, pageShown, decided, reset };
})();
