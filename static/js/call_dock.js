/*
 * A call made small, for calls between two and group calls (static/js/calls.js, static/js/group_calls.js).
 *
 * On a touch screen it is a small tab at the edge of the screen: an arrow, the other person's initials, whether they
 * are muted, and the lost connection while there is one. A tap opens the call. Pressed for a second, it can be moved
 * up and down and to the other side. Its place is kept in this browser. It keeps out of the way of the vault's top
 * bar and main buttons: where one of them is in its place, the tab stands beside it until that is gone. With a
 * keyboard, Enter opens the call and the arrow keys move the tab.
 *
 * With a mouse the small window stays, and can be dragged to another place, also kept in this browser.
 *
 * A call that fills the window keeps the keyboard in it (goesRound), here as well for the calls and the way into one
 * (static/js/call_waiting.js).
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    const HOLD_MS = 1000;          // pressed this long, the tab can be moved
    const SLOP = 10;               // a finger that moves this far before that is not pressing (pixels)
    const DRAG = 4;                // a mouse that moves this far drags the small window
    const GAP = 8;
    const LOOK_MS = 400;           // how often the tab looks whether something is in its place
    const TAB_KEY = 'callTabPlace';
    const WINDOW_KEY = 'callWindowPlace';
    // What the tab never covers: the top bar, where messages are written, and each view's main buttons.
    const KEEP_CLEAR = '.navbar, .chat-composer, .btn-primary, .modal-footer, .modal-close, .call-incoming, .toast';

    const D = { owner: null, frame: null, tab: null, info: null, place: null, held: false, timer: null };

    function touch() { return !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches); }

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function icon(name) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(ns, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function clamp(v, least, most) { return Math.min(Math.max(v, least), Math.max(least, most)); }

    function kept(key) {
        try {
            const p = JSON.parse(localStorage.getItem(key) || 'null');
            return p && typeof p === 'object' ? p : {};
        } catch (_) { return {}; }
    }

    function keep(key, place) {
        try { localStorage.setItem(key, JSON.stringify(place)); } catch (_) { /* storage blocked */ }
    }

    function fraction(v, dflt) { return typeof v === 'number' && isFinite(v) ? clamp(v, 0, 1) : dflt; }

    // The part of the screen to stand in: under the top bar, and above an on-screen keyboard.
    function room(height) {
        const bar = document.querySelector('.navbar');
        const top = Math.max(0, bar ? bar.getBoundingClientRect().bottom : 0) + GAP;
        const seen = window.visualViewport ? window.visualViewport.height : window.innerHeight;
        return { top, bottom: Math.max(top, Math.min(seen, window.innerHeight) - height - GAP) };
    }

    // ------------------------------------------------------------------ the tab

    function obstacles() {
        return Array.from(document.querySelectorAll(KEEP_CLEAR))
            .filter((n) => !n.closest('.call-root, .call-stage') || n.closest('.call-incoming'))
            .map((n) => n.getBoundingClientRect())
            .filter((r) => r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < window.innerHeight);
    }

    // The free height nearest to ``y`` on one side of the screen (of those ``ok`` takes), or null when there is none.
    function freeAt(side, y, size, rects, ok) {
        const left = side === 'left' ? 0 : window.innerWidth - size.width;
        const near = rects.filter((r) => r.left < left + size.width && r.right > left);
        const { top, bottom } = room(size.height);
        const clear = (at) => at >= top && at <= bottom
            && !near.some((r) => at < r.bottom && at + size.height > r.top);
        const tries = [y];
        near.forEach((r) => tries.push(r.top - size.height - GAP, r.bottom + GAP));
        const free = tries.filter((at) => clear(at) && (!ok || ok(at)))
            .sort((a, b) => Math.abs(a - y) - Math.abs(b - y));
        return free.length ? free[0] : null;
    }

    function settle() {
        if (!D.tab || D.held) return;
        const size = { width: D.tab.offsetWidth, height: D.tab.offsetHeight };
        const { top, bottom } = room(size.height);
        const y = top + D.place.y * (bottom - top);
        const rects = obstacles();
        let side = D.place.side;
        let at = freeAt(side, y, size, rects);
        if (at === null) {
            const other = side === 'left' ? 'right' : 'left';
            at = freeAt(other, y, size, rects);
            if (at === null) at = y;
            else side = other;
        }
        stand(side, at);
    }

    function stand(side, y) {
        const px = `${Math.round(y)}px`;
        if (D.tab.dataset.side !== side) D.tab.dataset.side = side;
        if (D.tab.style.top !== px) D.tab.style.top = px;
    }

    function move(side, y) {
        const { top, bottom } = room(D.tab.offsetHeight);
        const at = clamp(y, top, bottom);
        D.place = { side, y: bottom > top ? (at - top) / (bottom - top) : 0 };
        keep(TAB_KEY, D.place);
        settle();
    }

    function buildTab() {
        const tab = el('button', 'call-tab');
        tab.type = 'button';
        tab.id = 'call-tab';
        tab.title = 'Tap to open the call. Press and hold to move it.';
        const arrow = el('span', 'call-tab-arrow');
        arrow.append(icon('chevron-left'), icon('chevron-right'));
        const who = el('span', 'call-tab-who');
        const muted = el('span', 'call-tab-muted');
        muted.appendChild(icon('mic-off'));
        const spin = el('span', 'call-lost-spin');
        const time = el('span', 'call-tab-time');
        const face = el('span', 'call-tab-face');
        face.append(who, muted, spin);
        tab.append(arrow, face, time);
        tab.parts = { who, muted, spin, time };

        let start = null;
        let timer = null;
        let moved = false;             // the click that ends a move, or a finger that slid away, opens nothing
        const over = () => { clearTimeout(timer); timer = null; start = null; };
        tab.addEventListener('pointerdown', (e) => {
            if (e.button) return;
            moved = false;
            const box = tab.getBoundingClientRect();
            start = { x: e.clientX, y: e.clientY, dy: e.clientY - box.top };
            try { tab.setPointerCapture(e.pointerId); } catch (_) { /* gone already */ }
            timer = setTimeout(() => {
                if (D.tab !== tab) return;                     // the call ended, or opened, under the finger
                D.held = true;
                moved = true;
                tab.classList.add('is-held');
                if (navigator.vibrate) navigator.vibrate(20);
            }, HOLD_MS);
        });
        tab.addEventListener('pointermove', (e) => {
            if (!start) return;
            if (!D.held) {
                if (Math.hypot(e.clientX - start.x, e.clientY - start.y) > SLOP) { moved = true; clearTimeout(timer); }
                return;
            }
            const { top, bottom } = room(tab.offsetHeight);
            stand(e.clientX < window.innerWidth / 2 ? 'left' : 'right', clamp(e.clientY - start.dy, top, bottom));
        });
        const drop = () => {
            if (D.held) {
                D.held = false;
                tab.classList.remove('is-held');
                move(tab.dataset.side, parseFloat(tab.style.top) || 0);
            }
            over();
        };
        tab.addEventListener('pointerup', drop);
        tab.addEventListener('pointercancel', drop);
        tab.addEventListener('contextmenu', (e) => e.preventDefault());     // a long press opens the browser's menu
        tab.addEventListener('click', (e) => {
            // A key's click has no pointer behind it (detail 0).
            if (moved && e.detail) { moved = false; return; }
            if (D.info) D.info.open();
        });
        tab.addEventListener('keydown', (e) => {
            const y = parseFloat(tab.style.top) || 0;
            const step = { ArrowUp: -40, ArrowDown: 40 }[e.key];
            const side = { ArrowLeft: 'left', ArrowRight: 'right' }[e.key] || tab.dataset.side;
            if (!step && !e.key.startsWith('Arrow')) return;
            e.preventDefault();
            if (!step) { move(side, y); return; }
            // Past what is in the way, not back to where it was.
            const size = { width: tab.offsetWidth, height: tab.offsetHeight };
            const at = freeAt(side, y + step, size, obstacles(), (to) => (to - y) * step > 0);
            if (at !== null) move(side, at);
        });
        return tab;
    }

    function drawTab() {
        const info = D.info;
        const p = D.tab.parts;
        // The time goes on under a finger too: it waits for the end of the press (static/js/follow.js, words).
        const set = (n, text) => {
            if (window.Follow) window.Follow.words(n, text); else if (n.textContent !== text) n.textContent = text;
        };
        set(p.who, info.initials);
        p.muted.hidden = !info.muted;
        p.spin.hidden = !info.lost;
        set(p.time, info.time || '');
        D.tab.classList.toggle('is-lost', !!info.lost || !!info.trouble);
        const muted = info.own ? 'Your microphone is off' : 'They are muted';
        const label = [`Open the call with ${info.name}`, info.muted ? muted : '',
            info.lost ? 'Connection lost, reconnecting' : info.trouble || ''].filter(Boolean).join('. ');
        if (D.tab.getAttribute('aria-label') !== label) D.tab.setAttribute('aria-label', label);
    }

    // ------------------------------------------------------------------ the small window, with a mouse

    function placeWindow() {
        const f = D.frame;
        if (!f || f.hasAttribute('data-docked')) return;
        const p = kept(WINDOW_KEY);
        if (typeof p.x !== 'number') { unplace(f); return; }        // where calls.css has it
        const { top, bottom } = room(f.offsetHeight);
        const most = Math.max(GAP, window.innerWidth - f.offsetWidth - GAP);
        Object.assign(f.style, { right: 'auto', bottom: 'auto', left: `${GAP + fraction(p.x, 1) * (most - GAP)}px`,
            top: `${top + fraction(p.y, 1) * (bottom - top)}px` });
    }

    function unplace(f) { Object.assign(f.style, { left: '', top: '', right: '', bottom: '' }); }

    function movable(f) {
        if (f.dataset.movable) return;
        f.dataset.movable = '1';
        let start = null;
        f.addEventListener('pointerdown', (e) => {
            if (D.frame !== f || e.button || f.hasAttribute('data-docked')) return;
            if (e.target.closest('button, select, input, a')) return;
            const box = f.getBoundingClientRect();
            start = { x: e.clientX, y: e.clientY, dx: e.clientX - box.left, dy: e.clientY - box.top, going: false };
            // From now on, so a quick move that leaves the window at once still takes it along.
            try { f.setPointerCapture(e.pointerId); } catch (_) { /* gone already */ }
        });
        f.addEventListener('pointermove', (e) => {
            if (!start || D.frame !== f) return;
            if (!start.going) {
                if (Math.hypot(e.clientX - start.x, e.clientY - start.y) < DRAG) return;
                start.going = true;
                f.toggleAttribute('data-moving', true);
            }
            const { top, bottom } = room(f.offsetHeight);
            const most = Math.max(GAP, window.innerWidth - f.offsetWidth - GAP);
            const x = clamp(e.clientX - start.dx, GAP, most);
            const y = clamp(e.clientY - start.dy, top, bottom);
            keep(WINDOW_KEY, { x: most > GAP ? (x - GAP) / (most - GAP) : 1,
                y: bottom > top ? (y - top) / (bottom - top) : 1 });
            placeWindow();
        });
        const drop = () => { start = null; f.toggleAttribute('data-moving', false); };
        // Text that is selected would be dragged in its place (Firefox does), and the window would stay.
        f.addEventListener('dragstart', (e) => { if (D.frame === f) e.preventDefault(); });
        f.addEventListener('pointerup', drop);
        f.addEventListener('pointercancel', drop);
    }

    // ------------------------------------------------------------------ for the calls

    function refresh() {
        if (!D.frame) return;
        const small = touch();
        const had = D.frame.contains(document.activeElement);
        D.frame.toggleAttribute('data-docked', small);
        if (small) {
            unplace(D.frame);
            if (!D.tab) {
                const p = kept(TAB_KEY);
                D.place = { side: p.side === 'left' ? 'left' : 'right', y: fraction(p.y, 0.3) };
                D.tab = buildTab();
                document.body.appendChild(D.tab);
                D.timer = setInterval(settle, LOOK_MS);
            }
            drawTab();
            settle();
            if (had) D.tab.focus({ preventScroll: true });
        } else {
            dropTab();
            movable(D.frame);
            placeWindow();
        }
    }

    function dropTab() {
        clearInterval(D.timer);
        D.held = false;
        if (D.tab) D.tab.remove();
        D.tab = null;
    }

    // The call of ``owner`` is small, in ``frame``: {name, initials, muted (own: this person's own
    // microphone, not the other's), lost, time, open}. Told again at each change (and each second the connection is
    // lost, for the time).
    function show(owner, frame, info) {
        const same = D.frame === frame && D.owner === owner;
        D.owner = owner;
        D.frame = frame;
        D.info = info;
        if (same && D.tab) { drawTab(); return; }
        refresh();
    }

    // It is open again, or over.
    function clear(owner) {
        if (D.owner !== owner) return;
        const f = D.frame;
        D.owner = null;
        D.frame = null;
        D.info = null;
        dropTab();
        if (f) { f.toggleAttribute('data-docked', false); unplace(f); }
    }

    // Tab in a call that fills the window: from its last button on to its first, and back. True when it was Tab.
    function goesRound(e, frame) {
        if (e.key !== 'Tab') return false;
        const items = Array.from(frame.querySelectorAll('button, select, [tabindex="0"]'))
            .filter((b) => !b.disabled && b.offsetParent !== null);
        const at = document.activeElement;
        const first = items[0], last = items[items.length - 1];
        const to = !items.length ? frame : e.shiftKey ? (at === first || at === frame) && last : at === last && first;
        if (to) {
            e.preventDefault();
            to.focus();
        }
        return true;
    }

    window.addEventListener('resize', refresh);
    if (window.visualViewport) window.visualViewport.addEventListener('resize', settle);

    window.CallDock = { show, clear, goesRound, HOLD_MS, KEEP_CLEAR };
})();
