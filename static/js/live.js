/*
 * What live updates show outside the page they are about: the numbers in the side menu, their sum where the menu does
 * not show, one short line for something new, and its sound. The pages that count (static/js/chat.js,
 * static/js/rooms.js, static/js/compliance.js) say what the server last answered; nothing here counts by itself, and
 * nothing here asks the server.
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
        Array.from(lines.keys()).forEach(seen);
        flash(null);
        someone = false;
        front();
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

    // ------------------------------------------------------------------ something new

    // In front of the person: this tab shows and has the keys. A conversation counts as read, and a line of news as
    // seen, only then.
    function inFront() { return document.visibilityState === 'visible' && document.hasFocus(); }

    const NEWS_MS = 6000;       // how long a line stays, while in front of the person
    const NEWS_MOST = 3;        // on the screen at once: a fourth takes the place of the oldest
    const NEWS_TICK_MS = 250;
    const lines = new Map();    // by key, oldest first: {node, text, open, left}
    let ticking = null;

    // One line about something new that the person is not looking at. ``key`` is what it is about (a conversation, the
    // bell): a line about the same thing takes the new words and stays longer. ``open`` is what a click on it does.
    function news({ key, title, text, open }) {
        const box = document.getElementById('toast-container');
        if (!box) return;
        let line = lines.get(key);
        if (!line) {
            line = make(key);
            lines.set(key, line);
            box.appendChild(line.node);
            if (lines.size > NEWS_MOST) seen(lines.keys().next().value);
        }
        line.title.textContent = title;
        line.text.textContent = text;
        line.open = open;
        line.left = NEWS_MS;
        if (!ticking) ticking = setInterval(tick, NEWS_TICK_MS);
    }

    function make(key) {
        const line = {};
        const node = document.createElement('div');
        node.className = 'toast toast-info toast-news';
        node.setAttribute('role', 'status');
        const go = document.createElement('button');
        go.type = 'button';
        go.className = 'toast-open';
        line.title = document.createElement('span');
        line.title.className = 'toast-title';
        line.text = document.createElement('span');
        line.text.className = 'toast-message';
        go.append(line.title, line.text);
        go.addEventListener('click', () => { const open = line.open; seen(key); if (open) open(); });
        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'toast-close';
        close.setAttribute('aria-label', 'Close');
        close.textContent = '×';
        close.addEventListener('click', () => seen(key));
        node.append(go, close);
        line.node = node;
        return line;
    }

    // A line waits for the person to come back, and while they are on it.
    function tick() {
        if (!inFront()) return;
        lines.forEach((line, key) => {
            if (line.node.matches(':hover') || line.node.contains(document.activeElement)) return;
            line.left -= NEWS_TICK_MS;
            if (line.left <= 0) seen(key);
        });
    }

    // Read, opened or closed: the line about it goes.
    function seen(key) {
        const line = lines.get(key);
        if (!line) return;
        lines.delete(key);
        line.node.remove();
        if (!lines.size) { clearInterval(ticking); ticking = null; }
    }

    // What came while the live connection was gone: one line for all of it, chats and rooms together. ``open`` leads to
    // the page that told the most.
    let missed = null;
    function away(section, n, open) {
        if (!lines.has('away')) missed = new Map();
        missed.set(section, { n, open });
        let sum = 0;
        let most = null;
        missed.forEach((m) => { sum += m.n; if (!most || m.n > most.n) most = m; });
        news({ key: 'away', title: 'While you were away', open: most.open,
               text: sum === 1 ? '1 new message' : `${written(sum)} new messages` });
    }

    // ------------------------------------------------------------------ the sound of something new
    //
    // Two soft notes (static/js/sounds.js) for a message, for something given to the person and for an approval that
    // waits for them. Not for what they are looking at, muted or wrote themselves: whoever calls chime knows that.
    // Over all the browser's tabs together one sound in SOUND_EVERY_MS, from one tab: the one in front, else one of
    // the others. None in a call or while one rings, and none before the person has pressed something in the tab;
    // what found no sound is not played later.

    const SOUND_KEY = 'dockvault.sound';                // 'off': turned off in this browser; else on
    const PLAYED_KEY = 'dockvault.sound.played';        // when any tab last played
    const SOUND_EVERY_MS = 3000;
    const NOT_IN_FRONT_MS = 150;                        // what a tab not in front waits
    // Held by a tab for as long as what they say is true, so a tab that crashes lets them go (Web Locks). Without
    // them (a page not served over https) each tab knows only about itself.
    const FRONT = 'dockvault.front';
    const CALL = 'dockvault.call.';
    const SOUND = 'dockvault.sound';
    const mine = new Map();     // what this tab holds: the name, and what lets it go
    let played = 0;

    function stored(key) { try { return localStorage.getItem(key); } catch (_) { return null; } }
    function store(key, value) { try { localStorage.setItem(key, value); } catch (_) { /* this page only */ } }

    let switched = null;        // the switch, where the browser keeps nothing
    function soundOn() { return (stored(SOUND_KEY) || switched) !== 'off'; }
    function setSound(on) { switched = on ? 'on' : 'off'; store(SOUND_KEY, switched); }

    function hold(name, on) {
        if (on === mine.has(name)) return;
        if (!on) { mine.get(name)(); mine.delete(name); return; }
        let letGo;
        const until = new Promise((done) => { letGo = done; });
        mine.set(name, letGo);
        if (navigator.locks) navigator.locks.request(name, { mode: 'shared' }, () => until).catch(() => {});
    }

    // ``kind`` 'two' or 'group': this tab has a call, or one rings here (static/js/calls.js, static/js/group_calls.js).
    function inCall(kind, on) { hold(CALL + kind, !!on); }

    let someone = false;        // signed in
    function front() { hold(FRONT, someone && inFront()); }

    // ``noticed``: a notice of the browser's tells of it too (a message), with the system's own sound, when no page of
    // the person's is in front.
    async function chime({ noticed = false } = {}) {
        if (!soundOn()) return;
        // The tab can make a sound: the person has pressed something in it.
        if (navigator.userActivation && !navigator.userActivation.hasBeenActive) return;
        const audio = window.Sounds && window.Sounds.context();
        if (!audio || audio.state !== 'running') return;
        const here = inFront();
        if (noticed && !here && window.Push && window.Push.on()) return;
        if (!here) await new Promise((done) => { setTimeout(done, NOT_IN_FRONT_MS); });
        if (!navigator.locks) { if (!held(Array.from(mine.keys()), here)) play(); return; }
        try {
            await navigator.locks.request(SOUND, { ifAvailable: true }, async (got) => {
                if (!got) return;
                const all = (await navigator.locks.query()).held.map((lock) => lock.name);
                if (!held(all.concat(Array.from(mine.keys())), here)) play();
            });
        } catch (_) { /* no sound */ }
    }

    // In a call in any tab; or, for a tab not in front, another is: that one plays, or knows why not.
    function held(names, here) {
        return names.some((name) => name.startsWith(CALL) || (!here && name === FRONT));
    }

    function play() {
        const now = Date.now();
        const last = Math.max(played, Number(stored(PLAYED_KEY)) || 0);
        if (last <= now && now - last < SOUND_EVERY_MS) return;
        played = now;
        store(PLAYED_KEY, String(now));
        window.Sounds.cue('message');
    }

    window.addEventListener('dockvault:signed-in', () => { someone = true; front(); });
    ['focus', 'blur'].forEach((type) => window.addEventListener(type, front));
    document.addEventListener('visibilitychange', front);
    window.addEventListener('pagehide', () => { hold(FRONT, false); });

    window.Live = { setCount, named, badge, inFront, news, seen, away, flash, reset, chime, inCall, soundOn, setSound };
})();
