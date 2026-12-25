/*
 * What live updates show outside the page they are about: the numbers in the side menu, their sum where the menu does
 * not show, one short line for something new, and its sound; whether a person is there at all (inFront, there) and
 * works in the vault (working), and which of the browser's tabs a call rings in (ring). The pages that count
 * (static/js/chat.js, static/js/rooms.js, static/js/compliance.js) say what the server last answered; nothing here
 * counts by itself, and nothing here asks the server.
 */
(function () {
    'use strict';

    const MOST = 99;
    const counts = {};          // by section, as last set
    let marked = false;         // What's new has something for this person: a dot, and no number

    // What a number is written as, everywhere one is shown.
    function written(n) { return n > MOST ? `${MOST}+` : String(n); }

    // The number beside ``section`` in the side menu (#nav-<section>-count), 0 for none. ``title`` explains it.
    function setCount(section, n, title) {
        const count = Math.max(0, Math.floor(Number(n) || 0));
        counts[section] = count;
        const at = document.getElementById(`nav-${section}-count`);
        if (at) {
            at.hidden = !count;
            write(at, count ? written(count) : '');
            at.title = count && title ? title : '';
        }
        drawTotal();
        if (window.Push && typeof window.Push.counted === 'function') window.Push.counted(section, count);
    }

    function total() { return Object.values(counts).reduce((sum, n) => sum + n, 0); }

    // What stands in something that is pressed is not written anew under the press (static/js/follow.js, words).
    function write(node, said) {
        if (window.Follow) window.Follow.words(node, said); else if (node.textContent !== said) node.textContent = said;
    }

    // Where the menu does not show its numbers: a dot on each button that opens it or leads back to it (.menu-dot),
    // whose spoken name says the sum (named), and the sum before the tab's title.
    function drawTotal() {
        const n = total();
        document.querySelectorAll('.menu-dot').forEach((dot) => { dot.hidden = !n && !marked; });
        drawTitle();
        window.dispatchEvent(new CustomEvent('dockvault:counts'));
    }

    // The spoken name of such a button.
    function named(label) {
        const n = total();
        return (n ? `${label}, ${written(n)} new` : label) + (marked ? ". What's new has news." : '');
    }

    // The same dot for What's new (static/js/whats-new.js): nothing is counted for it, and the tab's title does not
    // change.
    function mark(on) {
        marked = !!on;
        drawTotal();
    }

    // Signed out: nothing is new to nobody.
    function reset() {
        marked = false;
        Object.keys(counts).forEach((section) => setCount(section, 0));
        Array.from(lines.keys()).forEach(drop);
        flash(null);
        ring(false);
        someone = false;
        handAt = 0;
        pointed = false;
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
        if (there) { write(there, written(n)); return; }
        const made = document.createElement('span');
        made.className = cls;
        made.textContent = written(n);
        host.appendChild(made);
    }

    // ------------------------------------------------------------------ in front of a person

    // A vault left open on an empty desk is in front of nobody: a page counts only for USED_MS after somebody last used
    // it (a key, a press, the pointer moved, the wheel, text that came in without a key, as dictated), and while it has
    // a call, in which people sit still. Opening the page, coming back to its tab or window, is use too. What happens
    // in a preview's frame never reaches the page, so with the keys in one it counts for FRAME_MS. When that was stays
    // in this page: it is not stored, not sent and not shown to anybody, and whether the person shows as online does
    // not hang on it.
    const USED_MS = 3 * 60 * 1000;
    const FRAME_MS = 5 * 60 * 1000;
    const talking = new Set();      // the kinds of call this page has, a ringing one not among them
    let usedAt = Date.now();
    let resting = null;             // the look at whether the page is still used
    let pointer = null;             // where the pointer was: the page moving under a still one is no use of it
    const NOBODY = 'false false';   // as turned() writes it: neither in front of the person nor with them in a call
    let wasThere = null;

    function lasts() {
        const at = document.activeElement;
        return at && at.tagName === 'IFRAME' ? FRAME_MS : USED_MS;
    }

    function usedLately() {
        const since = Date.now() - usedAt;
        return talking.size > 0 || (since >= 0 && since < lasts());
    }

    // The person has this tab before them: it shows, has the keys and is used.
    function atHand() { return document.visibilityState === 'visible' && document.hasFocus() && usedLately(); }

    // "Show me" of What's new points at something (static/js/whats-new.js): the page of it opened by itself, on the
    // last conversation, say, and lies dimmed behind the pointer.
    let pointed = false;

    function point(on) {
        if (pointed === !!on) return;
        pointed = !!on;
        turned();
    }

    // In front of the person: at hand, and not only pointed at. A conversation counts as read, and a line of news as
    // seen, only then.
    function inFront() { return atHand() && !pointed; }

    // The person is at this page, so their devices stay silent (static/js/push.js tells the server): it is at hand, and
    // in a call also while they work in a window beside it.
    function there() { return atHand() || (document.visibilityState === 'visible' && talking.size > 0); }

    // Whether somebody works in the vault here: signed in, the page shows and has the keys, and a hand did something in
    // it as lately as above. The session warning renews for them without a question (static/js/session-watch.js), so
    // this asks for more than being at hand: neither a call nor a sound, neither a page just opened nor one the system
    // gave the focus shows a hand; nor does a key that something lies on, or a pointer that a table's tremble moves by a
    // point or two (byHand, below). handLately: the hand alone, wherever the keys are now. ``most``: no longer ago than
    // that, in ms.
    let handAt = 0;

    function handLately(most) {
        const since = Date.now() - handAt;
        return someone && since >= 0 && since < Math.min(lasts(), most > 0 ? most : Infinity);
    }

    function working(most) {
        return handLately(most) && document.visibilityState === 'visible' && document.hasFocus();
    }

    // The session is renewed for it before it runs low (static/js/session-watch.js).
    function byHand() {
        handAt = Date.now();
        used();
        if (window.SessionWatch && typeof window.SessionWatch.atHand === 'function') window.SessionWatch.atHand();
    }

    function used() {
        const lately = usedLately();
        usedAt = Date.now();
        if (resting === null) resting = setTimeout(rest, USED_MS + 100);
        if (lately) return;
        // Nobody was here until now, whatever was last said: a computer that slept stops the timer that would have.
        wasThere = NOBODY;
        turned();
    }

    function rest() {
        resting = null;
        const most = lasts();
        const left = usedAt + most - Date.now();
        if (left > 0 && left <= most) resting = setTimeout(rest, left + 100);
        turned();
    }

    // A call rang on this page and nobody answered it (static/js/calls.js): nobody is there, from now until the page
    // is used again, so what the call leaves in an open conversation is not taken for read.
    function nobody() {
        usedAt = handAt = 0;
        turned();
    }

    // Said to the page whenever the person came to it or left it: push.js tells the server, chat.js reads what shows.
    function turned() {
        front();
        const now = `${inFront()} ${there()}`;
        if (now === wasThere) return;
        wasThere = now;
        window.dispatchEvent(new CustomEvent('dockvault:front'));
    }

    // Only what a person did (isTrusted): a click or a text put in by a script is none. The focus says nothing, as the
    // page moves it by itself, for one when a conversation is drawn anew.
    //
    // A key held down is a hand as it goes down and not while it stays: something may lie on it. What the page gets of
    // it meanwhile (the key again and again, the letters it writes, the button it presses) counts as use, as before.
    let heldKey = false;
    ['keydown', 'pointerdown', 'wheel', 'click', 'input'].forEach((type) => {
        window.addEventListener(type, (event) => {
            if (!event.isTrusted) return;
            if (type === 'keydown') heldKey = !!event.repeat;
            else if (type === 'pointerdown' || type === 'wheel') heldKey = false;
            if (heldKey) used(); else byHand();
        }, { capture: true, passive: true });
    });
    window.addEventListener('keyup', () => { heldKey = false; }, { capture: true, passive: true });
    window.addEventListener('blur', () => { heldKey = false; });

    // A pointer that moved is use; a hand moved it when it went further than a tremble in a moment.
    const TREMBLE_PX = 10;
    const MOMENT_MS = 2000;
    let movedFrom = null;       // { x, y, at }: where it was as the moment began
    window.addEventListener('pointermove', (event) => {
        if (!event.isTrusted) return;
        const { screenX: x, screenY: y } = event;
        const at = `${x},${y}`;
        const moved = pointer !== null && pointer !== at;
        pointer = at;
        if (!moved && movedFrom) return;
        const now = Date.now();
        if (!movedFrom || now - movedFrom.at > MOMENT_MS || now < movedFrom.at) movedFrom = { x, y, at: now };
        if (Math.hypot(x - movedFrom.x, y - movedFrom.y) > TREMBLE_PX) {
            movedFrom = { x, y, at: now };
            byHand();
        } else if (moved) used();
    }, { capture: true, passive: true });
    window.addEventListener('focus', () => { used(); turned(); });
    window.addEventListener('blur', turned);
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') used();
        turned();
    });

    // ------------------------------------------------------------------ something new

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
            if (lines.size > NEWS_MOST) drop(lines.keys().next().value);
        }
        write(line.title, title);
        write(line.text, text);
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
        go.addEventListener('click', () => { const open = line.open; drop(key); if (open) open(); });
        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'toast-close';
        close.setAttribute('aria-label', 'Close');
        close.textContent = '×';
        close.addEventListener('click', () => drop(key));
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
            if (line.left <= 0) drop(key);
        });
    }

    // Read, here or on another of the person's devices: the line about it goes, and so do this device's notices of it
    // (static/js/push.js). ``upTo`` is the number of the last message read, where one is known: a notice of a newer one
    // stays. ``looked``: the person has it before them, which takes the notice of a call nobody answered away too.
    function seen(key, upTo, looked) {
        drop(key);
        if (window.Push && typeof window.Push.seen === 'function') window.Push.seen(key, upTo, looked);
    }

    // The line goes: read, opened, closed, or there long enough.
    function drop(key) {
        const line = lines.get(key);
        if (!line) return;
        lines.delete(key);
        line.node.remove();
        if (!lines.size) { clearInterval(ticking); ticking = null; }
    }

    // How many new messages and missed calls, in words. ``n``: both together, ``calls``: how many of them are calls.
    function newWords(n, calls) {
        const messages = n - calls;
        const parts = [];
        if (messages) parts.push(messages === 1 ? '1 new message' : `${written(messages)} new messages`);
        if (calls) parts.push(calls === 1 ? '1 missed call' : `${written(calls)} missed calls`);
        return parts.join(' and ');
    }

    // The same for one conversation, where a single one needs no number.
    function oneNew(n, calls) {
        if (n !== 1) return newWords(n, calls);
        return calls ? 'Missed call' : 'New message';
    }

    // What came while the live connection was gone: one line for all of it, chats and rooms together. ``open`` leads to
    // the page that told the most.
    let missed = null;
    function away(section, n, calls, open) {
        if (!lines.has('away')) missed = new Map();
        missed.set(section, { n, calls, open });
        let sum = 0;
        let called = 0;
        let most = null;
        missed.forEach((m) => { sum += m.n; called += m.calls; if (!most || m.n > most.n) most = m; });
        news({ key: 'away', title: 'While you were away', open: most.open, text: newWords(sum, called) });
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

    // ``kind`` 'two' or 'group': this tab has a call (``has``), or one rings here (static/js/calls.js,
    // static/js/group_calls.js).
    function inCall(kind, on, has) {
        hold(CALL + kind, !!on);
        if (!!has === talking.has(kind)) return;
        if (has) talking.add(kind); else talking.delete(kind);
        hold(TALK, talking.has('two'));
        if (!talking.size) used();          // whoever just hung up is there
        turned();
    }

    let someone = false;        // signed in
    function front() { hold(FRONT, someone && atHand()); }

    // ------------------------------------------------------------------ the ring of a call
    //
    // Every tab shows a call that comes in; one of them rings. A tab can ring once the person has pressed something in
    // it (static/js/sounds.js), and rings while it holds RING, which one tab at a time does: the one in front asks for
    // it at once, the others a moment later. Closed or crashed, it lets go and the next tab rings on. None rings while
    // a tab is in a call between two people, as that tab does not.
    const RING = 'dockvault.ring';
    const TALK = 'dockvault.talking';       // held by a tab in such a call
    const RING_LOOK_MS = 300;               // between two looks at whether this tab may ring
    const RING_BEHIND_MS = 400;             // what a tab not in front waits: a busy one in front hears of it later
    let ringing = null;                     // this tab wants to ring: {over, sounds, stop, stopped}

    function ring(on) {
        if (!on) {
            const one = ringing;
            ringing = null;
            if (!one) return;
            one.over = true;
            one.stop();
            if (one.sounds) window.Sounds.quiet();
            return;
        }
        if (ringing) return;
        const one = { over: false, sounds: false };
        one.stopped = new Promise((done) => { one.stop = done; });
        ringing = one;
        ringInTurn(one).catch(() => { if (!one.over) sound(one); });
    }

    function sound(one) { one.sounds = true; window.Sounds.cue('ring'); }

    async function ringInTurn(one) {
        const wait = (ms) => new Promise((done) => { setTimeout(done, ms); });
        const audio = window.Sounds.context();      // woken by the next press where the page may make no sound yet
        while (!one.over && !(await mayRing(audio))) await wait(RING_LOOK_MS);
        if (!one.over && !atHand()) await wait(RING_BEHIND_MS);
        if (one.over) return;
        if (!navigator.locks) { sound(one); return; }
        const asked = Date.now();
        await navigator.locks.request(RING, async () => {
            // After another tab: it stopped, most likely because the call is over, which this one hears in a moment.
            if (Date.now() - asked > NOT_IN_FRONT_MS) await wait(RING_LOOK_MS);
            if (one.over) return;
            sound(one);
            await one.stopped;
        });
    }

    async function mayRing(audio) {
        if (!audio || audio.state !== 'running') return false;
        if (!navigator.locks) return true;
        return !(await navigator.locks.query()).held.some((lock) => lock.name === TALK);
    }

    // ``noticed``: a notice of the browser's tells of it too (a message), with the system's own sound, when no page of
    // the person's is in front.
    async function chime({ noticed = false } = {}) {
        if (!soundOn()) return;
        // The tab can make a sound: the person has pressed something in it.
        if (navigator.userActivation && !navigator.userActivation.hasBeenActive) return;
        const audio = window.Sounds && window.Sounds.context();
        if (!audio || audio.state !== 'running') return;
        const here = atHand();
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

    window.addEventListener('dockvault:signed-in', () => { someone = true; used(); turned(); });
    window.addEventListener('pagehide', () => { hold(FRONT, false); });

    window.Live = {
        setCount, mark, named, badge, inFront, there, working, handLately, nobody, point, pointing: () => pointed, news,
        seen, away, oneNew, flash,
        reset, chime, inCall, ring, soundOn, setSound,
    };
})();
