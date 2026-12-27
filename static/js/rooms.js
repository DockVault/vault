/* Secure rooms (app/core/rooms.py): the Rooms page, and the page an invitation's link opens.
 *
 * The page asks the server for everything and decides nothing about who may do what: a control is offered from the
 * room's answer (the caller's role there), and the server refuses whatever it does not allow, with words shown as a
 * notice. Every text the server sends is put in with textContent. A channel's messages are the chat's own view
 * (static/js/chat.js mountChannel); a room vault opens in the Files view (app.js openVault).
 */
(function () {
    'use strict';

    const R = {
        config: null,
        loading: null,
        // The room whose page is drawn, as GET /rooms/{id} answered it: set with the page, never before it. A control
        // acts on the room of the page it stands on (it is given it when it is drawn), never on this one.
        room: null,
        wanted: null,        // the room asked for from outside the page (want): {id, to}, until the page is opened
        generation: 0,       // a new one at each sign-out: an answer asked for before it is dropped
        tab: 'channels',
        channels: [],
        channelId: null,
        picked: false,       // on a phone: a channel was picked from the list, so the channel shows, not the list
        members: [],
        // The new messages in one's rooms, as the server last counted them (GET /rooms/unread): by channel,
        // {room, unread, calls (how many of them are missed calls), muted}; null until the first answer after a
        // sign-in, which is where counting starts.
        counts: null,
        countTimer: null,
        countFailed: 0,      // counts not given in a row (too busy, no connection): each is asked for again, later
        countDue: 0,         // when the count planned (countTimer) is asked for
        countDraw: Math.random(), // where in its spread this page asks the next count (firstWait), drawn for each count
        sizes: new Map(),    // how many people each room has (the count's answer, the list), for firstWait
        counting: false,
        countAgain: false,
        countedAt: 0,        // when it was last asked
        readAt: new Map(),   // when a channel was last read here, by its id
        names: new Map(),    // a channel's name and its room's, for a line about it: {room, text} by the channel's id
        away: false,         // the live connection was gone: what grew meanwhile is told in one line
        changed: new Set(),  // rooms something changed in (its people, its name, its state) since the last answer
        byMe: new Set(),     // of those, the ones this account changed itself, here or in another tab
        turn: 0,             // counts what was asked to be shown (the list, a room): an answer to an earlier one is dropped
        asked: null,         // what is on its way: a room, {id, to, kept} as openRoom was asked for it; or the list of
                             // rooms (every room, for an administrator), with no id
        leaving: null,       // what was done to the page for it (leave): how to take it back, and where the focus was
        follows: 0,          // counts the readings of what is on the page already, each with its number, and the number
        followed: 0,         // of the latest one drawn: an answer to an earlier one that comes after it is dropped
        missed: false,       // the live connection was gone, and the page has not been looked at again since
        followTimer: null,   // what changed is put off (a dialog is open): when it is tried again
        mine: 0,             // the number of the reading after a change made here, which is drawn whatever it says
        from: null,          // what the open tab, or the list, was drawn from (seen, cardsOf): the same is not drawn
                             // again
        said: null,          // the change a page being filled in says a line about
        drawn: new WeakMap(),    // a field on the page, and the value it was drawn with (edited)
        given: null,         // the control a redrawn page gave the focus to, until something is pressed (filling)
        wrote: 0,            // how often the message box was gone to or typed in (newChannel)
        pressed: 0,          // until when a press on the page may still be going on (pressing)
        lost: false,         // the last count of new messages no longer names the room on the page
        tries: 0,            // how often what changed could not be read, one after another
        laterTimer: null,
        lookedAt: 0,         // when it was last asked whether rooms are on again (lookAgain)
        view: null,          // the open channel's messages (static/js/chat.js), for its search
    };

    // ------------------------------------------------------------------ small helpers

    function api(path, options) {
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function post(path, body, method) {
        return api(path, { method: method || 'POST', body: JSON.stringify(body || {}) });
    }

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function btn(cls, text, onClick, label) {
        const b = el('button', cls, text);
        b.type = 'button';
        if (label) b.setAttribute('aria-label', label);
        if (onClick) b.addEventListener('click', onClick);
        return b;
    }

    function icon(name) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    // An empty page or list, as the Chats page has them: a picture, a title, a line, and what to do next.
    function emptyState(iconName, title, line, actions) {
        const box = el('div', 'rooms-empty');
        const art = el('div', 'rooms-empty-art');
        art.appendChild(icon(iconName));
        box.append(art, el('p', 'rooms-empty-title', title));
        if (line) box.appendChild(el('p', 'rooms-empty-sub', line));
        if (actions && actions.length) {
            const row = el('div', 'rooms-empty-actions');
            actions.forEach((a) => row.appendChild(a));
            box.appendChild(row);
        }
        return box;
    }

    // A phone shows a room's channel list and a channel in turns, as the Chats page does its conversations.
    const PHONE = window.matchMedia ? window.matchMedia('(max-width: 760px)') : null;
    function phone() { return !!(PHONE && PHONE.matches); }
    if (PHONE && PHONE.addEventListener) {
        // Across the phone's width (a phone turned, a window resized), the channels show in turns or side by side.
        // An open channel is kept as it is, with what is being written in it: only which half shows changes, in CSS,
        // as on the Chats page. Only the list alone (a phone's, before a channel is picked) is drawn again.
        PHONE.addEventListener('change', () => {
            const section = document.getElementById('rooms-section');
            if (!R.room || R.tab !== 'channels' || !section || !section.classList.contains('active')) return;
            if (R.asked) return;                             // what is on its way is drawn for the width there is then
            const split = page() && page().querySelector('.rooms-split');
            if (split && split.querySelector('.rooms-channel .chat-conv')) {
                R.picked = true;
                split.classList.add('is-picked');
                split.querySelectorAll('.rooms-channel-item').forEach((b) => {
                    const on = b.dataset.channel === String(R.channelId);
                    b.classList.toggle('active', on);
                    if (on) b.setAttribute('aria-current', 'true'); else b.removeAttribute('aria-current');
                });
                remember();
                return;
            }
            openRoom(R.room.id);
        });
    }

    // The channel's frame takes the height the window has below the room's head and tabs (static/css/rooms.css):
    // where its top is, measured, since a long room name or its chips wrap the head onto more lines; and the page's
    // own margin below it, which each look of the app sets.
    function fitFrame() {
        const split = page() && page().querySelector('.rooms-split');
        if (!split || !split.offsetParent) return;       // not on the page, or the Rooms page not shown
        const main = split.closest('.main-content');
        const top = split.getBoundingClientRect().top + (document.scrollingElement || document.documentElement).scrollTop
            + (main ? main.scrollTop : 0);
        split.style.setProperty('--rooms-frame-top', `${Math.max(0, Math.round(top))}px`);
        const below = main ? parseFloat(getComputedStyle(main).paddingBottom) || 0 : 0;
        split.style.setProperty('--rooms-frame-bottom', `${Math.round(below) + 8}px`);
    }
    // Measured again when anything above it moves: the window's size, or the page or the room's head growing (a
    // notice shown above, a head that wraps), once a frame.
    let refitting = false;
    function refit() {
        if (refitting) return;
        refitting = true;
        requestAnimationFrame(() => { refitting = false; fitFrame(); });
    }
    window.addEventListener('resize', refit);
    if (window.ResizeObserver) {
        const watch = new ResizeObserver(refit);
        watch.observe(document.body);
        const main = document.querySelector('.main-content');
        if (main) watch.observe(main);
    }

    // ``room``: whose room it is about. Said once its page is no longer the one in front of the person, it is named.
    function fail(e, fallback, room) {
        if (typeof showToast === 'function') showToast(about(room, (e && e.message) || fallback), 'error');
    }

    function done(text, room) {
        if (typeof showToast === 'function') showToast(about(room, text), 'success');
    }

    function about(room, text) { return !room || onPage(room) ? text : `${called(room)}: ${text}`; }

    // The room's name as a dialog or a line says it: which room is meant is read there, not on the page behind it.
    function called(room) { return `"${latest(room).name}"`; }

    // Whether the room's page is the one in front of the person, and stays so (nothing else is on its way).
    function onPage(room) { return !!R.room && R.room.id === room.id && !R.asked && sectionOpen(); }

    // An answer has come: whether the person has gone on since ``turn``, the R.turn of their press. They have opened,
    // or asked for, something else here, or gone to another page of the app. What was made for them stays made, but
    // nothing takes them away from where they are, and no question opens over it.
    function goneOn(turn) { return turn !== R.turn || !sectionOpen(); }

    // Nor does a question open over another one.
    function tooLate(turn) { return goneOn(turn) || dialogOpen(); }

    function page() { return document.getElementById('rooms-root'); }

    function enc(id) { return encodeURIComponent(String(id)); }

    function roleName(role) {
        return { admin: 'Admin', manager: 'Manager', member: 'Member' }[role] || String(role || '');
    }

    function size(n) {
        if (!n) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = n;
        let i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
        return `${v.toFixed(v < 10 && i ? 1 : 0)} ${units[i]}`;
    }

    // The signed-in account's id (app.js currentUser).
    function myId() {
        return (typeof currentUser !== 'undefined' && currentUser && currentUser.id) ? String(currentUser.id) : null;
    }

    // The room and channel open, kept in this tab's storage so a refresh (or Back from one of the room's vaults, after
    // one) comes back to them: their ids only, with the account's, and dropped at sign-out and on leaving the room.
    const KEPT = 'dv_room';

    function remember() {
        try {
            if (R.room && myId()) {
                sessionStorage.setItem(KEPT, JSON.stringify({ user: myId(), room: R.room.id, tab: R.tab,
                    channel: R.channelId, picked: !!R.picked }));
            } else sessionStorage.removeItem(KEPT);
        } catch (_) { /* storage refused: a refresh shows the list */ }
    }

    function remembered() {
        try {
            const kept = JSON.parse(sessionStorage.getItem(KEPT) || 'null');
            if (!kept || !kept.room || !kept.user || kept.user !== myId()) return null;
            return { id: kept.room, kept: true,
                     to: { tab: kept.tab || 'channels', channel: kept.channel || null, picked: !!kept.picked } };
        } catch (_) { return null; }
    }

    function forget() {
        try { sessionStorage.removeItem(KEPT); } catch (_) { /* nothing kept */ }
    }

    function manages(room) { return room.role === 'admin' || room.role === 'manager'; }
    function adminHere(room) { return room.role === 'admin' && !!R.config && !R.config.external; }

    // The same room as it was last read: a page that stayed as it was drawn holds an earlier answer about it.
    function latest(room) { return R.room && R.room.id === room.id ? R.room : room; }

    // A question about a room, or about a channel of it, made by ``words`` from their names: {text, title, act}, and
    // ``typed`` when the name is to be typed. Somebody may rename either while it stands, and behind a question the
    // page does not follow. So the names are read again at the press, and with a new one the question is asked once
    // more: nobody answers for a name that is gone. What cannot be read is taken as it was.
    async function sure(room, words, channel) {
        const { turn } = R;
        let names = [latest(room).name, channel ? channelName(channel) : null];
        for (let changed = ''; ; changed = 'Somebody changed the name meanwhile. ') {
            const { text, title, act, typed = null } = words(...names);
            if (!await showConfirm(changed + text, title, typed, act)) return false;
            const now = await namesNow(room, channel, names);
            if (now.every((name, i) => name === names[i]) || tooLate(turn)) return true;
            names = now;
        }
    }

    async function namesNow(room, channel, names) {
        try {
            const [is, channels] = await Promise.all([api(`/rooms/${enc(room.id)}`),
                channel ? READ.channels(room) : []]);
            const same = channel && channels.find((c) => c.id === channel.id);
            return [is.name, same ? channelName(same) : names[1]];
        } catch (_) { return names; }
    }

    // ------------------------------------------------------------------ starting, and the guest's app

    // An account from outside the vault reaches nothing but its rooms and its own account: the rest of the side
    // menu is hidden (html[data-guest], static/css/rooms.css), and it lands on the Rooms page.
    function guestShell(on) {
        document.documentElement.toggleAttribute('data-guest', !!on);
    }

    // Such an account while rooms are turned off, as always on a personal vault: there is nothing here for it. Rooms
    // stays in the menu then, and its page says so (openPage).
    function turnedOff() {
        const c = R.config;
        return !!c && !!c.guest_shell && !c.available && c.enabled === false && !isScopedTemp;
    }

    // The menu as the vault's answer has it. Only the rooms in it for someone from outside while the vault gives them
    // nothing else (externals_only_through_rooms): the server says so; the role alone does not.
    function showMenu() {
        navShow('rooms', !!(R.config && R.config.available) || turnedOff());
        guestShell(!!(R.config && R.config.guest_shell));
        if (typeof reconcileNavGroupLabels === 'function') { try { reconcileNavGroupLabels(); } catch (_) {} }
    }

    // Rooms may be on again. Nothing tells a page of that, so whoever is told they are off has it asked at every look:
    // they come back to the page or press Rooms, the live connection was gone, and once a minute with the bell's number
    // (app.js, startNotifPoll). Then the page shows their rooms, as after a sign-in.
    const LOOK_EVERY_MS = 1000;

    async function lookAgain() {
        if (!turnedOff() || document.visibilityState !== 'visible' || Date.now() - R.lookedAt < LOOK_EVERY_MS) return;
        R.lookedAt = Date.now();
        const generation = R.generation;
        let config;
        try { config = await api('/rooms/config'); } catch (_) { return; }       // the next look asks again
        if (generation !== R.generation || !config || !turnedOff()) return;
        R.config = config;
        if (turnedOff()) return;
        showMenu();
        countSoon(0);
        if (window.TopSearch) window.TopSearch.start();      // and with it the chat, which holds the rooms' channels
        if (!sectionOpen()) return;
        if (config.available) openPage(); else navigateToSection('dashboard');
    }
    window.addEventListener('dockvault:front', lookAgain);

    async function start() {
        if (R.loading) return R.loading;
        const generation = R.generation;
        R.loading = (async () => {
            let config = null;
            let again = false;
            try { config = await api('/rooms/config'); } catch (e) {
                again = askAgainForSession('rooms', e, () => { if (!R.config) start(); });
            }
            if (generation !== R.generation) return;     // signed out meanwhile: the answer was another account's
            if (again) { waitForRooms(); return; }
            R.config = config;
            R.lookedAt = Date.now();
            const ok = !!(R.config && R.config.available);
            showMenu();
            const waited = R.waited;
            R.waited = false;
            // More than the rooms after all: from the wait for them back to where a sign-in lands.
            if (waited && ok && !R.config.guest_shell && waitingHere()) navigateToSection('dashboard');
            // Whoever still waits in Rooms gets the page now; whoever has gone elsewhere stays there.
            if (typeof navDecided === 'function') { try { navDecided('rooms'); } catch (_) {} }
            if (ok) countSoon(0);
            const lands = (ok ? R.config.guest_shell : turnedOff()) && !waited;
            if (lands && typeof navigateToSection === 'function') navigateToSection('rooms');
        })().finally(() => { if (generation === R.generation) R.loading = null; });
        return R.loading;
    }

    // The vault was busy and is asked again. Somebody from outside may have nothing here but the rooms: until the
    // answer says otherwise the rest of the menu is hidden, and the Rooms page waits for it (app.js,
    // navOpenWhileDeciding).
    function waitForRooms() {
        if (R.waited || typeof currentUser === 'undefined' || !currentUser || currentUser.role !== 'external') return;
        guestShell(true);
        if (waitingHere() || typeof navigateToSection !== 'function') return;
        R.waited = true;
        navigateToSection('rooms');         // which says that the vault is busy
    }

    function waitingHere() {
        const here = document.getElementById('rooms-section');
        return !!here && here.classList.contains('active') && here.getAttribute('aria-busy') === 'true';
    }

    // Whether the vault gives this person the rooms alone. Not known (no answer) counts as no.
    async function alone() {
        if (R.loading || !R.config) await start();
        return !!(R.config && R.config.guest_shell);
    }

    function reset() {
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        R.generation += 1;
        R.turn += 1;
        arrived();
        unsay();
        R.view = null;
        R.loading = null;
        R.waited = false;
        R.config = null;
        R.lookedAt = 0;
        R.room = null;
        R.wanted = null;
        R.channels = [];
        R.channelId = null;
        R.picked = false;
        R.members = [];
        R.tab = 'channels';
        forgetCounts();
        forget();
        guestShell(false);
        const root = page();
        if (root) root.replaceChildren();
        navShow('rooms', false);
    }

    // ------------------------------------------------------------------ how much is new, on every page

    // A frame says only that something changed. The first is asked about after COUNT_FIRST_MS, so a few at once are one
    // question, and a steady stream at most once every COUNT_EVERY_MS.
    const COUNT_FIRST_MS = 400;
    const COUNT_EVERY_MS = 2000;
    // Everybody in a room is told of a message at the same moment. Whoever is not looking at that room asks after a
    // random wait, longer the more people it has, so that the pages of a large room do not all ask at once; a room of
    // up to about ten after COUNT_FIRST_MS. The count's answer says how many each room has. Until the first answer
    // has come the page knows nothing, as every page in a large room just after a restart: 0.4 to 3 s
    // (SPREAD_UNKNOWN_MS). After it, a room it does not know of asks after COUNT_FIRST_MS.
    const SPREAD_EACH_MS = 40;
    const SPREAD_MOST_MS = 8000;
    const SPREAD_UNKNOWN_MS = 3000;
    // A count the vault did not give (too busy, or no connection) is asked for again: after 2 to 4 seconds, then twice
    // that, and so on, five times at most. After the last of them the next change asks.
    const AGAIN_MS = 2000;
    const AGAIN_TIMES = 5;
    const FOLLOW_AT_MOST_MS = 60000;
    const FOLLOW_AFTER_MS = 300;     // how soon what was put off under a dialog is tried again
    const READ_SETTLES_MS = 1000;    // a reading here may still be on its way to the server for this long

    // How long after a change in ``room`` its count is asked for (SPREAD_EACH_MS).
    function firstWait(room) {
        const id = String(room);
        if (lookingAt(id)) return COUNT_FIRST_MS;
        const open = R.room && String(R.room.id) === id && typeof R.room.members === 'number';
        const people = open ? R.room.members : R.sizes.get(id);
        const unknown = R.counts ? COUNT_FIRST_MS : SPREAD_UNKNOWN_MS;
        const most = people === undefined ? unknown : Math.min(SPREAD_MOST_MS, people * SPREAD_EACH_MS);
        // One draw for every change until the count goes: many messages in a room are as one, not the soonest of many.
        return most > COUNT_FIRST_MS ? COUNT_FIRST_MS + R.countDraw * (most - COUNT_FIRST_MS) : COUNT_FIRST_MS;
    }

    // How long to wait before the count that was not given for the ``n``th time is asked for again.
    function countLater(n) {
        return (1 + Math.random()) * AGAIN_MS * 2 ** (n - 1);
    }

    // A count that did not come: the vault was too busy, or the request did not get there. Not a refusal.
    function notGiven(e) {
        return !e || !e.status || e.status === 429 || e.status >= 500;
    }

    function countSoon(first) {
        if (!R.config || !R.config.available) return;
        if (R.counting) { R.countAgain = true; return; }
        const wait = Math.max(first === undefined ? COUNT_FIRST_MS : first, R.countedAt + COUNT_EVERY_MS - Date.now());
        // One planned already is the one question, but sooner for a change that is to be asked about sooner. One
        // planned after a count that was not given stays as it is.
        if (R.countTimer && (R.countFailed || R.countDue <= Date.now() + wait)) return;
        clearTimeout(R.countTimer);
        R.countDue = Date.now() + wait;
        R.countTimer = setTimeout(() => { R.countTimer = null; readCounts(); }, wait);
    }

    // The channels that were read here and left, whose reading the vault may not know yet as it is asked for numbers.
    function leftUntold() {
        return window.Chat && window.Chat.leftUntold ? window.Chat.leftUntold() : [];
    }

    // Rooms or channels drawn with the numbers the vault gave with them, counted before such a reading got there: the
    // page's own stand instead, until the next count.
    function ownCounts() {
        if (leftUntold().length) drawCounts();
    }

    async function readCounts() {
        const generation = R.generation;
        R.counting = true;
        R.countedAt = Date.now();
        leftUntold().forEach((id) => R.readAt.set(id, R.countedAt));
        R.countDraw = Math.random();
        const byMe = R.byMe;                             // what is changed from now on is for the next answer too
        R.byMe = new Set();
        let out = null;
        let given = true;
        try { out = await api('/rooms/unread'); } catch (e) { out = null; given = !notGiven(e); }
        if (generation !== R.generation) return;         // signed out meanwhile: the answer was another account's
        R.counting = false;
        const missed = R.away;
        if (out) takeCounts(out, byMe);
        else byMe.forEach((id) => R.byMe.add(id));
        follow(missed);
        R.countFailed = given ? 0 : R.countFailed + 1;
        // Not given: asked for again, which also answers what changed meanwhile; until then it is the one question
        // planned (countSoon).
        if (!given && R.countFailed <= AGAIN_TIMES) {
            R.countAgain = false;
            const wait = countLater(R.countFailed);
            R.countDue = Date.now() + wait;
            R.countTimer = setTimeout(() => { R.countTimer = null; readCounts(); }, wait);
            return;
        }
        if (!given) R.countFailed = 0;                   // the next change asks again
        if (R.countAgain) { R.countAgain = false; countSoon(); }
    }

    // The server's answer, against the one before: the numbers follow it up and down, and what grew where nobody is
    // looking is told once. The first answer is where counting starts, and tells nothing.
    function takeCounts(out, byMe) {
        const before = R.counts;
        const now = new Map();
        (out.rooms || []).forEach((room) => {
            if (typeof room.members === 'number') R.sizes.set(String(room.id), room.members);
        });
        (out.rooms || []).forEach((room) => (room.channels || []).forEach((c) => {
            // The channel being read shows nothing new while its reading is on its way to the server.
            const read = R.readAt.get(String(c.id));
            const late = read !== undefined && R.countedAt < read + READ_SETTLES_MS;
            if (late && c.unread) R.countAgain = true;       // counted before that reading arrived
            const unread = readHere(c.id) || late ? 0 : c.unread;
            now.set(String(c.id), { room: String(room.id), unread, calls: unread ? c.missed_calls || 0 : 0,
                                    muted: !!c.muted });
        }));
        R.counts = now;
        lookedLost(out.rooms || [], before, now);
        drawCounts();
        const away = R.away;
        R.away = false;
        if (!before || !window.Live) return;
        // Nothing on the page tells any longer of a channel or a room the person is not in.
        const still = new Set([...now.values()].map((c) => c.room));
        before.forEach((c, id) => {
            if (!now.has(id)) {
                window.Live.seen(`chat:${id}`);
                if (window.Chat && window.Chat.lost) window.Chat.lost(id);
            }
            if (!still.has(c.room)) window.Live.seen(`room:${c.room}`);
        });
        tellAdded(before, now, away, byMe);
        let grown = 0;
        let calls = 0;
        const which = [];
        now.forEach((c, id) => {
            if (!c.unread || c.muted) window.Live.seen(`chat:${id}`);        // read or muted, here or elsewhere
            const was = before.get(id);
            const more = was && !c.muted ? c.unread - was.unread : 0;
            if (more > 0) {
                grown += more;
                calls += Math.min(more, Math.max(0, c.calls - was.calls));
                which.push(id);
            }
        });
        if (!grown) return;
        if (away) window.Live.away('rooms', grown, calls, () => navigateToSection('rooms'));
        else which.forEach(tellNew);
    }

    // The count is also the server's word on where this person is. The room on the page, or its open channel, no longer
    // among them: the page is read again whether or not anything told of it, the room in spite of an open dialog.
    function lookedLost(rooms, before, now) {
        if (!R.room) return;
        const id = String(R.room.id);
        const channel = String(openChannelId());
        R.lost = !rooms.some((room) => String(room.id) === id);
        if (R.lost || (before && before.has(channel) && !now.has(channel))) R.changed.add(id);
    }

    // The room is on the page in front of the person: they see for themselves what changes in it.
    function lookingAt(room) {
        return !!R.room && String(R.room.id) === room && sectionOpen() && window.Live.inFront();
    }

    // Whether the Rooms page is the page shown.
    function sectionOpen() {
        const section = document.getElementById('rooms-section');
        return !!section && section.classList.contains('active');
    }

    // Rooms and channels that were not there before: someone added this person. Not the ones they made or joined
    // themselves (``byMe``), here or in another tab, nor a room they are looking at.
    function tellAdded(before, now, away, byMe) {
        const had = new Set([...before.values()].map((c) => c.room));
        const told = new Set();
        now.forEach((c, id) => {
            if (before.has(id) || byMe.has(c.room) || R.byMe.has(c.room) || told.has(c.room)) return;
            if (lookingAt(c.room)) return;
            told.add(c.room);
            tellOneAdded(c.room, had.has(c.room) ? id : null, away);
        });
    }

    async function tellOneAdded(room, channel, away) {
        const generation = R.generation;
        let text = channel ? 'You were added to a channel in a secure room' : 'You were added to a secure room';
        try {
            if (channel) text = `You were added to ${(await namesOf(channel, room)).text}`;
            else text = `You were added to ${(await api(`/rooms/${enc(room)}`)).name}`;
        } catch (_) { /* told without the names */ }
        if (generation !== R.generation || !R.counts || ![...R.counts.values()].some((c) => c.room === room)) return;
        if (lookingAt(room) || R.byMe.has(room)) return;    // opened meanwhile, or their own doing after all
        window.Live.news({ key: `room:${room}`, title: 'Secure rooms', text,
                           open: () => { want(room, channel); navigateToSection('rooms'); } });
        if (!away) window.Live.chime();          // no notice of the browser's tells of it
    }

    // A channel's name and its room's, read through the person's own requests once and kept in this page only.
    async function namesOf(id, room) {
        const generation = R.generation;
        if (!R.names.has(id)) {
            const [channel, its] = await Promise.all([
                api(`/chat/conversations/${enc(id)}`), api(`/rooms/${enc(room)}`)]);
            const name = { room, text: `${channel.conversation.title || 'a channel'}, ${its.name}` };
            if (generation !== R.generation) return name;
            R.names.set(id, name);
        }
        return R.names.get(id);
    }

    // One line for the channel, with its name and the room's.
    async function tellNew(id) {
        const generation = R.generation;
        const room = R.counts.get(id).room;
        try { await namesOf(id, room); } catch (_) { /* told without the names */ }
        const c = R.counts && R.counts.get(id);
        if (generation !== R.generation || !c || !c.unread || c.muted || inView(id)) return;
        const name = R.names.get(id);
        const where = name ? `in ${name.text}` : 'in a secure room';
        window.Live.news({
            key: `chat:${id}`, title: 'Secure rooms',
            text: `${window.Live.oneNew(c.unread, c.calls)} ${where}`,
            open: () => { want(room, id); navigateToSection('rooms'); },
        });
        window.Live.chime({ noticed: true });
    }

    // What is on the page follows the rooms something changed in (all of them after ``missed``, a gap in the live
    // connection): the list of rooms, or the room that is open. Not while what the person asked for is on its way, nor
    // while they press something, nor under an open dialog, whose button is given the focus back when it closes: then
    // as soon as that is over. A room this person seems to be out of (R.lost) is looked at in spite of a dialog.
    function follow(missed) {
        if (missed) R.missed = true;
        clearTimeout(R.followTimer);
        if (!R.missed && !R.changed.size) return undefined;
        const { lost } = R;
        if (R.asked || pressing() || (dialogOpen() && !lost)) {
            R.followTimer = setTimeout(() => follow(), FOLLOW_AFTER_MS);
            return undefined;
        }
        const all = R.missed;
        const changed = R.changed;
        R.lost = false;                                  // looked at once for each count, not over and over
        R.missed = false;
        R.changed = new Set();
        if (R.room) return all || changed.has(String(R.room.id)) ? followRoom() : undefined;
        if (!page()) return undefined;
        if (page().querySelector('.rooms-table')) return followEvery();
        return page().querySelector('.rooms-list') ? followList() : undefined;
    }

    function dialogOpen() { return !!(window.Dialogs && window.Dialogs.top()); }

    // Whether a press on the page is going on: a button drawn again between the finger going down and up is not
    // pressed at all. A touch is a click only a moment after the finger left, and one that never ends (the window was
    // left meanwhile) is given up.
    const PRESS_AT_MOST_MS = 4000;
    const PRESS_SETTLES_MS = 60;
    function pressing() { return Date.now() < R.pressed; }
    function pressed(e) {
        const section = document.getElementById('rooms-section');
        if (!section || !section.contains(e.target)) return;
        R.given = null;                                  // what has the focus now is in use
        if (e.type === 'keydown' && e.key !== ' ') return;
        R.pressed = Date.now() + PRESS_AT_MOST_MS;
    }
    function released() { if (R.pressed) R.pressed = Math.min(R.pressed, Date.now() + PRESS_SETTLES_MS); }
    ['pointerdown', 'keydown'].forEach((kind) => document.addEventListener(kind, pressed, true));
    ['pointerup', 'pointercancel', 'keyup'].forEach((kind) => document.addEventListener(kind, released, true));
    // Someone who has gone to the message box since their press is writing: a channel just made waits in the list.
    ['focusin', 'input'].forEach((kind) => document.addEventListener(kind, (e) => {
        if (e.target.matches && e.target.matches('#rooms-section .chat-input')) R.wrote += 1;
    }, true));
    async function releasedPage() {
        while (pressing()) await new Promise((next) => { setTimeout(next, PRESS_SETTLES_MS); });
    }

    // Read, but a dialog was opened meanwhile, or something is being pressed: read again once that is over.
    function putOff(id) {
        R.changed.add(String(id));
        follow();
    }

    // Something on the page could not be read: what changed is told only once, so it is asked again, after a longer
    // wait each time. ``id``: the room, or 'list'.
    function followLater(id) {
        R.changed.add(String(id));
        clearTimeout(R.laterTimer);
        R.laterTimer = setTimeout(() => countSoon(), Math.min(COUNT_EVERY_MS * 2 ** R.tries, FOLLOW_AT_MOST_MS));
        R.tries += 1;
    }

    async function followList() {
        const turn = R.turn;
        const asked = ++R.follows;
        let rooms;
        try { rooms = (await api('/rooms')).rooms || []; } catch (_) {
            if (turn === R.turn) followLater('list');
            return;
        }
        if (turn !== R.turn || asked < R.followed) return;
        if (dialogOpen() || pressing()) { putOff('list'); return; }
        R.followed = asked;
        R.tries = 0;
        if (cardsOf(rooms) === R.from) return;               // the cards' numbers of new messages move by themselves
        const held = hold(page().querySelector('.rooms-list'));
        drawList(rooms);
        give(held, page().querySelector('.rooms-list'));
    }

    // The open room, read again: gone, closed, renamed, another role for this person, other people or channels. All of
    // it is read before any of it is drawn, and each part is changed where it stands, so what is being written stays.
    // Nothing is drawn once the person has opened something else, nor over the answer to a later reading.
    async function followRoom() {
        const turn = R.turn;
        const { id } = R.room;
        const asked = ++R.follows;
        const here = () => turn === R.turn && asked > R.followed;
        let room;
        let at;
        let data;
        try {
            room = await api(`/rooms/${enc(id)}`);
            if (!here()) return;                             // nor is anything more asked for (signed out, perhaps)
            at = place(room, {});
            data = await readTab(at.tab, room);
        } catch (e) {
            if (!here()) return;
            if (room || !notTheirs(e)) { followLater(id); return; }
        }
        if (!here()) return;
        if (!room) { await showList({ note: NO_LONGER }); return; }        // a dialog open over it or not
        if (dialogOpen() || pressing()) { putOff(id); return; }
        R.followed = asked;
        R.tries = 0;
        const mine = R.mine > 0 && asked >= R.mine;
        if (mine) R.mine = 0;
        const was = R.room;
        const open = openChannelId();
        const lost = !!open && at.tab === 'channels' && !data.some((c) => c.id === open);
        if (room.state !== was.state || at.tab !== R.tab || lost) {
            if (lost) Object.assign(at, { channel: null, picked: false });
            const shown = drawRoom(room, at, data);
            if (lost) say('That channel is no longer available to you.');
            await shown;
            return;
        }
        R.room = room;
        const name = page().querySelector('.rooms-room-name');
        if (name.textContent !== room.name) {
            name.textContent = name.title = room.name;
            if (!mine) announce(`This room is now called ${called(room)}.`);
        }
        const rules = (r) => JSON.stringify([r.role, !!r.overseer, !!r.require_second_factor]);
        const ruled = rules(room) !== rules(was);
        if (ruled) {
            swap(page().querySelector('.rooms-room-head'), roomHead(room));
            swap(page().querySelector('.rooms-tabs'), roomTabs(room));
        }
        if (R.tab === 'channels') followChannels(room, data, ruled);
        else followTab(room, data, mine);
    }

    // The channel whose messages are on the page, or null (a phone's list of channels, another tab).
    function openChannelId() { return page().querySelector('.rooms-channel-title') ? R.channelId : null; }

    // What a room's answer says, without the numbers that move by themselves.
    function told(room) {
        return JSON.stringify({ ...room, unread: 0, storage_used: 0, members: 0 });
    }

    // What the page of ``tab`` shows of the room and of what was read for it (READ).
    function seen(tab, room, data) {
        if (tab === 'settings') return told(room);
        return JSON.stringify([room.role, tab === 'files' ? [room.storage_used, room.storage_limit] : null, data]);
    }

    // The channels of the open room as read again and, where one is open, its name, people and buttons. ``ruled``: what
    // this person may do in the room changed.
    function followChannels(room, channels, ruled) {
        const buttons = (c) => JSON.stringify([!!c.internal_only, !!c.may_leave]);
        const were = new Map(R.channels.map((c) => [c.id, buttons(c)]));
        const rows = () => JSON.stringify(R.channels.map((c) => [c.id, c.title, c.channel, !!c.internal_only]));
        const before = rows();
        // The same object for a channel that stays: the buttons over the conversation hold it.
        R.channels = channels.map((c) => Object.assign(R.channels.find((x) => x.id === c.id) || {}, c));
        const open = openChannelId();
        const shown = R.channels.find((c) => c.id === open);
        const old = page().querySelector('.rooms-channels');
        if (rows() !== before) swap(old, channelList(room, shown));
        const make = page().querySelector('.rooms-rail > .rooms-new-channel');
        const may = manages(room) && room.state !== 'closed';
        if (make && !may) make.remove();
        if (!make && may) page().querySelector('.rooms-channels').before(newChannelButton(room));
        if (shown && (ruled || were.get(shown.id) !== buttons(shown))) {
            swap(page().querySelector('.rooms-channel-bar'), channelBar(room, shown));
        } else if (shown) {
            page().querySelector('.rooms-channel-title').textContent = shown.title || 'Channel';
            page().querySelector('.rooms-channel-count').textContent = `${(shown.members || []).length} people`;
            offerFiles(page().querySelector('.rooms-add-files'), shown);
        }
        drawCounts();
    }

    // People, Files, Invitations or Settings as read again: drawn again only when something it shows is not as it was
    // drawn. A page being filled in stays as it is: a line says that the room changed, once for each change, and shows
    // it when asked. ``mine``: after a change made here it is drawn in any case (a choice the server refused goes
    // back), and what is typed in its other fields goes along.
    function followTab(room, data, mine) {
        const now = seen(R.tab, room, data);
        if (!mine && now === R.from) { upToDate(now); return; }
        const body = page().querySelector('.rooms-body');
        if (R.tab === 'invitations') dropLink(room, data);
        if (!mine && filling(body)) {
            if (now === R.said) return;
            R.said = now;
            say('This room changed while you were filling this in.',
                btn('btn btn-ghost btn-sm', 'Show the changes', () => openRoom(room.id)));
            return;
        }
        const link = linkShown();
        const fresh = roomBody();
        SHOW[R.tab](fresh, room, data);
        drawnAs(fresh);
        const kept = mine ? carry(body, fresh) : new Map();
        keepLink(link, fresh, room, data);
        if (kept.size) {
            const held = hold(body);
            drawAround(body, fresh, kept);
            if (!body.contains(document.activeElement)) give(held, body);
        } else swap(body, fresh);
        upToDate(now);
    }

    // The open tab shows ``now`` (seen): there is no change left to say anything about.
    function upToDate(now) {
        R.from = now;
        if (R.said !== null) unsay();
        R.said = null;
    }

    // A field is being filled in once it holds something else than it was drawn with, so one that went back (a refused
    // choice, a question thought better of) is not; or while the person is in it. The focus a redrawn page gave back
    // by itself (R.given) says nothing until something is pressed; nor does a box to tick, or a link to copy.
    function filling(body) {
        const at = document.activeElement;
        return edited(body).length > 0 || (body.contains(at) && at !== R.given
            && at.matches('input:not([type="checkbox"]):not([readonly]), select, textarea'));
    }

    function valueOf(f) { return f.type === 'checkbox' || f.type === 'radio' ? String(f.checked) : f.value; }

    // The fields under ``node`` stand as they were drawn, or as they were saved.
    function drawnAs(node) {
        node.querySelectorAll('input, select, textarea').forEach((f) => R.drawn.set(f, valueOf(f)));
    }

    // The fields under ``node`` that hold something else than they were drawn with (a half-typed date holds none yet).
    function edited(node) {
        return Array.from(node.querySelectorAll('input, select, textarea')).filter((f) => R.drawn.has(f)
            && (valueOf(f) !== R.drawn.get(f) || !!(f.validity && f.validity.badInput)));
    }

    // What is typed in the fields of ``old`` goes into the same fields of ``fresh``. Not a control that acts by itself
    // (data-acts: a role, a box that is sent as it is ticked): that one shows what the server says. What is typed only
    // in part (a date without its year) is in no value that could be copied: its row, the field with its button, is
    // to stay on the page as it is (drawAround). Returns those rows, each by the row of ``fresh`` it stands in for.
    function carry(old, fresh) {
        const there = Array.from(fresh.querySelectorAll('input, select, textarea'));
        const kept = new Map();
        edited(old).filter((f) => !f.dataset.acts).forEach((f) => {
            const to = word(f) && there.find((n) => word(n) === word(f));
            if (!to || to.disabled) return;
            const [row, its] = [f, to].map((n) => n.closest('.rooms-field'));
            if (f.validity && f.validity.badInput && row && its) kept.set(its, row);
            else if (f.type === 'checkbox') to.checked = f.checked;
            else to.value = f.value;
        });
        return kept;
    }

    // ``old`` with what ``fresh`` holds, drawn around the rows of ``kept`` (carry), which never leave the page: in some
    // browsers a field taken off it for a moment comes back without what was typed in part.
    function drawAround(old, fresh, kept) {
        const childOf = (top, node) => { let n = node; while (n.parentNode !== top) n = n.parentNode; return n; };
        const stays = new Map(Array.from(kept, ([its, row]) => [childOf(fresh, its), childOf(old, row)]));
        const staying = new Set(stays.values());
        Array.from(old.childNodes).forEach((n) => { if (!staying.has(n)) n.remove(); });
        let at = old.firstChild;
        Array.from(fresh.childNodes).forEach((n) => {
            const same = stays.get(n);
            if (!same) { old.insertBefore(n, at); return; }
            at = same.nextSibling;
            if (!kept.has(n)) drawAround(same, n, new Map(Array.from(kept).filter(([its]) => n.contains(its))));
        });
    }

    // One row, card or entry of a list on the page.
    const ITEM = '[data-vault], [data-member], [data-entry], [data-channel], [data-room]';
    function itemOf(n) { return n.closest(ITEM); }
    function itemKey(item) {
        const { vault, member, entry, channel, room } = item.dataset;
        return String(vault || member || entry || channel || room);
    }

    // What a control is called on the page: its item, and its own name there (data-key where its text changes with its
    // state). One without a name of its own is taken for no other.
    function word(n) {
        const item = itemOf(n);
        const label = n.labels && n.labels[0] ? n.labels[0].textContent : '';
        const name = item === n ? 'itself'
            : (n.dataset.key || n.getAttribute('aria-label') || label || n.textContent).trim();
        return name && `${item ? itemKey(item) : ''} ${name}`;
    }

    // Where the focus is under ``node``, before it is drawn again: the control, its item, and that one's place in its
    // list. Null when it is elsewhere.
    function hold(node) {
        const at = document.activeElement;
        if (!at || !node.contains(at)) return null;
        const item = itemOf(at);
        const held = { word: word(at), item: item && itemKey(item), place: 0, from: null, to: null };
        if (item) held.place = Array.from(node.querySelectorAll(ITEM)).indexOf(item);
        try { held.from = at.selectionStart; held.to = at.selectionEnd; } catch (_) { /* a field without a caret */ }
        return held;
    }

    // The focus again on the same control under ``node``. Where that one is gone, on its item, else on the item that
    // has its place now: on the row itself, never on the button of another one, where the next press would do to one
    // person what was meant for another. The window stays where it is.
    function give(held, node) {
        if (!held) return;
        const all = Array.from(node.querySelectorAll('button, select, input, textarea, a[href], [tabindex]'));
        let to = held.word && all.find((n) => word(n) === held.word);
        if (!to && held.item) {
            const items = Array.from(node.querySelectorAll(ITEM));
            to = items.find((n) => itemKey(n) === held.item) || items[Math.min(held.place, items.length - 1)];
        }
        if (!to) return;
        focusOn(to);
        if (typeof held.from === 'number' && typeof to.setSelectionRange === 'function') {
            try { to.setSelectionRange(held.from, held.to); } catch (_) { /* a field without a caret */ }
        }
        R.given = to;
    }

    function focusOn(node) {
        if (node.tabIndex < 0 && !node.hasAttribute('tabindex')) node.tabIndex = -1;
        node.focus({ preventScroll: true });
    }

    // ``fresh`` in the place of ``old``, with the focus where it was.
    function swap(old, fresh) {
        const held = hold(old);
        old.replaceWith(fresh);
        give(held, fresh);
    }

    // After a change made here, if its room is still the one on the page: what goes with it (``to``, a channel just
    // made), unless the person has gone on since the press (``turn``); or the page read again where it stands, so that
    // a message half written in the open channel stays.
    async function again(id, to, turn) {
        if (!R.room || R.room.id !== id) return;
        if (to && !goneOn(turn)) { await openRoom(id, { to }); return; }
        R.mine = R.follows + 1;
        R.changed.add(String(id));
        await follow();
    }

    // The one place on the page where a line is said: it stays there, empty, over whatever is drawn. A screen reader
    // reads out what is written into it; a place that comes with its words is often passed over.
    function lines() {
        let box = document.getElementById('rooms-status');
        if (!box && page()) {
            box = el('div');
            box.id = 'rooms-status';
            box.setAttribute('role', 'status');
            page().before(box);
        }
        return box;
    }

    function unsay() { const box = lines(); if (box) box.replaceChildren(); }

    // A sentence on the page about what happened to a room.
    function say(text, button) {
        const line = el('p', 'rooms-said', text);
        if (button) line.append(' ', button);
        lines().replaceChildren(line);
    }

    // Said to a screen reader only: the page shows it already.
    function announce(text) {
        const box = lines();
        box.querySelectorAll('.sr-only').forEach((x) => x.remove());
        box.append(el('span', 'sr-only', text));
    }

    // ------------------------------------------------------------------ on the way to another page

    const OPENING_MS = 300;

    // Something else was asked for. From here until it is drawn (arrived), or cannot be (stay), what the page being
    // left does takes no press and no key: a person who has pressed Pricing writes to Pricing. The ways on stay (the
    // tabs, the channels, the rooms' cards, the way back), so that they may change their mind. What was picked is
    // marked at once, and a small sign says that it is opening when that takes a while. Returns the turn.
    function setOff(asked) {
        stay();
        const root = page();
        const at = document.activeElement;
        const left = { at: root.contains(at) ? at : null, undo: [], timer: null };
        root.querySelectorAll('.rooms-body:not(.rooms-split), .rooms-channel, .rooms-new-channel, .rooms-new-room, '
            + '.rooms-table').forEach((n) => {
            n.inert = true;
            n.setAttribute('aria-busy', 'true');
            left.undo.push(() => { n.inert = false; n.removeAttribute('aria-busy'); });
        });
        if (asked.id) left.undo.push(...markPicked(root, asked));
        left.timer = setTimeout(() => lines().append(el('span', 'rooms-opening', 'Opening\u2026')), OPENING_MS);
        R.leaving = left;
        R.asked = asked;
        R.turn += 1;
        return R.turn;
    }

    // The tab, the channel or the room picked, marked as the one open. Returns how to take that back.
    function markPicked(root, { id, to = {} }) {
        const undo = [];
        const mark = (all, picked, word) => {
            if (!picked) return;
            all.forEach((b) => {
                const was = b.classList.contains('active');
                if (was === (b === picked)) return;
                const set = (on) => {
                    b.classList.toggle('active', on);
                    if (on) b.setAttribute('aria-current', word); else b.removeAttribute('aria-current');
                };
                set(!was);
                undo.push(() => set(was));
            });
        };
        if (!R.room) {
            const card = root.querySelector(`.rooms-card[data-room="${id}"]`);
            if (card) {
                card.classList.add('is-opening');
                undo.push(() => card.classList.remove('is-opening'));
            }
        } else if (R.room.id === id) {
            const tabs = Array.from(root.querySelectorAll('.rooms-tabs .tab-btn'));
            const rows = Array.from(root.querySelectorAll('.rooms-channel-item'));
            mark(tabs, to.tab && tabs.find((b) => b.dataset.tab === to.tab), 'page');
            mark(rows, to.channel && rows.find((b) => b.dataset.channel === String(to.channel)), 'true');
        }
        return undo;
    }

    // It cannot be opened: the page stays, and works again as it did, with the focus where it was.
    function stay() {
        const left = R.leaving;
        if (!left) return;
        arrived();
        left.undo.forEach((back) => back());
        if (left.at && left.at.isConnected && !focused()) left.at.focus({ preventScroll: true });
    }

    // It is there: the page left is taken away, and nothing of it is put back.
    function arrived() {
        if (R.leaving) clearTimeout(R.leaving.timer);
        document.querySelectorAll('#rooms-status > .rooms-opening').forEach((sign) => sign.remove());
        R.leaving = null;
        R.asked = null;
    }

    function focused() { return !!document.activeElement && document.activeElement !== document.body; }

    // Where the person stands before a page is drawn, and whether the focus is on it.
    function standing() {
        const section = document.getElementById('rooms-section');
        return { room: R.room && R.room.id, tab: R.tab, channel: R.channelId,
                 held: (!!section && section.contains(document.activeElement)) || !!(R.leaving && R.leaving.at) };
    }

    // The focus after a page was drawn, where it was on the page before and went with it: on the name of the room or
    // channel opened, on the tab, on the card or the row one came back from.
    function land(from) {
        if (!from.held || focused()) return;
        const find = (q) => Array.from(page().querySelectorAll(q)).find((n) => n.offsetParent !== null);
        const tab = () => find('.rooms-tabs .tab-btn.active');
        let to;
        if (!R.room) to = find(`.rooms-card[data-room="${from.room}"]`) || find('.rooms-head h2');
        else if (from.room !== R.room.id) to = find('.rooms-room-name');
        else if (from.tab !== R.tab || R.tab !== 'channels') to = tab();
        else to = find('.rooms-channel-title') || find(`.rooms-channel-item[data-channel="${from.channel}"]`) || tab();
        if (to) focusOn(to);
    }

    function inView(channelId) {
        return !!(window.Chat && window.Chat.visibleIn && window.Chat.visibleIn(String(channelId)));
    }

    // In view with its messages: until they came, nobody has seen what is new in it.
    function readHere(channelId) {
        return !!(window.Chat && window.Chat.readIn && window.Chat.readIn(String(channelId)));
    }

    // The numbers in the side menu, on the rooms' cards and on the open room's channels, each changed where it
    // stands: nothing else of the page is drawn again, so what is being written stays.
    function drawCounts() {
        if (!window.Live) return;
        const rooms = new Map();
        let total = 0;
        (R.counts || new Map()).forEach((c) => {
            const n = c.muted ? 0 : c.unread;
            total += n;
            rooms.set(c.room, (rooms.get(c.room) || 0) + n);
        });
        window.Live.setCount('rooms', total);
        const root = page();
        if (!root || !R.counts) return;
        root.querySelectorAll('.rooms-card[data-room]').forEach((card) => {
            window.Live.badge(card.querySelector('.rooms-card-top'), rooms.get(card.dataset.room) || 0, 'rooms-badge');
        });
        root.querySelectorAll('.rooms-channel-item[data-channel]').forEach((row) => {
            const c = R.counts.get(row.dataset.channel);
            window.Live.badge(row, c && !c.muted ? c.unread : 0, 'rooms-badge');
            if (c) markMuted(row, c.muted);
        });
        root.querySelectorAll('.rooms-mute[data-channel]').forEach((button) => {
            const c = R.counts.get(button.dataset.channel);
            if (c) drawMute(button, c.muted);
        });
    }

    // The word on a muted channel's row.
    function markMuted(row, on) {
        const there = row.querySelector(':scope > .rooms-muted');
        if (!on) { if (there) there.remove(); return; }
        if (!there) row.appendChild(el('span', 'rooms-muted', 'Muted'));
    }

    // A channel was read here (static/js/chat.js): its number, the card's and the menu's go down at once.
    function channelRead(channelId) {
        const c = R.counts && R.counts.get(String(channelId));
        if (window.Live) window.Live.seen(`chat:${channelId}`);
        R.readAt.set(String(channelId), Date.now());        // for a count that is on its way, too
        if (!c || !c.unread) return;
        c.unread = 0;
        c.calls = 0;
        drawCounts();
    }

    function forgetCounts() {
        clearTimeout(R.countTimer);
        clearTimeout(R.laterTimer);
        R.countTimer = null;
        R.countFailed = 0;
        R.sizes = new Map();
        clearTimeout(R.followTimer);
        R.tries = 0;
        R.lost = false;
        R.asked = null;
        R.missed = false;
        R.mine = 0;
        R.from = null;
        R.said = null;
        R.counts = null;
        R.counting = false;
        R.countAgain = false;
        R.countedAt = 0;
        R.away = false;
        R.changed = new Set();
        R.byMe = new Set();
        R.readAt = new Map();
        R.names = new Map();
        drawCounts();
    }

    window.addEventListener('dockvault:chat', (e) => {
        const ev = e.detail;
        if (!ev || !ev.room_id) return;
        const kind = ev.chat_event;
        const mine = myId() !== null && String(ev.actor_id) === myId();
        // Renamed, perhaps: asked again when there is something to tell.
        if (kind === 'members') {
            R.names.forEach((n, id) => { if (n.room === String(ev.room_id)) R.names.delete(id); });
            R.changed.add(String(ev.room_id));
            if (mine) R.byMe.add(String(ev.room_id));
        }
        if (kind === 'message' || kind === 'update' || kind === 'members' || (kind === 'read' && mine)) {
            countSoon(firstWait(ev.room_id));
        }
    });
    // What came while the live connection was gone was told to no one. Once it opens it needs a moment to subscribe.
    // One that was only late missed nothing.
    // Before the first count there is nothing to tell of, but a room may be on the page already: it is read again.
    function countAfterAGap() {
        if (R.counts) R.away = true; else R.missed = true;
        countSoon();
        lookAgain();
    }
    window.addEventListener('dockvault:catch-up', countAfterAGap);
    window.addEventListener('dockvault:socket', (e) => {
        if (!e.detail || e.detail.state !== 'open' || e.detail.kept) return;
        setTimeout(countAfterAGap, 1500 + (e.detail.spread || 0));
    });

    // ------------------------------------------------------------------ the list of rooms

    async function openPage() {
        if (!R.config) await start();
        const root = page();
        if (!root) return;
        lines();
        if (turnedOff()) {
            root.replaceChildren(emptyState('shield', 'Rooms are turned off in this vault at the moment.',
                'Ask the person who invited you.'));
            lookAgain();
            return;
        }
        if (!R.config || !R.config.available) {
            root.replaceChildren(el('p', 'text-secondary', (R.config && R.config.reason) || 'Secure rooms are not available.'));
            return;
        }
        // The room asked for from elsewhere (want); one asked for already and still on its way, where it was asked for;
        // the one on the page; or, after a refresh, the room and channel this tab had open.
        const open = R.wanted || R.asked || (R.room ? { id: R.room.id } : remembered());
        R.wanted = null;
        if (open && open.id && await openRoom(open.id, open)) return;
        if (!open || !open.id || !root.childNodes.length) await showList({ keep: !!remembered() });
    }

    // The rooms, read first and then drawn: until they are there the page stays, as for a room that is opened.
    // ``now``: the room on the page is left or erased, and ``note``, a sentence on it, that it was taken from this
    // person: then, as on an empty page, the list's own page stands there at once, and fills when they come.
    // ``keep``: the room kept for a refresh stays kept (it could not be read just now).
    async function showList(opts) {
        if (!page()) return;
        const { now = false, note = null, keep = false } = opts || {};
        const from = standing();
        const turn = setOff({ id: null });
        const asked = ++R.follows;
        const stands = now || !!note || !page().childNodes.length;
        if (stands) {
            listPage(keep);
            if (note) say(note); else unsay();
        }
        let rooms;
        try { rooms = (await api('/rooms')).rooms || []; } catch (e) {
            if (turn !== R.turn) return;
            stay();
            fail(e, 'The rooms could not be read');
            const list = !R.room && page().querySelector('.rooms-list');
            if (list && !list.childNodes.length) {
                list.append(el('p', 'text-secondary', 'The rooms could not be read.'),
                    btn('btn btn-secondary btn-sm', 'Try again', () => showList({ keep })));
            }
            followLater(R.room ? R.room.id : 'list');
            return;
        }
        await releasedPage();
        if (turn !== R.turn) return;                         // something else was asked for meanwhile
        arrived();
        R.followed = asked;
        R.tries = 0;
        if (!stands) { listPage(keep); unsay(); }
        drawList(rooms);
        land(from);
        countSoon();         // the menu's number with the cards'
    }

    // The page of the list, without its rooms: no room is open any longer.
    function listPage(keep) {
        R.from = null;
        R.room = null;
        R.channelId = null;
        if (!keep) forget();
        const head = el('div', 'rooms-head');
        head.appendChild(el('h2', 'text-2xl font-bold', 'Secure rooms'));
        if (R.config && R.config.may_create) {
            head.appendChild(btn('btn btn-primary btn-sm rooms-new-room', 'New room', newRoom));
        }
        if (R.config && R.config.administers) {
            head.appendChild(btn('btn btn-secondary btn-sm', 'Every room', () => showAdministration()));
        }
        page().replaceChildren(head, el('div', 'rooms-list'));
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
    }

    // What the cards of the list show, but the numbers of new messages.
    function cardsOf(rooms) {
        return JSON.stringify(rooms.map((r) => [r.id, r.name, r.role, r.state, r.members, r.guests,
            !!r.second_factor_needed]));
    }

    // The rooms' cards, in the page's list.
    function drawList(rooms) {
        rooms.forEach((r) => { if (typeof r.members === 'number') R.sizes.set(String(r.id), r.members); });
        const list = page().querySelector('.rooms-list');
        R.from = cardsOf(rooms);
        list.replaceChildren();
        if (!rooms.length) {
            const make = R.config && R.config.may_create
                ? [btn('btn btn-primary btn-sm rooms-new-room', 'New room', newRoom)] : [];
            list.appendChild(R.config && R.config.external
                ? emptyState('shield', 'You are in no room yet', 'Whoever invites you adds you to one.')
                : emptyState('shield', 'No rooms yet',
                    'A room is a closed space where your people work with people from outside.', make));
            return;
        }
        rooms.forEach((room) => list.appendChild(roomCard(room)));
        ownCounts();
    }

    function roomCard(room) {
        const card = el('button', 'card rooms-card');
        card.type = 'button';
        card.dataset.room = String(room.id);
        const top = el('div', 'rooms-card-top');
        top.appendChild(el('span', 'rooms-card-name', room.name));
        if (room.unread) window.Live.badge(top, room.unread, 'rooms-badge');
        card.appendChild(top);
        const meta = el('div', 'rooms-card-meta text-secondary text-sm');
        const bits = [roleName(room.role)];
        if (room.state === 'closed') bits.push('Closed');
        if (room.members !== undefined) bits.push(`${room.members} people`);
        if (room.guests) bits.push(`${room.guests} from outside`);
        meta.textContent = bits.join(' · ');
        card.appendChild(meta);
        if (room.second_factor_needed) {
            card.appendChild(el('div', 'rooms-note', 'This room asks for a sign-in with a second factor.'));
        }
        card.addEventListener('click', () => openRoom(room.id));
        return card;
    }

    async function newRoom() {
        const { turn } = R;
        const name = await showPrompt('What is the room for?', 'New secure room', { placeholder: 'Name of the room' });
        if (!name || !name.trim()) return;
        let room;
        try { room = await post('/rooms', { name: name.trim() }); } catch (e) {
            fail(e, 'The room could not be made');
            return;
        }
        if (goneOn(turn)) done(`The room "${name.trim()}" is made.`);
        else await openRoom(room.id);
    }

    // ------------------------------------------------------------------ a room

    // What each of a room's pages shows is read first (READ), and only then drawn (SHOW), all at once: a page is there
    // whole or not at all. Each of SHOW hands the room it is given to every control it draws, so that a control acts on
    // the room of the page it stands on, whatever was asked for since.
    const READ = {
        channels: async (room) => (await api(`/rooms/${enc(room.id)}/channels`)).channels || [],
        people: async (room) => (await api(`/rooms/${enc(room.id)}/members`)).members || [],
        files: async (room) => {
            const vaults = (await api(`/rooms/${enc(room.id)}/vaults`)).vaults || [];
            // Each channel's vault is named for its channel.
            const titles = {};
            (await READ.channels(room)).forEach((c) => {
                titles[c.id] = c.title || (c.channel === 'general' ? 'General' : 'Channel');
            });
            return { vaults, titles };
        },
        invitations: async (room) => (await api(`/rooms/${enc(room.id)}/invitations`)).invitations || [],
        settings: async () => null,          // the room's own answer has all of it
    };
    // With a room's channels comes whether this account may add files to each (may_add), so that the bar over a
    // conversation is drawn with Add files in its place or without it, and nothing in it moves a moment later.
    async function readTab(tab, room) {
        if (tab !== 'channels') return READ[tab](room);
        const [channels, vaults] = await Promise.all([READ.channels(room),
            api(`/rooms/${enc(room.id)}/vaults`).catch(() => null)]);
        channels.forEach((c) => {
            const was = R.channels.find((x) => x.id === c.id);
            c.may_add = vaults ? mayAddFiles(room, c, vaults) : !!(was && was.may_add);
        });
        return channels;
    }
    const UNREAD = { channels: 'The channels could not be read', people: 'The people could not be read',
                     files: 'The files could not be read', invitations: 'The invitations could not be read',
                     settings: 'The room could not be read' };
    const SHOW = { channels: showChannels, people: showPeople, files: showFiles, invitations: showInvitations,
                   settings: showSettings };

    // The server's own word that the room is not there, or not this account's.
    function notTheirs(e) { return !!e && (e.status === 403 || e.status === 404); }
    const NO_LONGER = 'This room is no longer available to you.';

    // Where in ``room`` to go: what was asked for (``to``: the tab, the channel, and whether one is picked), else where
    // its page stands now, else its General channel.
    function place(room, to) {
        const now = R.room && R.room.id === room.id ? { tab: R.tab, channel: R.channelId, picked: R.picked }
            : { tab: 'channels', channel: null, picked: false };
        const at = Object.assign(now, to);
        if (!tabNames(room).some(([key]) => key === at.tab)) at.tab = 'channels';
        return at;
    }

    // Opens the room on the tab and channel asked for (``opts.to``, as place takes it). Until all of it is read, and
    // when it cannot be, the page and what this file knows of it stay the same thing: the room on the page stays
    // there (setOff), and is read again soon when it was not (it may be what changed). Only the server's own word
    // takes a room away. A request with no answer, which is also what a refresh makes of one under way, or an answer
    // about something else (too many requests) does not. ``opts.kept``: the room kept from before a refresh; one no
    // longer this account's is dropped quietly, and one that could not be read stays kept. Returns whether the room is
    // shown, or something else was opened while it was read.
    async function openRoom(id, opts) {
        if (!page()) return false;
        const { to = {}, kept = false } = opts || {};
        const turn = setOff({ id, to, kept });
        let room;
        let at;
        let data;
        try {
            room = await api(`/rooms/${enc(id)}`);
            if (turn !== R.turn) return true;                // nor is anything more asked for (signed out, perhaps)
            at = place(room, to);
            data = await readTab(at.tab, room);
        } catch (e) {
            if (turn !== R.turn) return true;
            stay();
            const gone = !room && notTheirs(e);
            if (kept) { if (gone) forget(); return false; }
            if (gone && R.room && R.room.id === id) { await showList({ note: NO_LONGER }); return false; }
            fail(e, room ? UNREAD[at.tab] : 'The room could not be opened');
            followLater(R.room ? R.room.id : 'list');
            return false;
        }
        await releasedPage();
        if (turn !== R.turn) return true;
        await drawRoom(room, at, data);
        return true;
    }

    // The room's page in the place of what is there: its head, its tabs, and the tab ``at`` with what was read for it.
    // The same page once more (Rooms pressed in the menu, a room that closed): what is typed on it goes along, and the
    // link of an invitation.
    async function drawRoom(room, at, data) {
        const from = standing();
        const same = !!R.room && R.room.id === room.id && R.tab === at.tab && at.tab !== 'channels';
        const old = same ? page().querySelector('.rooms-body') : null;
        const link = same ? linkShown() : null;
        arrived();
        unsay();
        R.room = room;
        R.tab = at.tab;
        R.channelId = at.channel;
        R.picked = at.picked;
        R.from = seen(at.tab, room, data);
        R.said = null;
        R.mine = 0;
        R.tries = 0;
        const body = roomBody();
        const sheet = el('div');
        sheet.append(roomHead(room), roomTabs(room), body);
        if (!old) page().replaceChildren(...sheet.childNodes);
        if (R.tab !== 'channels' && window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        remember();
        const shown = SHOW[at.tab](body, room, data);
        drawnAs(body);
        const kept = old ? carry(old, body) : new Map();
        keepLink(link, body, room, data);
        if (old) {
            drawAround(page(), sheet, kept);
            // Where a row stayed, so did what it stands in, which took no press since this was asked for (setOff).
            old.inert = false;
            old.removeAttribute('aria-busy');
        }
        land(from);
        await shown;
    }

    function roomHead(room) {
        const head = el('div', 'rooms-room-head');
        head.appendChild(btn('btn btn-ghost btn-sm', '← Rooms', () => showList(), 'Back to the rooms'));
        const name = el('h2', 'rooms-room-name', room.name);
        name.title = room.name;                      // a low window cuts a long one (rooms.css)
        head.appendChild(name);
        if (room.state === 'closed') head.appendChild(el('span', 'rooms-chip', 'Closed'));
        head.appendChild(el('span', 'rooms-chip', roleName(room.role) + (room.overseer ? ' · overseer' : '')));
        if (room.require_second_factor) head.appendChild(el('span', 'rooms-chip', 'Second factor'));
        return head;
    }

    // The pages of the room this person has.
    function tabNames(room) {
        const names = [['channels', 'Channels'], ['people', 'People'], ['files', 'Files']];
        if (manages(room)) names.push(['invitations', 'Invitations']);
        if (adminHere(room)) names.push(['settings', 'Settings']);
        return names;
    }

    function roomTabs(room) {
        const tabs = el('div', 'tabs rooms-tabs');
        tabs.setAttribute('role', 'group');
        tabs.setAttribute('aria-label', 'Room pages');
        tabNames(room).forEach(([key, label]) => {
            const b = btn('tab-btn' + (R.tab === key ? ' active' : ''), label,
                () => openRoom(room.id, { to: { tab: key } }));
            if (R.tab === key) b.setAttribute('aria-current', 'page');
            b.dataset.tab = key;
            tabs.appendChild(b);
        });
        return tabs;
    }

    function roomBody() { return el('div', 'rooms-body'); }

    // ------------------------------------------------------------------ channels

    async function showChannels(body, room, channels) {
        const rail = el('aside', 'rooms-rail');
        rail.setAttribute('aria-label', 'Channels');
        const main = el('section', 'rooms-channel');
        main.setAttribute('aria-label', 'Channel');
        body.classList.add('rooms-split');
        // On a phone the list first, then the channel picked from it (and Back to the list).
        const turns = phone() && !R.picked;
        body.classList.toggle('is-picked', !turns);
        body.replaceChildren(rail, main);
        fitFrame();
        R.channels = channels;
        const open = room.state !== 'closed';
        if (manages(room) && open) rail.appendChild(newChannelButton(room));
        // The channel shown, chosen before the list is drawn so the list marks it: the one asked for, else General.
        const wanted = R.channels.find((c) => c.id === R.channelId) || R.channels.find((c) => c.channel === 'general')
            || R.channels[0];
        const shown = turns ? null : wanted;      // on a phone's list, no channel is open yet
        rail.appendChild(channelList(room, shown));
        const none = () => emptyState('hash', 'No channel yet',
            manages(room) ? 'Make one for a part of the work, with the people it needs.'
                : 'A manager of the room makes them.',
            manages(room) && open ? [btn('btn btn-primary btn-sm', 'New channel', () => newChannel(room))] : []);
        if (shown) { ownCounts(); await showChannel(main, room, shown); return; }
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        ownCounts();
        if (!wanted) (turns ? rail : main).appendChild(none());
    }

    function newChannelButton(room) {
        return btn('btn btn-secondary btn-sm rooms-new-channel', 'New channel', () => newChannel(room));
    }

    // The room's channels, ``shown`` marked as the one open.
    function channelList(room, shown) {
        const list = el('ul', 'rooms-channels');
        R.channels.forEach((c) => {
            const li = el('li');
            const b = btn('rooms-channel-item' + (shown && c.id === shown.id ? ' active' : ''), null,
                () => openChannel(room, c.id));
            b.dataset.channel = String(c.id);
            if (shown && c.id === shown.id) b.setAttribute('aria-current', 'true');
            b.appendChild(el('span', 'rooms-channel-name', (c.channel === 'general' ? '# ' : '') + (c.title || 'Channel')));
            if (c.internal_only) b.appendChild(el('span', 'rooms-chip', 'Internal'));
            if (c.unread && !c.muted) window.Live.badge(b, c.unread, 'rooms-badge');
            markMuted(b, !!c.muted);
            li.appendChild(b);
            list.appendChild(li);
        });
        return list;
    }

    async function openChannel(room, id) {
        await openRoom(room.id, { to: { channel: id, picked: true } });
    }

    // Back from a channel to the list of channels, on a phone.
    async function backToChannels(room) {
        await openRoom(room.id, { to: { picked: false } });
    }

    async function showChannel(main, room, channel) {
        R.channelId = channel.id;
        remember();
        const bar = channelBar(room, channel);
        const frame = el('div', 'rooms-channel-view');
        main.replaceChildren(bar, frame);
        const search = (on) => {
            const at = page().querySelector('.rooms-channel-bar .rooms-search');
            if (at && frame.isConnected) at.hidden = !on;
        };
        if (!window.Chat || !window.Chat.mountChannel) {
            search(false);
            frame.appendChild(el('p', 'text-secondary', 'Messages cannot be shown here.'));
            return;
        }
        channel.closed = room.state === 'closed';
        const view = await window.Chat.mountChannel(frame, channel);
        if (frame.isConnected) R.view = view;
        search(!!view);
        if (!view) frame.appendChild(el('p', 'text-secondary', 'Messages cannot be shown to this account.'));
    }

    // Over the conversation: the channel's name, how many people are in it, and what this person may do there.
    function channelBar(room, channel) {
        const bar = el('div', 'rooms-channel-bar');
        const back = btn('btn btn-ghost btn-sm rooms-back', null, () => backToChannels(room), 'Back to the channels');
        back.appendChild(icon('chevron-left'));
        bar.appendChild(back);
        bar.appendChild(el('strong', 'rooms-channel-title', channel.title || 'Channel'));
        bar.appendChild(el('span', 'rooms-channel-count text-secondary text-sm',
            `${(channel.members || []).length} people`));
        const acts = el('div', 'rooms-actions');
        // Search: the conversation's own find bar, as in Chats.
        const search = btn('btn btn-ghost btn-sm rooms-search', null,
            () => { if (R.view && R.view.openFind) R.view.openFind(); }, 'Search in this channel');
        search.append(icon('search'), el('span', null, 'Search'));
        acts.appendChild(search);
        acts.appendChild(btn('btn btn-ghost btn-sm', 'Files', () => channelFiles(room, channel)));
        const mute = btn('btn btn-ghost btn-sm rooms-mute', null, () => toggleMute(channel));
        mute.dataset.channel = String(channel.id);
        acts.appendChild(mute);
        drawMute(mute, muted(channel));
        // Add files: the channel's vault, its upload picker open. Only for someone who may add files there (not
        // someone from outside in a vault marked read-only, nor anyone in a closed room).
        const add = btn('btn btn-ghost btn-sm rooms-add-files', 'Add files', () => channelFiles(room, channel, true));
        acts.appendChild(add);
        offerFiles(add, channel);
        if (channel.channel !== 'general') {
            if (manages(room) && room.state !== 'closed') {
                acts.appendChild(btn('btn btn-ghost btn-sm', 'Add people', () => addToChannel(room, channel)));
                acts.appendChild(btn('btn btn-ghost btn-sm', 'Rename', () => renameChannel(room, channel)));
                if (!R.config.external && !channel.internal_only) {      // internal-only is never lifted
                    acts.appendChild(btn('btn btn-ghost btn-sm', 'Make internal', () => makeInternal(room, channel)));
                }
                acts.appendChild(btn('btn btn-ghost btn-sm rooms-danger', 'Delete',
                    () => deleteChannel(room, channel)));
            }
            // Not where the person's role in the room puts them in the channel: the server refuses it.
            if (channel.may_leave) {
                acts.appendChild(btn('btn btn-ghost btn-sm rooms-danger', 'Leave', () => leaveChannel(room, channel)));
            }
        }
        bar.appendChild(acts);
        return bar;
    }

    // Muted: its new messages are in no number and nothing tells of them, on every device of the person's.
    function muted(channel) {
        const c = R.counts && R.counts.get(String(channel.id));
        return c ? c.muted : !!channel.muted;
    }

    function drawMute(button, on) {
        const word = on ? 'Unmute' : 'Mute';
        if (button.dataset.muted === String(on)) return;
        button.dataset.muted = String(on);
        button.textContent = word;
        button.title = on ? 'Count this channel’s new messages again, and tell of them'
            : 'No number and no notice for this channel’s new messages';
    }

    async function toggleMute(channel) {
        let out;
        try {
            out = await api(`/chat/conversations/${enc(channel.id)}`,
                { method: 'PATCH', body: JSON.stringify({ muted: !muted(channel) }) });
        } catch (e) { fail(e, 'Not changed'); return; }
        channel.muted = !!out.conversation.muted;
        const c = R.counts && R.counts.get(String(channel.id));
        if (c) c.muted = channel.muted;
        if (channel.muted && window.Live) window.Live.seen(`chat:${channel.id}`);
        drawCounts();
        showToast(channel.muted ? 'Muted: no number and no notice for this channel.' : 'Unmuted', 'info');
    }

    async function newChannel(room) {
        const { turn } = R;
        const asked = await channelDialog(room);
        if (!asked) return;
        const { wrote } = R;
        try {
            const out = await post(`/rooms/${enc(room.id)}/channels`,
                { name: asked.name, people: [], internal_only: asked.internalOnly });
            const stays = goneOn(turn) || R.wrote !== wrote;
            if (stays) done(`The channel "${asked.name}" is made.`, room);
            // The server names the channel it made: the list this page drew may be out of date (another manager's
            // channel made since), and the name typed is kept as the server cleans it (spaces run together).
            await again(room.id, out.made && !stays ? { channel: out.made, picked: true } : undefined, turn);
        } catch (e) { fail(e, 'The channel could not be made', room); }
    }

    // The new channel's name and, for the vault's own managers and admins (the only ones who may), whether it is
    // internal-only from the start: { name, internalOnly }, or null.
    function channelDialog(room) {
        const name = el('input', 'form-control');
        name.placeholder = 'Name';
        name.required = true;
        name.maxLength = 80;       // a channel's name, as a group's (the server says so too)
        name.autocomplete = 'off';
        name.setAttribute('aria-label', 'Name of the channel');
        const body = [name];
        let internal = null;
        if (!R.config.external) {
            const row = el('label', 'rooms-pick-row');
            internal = el('input');
            internal.type = 'checkbox';
            row.append(internal, el('span', null, 'Internal-only'));
            body.push(row, el('p', 'text-secondary text-sm', 'Only people of this vault, now and later: nobody '
                + 'from outside is ever in it or sees its files. This cannot be undone.'));
        }
        return Dialogs.build({
            title: `New channel in ${called(room)}`, body, size: 'sm', cls: 'rooms-modal', form: true, focus: name,
            actions: [{ label: 'Cancel' }, { label: 'Make the channel', primary: true, run: () => {
                const title = name.value.trim();
                if (!title) { name.focus(); return undefined; }
                return { name: title, internalOnly: !!(internal && internal.checked) };
            } }],
        }).result;
    }

    // Internal-only is never lifted (the server refuses), so it is asked first, with why.
    async function makeInternal(room, channel) {
        const ok = await sure(room, (roomName, name) => ({
            text: `Make "${name}" in "${roomName}" internal-only? This cannot be `
                + 'undone: people from outside this vault will never be in this channel or see its files, because what '
                + 'is said and kept in it is then for this vault\'s people only. For people from outside, make a new '
                + 'channel. The room\'s overseers are then in it only if someone adds them; its admins stay.',
            title: 'Make the channel internal-only', act: 'Make internal-only',
        }), channel);
        if (!ok) return;
        await changeChannel(room, channel, { internal_only: true });
    }

    async function renameChannel(room, channel) {
        // Left as the question opened with, it changes nothing, whatever somebody else called the channel meanwhile.
        const was = channel.title || '';
        const typed = await showPrompt(`A new name for this channel of ${called(room)}`,
            `Rename "${channelName(channel)}"`, { defaultValue: was });
        const name = (typed || '').trim();
        if (!name || name === was) return;
        await changeChannel(room, channel, { name });
    }

    async function changeChannel(room, channel, change) {
        try {
            await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}`, change, 'PATCH');
            await again(room.id);
        } catch (e) { fail(e, 'The channel could not be changed', room); }
    }

    async function deleteChannel(room, channel) {
        const { turn } = R;
        const ok = await sure(room, (roomName, name) => ({
            text: `Delete "${name}" from "${roomName}"? Its messages and its files go with it.`,
            title: 'Delete channel', act: 'Delete',
        }), channel);
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}`, { method: 'DELETE' });
            if (goneOn(turn)) done(`"${channelName(channel)}" is deleted.`, room);
            await outOf(room, channel, turn);
        } catch (e) { fail(e, 'The channel could not be deleted', room); }
    }

    async function leaveChannel(room, channel) {
        const me = myId();
        if (!me) return;
        const { turn } = R;
        const ok = await sure(room, (roomName, name) => ({
            text: `Leave "${name}" in "${roomName}"? Someone has to add you again to come back.`,
            title: 'Leave the channel', act: 'Leave',
        }), channel);
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/members/${enc(me)}`, { method: 'DELETE' });
            if (goneOn(turn)) done(`You left "${channelName(channel)}".`, room);
            await outOf(room, channel, turn);
        } catch (e) { fail(e, 'You could not leave the channel', room); }
    }

    // A channel deleted or left: the room's first one in its place, if it is still the one open.
    async function outOf(room, channel, turn) {
        await again(room.id, R.channelId === channel.id ? { channel: null, picked: false } : undefined, turn);
    }

    async function addToChannel(room, channel) {
        const { turn } = R;
        let people;
        try { people = (await api(`/rooms/${enc(room.id)}/members`)).members || []; } catch (e) {
            fail(e, 'The people could not be read', room);
            return;
        }
        if (tooLate(turn)) return;
        const inside = new Set((channel.members || []).map((p) => String(p.id)));
        const choices = people.filter((p) => !inside.has(String(p.id)) && !(channel.internal_only && p.external));
        const picked = await pickPeople(`Add people to "${channelName(channel)}" in ${called(room)}`, choices);
        if (!picked || !picked.length) return;
        try {
            await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/members`, { people: picked });
            await again(room.id);
        } catch (e) { fail(e, 'The people could not be added', room); }
    }

    // Add files, offered as the last reading of the room says (the vault may have been made read-only for guests since
    // the button was drawn); one that could not be read changes nothing (readTab). data-decided: what it says.
    function offerFiles(add, channel) {
        add.hidden = !channel.may_add;
        add.dataset.decided = channel.may_add ? 'shown' : 'hidden';
    }

    // Whether this account may add files to the channel's vault: as the room says for the vault (can_add), or, before
    // the vault is made (at the first ask), while the room is open. ``answer``: the room's vaults.
    function mayAddFiles(room, channel, answer) {
        if (room.state !== 'active') return false;
        const vault = (answer.vaults || []).find((v) => v.channel_id === channel.id);
        // No vault yet: Add files makes it, which someone required to make zero-knowledge vaults may not do.
        return vault ? !!vault.can_add : answer.may_make_channel_vault === true;
    }

    // The channel's vault in the Files view (made the first time it is asked for). With ``upload``, its upload picker
    // opens as the vault's own Upload button opens it: only where that button is offered to this account.
    async function channelFiles(room, channel, upload) {
        const { turn } = R;
        let vault;
        try {
            vault = await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/vault`, {});
        } catch (e) { fail(e, 'The channel\'s files could not be opened', room); return; }
        if (goneOn(turn)) return;
        await openFiles(vault.id, channelVaultTitle(channelName(channel)));
        if (!upload || !isOpen(vault.id)) return;
        const pick = document.getElementById('upload-file-btn');
        if (!pick || pick.style.display === 'none' || pick.disabled) return;
        // The browser opens a file picker only soon after a click; the vault took a moment to open, so where that
        // moment has passed, Upload is shown ready (focused and marked) instead.
        pick.focus();
        if (!navigator.userActivation || navigator.userActivation.isActive) { pick.click(); return; }
        pick.classList.add('rooms-upload-ready');
        setTimeout(() => pick.classList.remove('rooms-upload-ready'), 6000);
        if (typeof showToast === 'function') showToast('Choose the files to add with Upload.', 'info');
    }

    // A dialog of check boxes: the ids picked, or null.
    function pickPeople(title, people) {
        if (!people.length) {
            if (typeof showToast === 'function') showToast('Everyone who may join is in already.', 'info');
            return Promise.resolve(null);
        }
        const list = el('div', 'rooms-pick');
        const boxes = people.map((p) => {
            const row = el('label', 'rooms-pick-row');
            const cb = el('input');
            cb.type = 'checkbox';
            cb.value = String(p.id);
            row.appendChild(cb);
            row.appendChild(face(p));
            row.appendChild(People.card(el('span', null, p.name || p.username), p));
            if (p.external) row.appendChild(el('span', 'text-secondary text-sm', p.side ? `from ${p.side}` : 'from outside'));
            list.appendChild(row);
            return cb;
        });
        return Dialogs.build({
            title, body: list, size: 'sm', cls: 'rooms-modal', focus: boxes[0],
            actions: [{ label: 'Cancel' },
                { label: 'Add', primary: true, run: () => boxes.filter((b) => b.checked).map((b) => b.value) }],
        }).result;
    }

    // ------------------------------------------------------------------ people

    function showPeople(body, room, people) {
        R.members = people;
        const acts = el('div', 'rooms-actions');
        if (manages(room) && room.state !== 'closed' && !R.config.external) {
            acts.appendChild(btn('btn btn-secondary btn-sm', 'Add someone from this vault', () => addInternal(room)));
        }
        if (manages(room) && room.state !== 'closed') {
            acts.appendChild(btn('btn btn-secondary btn-sm', 'Invite by email',
                () => openRoom(room.id, { to: { tab: 'invitations' } })));
        }
        acts.appendChild(btn('btn btn-ghost btn-sm', 'Leave the room', () => leaveRoom(room)));
        const table = el('table', 'table rooms-people');
        const head = el('tr');
        ['Name', 'Role', 'From', 'Email', ''].forEach((h) => head.appendChild(el('th', null, h)));
        const thead = el('thead');
        thead.appendChild(head);
        const tbody = el('tbody');
        people.forEach((p) => tbody.appendChild(personRow(room, p)));
        table.append(thead, tbody);
        // On a phone each person's row is laid out in lines (static/css/rooms.css); a screen reader still has a table.
        table.setAttribute('role', 'table');
        [['thead, tbody', 'rowgroup'], ['tr', 'row'], ['th', 'columnheader'], ['td', 'cell']].forEach(([q, role]) => {
            table.querySelectorAll(q).forEach((n) => n.setAttribute('role', role));
        });
        const frame = el('div', 'rooms-people-frame');
        frame.appendChild(table);
        body.replaceChildren(acts, frame);
    }

    // The person's picture beside their name, which the list writes itself.
    function face(p) {
        const chip = People.chip({ id: p.id, username: p.username, photo: p.photo }, { nameless: true, small: true });
        chip.removeAttribute('role');
        chip.removeAttribute('aria-label');
        chip.removeAttribute('title');
        chip.setAttribute('aria-hidden', 'true');
        chip.classList.add('rooms-face');
        return chip;
    }

    function personRow(room, p) {
        const tr = el('tr');
        tr.dataset.member = String(p.id);
        const name = el('td');
        name.append(face(p), People.card(el('span', null, p.name || p.username), p));
        if (!p.active) name.appendChild(el('span', 'rooms-chip', 'Inactive'));
        tr.appendChild(name);
        const role = el('td');
        const me = myId();
        if (adminHere(room) && room.state !== 'closed' && String(p.id) !== me) {
            const sel = el('select', 'form-control form-control-sm');
            sel.setAttribute('aria-label', `Role of ${p.username}`);
            sel.dataset.acts = 'yes';
            (p.external ? ['member', 'manager'] : ['member', 'manager', 'admin']).forEach((r) => {
                const o = el('option', null, roleName(r));
                o.value = r;
                if (r === p.role) o.selected = true;
                sel.appendChild(o);
            });
            sel.addEventListener('change', () => changeMember(room, p, { role: sel.value }));
            role.appendChild(sel);
            if (p.role === 'manager') {
                const label = el('label', 'rooms-inline');
                const cb = el('input');
                cb.type = 'checkbox';
                cb.checked = !!p.overseer;
                cb.setAttribute('aria-label', `Overseer: ${p.username}`);
                cb.dataset.acts = 'yes';
                cb.addEventListener('change', async () => {
                    // Someone from outside, where the room lets in more than one company: what they will read and
                    // what they will not is said first. Cancel changes nothing. Whom the room lets in is read at the
                    // press: the page may not know yet that another company was let in a moment ago.
                    if (cb.checked && p.external) {
                        const { turn } = R;
                        const several = (await listDomains(room)).size > 1;
                        if (!cb.checked) return;                 // taken back meanwhile
                        if (several && (tooLate(turn) || !await sure(room, (roomName) => ({
                            text: overseerFromOutside(p), title: `Make an overseer in "${roomName}"`,
                            act: 'Make overseer',
                        })))) { cb.checked = false; return; }
                    }
                    await changeMember(room, p, { overseer: cb.checked });
                });
                label.append(cb, el('span', 'text-sm', 'Overseer'));
                role.appendChild(label);
            }
        } else {
            role.textContent = roleName(p.role) + (p.overseer ? ' · overseer' : '');
        }
        tr.appendChild(role);
        tr.appendChild(el('td', 'text-secondary', p.external ? (p.side || 'Outside') : 'This vault'));
        tr.appendChild(el('td', 'text-secondary', p.email || ''));
        const act = el('td');
        if (manages(room) && room.state !== 'closed' && String(p.id) !== me) {
            act.appendChild(btn('btn btn-ghost btn-sm', 'Remove', () => removeMember(room, p), `Remove ${p.username}`));
        }
        tr.appendChild(act);
        return tr;
    }

    // The domains the room's list lets in now (an address by its domain): the list is shown to the room's own admins.
    // Not to be read: those the page knows.
    async function listDomains(room) {
        const { allow } = await api(`/rooms/${enc(room.id)}`).catch(() => latest(room));
        const out = new Set();
        (allow || []).forEach((entry) => {
            const value = String(entry.value || '').toLowerCase();
            out.add(entry.kind === 'domain' ? value : value.slice(value.lastIndexOf('@') + 1));
        });
        return out;
    }

    function overseerFromOutside(p) {
        return `${p.name || p.username} is from outside this vault, and this room lets in more than one company. `
            + 'As an overseer they will read every channel that is not internal-only where everyone '
            + 'from outside is from their own company: from now on in the channels already here, and from its start '
            + 'in a channel made later. They will not read internal-only channels, or a channel '
            + 'someone from another company is in: adding such a person to a channel takes the overseer out of it, '
            + 'and when that person goes they read on from then, never what was said or shared before. '
            + 'While another company also has an overseer in the room, neither reads a channel nobody from outside '
            + 'is in.';
    }

    async function changeMember(room, p, change) {
        try {
            await post(`/rooms/${enc(room.id)}/members/${enc(p.id)}`, change, 'PATCH');
            done('Changed.', room);
        } catch (e) { fail(e, 'The change could not be made', room); }
        await again(room.id);
    }

    async function removeMember(room, p) {
        const ok = await sure(room, (roomName) => ({
            text: `Take ${p.name || p.username} out of "${roomName}"?`, title: 'Remove from the room', act: 'Remove',
        }));
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/members/${enc(p.id)}`, { method: 'DELETE' });
            await again(room.id);
        } catch (e) { fail(e, 'They could not be removed', room); }
    }

    async function leaveRoom(room) {
        const me = myId();
        if (!me) return;
        const ok = await sure(room, (roomName) => ({
            text: `Leave "${roomName}"? Someone has to add you again to come back.`,
            title: 'Leave the room', act: 'Leave',
        }));
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/members/${enc(me)}`, { method: 'DELETE' });
            if (!onPage(room)) done(`You left ${called(room)}.`);
            await outOfTheRoom(room);
        } catch (e) { fail(e, 'You could not leave the room', room); }
    }

    // A room left or erased: the list, unless the person has gone on, or asked for something else, meanwhile.
    async function outOfTheRoom(room) {
        if (R.room && R.room.id === room.id && !(R.asked && R.asked.id !== room.id)) await showList({ now: true });
    }

    // What the room's lookup takes, by how people are found on this vault (its discovery rule): the server applies it,
    // whether or not the chat is on, and lists only people the caller may add.
    const LOOKUP_ASKS = {
        prefix: 'The start of their username or address. Leave it empty for your contacts.',
        exact_username: 'Their exact username, or the start of one of your contacts\' usernames. Leave it empty for your contacts.',
        off: 'People are not found by name on this vault: only your contacts can be added. The start of a contact\'s username, or leave it empty for all of them.',
    };

    function lookUpPeople(roomId, q) {
        const query = q ? `?q=${encodeURIComponent(q)}` : '';
        return api(`/rooms/${enc(roomId)}/people${query}`);
    }

    async function addInternal(room) {
        const { turn } = R;
        let first;
        try { first = await lookUpPeople(room.id, ''); } catch (e) {
            fail(e, 'Nobody could be looked up', room);
            return;
        }
        if (tooLate(turn)) return;
        const ask = LOOKUP_ASKS[first.discovery] || LOOKUP_ASKS.prefix;
        const q = await showPrompt(ask, `Add someone from this vault to ${called(room)}`, { placeholder: 'Username' });
        if (q === null || q === undefined) return;
        let found = first.people || [];
        if (q.trim()) {
            try { found = (await lookUpPeople(room.id, q.trim())).people || []; } catch (e) {
                fail(e, 'Nobody could be looked up', room);
                return;
            }
            if (tooLate(turn)) return;
        }
        if (!found.length) {
            if (typeof showToast === 'function') showToast('Nobody you may add was found.', 'info');
            return;
        }
        const names = new Map(found.map((p) => [String(p.id), p.username]));
        const picked = await pickPeople(`Add to ${called(room)}`,
            found.map((p) => ({ id: p.id, username: p.username, photo: p.photo })));
        if (!picked || !picked.length) return;
        for (const id of picked) {
            const who = { username: names.get(String(id)), role: 'member' };
            try { await post(`/rooms/${enc(room.id)}/members`, who); } catch (e) {
                fail(e, 'Someone could not be added', room);
            }
        }
        await again(room.id);
    }

    // ------------------------------------------------------------------ files

    // A room vault opens in the Files view, from Rooms: the side menu keeps Rooms marked, and Back returns to the room
    // and channel it was opened from (app.js closeVault), not to the vault list (which someone from outside has not).
    // A channel's vault is shown under the name the room's pages give it ("Files of #Pricing"), not its stored one.
    // Not when the person has gone on while it was read.
    function openFiles(vaultId, title) {
        if (typeof openVault !== 'function') return Promise.resolve();
        const { turn } = R;
        const again = () => { if (!goneOn(turn)) openFiles(vaultId, title); };
        return openVault(vaultId, { from: 'rooms', still: () => !goneOn(turn), again }).then(() => {
            if (!title || !isOpen(vaultId)) return;
            const head = document.getElementById('vault-view-title');
            if (head) head.textContent = title;
        }).catch((e) => fail(e, 'The files could not be opened'));
    }

    function isOpen(vaultId) {
        return typeof state !== 'undefined' && !!state.currentVault && String(state.currentVault.id) === String(vaultId);
    }

    function channelVaultTitle(title) {
        return `Files of #${title || 'a channel'}`;
    }

    // A channel's name as its list shows it: the room's first channel has no title of its own.
    function channelName(c) {
        return c.title || (c.channel === 'general' ? 'General' : '');
    }

    // A refresh inside a channel's vault opens it again from the saved view (app.js restoreLastView), which keeps
    // only ids: the title is found again from the room's own lists (the vault's channel, then the channel's name),
    // never kept in the browser. Until they answer, or if they cannot, the stored name stays.
    async function titleRestored(vaultId) {
        const roomId = isOpen(vaultId) && state.currentVault.room_id;
        if (!roomId) return;
        try {
            const vaults = (await api(`/rooms/${enc(roomId)}/vaults`)).vaults || [];
            const vault = vaults.find((v) => String(v.id) === String(vaultId));
            if (!vault || !vault.channel_id) return;
            const channels = (await api(`/rooms/${enc(roomId)}/channels`)).channels || [];
            const channel = channels.find((c) => String(c.id) === String(vault.channel_id));
            const head = document.getElementById('vault-view-title');
            if (channel && head && isOpen(vaultId)) head.textContent = channelVaultTitle(channelName(channel));
        } catch (_) { /* the stored name stays */ }
    }

    function showFiles(body, room, { vaults, titles }) {
        const acts = el('div', 'rooms-actions');
        if (adminHere(room) && room.state !== 'closed') {
            acts.appendChild(btn('btn btn-secondary btn-sm', 'New room vault', () => newVault(room)));
        }
        // The room's admins are told how much its files take (GET /rooms/{id}); nobody else is sent it.
        const held = el('p', 'text-secondary text-sm', room.storage_used === undefined ? ''
            : `The room's files take ${size(room.storage_used)}${room.storage_limit ? ` of ${size(room.storage_limit)}` : ''}.`);
        // The room's own vaults come first, then the channels'.
        const groups = [];
        const roomWide = vaults.filter((v) => !v.channel_id);
        const channels = vaults.filter((v) => v.channel_id);
        if (roomWide.length) groups.push(filesGroup(room, 'Room', roomWide, titles));
        if (channels.length) groups.push(filesGroup(room, 'Channels', channels, titles));
        if (!vaults.length) {
            groups.push(emptyState('folder', 'No files yet',
                'Each channel keeps its own files: open them, or add some, from the channel.',
                [btn('btn btn-secondary btn-sm', 'Go to the channels',
                    () => openRoom(room.id, { to: { tab: 'channels' } }))]));
        }
        body.replaceChildren(acts, held, ...groups);
    }

    function filesGroup(room, title, vaults, titles) {
        const group = el('section', 'rooms-files-group');
        group.setAttribute('aria-label', title);
        group.appendChild(el('h3', 'rooms-files-title', title));
        const list = el('div', 'rooms-list');
        vaults.forEach((v) => list.appendChild(vaultCard(room, v, titles)));
        group.appendChild(list);
        return group;
    }

    function vaultCard(room, v, titles) {
        const card = el('div', 'card rooms-card');
        card.dataset.vault = String(v.id);
        const top = el('div', 'rooms-card-top');
        top.appendChild(el('span', 'rooms-card-name',
            v.channel_id ? channelVaultTitle(titles[v.channel_id]) : v.name));
        if (v.read_only) top.appendChild(el('span', 'rooms-chip', 'Read-only for guests'));
        card.appendChild(top);
        card.appendChild(el('div', 'text-secondary text-sm',
            `${v.files} ${v.files === 1 ? 'file' : 'files'} · ${size(v.size_bytes)}${v.can_download ? '' : ' · view in the browser, no downloads'}`));
        if (v.read_only && v.can_download) {
            card.appendChild(el('p', 'text-secondary text-sm', 'Guests view these files in their browser, with no '
                + 'Download button. A preview sends the file to their browser, so it cannot stop them keeping a copy.'));
        }
        const row = el('div', 'rooms-actions');
        // Every card has the same buttons: each says whose it is to someone who hears it alone.
        const whose = v.channel_id ? channelVaultTitle(titles[v.channel_id]) : v.name;
        const act = (cls, text, run) => btn(cls, text, run, `${text}: ${whose}`);
        row.appendChild(act('btn btn-primary btn-sm', 'Open',
            () => openFiles(v.id, v.channel_id ? channelVaultTitle(titles[v.channel_id]) : null)));
        if (adminHere(room) && room.state !== 'closed') {
            const guests = act('btn btn-ghost btn-sm', v.read_only ? 'Let guests download' : 'Read-only for guests',
                () => changeVault(room, v, { read_only: !v.read_only }));
            guests.dataset.key = 'guests';
            row.appendChild(guests);
            if (!v.channel_id) {
                row.appendChild(act('btn btn-ghost btn-sm rooms-danger', 'Delete', () => deleteVault(room, v)));
            }
        }
        card.appendChild(row);
        return card;
    }

    async function newVault(room) {
        const name = await showPrompt('A name for the vault', `New room vault in ${called(room)}`,
            { placeholder: 'Name' });
        if (name === null) return;
        try {
            await post(`/rooms/${enc(room.id)}/vaults`, { name: name.trim() || null });
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be made', room); }
    }

    async function changeVault(room, v, change) {
        try {
            await post(`/rooms/${enc(room.id)}/vaults/${enc(v.id)}`, change, 'PATCH');
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be changed', room); }
    }

    async function deleteVault(room, v) {
        const ok = await sure(room, (roomName) => ({
            text: `Delete "${v.name}" and every file in it from "${roomName}"?`,
            title: 'Delete room vault', act: 'Delete',
        }));
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/vaults/${enc(v.id)}`, { method: 'DELETE' });
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be deleted', room); }
    }

    // ------------------------------------------------------------------ invitations

    function showInvitations(body, room, invitations) {
        const form = el('form', 'rooms-form');
        const email = el('input', 'form-control');
        email.type = 'email';
        email.autocomplete = 'off';
        email.required = true;
        email.placeholder = 'name@company.example';
        email.setAttribute('aria-label', 'Email address to invite');
        const role = el('select', 'form-control');
        role.setAttribute('aria-label', 'Role');
        (adminHere(room) ? ['member', 'manager'] : ['member']).forEach((r) => {
            const o = el('option', null, roleName(r));
            o.value = r;
            role.appendChild(o);
        });
        const sendLabel = el('label', 'rooms-inline');
        const send = el('input');
        send.type = 'checkbox';
        send.checked = !!R.config.mail;
        sendLabel.append(send, el('span', 'text-sm', 'Email the link'));
        sendLabel.hidden = !R.config.mail;
        const go = el('button', 'btn btn-primary btn-sm', 'Invite');
        go.type = 'submit';
        const shown = el('div', 'rooms-link');
        form.append(email, role, sendLabel, go);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const generation = R.generation;
            const address = email.value.trim();
            go.disabled = true;
            let out;
            try {
                out = await post(`/rooms/${enc(room.id)}/invitations`,
                    { email: address, role: role.value, send: send.checked });
            } catch (err) {
                fail(err, 'The invitation could not be made', room);
                return;
            } finally { go.disabled = false; }
            if (generation !== R.generation) return;         // signed out meanwhile: the link is another account's
            if (out.sent) done('The invitation is on its way.', room);
            else showLink(room, address, out);
            if (email.value.trim() === address) {
                email.value = '';
                drawnAs(form);                               // nothing is half written here any longer
            }
            await invitationsAgain(room, list);
        });
        // Only an account from outside joins through an invitation (the server refuses one of the vault's own), so the
        // hint says so before a colleague's address is invited, and where the vault's own are added (People, for a
        // manager of the vault's own). The address is never judged here: that would tell whether an account holds it.
        const hint = el('p', 'text-secondary text-sm', 'An invitation is for someone from outside this vault'
            + (R.config.external ? '. ' : ': add the vault\'s own people from People (Add someone from this vault). ')
            + 'It works once, for the address it names, for seven days. The address must be on the room\'s list.');
        // Without mail nobody new can prove an address by a code; an address an administrator writes into an account is
        // the vault's own word, so that account joins from the link while signed in, with no code.
        const noMail = el('div', 'alert alert-warning',
            'This vault does not send email, so someone new cannot confirm their address with a code. To let someone in '
            + 'anyway, an administrator of this vault makes them an account from outside (Users, Create User, role '
            + 'External) with an address this room\'s list lets in; that account takes one of the vault\'s user places. '
            + 'They then open the invitation link while signed in to it. Set up email to invite anyone else.');
        noMail.hidden = !!R.config.mail;
        const list = el('div', 'rooms-invitations');
        renderInvitations(room, list, invitations);
        body.replaceChildren(noMail, form, hint, shown, list);
        if (room.state === 'closed') form.hidden = true;
    }

    // The link of the invitation just made, which the server tells this once: on the room's Invitations page, or in a
    // dialog of its own when the person has gone elsewhere meanwhile, or is on the way there. It says whom it is for.
    function showLink(room, address, { id, link }) {
        if (!link) return;
        const full = link.startsWith('/') ? location.origin + link : link;
        const says = el('p', 'text-sm', 'Copy this link and send it to them. It is shown once.');
        const input = el('input', 'form-control');
        input.readOnly = true;
        input.autocomplete = 'off';         // a browser remembers what a field shows, read only or not
        input.value = full;
        input.setAttribute('aria-label', 'Invitation link');
        const copy = (saved) => (navigator.clipboard ? navigator.clipboard.writeText(full) : Promise.reject())
            .then(() => { done('Copied.'); saved(); }, () => { input.select(); });
        const box = onPage(room) && R.tab === 'invitations' && page().querySelector('.rooms-link');
        if (box) {
            box.dataset.invitation = String(id);
            box.replaceChildren(el('strong', 'text-sm', `Invitation link for ${address}`), says, input,
                btn('btn btn-secondary btn-sm', 'Copy', () => copy(() => {})));
            return;
        }
        Dialogs.build({
            title: `Invitation link for ${address} to ${called(room)}`, body: [says, input], size: 'sm',
            cls: 'rooms-modal', once: true, focus: input,
            actions: [{ label: "I've saved it" }, { label: 'Copy', primary: true, run: (dialog) => {
                copy(() => dialog.saved());
                return undefined;
            } }],
        });
    }

    // The one-time link on the page, if there is one.
    function linkShown() {
        const box = page() && page().querySelector('.rooms-link');
        return box && box.childNodes.length ? box : null;
    }

    // The link goes along when the page around it is drawn again (``node``), while it still opens something: the room
    // is open, this person invites to it, and that invitation is neither used nor withdrawn.
    function keepLink(link, node, room, invitations) {
        const place = link && node.querySelector('.rooms-link');
        if (place && linkOpens(link, room, invitations)) place.replaceWith(link);
    }

    function dropLink(room, invitations) {
        const link = linkShown();
        if (link && !linkOpens(link, room, invitations)) link.replaceChildren();
    }

    function linkOpens(link, room, invitations) {
        return room.state === 'active' && manages(room)
            && invitations.some((inv) => String(inv.id) === link.dataset.invitation && inv.state === 'open');
    }

    // The list after an invitation made or withdrawn here, the rest of the page as it stands.
    async function invitationsAgain(room, list) {
        const asked = ++R.follows;
        let invitations;
        try { invitations = await READ.invitations(room); } catch (e) { fail(e, UNREAD.invitations, room); return; }
        await releasedPage();
        if (!R.room || R.room.id !== room.id || asked < R.followed) return;
        if (!list.isConnected) { putOff(room.id); return; }  // drawn again meanwhile, from before the change perhaps
        // A reading of the whole page asked for before this one is dropped: what it had to say is asked again.
        if (asked > R.followed + 1) R.changed.add(String(room.id));
        R.followed = asked;
        const held = hold(list);
        renderInvitations(room, list, invitations);
        give(held, list);
        dropLink(R.room, invitations);
        upToDate(seen('invitations', R.room, invitations));
        follow();
    }

    function renderInvitations(room, box, invitations) {
        box.replaceChildren();
        if (!invitations.length) {
            box.appendChild(emptyState('send', 'No invitations yet',
                'An invitation is a link for one address on the room\'s list, good for seven days.'));
            return;
        }
        const table = el('table', 'table');
        const head = el('tr');
        ['Address', 'Role', 'State', 'Open until', ''].forEach((h) => head.appendChild(el('th', null, h)));
        const thead = el('thead');
        thead.appendChild(head);
        const tbody = el('tbody');
        invitations.forEach((inv) => {
            const tr = el('tr');
            tr.dataset.entry = String(inv.id);
            tr.appendChild(el('td', null, inv.email));
            tr.appendChild(el('td', null, roleName(inv.role)));
            tr.appendChild(el('td', null, { open: 'Open', accepted: 'Used', revoked: 'Withdrawn', expired: 'Expired' }[inv.state] || inv.state));
            const until = inv.expires_at && typeof parseServerTime === 'function' ? parseServerTime(inv.expires_at) : null;
            tr.appendChild(el('td', 'text-secondary', until ? until.toLocaleString() : ''));
            const act = el('td');
            if (inv.state === 'open') {
                act.appendChild(btn('btn btn-ghost btn-sm', 'Withdraw', async () => {
                    try {
                        await api(`/rooms/${enc(room.id)}/invitations/${enc(inv.id)}`, { method: 'DELETE' });
                        await invitationsAgain(room, box);
                    } catch (e) { fail(e, 'The invitation could not be withdrawn', room); }
                }, `Withdraw the invitation to ${inv.email}`));
            }
            tr.appendChild(act);
            tbody.appendChild(tr);
        });
        table.append(thead, tbody);
        box.appendChild(table);
    }

    // ------------------------------------------------------------------ settings (the room's admins)

    function showSettings(body, room) {
        const closed = room.state === 'closed';

        const name = section('Name');
        const nameInput = el('input', 'form-control');
        nameInput.value = room.name;
        nameInput.autocomplete = 'off';
        nameInput.setAttribute('aria-label', 'Name of the room');
        name.append(fieldRow(nameInput, btn('btn btn-secondary btn-sm', 'Rename',
            () => patchRoom(room, { name: nameInput.value.trim() }, nameInput))));

        const guests = section('Guests');
        guests.appendChild(el('p', 'text-secondary text-sm',
            `${room.guests} from outside now. The plan allows ${room.plan_guest_maximum === null || room.plan_guest_maximum === undefined ? 'any number' : room.plan_guest_maximum} in a room.`));
        const max = el('input', 'form-control rooms-number');
        max.type = 'number';
        max.min = '0';
        max.value = room.own_guest_maximum === null || room.own_guest_maximum === undefined ? '' : String(room.own_guest_maximum);
        max.placeholder = 'The plan\'s';
        max.setAttribute('aria-label', 'Most guests in this room');
        guests.append(fieldRow(max, btn('btn btn-secondary btn-sm', 'Save', () =>
            patchRoom(room, { guest_maximum: max.value === '' ? 'plan' : parseInt(max.value, 10) }, max))));

        const allow = section('Who from outside may come in');
        allow.appendChild(el('p', 'text-secondary text-sm',
            'A domain lets in anyone with a confirmed address at it; an address, that one person.'));
        const list = el('ul', 'rooms-allow');
        (room.allow || []).forEach((entry) => {
            const li = el('li', null, `${entry.kind === 'domain' ? 'Domain' : 'Address'}: ${entry.value}`);
            li.dataset.entry = String(entry.id);
            if (!closed) {
                li.appendChild(btn('btn btn-ghost btn-sm', 'Remove', () => removeAllow(room, entry),
                    `Remove ${entry.value}`));
            }
            list.appendChild(li);
        });
        if (!(room.allow || []).length) list.appendChild(el('li', 'text-secondary', 'Nobody from outside yet.'));
        const value = el('input', 'form-control');
        value.autocomplete = 'off';
        value.placeholder = 'company.example or name@company.example';
        value.setAttribute('aria-label', 'Domain or address to let in');
        allow.append(list, fieldRow(value,
            btn('btn btn-secondary btn-sm', 'Let in', () => addAllow(room, value))));

        const factor = section('Second factor');
        factor.appendChild(el('p', 'text-secondary text-sm',
            'When on, only a sign-in that used a second factor reaches this room, yours too.'));
        const label = el('label', 'rooms-inline');
        const cb = el('input');
        cb.type = 'checkbox';
        cb.checked = !!room.require_second_factor;
        cb.dataset.key = 'factor';
        cb.dataset.acts = 'yes';
        // One request at a time, so that the last press decides however the answers come: a press made while one is on
        // its way is sent after it. One refused leaves the box as the room has it.
        let sending = false;
        cb.addEventListener('change', async () => {
            if (sending) return;
            sending = true;
            let is = !!latest(room).require_second_factor;
            let out = null;
            while (cb.checked !== is) {
                const wanted = cb.checked;
                try {
                    out = await post(`/rooms/${enc(room.id)}/second-factor`, { required: wanted }, 'PUT');
                    is = !!out.required;
                    if (cb.checked === wanted) cb.checked = is;
                } catch (e) {
                    out = null;
                    cb.checked = is;
                    fail(e, 'The rule could not be changed', room);
                }
            }
            sending = false;
            factorIs(room, is);
            if (!out) return;
            done(is && out.without_factor
                ? `On. ${out.without_factor} of the room's people hold no second factor yet.`
                : (is ? 'On.' : 'Off.'), room);
        });
        label.append(cb, el('span', null, 'Ask for a sign-in with a second factor'));
        factor.appendChild(label);

        body.replaceChildren(name, guests, allow, factor);
        if (closed) body.querySelectorAll('input, button, select').forEach((n) => { n.disabled = true; });
        body.appendChild(lifeSection(room));
    }

    // Their own change of the second-factor rule, known here before the room is read again: its chip in the head, and
    // the box, which may have been drawn again since.
    function factorIs(room, on) {
        const was = R.room;
        if (!was || was.id !== room.id) return;
        const box = page().querySelector('[data-key="factor"]');
        if (box) { box.checked = on; R.drawn.set(box, valueOf(box)); }
        if (!!was.require_second_factor === on) return;
        R.room = { ...was, require_second_factor: on };
        if (R.from === told(was)) R.from = told(R.room);
        swap(page().querySelector('.rooms-room-head'), roomHead(R.room));
    }

    function localInput(iso) {
        // A server time (UTC) as the value of a datetime-local field, in this browser's time.
        if (!iso) return '';
        const at = typeof parseServerTime === 'function' ? parseServerTime(iso) : new Date(iso);
        if (isNaN(at.getTime())) return '';
        const pad = (n) => String(n).padStart(2, '0');
        return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}T${pad(at.getHours())}:${pad(at.getMinutes())}`;
    }

    function shownTime(iso) {
        const at = typeof parseServerTime === 'function' ? parseServerTime(iso) : new Date(iso);
        return isNaN(at.getTime()) ? String(iso) : at.toLocaleString();
    }

    function lifeSection(room) {
        const closed = room.state === 'closed';
        const box = section('Closing and keeping');
        const ceiling = room.retention_ceiling_days;
        box.appendChild(el('p', 'text-secondary text-sm', closed
            ? `Closed ${shownTime(room.closed_at)}. Nothing more can be added, and nobody from outside reaches it.`
            : 'A closed room is read only, and nobody from outside reaches it any more. It cannot be opened again.'));
        if (!closed) {
            const when = el('input', 'form-control');
            when.type = 'datetime-local';
            when.value = localInput(room.closes_at);
            when.setAttribute('aria-label', 'Close the room by itself at');
            box.append(el('label', 'text-sm', 'Close by itself at (empty: only when an admin closes it)'),
                fieldRow(when, btn('btn btn-secondary btn-sm', 'Save the date', () => putLife(room, {
                    closes_at: when.value ? new Date(when.value).toISOString() : null }, when))));
        }
        const keep = el('input', 'form-control rooms-number');
        keep.type = 'number';
        keep.min = '1';
        if (ceiling) keep.max = String(ceiling);
        keep.value = room.retention_days === null || room.retention_days === undefined ? '' : String(room.retention_days);
        keep.placeholder = ceiling ? `${ceiling} (this vault's longest)` : 'Until an admin deletes it';
        keep.setAttribute('aria-label', 'Days to keep the room after closing');
        box.append(el('label', 'text-sm', 'Days to keep it after closing, then erase it'),
            fieldRow(keep, btn('btn btn-secondary btn-sm', 'Save the days', () => putLife(room, {
                retention_days: keep.value === '' ? null : parseInt(keep.value, 10) }, keep))));
        if (room.erasure_due_at) {
            box.appendChild(el('p', 'text-secondary text-sm', `To be erased after ${shownTime(room.erasure_due_at)}, unless a legal hold keeps it.`));
        }
        const actions = el('div', 'rooms-actions');
        if (!closed) actions.appendChild(btn('btn btn-danger btn-sm', 'Close the room', () => closeRoom(room)));
        else actions.appendChild(btn('btn btn-danger btn-sm', 'Delete the room now', () => deleteRoom(room)));
        box.appendChild(actions);
        return box;
    }

    async function putLife(room, change, field) {
        await save(room, field, () => post(`/rooms/${enc(room.id)}/life`, change, 'PUT'));
    }

    // One field of the settings: what it held at the press is saved, so it is no longer being filled in (carry), as the
    // fields beside it are. Refused, it stays as it was typed.
    async function save(room, field, send) {
        const held = valueOf(field);
        try {
            await send();
            done('Saved.', room);
            R.drawn.set(field, held);
            await again(room.id);
        } catch (e) { fail(e, 'The room could not be changed', room); }
    }

    // Closing and erasing cannot be taken back: each names the room it is about.
    async function closeRoom(room) {
        const ok = await sure(room, (roomName) => ({
            text: `Close "${roomName}"? It becomes read only, everyone from outside loses it at once, its open `
                + 'invitations are withdrawn, and it cannot be opened again.',
            title: 'Close the room', act: 'Close it',
        }));
        if (!ok) return;
        try {
            await post(`/rooms/${enc(room.id)}/close`, {});
            done('The room is closed.', room);
            await again(room.id);
        } catch (e) { fail(e, 'The room could not be closed', room); }
    }

    async function deleteRoom(room) {
        const ok = await sure(room, (roomName) => ({
            text: `Erase "${roomName}" now: its channels and what was written in them, its files, `
                + 'its invitations and who was in it. Its name, dates and admins stay for the record. The guests\' '
                + 'accounts stay until an administrator removes them.',
            title: 'Delete the room', typed: roomName, act: 'Erase it',
        }));
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}`, { method: 'DELETE' });
            done('The room is erased.', room);
            await outOfTheRoom(room);
        } catch (e) { fail(e, 'The room could not be erased', room); }
    }

    // ------------------------------------------------------------------ the vault's administrators

    async function showAdministration() {
        if (!page()) return;
        const from = standing();
        const turn = setOff({ id: null });
        let rooms;
        try { rooms = (await api('/admin/rooms')).rooms || []; } catch (e) {
            if (turn !== R.turn) return;
            stay();
            fail(e, 'The rooms could not be read');
            followLater(R.room ? R.room.id : 'list');
            return;
        }
        await releasedPage();
        if (turn !== R.turn) return;
        arrived();
        unsay();
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        R.room = null;
        const head = el('div', 'rooms-head');
        head.append(btn('btn btn-ghost btn-sm', '← Rooms', () => showList(), 'Back to the rooms'),
            el('h2', 'text-2xl font-bold', 'Every room in this vault'));
        const note = el('p', 'text-secondary text-sm', 'What each room holds is its members\' alone. Handing a room over '
            + 'makes one of this vault\'s people its admin; you do not join it. It is recorded, and said in the room. '
            + 'Reading a room needs a compliance case that names it.');
        R.from = JSON.stringify(rooms);
        page().replaceChildren(head, note, everyTable(rooms));
        land(from);
    }

    function everyTable(rooms) {
        const table = el('table', 'table rooms-table');
        const headRow = el('tr');
        ['Room', 'State', 'Admins', 'People', 'From outside', ''].forEach((t) => headRow.appendChild(el('th', null, t)));
        const thead = el('thead');
        thead.appendChild(headRow);
        const tbody = el('tbody');
        table.append(thead, tbody);
        if (!rooms.length) tbody.appendChild(el('tr')).appendChild(el('td', 'text-secondary', 'No rooms yet.'));
        rooms.forEach((room) => {
            const tr = el('tr');
            tr.dataset.room = String(room.id);
            const state = room.state === 'erased' ? `Erased ${shownTime(room.erased_at)}`
                : (room.state === 'closed' ? `Closed ${shownTime(room.closed_at)}` : 'Open');
            tr.append(el('td', null, room.name), el('td', null, state),
                el('td', null, (room.admins || []).map((a) => a.username).join(', ') || 'None'),
                el('td', null, String(room.members)), el('td', null, String(room.guests)));
            const cell = el('td');
            if (room.state === 'active') {          // a closed room is read through a compliance case
                const hand = btn('btn btn-secondary btn-sm', 'Hand over', () => handOver(room),
                    `Hand ${room.name} over to someone`);
                hand.dataset.key = 'hand-over';
                cell.appendChild(hand);
            }
            tr.appendChild(cell);
            tbody.appendChild(tr);
        });
        return table;
    }

    // The table read again where it stands. No notice of a room comes to an administrator who is not in it, so it is
    // read when they come back to the page, after a live connection that was gone, and at a press in it. Returns the
    // rooms; null where they could not be read. Who is no longer an administrator is taken to their own rooms.
    async function followEvery() {
        const { turn } = R;
        const asked = ++R.follows;
        let rooms;
        try { rooms = (await api('/admin/rooms')).rooms || []; } catch (e) {
            if (turn === R.turn && notTheirs(e)) {
                R.config.administers = false;
                await showList({ note: 'Only administrators see every room.' });
            }
            return null;
        }
        if (turn !== R.turn || asked < R.followed || dialogOpen()) return rooms;
        await releasedPage();
        if (turn !== R.turn || asked < R.followed) return rooms;
        R.followed = asked;
        const from = JSON.stringify(rooms);
        if (from !== R.from) swap(page().querySelector('.rooms-table'), everyTable(rooms));
        R.from = from;
        return rooms;
    }
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible' && !R.asked && sectionOpen()
            && page() && page().querySelector('.rooms-table')) followEvery();
    });

    // Handing a room over: one of the vault's own people becomes its admin. The administrator does not join it:
    // reading what a room holds is a compliance case that names the room.
    async function handOver(row) {
        const { turn } = R;
        const rooms = await followEvery();
        if (tooLate(turn)) return;
        const room = rooms ? rooms.find((r) => r.id === row.id) : row;
        if (!room || room.state !== 'active') {
            fail(null, `"${row.name}" is no longer open, so it cannot be handed over.`);
            return;
        }
        const person = await pickHandOver(room);
        if (!person) return;
        const ok = await showConfirm(`Hand "${room.name}" over to ${person.username}? They become one of its admins and `
            + 'read everything in it. You do not join it: reading a room needs a compliance case that names it. It is '
            + 'recorded in the audit log and said in the room\'s General channel.', 'Hand a room over', false,
            'Hand it over');
        if (!ok) return;
        try {
            await post(`/admin/rooms/${enc(room.id)}/hand-over`, { user_id: person.id });
            done(`${person.username} is an admin of "${room.name}".`);
            if (!goneOn(turn)) await showAdministration();
        } catch (e) { fail(e, 'The room could not be handed over'); }
    }

    // A dialog to find and choose one of the vault's own people, as the server lists them for the room: the one
    // chosen, or null.
    function pickHandOver(room) {
        const search = el('input', 'form-control');
        search.type = 'search';
        search.autocomplete = 'off';
        search.placeholder = 'The start of a username or address';
        search.setAttribute('aria-label', 'Find a person');
        const list = el('div', 'rooms-pick');
        list.setAttribute('role', 'radiogroup');
        list.setAttribute('aria-label', 'People');
        // Whom the list leaves out, always said, as the server words it: never about one person by name.
        const who = el('p', 'text-secondary text-sm rooms-pick-who');
        const why = el('details', 'help-more rooms-pick-why');
        why.hidden = true;
        let found = [];
        let asked = 0;
        let timer = null;
        const dialog = Dialogs.build({
            title: `Hand "${room.name}" over`, size: 'sm', cls: 'rooms-modal', focus: search,
            body: [el('p', 'text-secondary text-sm', 'Choose one of this vault\'s own people. They become an '
                + 'admin of the room; you do not join it.'), search, list, who, why],
            onClose: () => { clearTimeout(timer); asked += 1; },
            actions: [{ label: 'Cancel' }, { label: 'Hand over', primary: true, run: () => {
                const picked = list.querySelector('input[type="radio"]:checked');
                return picked ? (found.find((p) => String(p.id) === picked.value) || null) : null;
            } }],
        });
        const choose = dialog.buttons[1];
        choose.disabled = true;
        const look = async () => {
            const mine = ++asked;
            let answer;
            try {
                answer = await api(`/admin/rooms/${enc(room.id)}/hand-over?q=${encodeURIComponent(search.value.trim())}`);
            } catch (e) {
                if (mine === asked) fail(e, 'Nobody could be looked up');
                return;
            }
            if (mine !== asked) return;         // a newer search, or the dialog closed meanwhile
            const people = (answer && answer.people) || [];
            found = people;
            choose.disabled = true;
            list.replaceChildren();
            who.textContent = answer.who || '';
            if (why.hidden && answer.missing && answer.missing.length) {
                const reasons = el('ul', 'rooms-pick-list');
                answer.missing.forEach((line) => reasons.appendChild(el('li', null, line)));
                why.replaceChildren(el('summary', null, 'Why is someone missing?'), reasons);
                why.hidden = false;
            }
            // When the server stopped reading before the end, it says so instead of "Nobody found", and under the
            // people it did list: a search narrows it.
            const narrow = answer.cut_short && answer.narrow
                ? el('p', 'text-secondary text-sm rooms-pick-narrow', answer.narrow) : null;
            if (!people.length) {
                list.appendChild(narrow || el('p', 'text-secondary text-sm', 'Nobody found.'));
                return;
            }
            people.forEach((p) => {
                const row = el('label', 'rooms-pick-row');
                const radio = el('input');
                radio.type = 'radio';
                radio.name = 'rooms-hand-over';
                radio.value = String(p.id);
                radio.addEventListener('change', () => { choose.disabled = false; });
                row.append(radio, face(p), People.card(el('span', null, p.username), p));
                if (p.email) {
                    // One too long for a line goes on after its @, not inside a word.
                    const address = el('span', 'text-secondary text-sm rooms-pick-address');
                    const at = p.email.lastIndexOf('@') + 1;
                    address.append(p.email.slice(0, at), el('wbr'), p.email.slice(at));
                    row.appendChild(address);
                }
                list.appendChild(row);
            });
            if (narrow) list.appendChild(narrow);
        };
        search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(look, 250); });
        look();
        return dialog.result;
    }

    // A field and the button that saves it, on one line as the rest of Settings has them: the button keeps its own
    // size (a card stretches what it holds), a number field is narrow.
    function fieldRow(field, button) {
        const row = el('div', 'rooms-field');
        row.append(field, button);
        return row;
    }

    function section(title) {
        const box = el('section', 'card rooms-section');
        box.appendChild(el('h3', 'rooms-section-title', title));
        return box;
    }

    async function patchRoom(room, change, field) {
        await save(room, field, () => post(`/rooms/${enc(room.id)}`, change, 'PATCH'));
    }

    async function addAllow(room, field) {
        const { turn } = R;
        const held = valueOf(field);
        const text = held.trim();
        if (!text) return;
        const kind = text.includes('@') ? 'address' : 'domain';
        const send = async (confirmPublic) => post(`/rooms/${enc(room.id)}/allow`,
            { kind, value: text, confirm_public: confirmPublic });
        try {
            await send(false);
        } catch (e) {
            if (e && e.status === 409 && kind === 'domain' && !tooLate(turn)) {
                const ok = await showConfirm(e.message, `A public mail domain in ${called(room)}`, null,
                    'Let it in anyway');
                if (!ok) return;
                try { await send(true); } catch (e2) { fail(e2, 'It could not be let in', room); return; }
            } else { fail(e, 'It could not be let in', room); return; }
        }
        R.drawn.set(field, held);
        await again(room.id);
    }

    async function removeAllow(room, entry) {
        try {
            const out = await api(`/rooms/${enc(room.id)}/allow/${enc(entry.id)}`, { method: 'DELETE' });
            const stranded = (out && out.no_longer_allowed) || [];
            if (stranded.length) {
                showToast(`${stranded.length} of the room's guests no longer qualify. They stay until you remove them.`, 'info');
            }
            await again(room.id);
        } catch (e) { fail(e, 'The entry could not be removed', room); }
    }

    // ------------------------------------------------------------------ an invitation's own page (/?room_invitation=)

    // Bare fetch, as the account invitation's page: no session is sent but where the person chooses to join with
    // the account this browser holds. Nothing here signs anyone in. The token stays in this function's memory.
    async function initInviteFlow(token) {
        if (typeof showScreen === 'function') showScreen('invite-screen');
        const body = document.getElementById('invite-card-body');
        if (!body) return;
        const say = (text, kind) => body.replaceChildren(el('div', `alert alert-${kind || 'error'}`, text));
        // ``session`` is what this browser keeps of a session signed in here (its marker; the token is in a cookie the
        // page cannot read): only the join for that account names it and lets the cookie go with the request.
        const call = async (path, payload, session) => {
            const headers = { 'Content-Type': 'application/json' };
            if (session) Object.assign(headers, authHeaders(session));
            const res = await fetch(`${typeof API_BASE === 'string' ? API_BASE : ''}${path}`, {
                method: 'POST', headers, body: JSON.stringify(payload),
                credentials: session ? 'same-origin' : 'omit' });
            let data = null;
            try { data = await res.json(); } catch (_) { data = null; }
            if (!res.ok) {
                const detail = data ? data.detail : null;
                const err = new Error(typeof detail === 'string' ? detail : (detail && detail.message) || 'Something went wrong.');
                err.status = res.status;
                err.code = (detail && detail.code) || null;
                throw err;
            }
            return data;
        };
        let info;
        try { info = await call('/room-invitations/look', { token }); } catch (e) {
            say(e.status === 429 ? e.message : 'This invitation link is not valid, or it has expired.');
            return;
        }
        const until = typeof parseServerTime === 'function' ? parseServerTime(info.expires_at) : null;
        body.replaceChildren();
        body.appendChild(el('h2', 'text-xl font-bold mb-sm', 'You are invited to a secure room'));
        body.appendChild(el('p', 'text-secondary', `As ${info.role === 'manager' ? 'a manager' : 'a member'}, for the address ${info.email_hint}.`
            + (until ? ` The invitation is open until ${until.toLocaleString()}.` : '')));

        const status = el('div', 'rooms-invite-status');
        status.setAttribute('role', 'status');
        // The join buttons are further down than the message: on a phone it would change out of sight.
        const refused = (text) => {
            status.replaceChildren(el('div', 'alert alert-error', text));
            status.scrollIntoView({ block: 'center' });
        };
        const codeBtn = btn('btn btn-secondary', 'Email me a code', async () => {
            codeBtn.disabled = true;
            try {
                await call('/room-invitations/code', { token });
                status.replaceChildren(el('div', 'alert alert-success', 'A code is on its way to that address.'));
            } catch (e) { status.replaceChildren(el('div', 'alert alert-error', e.message)); }
            // The server says how soon another code may be asked for (a refusal shown above).
            codeBtn.disabled = false;
        });
        const code = field('Code from the email', 'text', 'off');
        // The code has letters too: a phone shows its whole keyboard, and capitalizes nothing.
        code.input.autocapitalize = 'none';
        code.input.spellcheck = false;
        body.append(codeBtn, status, code.row);

        const stored = (() => {
            try { return localStorage.getItem('authToken') || sessionStorage.getItem('authToken'); } catch (_) { return null; }
        })();
        if (stored) {
            const join = btn('btn btn-primary w-full mb-md', 'Join with the account signed in on this browser', async () => {
                join.disabled = true;
                try {
                    await call('/room-invitations/join', { token, code: code.input.value.trim().toLowerCase() || null }, stored);
                    say('You are in the room.', 'success');
                    body.appendChild(btn('btn btn-primary w-full', 'Open the vault', () => { location.href = '/'; }));
                } catch (e) { refused(e.message); join.disabled = false; }
            });
            body.appendChild(join);
            body.appendChild(el('p', 'text-secondary text-sm', 'Or make a new account for this address:'));
        } else {
            body.appendChild(el('p', 'text-secondary text-sm',
                'Already have an account from outside on this vault with that address? Sign in, then open this ' +
                'link again. Otherwise make one:'));
        }
        const user = field('Username', 'text', 'username');
        const pass = field('Password', 'password', 'new-password');
        const account = async (takeAddress) => {
            make.disabled = true;
            take.hidden = true;
            try {
                const out = await call('/room-invitations/accept', { token, code: code.input.value.trim().toLowerCase(),
                    username: user.input.value.trim(), password: pass.input.value, take_address: takeAddress });
                if (window.QuietSignIn) QuietSignIn.forget();      // the sign-in that follows is this account's
                body.replaceChildren(el('div', 'alert alert-success',
                    `Your account ${out.username} is made and in the room. Sign in with its username and password.`));
                body.appendChild(btn('btn btn-primary w-full', 'Sign in', () => { location.href = '/'; }));
            } catch (e) { refused(e.message); make.disabled = false; take.hidden = e.code !== 'unconfirmed_sign_up'; }
        };
        const make = btn('btn btn-primary w-full', 'Make my account and join', () => account(false));
        // Only after the server says so: a sign-up holds the address and never confirmed it.
        const take = btn('btn btn-secondary w-full mt-sm', 'That sign-up is not mine: take the address and join',
            () => account(true));
        take.hidden = true;
        body.append(user.row, pass.row, make, take);
    }

    function field(label, type, autocomplete) {
        const row = el('div', 'form-group');
        const id = `room-invite-${label.toLowerCase().replace(/[^a-z]+/g, '-')}`;
        const l = el('label', 'form-label', label);
        l.htmlFor = id;
        const input = el('input', 'form-control');
        input.type = type;
        input.id = id;
        input.autocomplete = autocomplete;
        row.append(l, input);
        return { row, input };
    }

    window.addEventListener('dockvault:signed-in', () => { start(); });
    window.Rooms = { start, alone, openPage, reset, initInviteFlow, titleRestored, channelRead, lookAgain };

    // A room asked for from outside its page (the search box, static/js/search.js; a line about something new): the
    // Rooms page, opened next, opens it on that channel. Whether the room is one of the person's is the server's to
    // say, as for any room opened: one it does not find leaves the room that is on the page, or shows the list, and a
    // channel the room does not list shows General. On a phone the channel asked for shows as one picked from the
    // room's list does; a room asked for without one shows its list.
    function want(roomId, channelId) {
        const id = /^[0-9a-f-]{36}$/i;
        if (!id.test(String(roomId || ''))) return;
        const channel = id.test(String(channelId || '')) ? String(channelId).toLowerCase() : null;
        R.wanted = { id: String(roomId).toLowerCase(), to: { tab: 'channels', channel, picked: !!channel } };
    }
    window.Rooms.want = want;
})();
