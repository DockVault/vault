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
        // {room, unread, muted}; null until the first answer after a sign-in, which is where counting starts.
        counts: null,
        countTimer: null,
        counting: false,
        countAgain: false,
        countedAt: 0,        // when it was last asked
        readAt: new Map(),   // when a channel was last read here, by its id
        names: new Map(),    // a channel's name and its room's, for a line about it: {room, text} by the channel's id
        away: false,         // the live connection was gone: what grew meanwhile is told in one line
        changed: new Set(),  // rooms something changed in (its people, its name, its state) since the last answer
        byMe: new Set(),     // of those, the ones this account changed itself, here or in another tab
        turn: 0,             // counts what was asked to be shown (the list, a room): an answer to an earlier one is dropped
        asked: null,         // the opening on its way: {id, to}, the room and what of it was asked for
        ruled: false,        // what this person may do in the open room changed, and its page does not show it yet
        tries: 0,            // how often what changed in the open room could not be read, one after another
        laterTimer: null,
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

    function fail(e, fallback) {
        if (typeof showToast === 'function') showToast((e && e.message) || fallback, 'error');
    }

    function done(text) {
        if (typeof showToast === 'function') showToast(text, 'success');
    }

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
            return kept && kept.room && kept.user && kept.user === myId() ? kept : null;
        } catch (_) { return null; }
    }

    function forget() {
        try { sessionStorage.removeItem(KEPT); } catch (_) { /* nothing kept */ }
    }

    function manages(room) { return room.role === 'admin' || room.role === 'manager'; }
    function adminHere(room) { return room.role === 'admin' && !!R.config && !R.config.external; }

    // The same room as it was last read: a page that stayed as it was drawn holds an earlier answer about it.
    function latest(room) { return R.room && R.room.id === room.id ? R.room : room; }

    // ------------------------------------------------------------------ starting, and the guest's app

    // An account from outside the vault reaches nothing but its rooms and its own account: the rest of the side
    // menu is hidden (html[data-guest], static/css/rooms.css), and it lands on the Rooms page.
    function guestShell(on) {
        document.documentElement.toggleAttribute('data-guest', !!on);
    }

    async function start() {
        if (R.loading) return R.loading;
        const generation = R.generation;
        R.loading = (async () => {
            const nav = document.getElementById('nav-rooms');
            let config = null;
            try { config = await api('/rooms/config'); } catch (_) { config = null; }
            if (generation !== R.generation) return;     // signed out meanwhile: the answer was another account's
            R.config = config;
            const ok = !!(R.config && R.config.available);
            if (nav) nav.style.display = ok ? 'flex' : 'none';
            // Only the rooms in the menu for someone from outside while the vault gives them nothing else
            // (externals_only_through_rooms): the server says so; the role alone does not.
            guestShell(!!(R.config && R.config.guest_shell));
            if (typeof reconcileNavGroupLabels === 'function') { try { reconcileNavGroupLabels(); } catch (_) {} }
            if (typeof navDecided === 'function') { try { navDecided('rooms'); } catch (_) {} }
            if (ok) countSoon(0);
            if (ok && R.config.guest_shell && typeof navigateToSection === 'function') navigateToSection('rooms');
        })().finally(() => { if (generation === R.generation) R.loading = null; });
        return R.loading;
    }

    function reset() {
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        R.generation += 1;
        R.turn += 1;
        R.view = null;
        R.loading = null;
        R.config = null;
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
        const nav = document.getElementById('nav-rooms');
        if (nav) nav.style.display = 'none';
    }

    // ------------------------------------------------------------------ how much is new, on every page

    // A frame says only that something changed. The first is asked about after COUNT_FIRST_MS, so a few at once are one
    // question, and a steady stream at most once every COUNT_EVERY_MS.
    const COUNT_FIRST_MS = 400;
    const COUNT_EVERY_MS = 2000;
    const FOLLOW_AT_MOST_MS = 60000;
    const READ_SETTLES_MS = 1000;    // a reading here may still be on its way to the server for this long

    function countSoon(first) {
        if (!R.config || !R.config.available) return;
        if (R.counting) { R.countAgain = true; return; }
        if (R.countTimer) return;
        const wait = Math.max(first === undefined ? COUNT_FIRST_MS : first, R.countedAt + COUNT_EVERY_MS - Date.now());
        R.countTimer = setTimeout(() => { R.countTimer = null; readCounts(); }, wait);
    }

    async function readCounts() {
        const generation = R.generation;
        R.counting = true;
        R.countedAt = Date.now();
        const byMe = R.byMe;                             // what is changed from now on is for the next answer too
        R.byMe = new Set();
        let out = null;
        try { out = await api('/rooms/unread'); } catch (_) { out = null; /* the next change asks again */ }
        if (generation !== R.generation) return;         // signed out meanwhile: the answer was another account's
        R.counting = false;
        const missed = R.away;
        if (out) takeCounts(out, byMe);
        else byMe.forEach((id) => R.byMe.add(id));
        follow(missed);
        if (R.countAgain) { R.countAgain = false; countSoon(); }
    }

    // The server's answer, against the one before: the numbers follow it up and down, and what grew where nobody is
    // looking is told once. The first answer is where counting starts, and tells nothing.
    function takeCounts(out, byMe) {
        const before = R.counts;
        const now = new Map();
        (out.rooms || []).forEach((room) => (room.channels || []).forEach((c) => {
            // The channel being read shows nothing new while its reading is on its way to the server.
            const read = R.readAt.get(String(c.id));
            const late = read !== undefined && R.countedAt < read + READ_SETTLES_MS;
            if (late && c.unread) R.countAgain = true;       // counted before that reading arrived
            const unread = inView(c.id) || late ? 0 : c.unread;
            now.set(String(c.id), { room: String(room.id), unread, muted: !!c.muted });
        }));
        R.counts = now;
        drawCounts();
        const away = R.away;
        R.away = false;
        if (!before || !window.Live) return;
        // Nothing on the page tells any longer of a channel or a room the person is not in.
        const still = new Set([...now.values()].map((c) => c.room));
        before.forEach((c, id) => {
            if (!now.has(id)) window.Live.seen(`chat:${id}`);
            if (!still.has(c.room)) window.Live.seen(`room:${c.room}`);
        });
        tellAdded(before, now, away, byMe);
        let grown = 0;
        const which = [];
        now.forEach((c, id) => {
            if (!c.unread || c.muted) window.Live.seen(`chat:${id}`);        // read or muted, here or elsewhere
            const was = before.get(id);
            const more = was && !c.muted ? c.unread - was.unread : 0;
            if (more > 0) { grown += more; which.push(id); }
        });
        if (!grown) return;
        if (away) window.Live.away('rooms', grown, () => navigateToSection('rooms'));
        else which.forEach(tellNew);
    }

    // The room is on the page in front of the person: they see for themselves what changes in it.
    function lookingAt(room) {
        const section = document.getElementById('rooms-section');
        return !!R.room && String(R.room.id) === room && !!section && section.classList.contains('active')
            && window.Live.inFront();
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
            text: c.unread === 1 ? `New message ${where}` : `${c.unread} new messages ${where}`,
            open: () => { want(room, id); navigateToSection('rooms'); },
        });
        window.Live.chime({ noticed: true });
    }

    // What is on the page follows the rooms something changed in (all of them after ``missed``, a gap in the live
    // connection): the list of rooms, or the room that is open.
    function follow(missed) {
        const changed = R.changed;
        R.changed = new Set();
        const root = page();
        if (!root || (!missed && !changed.size)) return;
        if (R.room) {
            if (missed || changed.has(String(R.room.id))) followRoom();
        } else if (root.querySelector('.rooms-list')) followList();
    }

    async function followList() {
        const turn = R.turn;
        let rooms;
        try { rooms = (await api('/rooms')).rooms || []; } catch (_) { return; /* the next change asks again */ }
        const root = page();
        if (turn !== R.turn || R.room || !root || !root.querySelector('.rooms-list')) return;
        const at = document.activeElement;
        const card = at && root.contains(at) ? at.closest('.rooms-card') : null;
        drawList(rooms);
        const same = card && root.querySelector(`.rooms-card[data-room="${card.dataset.room}"]`);
        if (same) same.focus();
    }

    // The open room, read again: gone, closed, renamed, another role for this person, other people or channels. Each
    // part is changed where it stands, so what is being written stays. Nothing is drawn once the person has opened
    // something else (R.turn).
    async function followRoom() {
        const turn = R.turn;
        const id = R.room.id;
        const here = () => turn === R.turn && !!R.room && R.room.id === id;
        let room;
        try { room = await api(`/rooms/${enc(id)}`); } catch (e) {
            if (!here()) return;
            if (e && (e.status === 403 || e.status === 404)) {
                await showList({ note: 'This room is no longer available to you.' });
            } else followLater(id);
            return;
        }
        if (!here()) return;
        const was = R.room;
        R.room = room;
        const rules = (r) => JSON.stringify([r.role, !!r.overseer, !!r.require_second_factor]);
        const ruled = R.ruled || rules(room) !== rules(was);
        if (room.state !== was.state || !tabNames(room).some(([key]) => key === R.tab)) {
            R.room = was;                                    // what the page shows, until it is drawn again
            if (!(await openRoom(id, { quiet: true }))) followLater(id);
            return;
        }
        const name = page().querySelector('.rooms-room-name');
        if (!name) return;                                   // its first drawing is still on its way
        if (name.textContent !== room.name) name.textContent = room.name;
        if (ruled) {
            swap(page().querySelector('.rooms-room-head'), roomHead(room));
            swap(page().querySelector('.rooms-tabs'), roomTabs(room));
        }
        R.ruled = ruled;
        const followed = R.tab === 'channels' ? await followChannels(id, here, ruled)
            : await followTab(here, told(room) !== told(was));
        if (!followed) followLater(id);
        else if (here()) { R.ruled = false; R.tries = 0; }
    }

    // Something of the open room could not be read: what changed in it is told only once, so it is asked again, after
    // a longer wait each time.
    function followLater(id) {
        R.changed.add(String(id));
        clearTimeout(R.laterTimer);
        R.laterTimer = setTimeout(() => countSoon(), Math.min(COUNT_EVERY_MS * 2 ** R.tries, FOLLOW_AT_MOST_MS));
        R.tries += 1;
    }

    // What a room's answer says, without the numbers that move by themselves.
    function told(room) {
        return JSON.stringify({ ...room, unread: 0, storage_used: 0, members: 0 });
    }
    const drawn = new WeakMap();         // each tab's page, with its words as they were drawn

    // The channels of the open room and, where one is open, its name, people and buttons. ``ruled``: what this person
    // may do in the room changed. Returns false when it could not be read.
    async function followChannels(id, here, ruled) {
        let channels;
        try { channels = (await api(`/rooms/${enc(id)}/channels`)).channels || []; } catch (_) { return false; }
        if (!here() || R.tab !== 'channels') return true;
        const old = page().querySelector('.rooms-channels');
        if (!old) return true;                                  // its first drawing is still on its way
        const were = new Map(R.channels.map((c) => [c.id, !!c.internal_only]));
        // The same object for a channel that stays: the buttons over the conversation hold it.
        R.channels = channels.map((c) => Object.assign(R.channels.find((x) => x.id === c.id) || {}, c));
        const open = page().querySelector('.rooms-channel-title') ? R.channelId : null;
        const shown = R.channels.find((c) => c.id === open);
        if (open && !shown) {
            if (!(await openRoom(id, { quiet: true, to: { channel: null, picked: false } }))) return false;
            if (R.room && R.room.id === id && R.tab === 'channels') {
                say(page().querySelector('.rooms-tabs'), 'That channel is no longer available to you.');
            }
            return true;
        }
        const focus = old.contains(document.activeElement) ? document.activeElement.dataset.channel : null;
        const list = channelList(R.room, shown);
        old.replaceWith(list);
        const same = focus && list.querySelector(`[data-channel="${focus}"]`);
        if (same) same.focus();
        const make = page().querySelector('.rooms-rail > .rooms-new-channel');
        const may = manages(R.room) && R.room.state !== 'closed';
        if (make && !may) make.remove();
        if (!make && may) list.before(newChannelButton(R.room));
        if (shown && (ruled || were.get(shown.id) !== !!shown.internal_only)) {
            swap(page().querySelector('.rooms-channel-bar'), channelBar(R.room, shown));
        } else if (shown) {
            page().querySelector('.rooms-channel-title').textContent = shown.title || 'Channel';
            page().querySelector('.rooms-channel-count').textContent = `${(shown.members || []).length} people`;
        }
        drawCounts();
        return true;
    }

    // People, Files, Invitations or Settings, read again. A page being filled in stays as it is: a line says that the
    // room changed, if anything on that page did (``differs``: what the room itself says), and shows it when asked.
    // Returns false when it could not be read.
    async function followTab(here, differs) {
        const tab = R.tab;
        const room = R.room;
        const body = page().querySelector('.rooms-body');
        const fresh = roomBody();
        await SHOW[tab](fresh, room);
        if (!here() || R.tab !== tab || !body.isConnected) return true;
        if (!fresh.childNodes.length) return false;
        if (!filling(body)) {
            unsay();
            swap(body, fresh);
            drawn.set(fresh, fresh.textContent);
        } else if (differs || (drawn.has(body) && drawn.get(body) !== fresh.textContent)) {
            say(body, 'This room changed while you were filling this in.',
                btn('btn btn-ghost btn-sm', 'Show the changes', () => openRoom(room.id)));
        }
        return true;
    }

    function filling(body) {
        const at = document.activeElement;
        return body.dataset.typed === 'yes' || (body.contains(at) && at.matches('input, select, textarea'));
    }

    // ``fresh`` in the place of ``old``, with the button that had the focus focused again.
    function swap(old, fresh) {
        const word = (b) => b.getAttribute('aria-label') || b.textContent;
        const at = old.contains(document.activeElement) ? word(document.activeElement) : null;
        old.replaceWith(fresh);
        const same = at && Array.from(fresh.querySelectorAll('button')).find((b) => word(b) === at);
        if (same) same.focus();
    }

    // The room read again after a change made here, if it is still the one on the page.
    async function again(id, to) {
        if (R.room && R.room.id === id) await openRoom(id, { to });
    }

    function unsay() { page().querySelectorAll('.rooms-said').forEach((x) => x.remove()); }

    // A sentence on the page about what happened to a room, above ``node``.
    function say(node, text, button) {
        if (!node) return;
        unsay();
        const line = el('p', 'rooms-said', text);
        line.setAttribute('role', 'status');
        if (button) line.append(' ', button);
        node.before(line);
    }

    function inView(channelId) {
        return !!(window.Chat && window.Chat.visibleIn && window.Chat.visibleIn(String(channelId)));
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
        drawCounts();
    }

    function forgetCounts() {
        clearTimeout(R.countTimer);
        clearTimeout(R.laterTimer);
        R.countTimer = null;
        R.tries = 0;
        R.ruled = false;
        R.asked = null;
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
        if (kind === 'message' || kind === 'update' || kind === 'members' || (kind === 'read' && mine)) countSoon();
    });
    // What came while the live connection was gone was told to no one. Once it opens it needs a moment to subscribe.
    function countAfterAGap() {
        if (R.counts) R.away = true;
        countSoon();
    }
    window.addEventListener('dockvault:catch-up', countAfterAGap);
    window.addEventListener('dockvault:socket', (e) => {
        if (e.detail && e.detail.state === 'open') setTimeout(countAfterAGap, 1500);
    });

    // ------------------------------------------------------------------ the list of rooms

    async function openPage() {
        if (!R.config) await start();
        const root = page();
        if (!root) return;
        if (!R.config || !R.config.available) {
            root.replaceChildren(el('p', 'text-secondary', (R.config && R.config.reason) || 'Secure rooms are not available.'));
            return;
        }
        // Asked for from elsewhere (want): the page drawn now stays, and acts on its own room, until the answer about
        // the one asked for is there.
        const wanted = R.wanted;
        R.wanted = null;
        if (wanted) {
            if (!(await openRoom(wanted.id, { to: wanted.to })) && !R.room) await showList();
            return;
        }
        // One asked for already and still on its way: that one, where it was asked for.
        if (R.asked || R.room) { await openRoom(R.asked ? R.asked.id : R.room.id); return; }
        // After a refresh: the room and channel this tab had open, if they are still this account's.
        const kept = remembered();
        if (kept && await openRoom(kept.room, { kept })) return;
        await showList({ keep: !!remembered() });
    }

    // ``opts.keep``: the room kept for a refresh stays kept (it could not be read just now).
    async function showList(opts) {
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        const turn = ++R.turn;
        R.asked = null;
        R.room = null;
        R.channelId = null;
        if (!(opts && opts.keep)) forget();
        const root = page();
        if (!root) return;
        const head = el('div', 'rooms-head');
        head.appendChild(el('h2', 'text-2xl font-bold', 'Secure rooms'));
        if (R.config && R.config.may_create) head.appendChild(btn('btn btn-primary btn-sm', 'New room', newRoom));
        if (R.config && R.config.administers) head.appendChild(btn('btn btn-secondary btn-sm', 'Every room', showAdministration));
        const list = el('div', 'rooms-list');
        root.replaceChildren(head, list);
        if (opts && opts.note) say(list, opts.note);
        let rooms = [];
        try { rooms = (await api('/rooms')).rooms || []; } catch (e) { fail(e, 'The rooms could not be read'); return; }
        if (turn !== R.turn || !list.isConnected) return;    // something else was opened meanwhile
        drawList(rooms);
        countSoon();         // the menu's number with the cards'
    }

    // The rooms' cards, in the page's list.
    function drawList(rooms) {
        const list = page().querySelector('.rooms-list');
        list.replaceChildren();
        if (!rooms.length) {
            const make = R.config && R.config.may_create ? [btn('btn btn-primary btn-sm', 'New room', newRoom)] : [];
            list.appendChild(R.config && R.config.external
                ? emptyState('shield', 'You are in no room yet', 'Whoever invites you adds you to one.')
                : emptyState('shield', 'No rooms yet',
                    'A room is a closed space where your people work with people from outside.', make));
            return;
        }
        rooms.forEach((room) => list.appendChild(roomCard(room)));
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
        const name = await showPrompt('What is the room for?', 'New secure room', { placeholder: 'Name of the room' });
        if (!name || !name.trim()) return;
        try {
            const room = await post('/rooms', { name: name.trim() });
            await openRoom(room.id);
        } catch (e) { fail(e, 'The room could not be made'); }
    }

    // ------------------------------------------------------------------ a room

    // ``opts.kept``: the room, tab and channel kept from before a refresh; a room no longer this account's is then
    // dropped quietly. Returns whether the room is shown, or something else was opened while it was read.
    // Only the server's own word (it is not there, or not this account's) takes a room away. A request with no
    // answer, which is also what a refresh makes of one under way, or an answer about something else (too many
    // requests) leaves it: the room on the page stays there, and the one kept for a refresh stays kept.
    // ``opts.to``: the tab, the channel and whether one is picked, as asked for. They count once the answer is drawn:
    // until then, and when none comes, the page and what this file knows of it stay the same thing. The room read
    // again meanwhile keeps what was asked for. ``opts.quiet``: nobody pressed anything, so no answer is not told.
    async function openRoom(id, opts) {
        const kept = opts && opts.kept;
        const root = page();
        if (!root) return false;
        const turn = ++R.turn;
        const to = (opts && opts.to) || (R.asked && R.asked.id === id && R.asked.to) || {};
        R.asked = { id, to };
        let room;
        try { room = await api(`/rooms/${enc(id)}`); } catch (e) {
            if (turn !== R.turn) return true;
            R.asked = null;
            const gone = !!e && (e.status === 403 || e.status === 404);
            if (kept) { if (gone) forget(); return false; }
            if (gone || !(opts && opts.quiet)) fail(e, 'The room could not be opened');
            if (gone && R.room && R.room.id === id) await showList();
            return false;
        }
        if (turn !== R.turn) return true;
        if (kept) { R.tab = kept.tab || 'channels'; R.channelId = kept.channel || null; R.picked = !!kept.picked; }
        else if (!R.room || R.room.id !== room.id) { R.tab = 'channels'; R.channelId = null; R.picked = false; }
        if (to.tab) R.tab = to.tab;
        if (to.channel !== undefined) R.channelId = to.channel;
        if (to.picked !== undefined) R.picked = to.picked;
        R.asked = null;
        R.ruled = false;
        R.room = room;
        if (!tabNames(room).some(([key]) => key === R.tab)) R.tab = 'channels';
        const body = roomBody();
        root.replaceChildren(roomHead(room), roomTabs(room), body);
        if (R.tab !== 'channels' && window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        remember();
        await SHOW[R.tab](body, room);
        drawn.set(body, body.textContent);
        return true;
    }

    // Each draws one page of the room it is given, and gives that room to every control it draws.
    const SHOW = { channels: showChannels, people: showPeople, files: showFiles, invitations: showInvitations,
                   settings: showSettings };

    function roomHead(room) {
        const head = el('div', 'rooms-room-head');
        head.appendChild(btn('btn btn-ghost btn-sm', '← Rooms', showList, 'Back to the rooms'));
        head.appendChild(el('h2', 'rooms-room-name', room.name));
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
            tabs.appendChild(b);
        });
        return tabs;
    }

    // Marked once something in it was typed or chosen: it is then not drawn again under the person's hands.
    function roomBody() {
        const body = el('div', 'rooms-body');
        body.addEventListener('input', () => { body.dataset.typed = 'yes'; });
        return body;
    }

    // ------------------------------------------------------------------ channels

    async function showChannels(body, room) {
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
        let channels;
        try { channels = (await api(`/rooms/${enc(room.id)}/channels`)).channels || []; } catch (e) {
            if (body.isConnected) fail(e, 'The channels could not be read');
            return;
        }
        if (!body.isConnected) return;            // something else was opened meanwhile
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
        if (turns) {
            if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
            if (!wanted) rail.appendChild(none());
            return;
        }
        if (wanted) await showChannel(main, room, wanted);
        else main.appendChild(none());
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
        // someone from outside in a vault marked read-only, nor anyone in a closed room): shown once that is known.
        const add = btn('btn btn-ghost btn-sm rooms-add-files', 'Add files', () => channelFiles(room, channel, true));
        add.hidden = true;
        acts.appendChild(add);
        // data-decided: the answer came (shown or not), so a check of it is not made before it.
        mayAddFiles(room, channel).then((may) => {
            add.hidden = !may;
            add.dataset.decided = may ? 'shown' : 'hidden';
        });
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
            acts.appendChild(btn('btn btn-ghost btn-sm rooms-danger', 'Leave', () => leaveChannel(room, channel)));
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
        const asked = await channelDialog();
        if (!asked) return;
        try {
            const out = await post(`/rooms/${enc(room.id)}/channels`,
                { name: asked.name, people: [], internal_only: asked.internalOnly });
            // The server names the channel it made: the list this page drew may be out of date (another manager's
            // channel made since), and the name typed is kept as the server cleans it (spaces run together).
            await again(room.id, out.made ? { channel: out.made, picked: true } : undefined);
        } catch (e) { fail(e, 'The channel could not be made'); }
    }

    // The new channel's name and, for the vault's own managers and admins (the only ones who may), whether it is
    // internal-only from the start: { name, internalOnly }, or null.
    function channelDialog() {
        const name = el('input', 'form-control');
        name.placeholder = 'Name';
        name.required = true;
        name.maxLength = 80;       // a channel's name, as a group's (the server says so too)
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
            title: 'New channel', body, size: 'sm', cls: 'rooms-modal', form: true, focus: name,
            actions: [{ label: 'Cancel' }, { label: 'Make the channel', primary: true, run: () => {
                const title = name.value.trim();
                if (!title) { name.focus(); return undefined; }
                return { name: title, internalOnly: !!(internal && internal.checked) };
            } }],
        }).result;
    }

    // Internal-only is never lifted (the server refuses), so it is asked first, with why.
    async function makeInternal(room, channel) {
        const ok = await showConfirm(`Make "${channel.title || 'this channel'}" internal-only? This cannot be undone: `
            + 'people from outside this vault will never be in this channel or see its files, because what is said and '
            + 'kept in it is then for this vault\'s people only. For people from outside, make a new channel. The '
            + 'room\'s overseers are then in it only if someone adds them; its admins stay.',
        'Make the channel internal-only', null, 'Make internal-only');
        if (!ok) return;
        await changeChannel(room, channel, { internal_only: true });
    }

    async function renameChannel(room, channel) {
        const name = await showPrompt('A new name for the channel', 'Rename channel', { defaultValue: channel.title || '' });
        if (!name || !name.trim()) return;
        await changeChannel(room, channel, { name: name.trim() });
    }

    async function changeChannel(room, channel, change) {
        try {
            await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}`, change, 'PATCH');
            await again(room.id);
        } catch (e) { fail(e, 'The channel could not be changed'); }
    }

    async function deleteChannel(room, channel) {
        const ok = await showConfirm(`Delete "${channel.title}"? Its messages and its files go with it.`, 'Delete channel',
            null, 'Delete');
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}`, { method: 'DELETE' });
            await again(room.id, { channel: null, picked: false });
        } catch (e) { fail(e, 'The channel could not be deleted'); }
    }

    async function leaveChannel(room, channel) {
        const me = myId();
        if (!me) return;
        try {
            await api(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/members/${enc(me)}`, { method: 'DELETE' });
            await again(room.id, { channel: null, picked: false });
        } catch (e) { fail(e, 'You could not leave the channel'); }
    }

    async function addToChannel(room, channel) {
        let people;
        try { people = (await api(`/rooms/${enc(room.id)}/members`)).members || []; } catch (e) {
            fail(e, 'The people could not be read');
            return;
        }
        const inside = new Set((channel.members || []).map((p) => String(p.id)));
        const choices = people.filter((p) => !inside.has(String(p.id)) && !(channel.internal_only && p.external));
        const picked = await pickPeople('Add people to the channel', choices);
        if (!picked || !picked.length) return;
        try {
            await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/members`, { people: picked });
            await again(room.id);
        } catch (e) { fail(e, 'The people could not be added'); }
    }

    // Whether this account may add files to the channel's vault: as the room says for the vault (can_add), or, before
    // the vault is made (at the first ask), while the room is open.
    async function mayAddFiles(room, channel) {
        if (room.state !== 'active') return false;
        let answer;
        try { answer = await api(`/rooms/${enc(room.id)}/vaults`); } catch (_) { return false; }
        const vault = (answer.vaults || []).find((v) => v.channel_id === channel.id);
        // No vault yet: Add files makes it, which someone required to make zero-knowledge vaults may not do.
        return vault ? !!vault.can_add : answer.may_make_channel_vault === true;
    }

    // The channel's vault in the Files view (made the first time it is asked for). With ``upload``, its upload picker
    // opens as the vault's own Upload button opens it: only where that button is offered to this account.
    async function channelFiles(room, channel, upload) {
        let vault;
        try {
            vault = await post(`/rooms/${enc(room.id)}/channels/${enc(channel.id)}/vault`, {});
        } catch (e) { fail(e, 'The channel\'s files could not be opened'); return; }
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

    async function showPeople(body, room) {
        let people;
        try { people = (await api(`/rooms/${enc(room.id)}/members`)).members || []; } catch (e) {
            if (body.isConnected) fail(e, 'The people could not be read');
            return;
        }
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
        body.replaceChildren(acts, table);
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
        const name = el('td');
        name.append(face(p), People.card(el('span', null, p.name || p.username), p));
        if (!p.active) name.appendChild(el('span', 'rooms-chip', 'Inactive'));
        tr.appendChild(name);
        const role = el('td');
        const me = myId();
        if (adminHere(room) && room.state !== 'closed' && String(p.id) !== me) {
            const sel = el('select', 'form-control form-control-sm');
            sel.setAttribute('aria-label', `Role of ${p.username}`);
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
                cb.addEventListener('change', async () => {
                    // Someone from outside, where the room lets in more than one company: what they will read and
                    // what they will not is said first. Cancel changes nothing.
                    if (cb.checked && p.external && listDomains(room).size > 1) {
                        const ok = await showConfirm(overseerFromOutside(p), 'Make an overseer', null, 'Make overseer');
                        if (!ok) { cb.checked = false; return; }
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

    // The domains the room's list lets in (an address by its domain): the list is shown to the room's own admins.
    function listDomains(room) {
        const out = new Set();
        (latest(room).allow || []).forEach((entry) => {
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
            done('Changed.');
        } catch (e) { fail(e, 'The change could not be made'); }
        await again(room.id);
    }

    async function removeMember(room, p) {
        const ok = await showConfirm(`Take ${p.name || p.username} out of the room?`, 'Remove from the room', null, 'Remove');
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/members/${enc(p.id)}`, { method: 'DELETE' });
            await again(room.id);
        } catch (e) { fail(e, 'They could not be removed'); }
    }

    async function leaveRoom(room) {
        const me = myId();
        if (!me) return;
        const ok = await showConfirm('Leave this room? Someone has to add you again to come back.', 'Leave the room', null, 'Leave');
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/members/${enc(me)}`, { method: 'DELETE' });
            if (R.room && R.room.id === room.id) await showList();
        } catch (e) { fail(e, 'You could not leave the room'); }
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
        let first;
        try { first = await lookUpPeople(room.id, ''); } catch (e) {
            fail(e, 'Nobody could be looked up');
            return;
        }
        const ask = LOOKUP_ASKS[first.discovery] || LOOKUP_ASKS.prefix;
        const q = await showPrompt(ask, 'Add someone from this vault', { placeholder: 'Username' });
        if (q === null || q === undefined) return;
        let found = first.people || [];
        if (q.trim()) {
            try { found = (await lookUpPeople(room.id, q.trim())).people || []; } catch (e) {
                fail(e, 'Nobody could be looked up');
                return;
            }
        }
        if (!found.length) {
            if (typeof showToast === 'function') showToast('Nobody you may add was found.', 'info');
            return;
        }
        const names = new Map(found.map((p) => [String(p.id), p.username]));
        const picked = await pickPeople('Add to the room', found.map((p) => ({ id: p.id, username: p.username, photo: p.photo })));
        if (!picked || !picked.length) return;
        for (const id of picked) {
            const who = { username: names.get(String(id)), role: 'member' };
            try { await post(`/rooms/${enc(room.id)}/members`, who); } catch (e) {
                fail(e, 'Someone could not be added');
            }
        }
        await again(room.id);
    }

    // ------------------------------------------------------------------ files

    // A room vault opens in the Files view, from Rooms: the side menu keeps Rooms marked, and Back returns to the room
    // and channel it was opened from (app.js closeVault), not to the vault list (which someone from outside has not).
    // A channel's vault is shown under the name the room's pages give it ("Files of #Pricing"), not its stored one.
    function openFiles(vaultId, title) {
        if (typeof openVault !== 'function') return Promise.resolve();
        return openVault(vaultId, { from: 'rooms' }).then(() => {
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

    async function showFiles(body, room) {
        let vaults;
        try { vaults = (await api(`/rooms/${enc(room.id)}/vaults`)).vaults || []; } catch (e) {
            if (body.isConnected) fail(e, 'The files could not be read');
            return;
        }
        const acts = el('div', 'rooms-actions');
        if (adminHere(room) && room.state !== 'closed') {
            acts.appendChild(btn('btn btn-secondary btn-sm', 'New room vault', () => newVault(room)));
        }
        // The room's admins are told how much its files take (GET /rooms/{id}); nobody else is sent it.
        const held = el('p', 'text-secondary text-sm', room.storage_used === undefined ? ''
            : `The room's files take ${size(room.storage_used)}${room.storage_limit ? ` of ${size(room.storage_limit)}` : ''}.`);
        // Each channel's vault is named for its channel; the room's own vaults come first, then the channels'.
        let titles = {};
        try {
            ((await api(`/rooms/${enc(room.id)}/channels`)).channels || []).forEach((c) => {
                titles[c.id] = c.title || (c.channel === 'general' ? 'General' : 'Channel');
            });
        } catch (_) { titles = {}; }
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
        row.appendChild(btn('btn btn-primary btn-sm', 'Open',
            () => openFiles(v.id, v.channel_id ? channelVaultTitle(titles[v.channel_id]) : null)));
        if (adminHere(room) && room.state !== 'closed') {
            row.appendChild(btn('btn btn-ghost btn-sm', v.read_only ? 'Let guests download' : 'Read-only for guests',
                () => changeVault(room, v, { read_only: !v.read_only })));
            if (!v.channel_id) {
                row.appendChild(btn('btn btn-ghost btn-sm rooms-danger', 'Delete', () => deleteVault(room, v)));
            }
        }
        card.appendChild(row);
        return card;
    }

    async function newVault(room) {
        const name = await showPrompt('A name for the vault', 'New room vault', { placeholder: 'Name' });
        if (name === null) return;
        try {
            await post(`/rooms/${enc(room.id)}/vaults`, { name: name.trim() || null });
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be made'); }
    }

    async function changeVault(room, v, change) {
        try {
            await post(`/rooms/${enc(room.id)}/vaults/${enc(v.id)}`, change, 'PATCH');
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be changed'); }
    }

    async function deleteVault(room, v) {
        const ok = await showConfirm(`Delete "${v.name}" and every file in it?`, 'Delete room vault', null, 'Delete');
        if (!ok) return;
        try {
            await api(`/rooms/${enc(room.id)}/vaults/${enc(v.id)}`, { method: 'DELETE' });
            await again(room.id);
        } catch (e) { fail(e, 'The vault could not be deleted'); }
    }

    // ------------------------------------------------------------------ invitations

    async function showInvitations(body, room) {
        let invitations;
        try { invitations = (await api(`/rooms/${enc(room.id)}/invitations`)).invitations || []; } catch (e) {
            if (body.isConnected) fail(e, 'The invitations could not be read');
            return;
        }
        const form = el('form', 'rooms-form');
        const email = el('input', 'form-control');
        email.type = 'email';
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
            go.disabled = true;
            try {
                const out = await post(`/rooms/${enc(room.id)}/invitations`,
                    { email: email.value.trim(), role: role.value, send: send.checked });
                if (out.sent) done('The invitation is on its way.');
                else showLink(shown, out.link);
                email.value = '';
                renderInvitations(room, list, (await api(`/rooms/${enc(room.id)}/invitations`)).invitations || []);
            } catch (err) { fail(err, 'The invitation could not be made'); }
            go.disabled = false;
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

    function showLink(box, link) {
        box.replaceChildren();
        if (!link) return;
        const full = link.startsWith('/') ? location.origin + link : link;
        box.appendChild(el('p', 'text-sm', 'Copy this link and send it to them. It is shown once.'));
        const input = el('input', 'form-control');
        input.readOnly = true;
        input.value = full;
        input.setAttribute('aria-label', 'Invitation link');
        box.appendChild(input);
        box.appendChild(btn('btn btn-secondary btn-sm', 'Copy', () => {
            (navigator.clipboard ? navigator.clipboard.writeText(full) : Promise.reject())
                .then(() => done('Copied.'), () => { input.select(); });
        }));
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
                        renderInvitations(room, box, (await api(`/rooms/${enc(room.id)}/invitations`)).invitations || []);
                    } catch (e) { fail(e, 'The invitation could not be withdrawn'); }
                }, `Withdraw the invitation to ${inv.email}`));
            }
            tr.appendChild(act);
            tbody.appendChild(tr);
        });
        table.append(thead, tbody);
        box.appendChild(table);
    }

    // ------------------------------------------------------------------ settings (the room's admins)

    async function showSettings(body, asked) {
        let room;
        try { room = await api(`/rooms/${enc(asked.id)}`); } catch (e) {
            if (body.isConnected) fail(e, 'The room could not be read');
            return;
        }
        const closed = room.state === 'closed';

        const name = section('Name');
        const nameInput = el('input', 'form-control');
        nameInput.value = room.name;
        nameInput.setAttribute('aria-label', 'Name of the room');
        name.append(fieldRow(nameInput, btn('btn btn-secondary btn-sm', 'Rename',
            () => patchRoom(room, { name: nameInput.value.trim() }))));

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
            patchRoom(room, { guest_maximum: max.value === '' ? 'plan' : parseInt(max.value, 10) }))));

        const allow = section('Who from outside may come in');
        allow.appendChild(el('p', 'text-secondary text-sm',
            'A domain lets in anyone with a confirmed address at it; an address, that one person.'));
        const list = el('ul', 'rooms-allow');
        (room.allow || []).forEach((entry) => {
            const li = el('li', null, `${entry.kind === 'domain' ? 'Domain' : 'Address'}: ${entry.value}`);
            if (!closed) {
                li.appendChild(btn('btn btn-ghost btn-sm', 'Remove', () => removeAllow(room, entry),
                    `Remove ${entry.value}`));
            }
            list.appendChild(li);
        });
        if (!(room.allow || []).length) list.appendChild(el('li', 'text-secondary', 'Nobody from outside yet.'));
        const value = el('input', 'form-control');
        value.placeholder = 'company.example or name@company.example';
        value.setAttribute('aria-label', 'Domain or address to let in');
        allow.append(list, fieldRow(value,
            btn('btn btn-secondary btn-sm', 'Let in', () => addAllow(room, value.value.trim()))));

        const factor = section('Second factor');
        factor.appendChild(el('p', 'text-secondary text-sm',
            'When on, only a sign-in that used a second factor reaches this room, yours too.'));
        const label = el('label', 'rooms-inline');
        const cb = el('input');
        cb.type = 'checkbox';
        cb.checked = !!room.require_second_factor;
        cb.addEventListener('change', async () => {
            try {
                const out = await post(`/rooms/${enc(room.id)}/second-factor`, { required: cb.checked }, 'PUT');
                done(out.required && out.without_factor
                    ? `On. ${out.without_factor} of the room's people hold no second factor yet.`
                    : (out.required ? 'On.' : 'Off.'));
                if (!R.room || R.room.id !== room.id) return;
                R.room = { ...R.room, require_second_factor: !!out.required };       // their own change, known here
                swap(page().querySelector('.rooms-room-head'), roomHead(R.room));
            } catch (e) { cb.checked = !cb.checked; fail(e, 'The rule could not be changed'); }
        });
        label.append(cb, el('span', null, 'Ask for a sign-in with a second factor'));
        factor.appendChild(label);

        body.replaceChildren(name, guests, allow, factor);
        if (closed) body.querySelectorAll('input, button, select').forEach((n) => { n.disabled = true; });
        body.appendChild(lifeSection(room));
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
                    closes_at: when.value ? new Date(when.value).toISOString() : null }))));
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
                retention_days: keep.value === '' ? null : parseInt(keep.value, 10) }))));
        if (room.erasure_due_at) {
            box.appendChild(el('p', 'text-secondary text-sm', `To be erased after ${shownTime(room.erasure_due_at)}, unless a legal hold keeps it.`));
        }
        const actions = el('div', 'rooms-actions');
        if (!closed) actions.appendChild(btn('btn btn-danger btn-sm', 'Close the room', () => closeRoom(room)));
        else actions.appendChild(btn('btn btn-danger btn-sm', 'Delete the room now', () => deleteRoom(room)));
        box.appendChild(actions);
        return box;
    }

    async function putLife(room, change) {
        try {
            await post(`/rooms/${enc(room.id)}/life`, change, 'PUT');
            done('Saved.');
            await again(room.id);
        } catch (e) { fail(e, 'The room could not be changed'); }
    }

    // Closing and erasing cannot be taken back: each names the room it is about.
    async function closeRoom(room) {
        const ok = await showConfirm(`Close "${latest(room).name}"? It becomes read only, everyone from outside loses it `
            + 'at once, its open invitations are withdrawn, and it cannot be opened again.', 'Close the room', false,
        'Close it');
        if (!ok) return;
        try {
            await post(`/rooms/${enc(room.id)}/close`, {});
            done('The room is closed.');
            await again(room.id);
        } catch (e) { fail(e, 'The room could not be closed'); }
    }

    async function deleteRoom(room) {
        const { name } = latest(room);
        const typed = await showConfirm(`Erase "${name}" now: its channels and what was written in them, its files, `
            + 'its invitations and who was in it. Its name, dates and admins stay for the record. The guests\' '
            + 'accounts stay until an administrator removes them.', 'Delete the room', name, 'Erase it');
        if (!typed) return;
        try {
            await api(`/rooms/${enc(room.id)}`, { method: 'DELETE' });
            done('The room is erased.');
            if (R.room && R.room.id === room.id) await showList();
        } catch (e) { fail(e, 'The room could not be erased'); }
    }

    // ------------------------------------------------------------------ the vault's administrators

    async function showAdministration() {
        if (window.Chat && window.Chat.unmountChannel) window.Chat.unmountChannel();
        R.turn += 1;
        R.asked = null;
        R.room = null;
        const root = page();
        if (!root) return;
        const head = el('div', 'rooms-head');
        head.append(btn('btn btn-ghost btn-sm', '← Rooms', showList, 'Back to the rooms'),
            el('h2', 'text-2xl font-bold', 'Every room in this vault'));
        const note = el('p', 'text-secondary text-sm', 'What each room holds is its members\' alone. Handing a room over '
            + 'makes one of this vault\'s people its admin; you do not join it. It is recorded, and said in the room. '
            + 'Reading a room needs a compliance case that names it.');
        const table = el('table', 'table rooms-table');
        const headRow = el('tr');
        ['Room', 'State', 'Admins', 'People', 'From outside', ''].forEach((t) => headRow.appendChild(el('th', null, t)));
        const thead = el('thead');
        thead.appendChild(headRow);
        const tbody = el('tbody');
        table.append(thead, tbody);
        root.replaceChildren(head, note, table);
        let rooms = [];
        try { rooms = (await api('/admin/rooms')).rooms || []; } catch (e) { fail(e, 'The rooms could not be read'); return; }
        if (!rooms.length) { tbody.appendChild(el('tr')).appendChild(el('td', 'text-secondary', 'No rooms yet.')); return; }
        rooms.forEach((room) => {
            const tr = el('tr');
            const state = room.state === 'erased' ? `Erased ${shownTime(room.erased_at)}`
                : (room.state === 'closed' ? `Closed ${shownTime(room.closed_at)}` : 'Open');
            tr.append(el('td', null, room.name), el('td', null, state),
                el('td', null, (room.admins || []).map((a) => a.username).join(', ') || 'None'),
                el('td', null, String(room.members)), el('td', null, String(room.guests)));
            const cell = el('td');
            if (room.state === 'active') {          // a closed room is read through a compliance case
                cell.appendChild(btn('btn btn-secondary btn-sm', 'Hand over', () => handOver(room),
                    `Hand ${room.name} over to someone`));
            }
            tr.appendChild(cell);
            tbody.appendChild(tr);
        });
    }

    // Handing a room over: one of the vault's own people becomes its admin. The administrator does not join it:
    // reading what a room holds is a compliance case that names the room.
    async function handOver(room) {
        const person = await pickHandOver(room);
        if (!person) return;
        const ok = await showConfirm(`Hand "${room.name}" over to ${person.username}? They become one of its admins and `
            + 'read everything in it. You do not join it: reading a room needs a compliance case that names it. It is '
            + 'recorded in the audit log and said in the room\'s General channel.', 'Hand a room over', false,
            'Hand it over');
        if (!ok) return;
        try {
            await post(`/admin/rooms/${enc(room.id)}/hand-over`, { user_id: person.id });
            done(`${person.username} is an admin of the room.`);
            await showAdministration();
        } catch (e) { fail(e, 'The room could not be handed over'); }
    }

    // A dialog to find and choose one of the vault's own people, as the server lists them for the room: the one
    // chosen, or null.
    function pickHandOver(room) {
        const search = el('input', 'form-control');
        search.type = 'search';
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

    async function patchRoom(room, change) {
        try {
            await post(`/rooms/${enc(room.id)}`, change, 'PATCH');
            done('Saved.');
            await again(room.id);
        } catch (e) { fail(e, 'The room could not be changed'); }
    }

    async function addAllow(room, text) {
        if (!text) return;
        const kind = text.includes('@') ? 'address' : 'domain';
        const send = async (confirmPublic) => post(`/rooms/${enc(room.id)}/allow`,
            { kind, value: text, confirm_public: confirmPublic });
        try {
            await send(false);
        } catch (e) {
            if (e && e.status === 409 && kind === 'domain') {
                const ok = await showConfirm(e.message, 'A public mail domain', null, 'Let it in anyway');
                if (!ok) return;
                try { await send(true); } catch (e2) { fail(e2, 'It could not be let in'); return; }
            } else { fail(e, 'It could not be let in'); return; }
        }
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
        } catch (e) { fail(e, 'The entry could not be removed'); }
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
        const code = field('Code from the email', 'text', 'one-time-code');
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
    window.Rooms = { start, openPage, reset, initInviteFlow, titleRestored, channelRead };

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
