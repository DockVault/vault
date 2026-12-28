/*
 * Chats: conversations between people (GET/POST /chat/..., app/api/chat_router.py).
 *
 * The page: the conversations on the left (with a search for people to start one with), the open conversation in
 * the middle, and its details on the right (the people in it, the files sent in it, and what can be done: rename,
 * add or remove people, mute, delete the chat for oneself, leave). A conversation can be detached into a small
 * window that stays open over every other page of the app until it is closed (kept for the browser tab in
 * sessionStorage).
 *
 * Both views are drawn by the same ConversationView from one store, so a message read, written or changed in one
 * shows in the other. The server sends a nudge over the app's socket for every change (app.js handleSocketFrame
 * re-sends it as the "dockvault:chat" event); a nudge names the conversation and the kind of change and never
 * carries text, so what changed is fetched here, under the person's own authorization.
 *
 * Files are picked from the person's Standard vaults with static/js/chat-picker.js; a file in a message opens
 * where it is now, in its vault (static/js/main-vault.js: reveal).
 *
 * Built with createElement and textContent only: nothing a person wrote is ever parsed as markup.
 * Uses app.js's helpers (apiRequest, showToast, showConfirm, showPrompt, currentUser) and People (people.js).
 */
(function () {
    'use strict';

    const FLOAT_KEY = 'dockvault.chat.float';
    const GROUP_GAP_MS = 5 * 60 * 1000;
    const TYPING_SHOWN_MS = 6000;
    const TYPING_SEND_EVERY_MS = 3500;
    const LIST_REFRESH_MS = 400;
    const ALL = 'all';                   // what changed in a conversation (changed): not said which message
    const NEW = 'new';                   // or something new was said in it
    const PEOPLE = 'people';             // or who is in it, or what they are in it
    // Everybody in a chat is told of a change at the same moment. Whoever does not have it in front of them asks after
    // a random wait, longer the more people there are, so that the questions do not come all at once either.
    const SPREAD_EACH_MS = 40;
    const SPREAD_MOST_MS = 8000;
    // How long the vault is not told again that more was read, by how many people the chat has, and at least and at most
    // (sayUpTo).
    const READ_PAUSE_EACH_MS = 80;
    const READ_PAUSE_MS = 2000;
    const READ_PAUSE_MOST_MS = 8000;
    // A question the vault did not answer (too busy) is asked again: after 2 to 4 seconds, then twice that, and so on.
    // After the last of them the next change asks, or the connection as it comes back.
    const AGAIN_MS = 2000;
    const AGAIN_TIMES = 5;
    // A page is told of a change once, and that can be lost while the connection stays up. So whatever is heard makes a
    // list that was read longer ago than this be read again, within this time by chance: a chat's people hear it
    // together. A page that hears nothing asks nothing.
    const LIST_OLD_MS = 10 * 60 * 1000;
    const LIST_SPREAD_MS = 60 * 1000;

    const S = {
        ready: false,
        loading: null,
        config: null,
        me: null,
        conversations: [],
        invitations: [],         // group chats this person is invited to and has not answered
        answered: false,         // the list was read once since the sign-in
        away: false,             // the live connection was gone: what grew meanwhile is told in one line
        byId: new Map(),
        threads: new Map(),      // conversation id -> {messages: [], hasOlder, loaded, loading, told}
        asks: 0,                 // the number of the last question whose answer says how a message or a chat stands
        told: new Map(),         // conversation id -> the question it stands as told by (putConversation)
        heard: new Map(),        // conversation id -> the numbers of its new messages no answer has counted yet
        asking: new Map(),       // conversation id -> its next question (askSoon)
        reads: new Map(),        // conversation id -> {seq, timer}: read since the vault was told, and when it is told
        saying: new Map(),       // conversation id -> how many of its reads are on their way to the vault (goesOut)
        behind: new Set(),       // conversations to ask about once those have got there (readBehind)
        unseen: new Set(),       // shown as read because they are open, though that was not said yet (lookAgain)
        typing: new Map(),       // conversation id -> Map(user id -> timer)
        activeId: null,          // the conversation open on the page
        views: new Set(),
        listTimer: null,         // the next question for the list, null when none waits
        listAt: 0,               // when the list was last asked for
        listFailed: 0,           // how often in a row the list was not answered (loadConversations)
        listAsked: 0,        // how often the list was asked for, and the ask whose answer it shows
        listShown: 0,
        listState: null,     // until the first answer: 'asked', or 'lost' when it did not come
        search: '',
        searchSeq: 0,
        people: [],
        peopleLimited: false,    // the lookup's limits left people out of the last search
        peopleLost: false,       // the last search for people did not come: not known, which is not "nobody"
        float: null,             // {id, minimized}
        floatView: null,
        drafts: new Map(),       // conversation id -> the message being written in it (draftOf)
        checking: new Set(),     // the conversations whose message's files are being checked (sendInChannel)
        online: new Set(),       // the people one talks with who are online now (chat_presence)
        presenceTimer: null,
        wanted: null,            // a conversation a copied link asked for, opened with the page
        // A secure room's channels open on the Rooms page (static/js/rooms.js), kept apart from the Chats page's list.
        channels: new Map(),     // conversation id -> the channel as its room answers it
        channelView: null,
        // An account that reaches the chat only through secure rooms (one from outside the vault): no Chats page,
        // no conversation list, no presence; its channels alone.
        roomsOnly: false,
    };

    // ------------------------------------------------------------------ small helpers

    // A time the server sent (an ISO string in UTC), read as the rest of the app reads one (app.js parseServerTime).
    function serverTime(value) {
        const d = typeof parseServerTime === 'function' ? parseServerTime(value) : new Date(value);
        return d || new Date(NaN);
    }

    // The parts of a node a keyboard reaches, in order.
    function focusablesIn(node) {
        return Array.from(node.querySelectorAll('button:not([disabled]), a[href], [role="button"], [tabindex="0"]'));
    }

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function icon(name, cls) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon ' + (cls || 'icon-sm'));
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function button(cls, label, iconName, title) {
        const b = el('button', cls);
        b.type = 'button';
        if (iconName) b.appendChild(icon(iconName));
        if (label) b.appendChild(el('span', null, label));
        if (title) { b.title = title; b.setAttribute('aria-label', title); }
        return b;
    }

    // What the people search says when the lookup's limits left people out of its answer.
    const PEOPLE_LIMITED = 'Too many searches for people just now: try again in a minute.';

    // In the place of what could not be read, and never as if there were nothing: a line that says so, and a way to ask
    // again. ``ask`` draws the place anew, whatever its answer.
    function lostNote(text, ask) {
        const note = el('div', 'chat-lost');
        note.setAttribute('role', 'alert');
        note.appendChild(el('p', null, text));
        const again = button('btn btn-outline btn-sm chat-again', 'Try again');
        again.title = text;                              // on a list folded to its pictures the line has no room
        again.addEventListener('click', () => {
            if (again.getAttribute('aria-busy')) return;
            again.setAttribute('aria-busy', 'true');
            again.querySelector('span').textContent = 'Trying again…';
            ask();
        });
        note.appendChild(again);
        return note;
    }

    // Whether a refused people search was refused by the lookup's limits: the search says so and waits for the
    // person's next keystroke; nothing is sent again by itself.
    function lookupLimited(error) {
        return !!(error && error.status === 429);
    }

    // The search did not come at all: it is not known whether there is anybody.
    function lookupLost(error) {
        return !lookupLimited(error) && !(error && (error.status === 403 || error.status === 404));
    }
    const PEOPLE_LOST = 'The people could not be loaded.';

    // An error without an answer says so in words a person knows: the vault is away (being updated), or the network is.
    // The browser's own ("Failed to fetch") stood on a message that was not sent.
    const NOT_REACHED = 'The vault could not be reached.';

    function api(path, options) {
        return apiRequest(path, Object.assign({ silent: true }, options || {})).catch((e) => {
            if (e && e.name === 'TypeError' && e.unanswered) e.message = NOT_REACHED;
            throw e;
        });
    }

    function avatar(person, small) {
        return People.chip({ id: person.id, username: person.username, photo: person.photo },
            { nameless: true, small: !!small });
    }

    // The photo of whoever sent a message, known from the conversation's own people: someone who has left keeps
    // their initials.
    function photoIn(c, id) {
        const p = c && (c.members || []).find((x) => String(x.id) === String(id));
        return (p && p.photo) || null;
    }

    function bytes(n) {
        if (!n && n !== 0) return '';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = n;
        let i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
        return (i === 0 ? String(v) : v.toFixed(v < 10 ? 1 : 0)) + ' ' + units[i];
    }

    function dayLabel(d) {
        const today = new Date();
        const y = new Date(today);
        y.setDate(today.getDate() - 1);
        if (d.toDateString() === today.toDateString()) return 'Today';
        if (d.toDateString() === y.toDateString()) return 'Yesterday';
        const sameYear = d.getFullYear() === today.getFullYear();
        return d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long',
            year: sameYear ? undefined : 'numeric' });
    }

    function clock(d) {
        return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    }

    function listTime(iso) {
        if (!iso) return '';
        const d = serverTime(iso);
        if (isNaN(d.getTime())) return '';
        const now = new Date();
        if (d.toDateString() === now.toDateString()) return clock(d);
        if (now - d < 6 * 24 * 3600 * 1000) return d.toLocaleDateString(undefined, { weekday: 'short' });
        return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
    }

    function newClientId() {
        const a = new Uint8Array(12);
        crypto.getRandomValues(a);
        return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('');
    }

    function signedIn() {
        return typeof currentUser !== 'undefined' && currentUser && currentUser.id;
    }

    function setting(name, fallback) {
        const s = S.config && S.config.settings;
        return s && s[name] !== undefined ? s[name] : fallback;
    }

    const REASONS = {
        withdrawn: 'The file was withdrawn before it arrived.',
        recipient_gone: 'The account is no longer active.',
        source_gone: 'The file is no longer there, or the sender can no longer read it.',
        no_room: 'There was no room for it in the main vault.',
        zero_knowledge_required: 'This account may only have zero-knowledge vaults, which cannot receive files '
            + 'from a chat yet.',
        no_storage: 'There was no room for a main vault.',
        not_allowed: 'This account may not have a main vault.',
        one_vault_not_adoptable: 'This account has no main vault to receive files in.',
        vault_limit: 'This account has no main vault to receive files in.',
        interrupted: 'The delivery was cut short. Ask for it to be sent again.',
        error: 'The file could not be delivered. Ask for it to be sent again.',
    };

    // ------------------------------------------------------------------ the store

    function conv(id) { return S.byId.get(String(id)) || null; }

    function thread(id) {
        const key = String(id);
        if (!S.threads.has(key)) S.threads.set(key, { messages: [], hasOlder: false, loaded: false, loading: null });
        const t = S.threads.get(key);
        if (!t.told) {
            t.told = new Map();              // message id -> the question it stands as told by (mergeMessages)
            t.emptied = new Set();           // the ids of those deleted for everybody
        }
        return t;
    }

    // A message that is gone from this person's view stays so, whatever an answer says that comes later: the server
    // may have read it before the deletion, though it was asked after it. One deleted for everybody keeps its line,
    // which may leave the page and be read again (dropOlder): of it, only an answer that says so counts.
    const GONE = Infinity;
    function counts(t, m, asked) {
        const key = String(m.id);
        if (t.told.get(key) !== GONE && t.emptied.has(key)) return !!m.deleted;
        return newest(t.told, key, asked);
    }

    function takeAway(id, messageId) {
        const t = S.threads.get(String(id));
        if (!t) return;
        t.told.set(String(messageId), GONE);
        t.messages = t.messages.filter((m) => m.id !== String(messageId));
    }

    // Deleted for everybody here: the line stays and says so. The one on the page now, which an answer may have
    // brought since the press, and the one that was pressed.
    function emptied(id, message) {
        const t = thread(id);
        t.emptied.add(String(message.id));
        [message, ...t.messages.filter((m) => m.id === message.id)].forEach((m) => {
            Object.assign(m, { deleted: true, text: null, files: [] });
        });
    }

    // What a change asks for of a conversation this page holds. While its first answer is still on its way, that comes
    // after it, and nothing else waits for it (onNudge). False when it could not be read; one that nothing waits for is
    // asked again later.
    async function follow(id, what, read) {
        if (!holds(id)) return true;
        const t = S.threads.get(id);
        const { loaded } = t;
        const done = read(t).then((ok) => ok !== false, () => false);
        if (loaded) return done;
        done.then((ok) => { if (!ok && holds(id)) askSoon(id, later(1), what); });
        return true;
    }

    // One message, asked for again. False when there was no answer.
    async function readMessage(id, messageId) {
        S.asks += 1;
        const asked = S.asks;
        try {
            const out = await api(`/chat/messages/${encodeURIComponent(messageId)}`);
            const last = lastSeq(id);
            // Newer than what is here: what lies between comes first, or the page would never ask for that.
            if (out.message.seq > last) await loadThread(id, { after: last });
            mergeMessages(id, [out.message], 'merge', asked);
        } catch (e) {
            if (!e || e.status !== 404) return false;
            takeAway(id, messageId);
            emit('messages', id);
        }
        return true;
    }

    // The server's answer: numbers follow it, up and down, and what grew where nobody is looking is told once. The
    // first answer after a sign-in is where counting starts, and tells nothing.
    function setConversations(list, asked) {
        const before = S.answered ? new Map(S.conversations.map((c) => [c.id, c])) : null;
        S.answered = true;
        S.listState = null;
        // What a later question has answered already stays as it is known, there or gone.
        const later = S.conversations.filter((c) => c.listed && asked && (S.told.get(c.id) || 0) > asked);
        S.conversations = (list || []).map((c) => {
            if (!newest(S.told, c.id, asked)) return S.byId.get(c.id);
            return asItStands(c, before && before.get(c.id));
        }).filter(Boolean);
        S.conversations.push(...later.filter((c) => !S.conversations.includes(c)));
        if (later.length) S.conversations.sort(newestFirst);
        // A chat with one person that was deleted for oneself and opened again is in no list until something is said in
        // it: it stays known here while it is used, or what is written and chosen in it would have nowhere to go.
        const known = S.byId;
        S.byId = new Map(S.conversations.map((c) => [c.id, c]));
        known.forEach((c, id) => { if (!S.byId.has(id) && c.kind === 'direct' && inUse(id)) S.byId.set(id, c); });
        S.channels.forEach((c, id) => S.byId.set(id, c));
        // Not in it any more: what was being written there goes too.
        S.drafts.forEach((_d, id) => { if (!S.byId.has(id)) S.drafts.delete(id); });
        updateBadge();
        emit('list');
        if (window.Push && typeof window.Push.listed === 'function') window.Push.listed(S.conversations);
        if (!before) return;
        const { away } = S;
        S.away = false;
        before.forEach((c, id) => { if (!S.byId.has(id) && window.Live) window.Live.seen(`chat:${id}`); });
        tellNew(S.conversations, before, away);
    }

    // The server's answer for one conversation of the list, ``c``, as this page has to show it. ``was``: as it did.
    function asItStands(c, was) {
        // Up to which message it is read: to its end when nothing in it is new.
        c.read_to = Math.max((c.unread ? c.last_read_seq : c.last_seq) || 0, (was && was.last_read_seq) || 0);
        neverBack(c, was);
        // The vault may not know yet how far this person read here: its count is then of messages they have seen too.
        const ahead = !!was && (was.last_read_seq || 0) > (c.last_read_seq || 0);
        if (ahead) c.last_read_seq = was.last_read_seq;
        // The conversation in view shows nothing new, nor one read here since this answer was asked for.
        S.unseen.delete(c.id);
        if (readIn(c.id)) {
            if (c.unread && lastCounted(c) > (c.last_read_seq || 0)) {
                S.unseen.add(c.id);
                lookAgain(c.id);
            }
            c.unread = 0;
            c.missed_calls = 0;
            heardOf(c.id, (seq) => seq > lastSeq(c.id));            // but not on the page yet
        } else if (ahead) {
            c.unread = Math.max(was.unread || 0, heardOf(c.id, (seq) => seq > c.last_read_seq));
            c.missed_calls = was.missed_calls;
            if (lastCounted(c) > c.last_read_seq) readBehind(c.id, c.last_read_seq);
        } else c.unread = (c.unread || 0) + heardOf(c.id, (seq) => seq > lastCounted(c));     // heard of since
        return c;
    }

    // Shown as read because it is open, though nothing said so yet. A moment later it was read, or the person had only
    // passed by, or left before what was new was drawn: then how much of it is new is asked again.
    function lookAgain(id) {
        setTimeout(() => {
            if (!S.unseen.has(id) || !conv(id)) return;
            if (readIn(id)) markRead(id);
            else askSoon(id, 0);
        }, LIST_REFRESH_MS);
    }

    // Of the new messages heard of, only those stay that ``still`` says are not counted or read yet. How many they are.
    function heardOf(id, still) {
        const left = (S.heard.get(id) || []).filter(still);
        if (left.length) S.heard.set(id, left);
        else S.heard.delete(id);
        return left.length;
    }

    // An answer had something newer than what was read here, and did not know of that reading: how much is new can
    // only be asked once the vault knows (sayRead).
    function readBehind(id, seq) {
        S.behind.add(id);
        if (S.saying.get(id)) return;
        goesOut(id);
        sayRead(id, seq, 0);
    }

    // The last message an answer knows of: what is newer is not in its count.
    function lastCounted(c) {
        return Math.max(c.last_seq || 0, (c.last_message && c.last_message.seq) || 0);
    }

    // How far the others have read only grows: an answer may have been written before a read this page was told of.
    function neverBack(c, was) {
        if (!was) return;
        const read = new Map((was.members || []).map((p) => [p.id, p.last_read_seq || 0]));
        (c.members || []).forEach((p) => {
            if (p.last_read_seq !== undefined) p.last_read_seq = Math.max(p.last_read_seq || 0, read.get(p.id) || 0);
        });
    }

    // Open, about to be opened, or with a message begun in it.
    function inUse(id) {
        return S.activeId === id || S.wanted === id || S.drafts.has(id) || [...S.views].some((v) => v.id === id);
    }

    // What grew in ``list`` since ``before`` (conversation id -> as it was), told once. ``by``: whose message it is,
    // where the list's last line does not say so yet; null when that is not known here (somebody who just joined).
    function tellNew(list, before, away, by) {
        if (!window.Live) return;
        let grown = 0;
        let calls = 0;
        const which = [];
        list.forEach((c) => {
            if (c.muted) { window.Live.seen(`chat:${c.id}`); return; }
            if (c.unread && visibleIn(c.id)) return;                 // being opened: it is there in a moment
            if (!c.unread) { window.Live.seen(`chat:${c.id}`, c.read_to); return; }      // here or elsewhere
            const was = before.get(c.id) || {};
            const more = c.unread - (was.unread || 0);
            if (more > 0) {
                grown += more;
                calls += Math.min(more, Math.max(0, (c.missed_calls || 0) - (was.missed_calls || 0)));
                which.push(c);
            }
        });
        if (!grown) return;
        if (away) { window.Live.away('chats', grown, calls, () => navigateToSection('chats')); return; }
        which.forEach((c) => {
            const who = by || (c.kind === 'group' && c.last_message && c.last_message.sender_name) || c.title
                || 'someone';
            let text = window.Live.oneNew(c.unread, c.missed_calls || 0);
            if (c.kind === 'group') text += ` in ${c.title}`;
            // The line of a group's call is nobody's (its sender is not named).
            if (c.kind !== 'group' || (c.unread === 1 && !c.missed_calls && by !== null)) text += ` from ${who}`;
            window.Live.news({ key: `chat:${c.id}`, title: 'Chats', text,
                               open: () => { want(c.id); navigateToSection('chats'); } });
        });
        window.Live.chime({ noticed: true });
    }

    // A new message in a conversation this page lists, told by the event itself: the number, the line and the sound do
    // not wait for the answer, which then says how many there really are (asItStands). Only a message somebody wrote
    // carries its id; a line about the group or a call is left to the answer.
    function arrived(id, ev, mine) {
        const c = S.conversations.find((x) => x.id === id);
        const seq = Number(ev.seq) || 0;
        if (!c || mine || !ev.message_id || !seq) return;
        const heard = S.heard.get(id) || [];
        if (seq <= lastCounted(c) || seq <= (c.last_read_seq || 0) || heard.includes(seq)) return;
        S.heard.set(id, heard.concat(seq));
        if (readIn(id)) return;                      // read once it is drawn (markRead), or new after all
        const was = Object.assign({}, c);
        c.unread = (c.unread || 0) + 1;
        const by = (c.members || []).find((p) => p.id === String(ev.actor_id));
        updateBadge();
        renderList();
        tellNew([c], new Map([[id, was]]), false, c.kind === 'group' ? (by ? by.username : null) : '');
    }

    // Somebody else read up to ``seq``: the event says all there is to know.
    function readByOther(id, ev) {
        const c = conv(id);
        const who = c && (c.members || []).find((p) => p.id === String(ev.actor_id));
        const seq = Number(ev.seq) || 0;
        if (!who || seq <= (who.last_read_seq || 0)) return;
        who.last_read_seq = seq;
        S.views.forEach((v) => { if (v.id === id) v.changed('conversation', id); });
    }

    // This person read up to ``seq`` on another device: to the end of what this page knows of, nothing is to be asked.
    function readElsewhere(id, seq) {
        const c = conv(id);
        if (!seq || seq < Math.max(lastCounted(c), ...(S.heard.get(id) || []))) return false;
        Object.assign(c, { last_read_seq: seq, read_to: seq, unread: 0, missed_calls: 0 });
        S.heard.delete(id);
        updateBadge();
        emit('conversation', id);
        if (window.Push && typeof window.Push.listed === 'function') window.Push.listed([c]);
        if (window.Live) window.Live.seen(`chat:${id}`, seq);
        return true;
    }

    // ------------------------------------------------------------------ one question for one conversation

    // Asks how a conversation stands, after ``wait`` ms. Whatever happens in it until then is one question; what
    // happens while that is on its way is one more after it. ``what``: a message in it that changed, ALL or NEW, for a
    // page that holds its messages, or PEOPLE; without it only its numbers and last line are asked for.
    function askSoon(id, wait, what) {
        let q = S.asking.get(id);
        if (!q) {
            q = { timer: null, on: false, again: false, changed: new Set(), at: 0, failed: 0 };
            S.asking.set(id, q);
        }
        if (what) q.changed.add(what);
        q.at = S.asks;
        if (q.on) { q.again = true; return; }
        if (q.timer && q.failed) {
            // The vault is too busy to answer: however much comes meanwhile, it is asked a few seconds from now, not
            // at each of them, and is not given up while something still comes.
            if (q.failed === 1) return;
            q.failed = 1;
            clearTimeout(q.timer);
            q.timer = setTimeout(() => askNow(id), later(1));
            return;
        }
        if (q.timer && wait) return;
        clearTimeout(q.timer);
        if (wait) q.timer = setTimeout(() => askNow(id), wait);
        else askNow(id);
    }

    function spread(id) {
        const people = ((conv(id) || {}).members || []).length;
        return people > 2 ? Math.random() * Math.min(SPREAD_MOST_MS, people * SPREAD_EACH_MS) : 0;
    }

    async function askNow(id) {
        const { asking } = S;
        const q = asking.get(id);
        if (!q || q.on) return;
        clearTimeout(q.timer);
        q.timer = null;
        q.on = true;
        q.again = false;
        const what = Array.from(q.changed);
        q.changed.clear();
        const left = await askFor(id, what);
        q.on = false;
        if (asking !== S.asking) return;                       // signed out meanwhile
        if (asking.get(id) !== q) {                            // gone; or taken out and put in again since it was asked
            if (q.again) refreshListSoon();
            return;
        }
        q.failed = left ? q.failed + 1 : 0;
        if (left && q.failed <= AGAIN_TIMES) {
            left.forEach((w) => q.changed.add(w));
            q.timer = setTimeout(() => askNow(id), later(q.failed));
        } else if (left) {                                     // kept until the vault answers again (askLeft)
            left.forEach((w) => q.changed.add(w));
            q.failed = 0;
        } else if (q.again) askSoon(id, spread(id));
        else S.asking.delete(id);
        if (!left) askLeft();
    }

    // How long to wait before the question that was not answered for the ``n``th time is asked again.
    function later(n) {
        return (1 + Math.random()) * AGAIN_MS * 2 ** (n - 1);
    }

    // A page that holds the conversation's messages reads what changed in them, and what is newer comes with how the
    // conversation stands. While they are on their way for the first time that comes after them, and the numbers do not
    // wait for it. What could not be read, or null when all was.
    async function askFor(id, what) {
        const known = conv(id);
        const { loaded } = S.threads.get(id) || {};
        const read = what.map((w) => (w === PEOPLE ? NEW : w)).filter((w) => w !== NEW || !what.includes(ALL));
        const left = [];
        await Promise.all([...new Set(read)].map(async (w) => { if (!await readChanged(id, w)) left.push(w); }));
        if (!loaded || !(read.includes(ALL) || read.includes(NEW))) {
            const asked = ++S.asks;
            try {
                const out = await api(`/chat/conversations/${encodeURIComponent(id)}`);
                putConversation(out.conversation, asked);
            } catch (e) {
                if (!e || e.status !== 404) return left.concat(what.includes(PEOPLE) ? PEOPLE : []);
                forget(id);                                    // not in it any more
            }
        }
        if (what.includes(PEOPLE) && known && !conv(id)) {
            if (!known.room_id && !known.muted) tellGroup(known, 'You are no longer in');
            return null;
        }
        if (!left.length) return null;
        return left.concat(what.includes(PEOPLE) ? PEOPLE : []);
    }

    function readChanged(id, what) {
        return follow(id, what, async (t) => {
            if (what === ALL) return loadThread(id, { changed: true });
            if (what === NEW) return loadThread(id, { after: lastSeq(id) });
            // Not alone in a conversation whose messages are not there yet.
            if (!t.loaded) await t.loading.catch(() => {});
            return t.loaded ? readMessage(id, what) : null;
        });
    }

    // In front of the person again: what was to be asked later is asked now.
    function askWaiting(id) {
        const q = S.asking.get(String(id));
        if (q && !q.on) askNow(String(id));
    }

    // The vault answers again, or the person is back: what was given up is asked once more each.
    function askLeft() {
        S.asking.forEach((q, id) => {
            if (q.on || q.timer) return;
            q.failed = AGAIN_TIMES;
            askSoon(id, 1 + spread(id));
        });
        if (S.listFailed > AGAIN_TIMES) refreshListSoon();
    }

    // Answered by another question that was asked since: the waiting one is not needed. ``read``: that one brought the
    // newest messages too (the conversation was opened).
    function answered(id, asked, read) {
        const q = S.asking.get(String(id));
        if (!q || !q.timer || asked <= q.at || [...q.changed].some((w) => !read || w !== NEW)) return;
        clearTimeout(q.timer);
        S.asking.delete(String(id));
    }

    // In a window of a page that is on the screen: what is said there shows at once.
    function shownIn(id) {
        return !document.hidden && [...S.views].some((v) => v.id === id);
    }

    // A conversation as one route answers it. An answer with ``listed`` is the list's own for it; the others send no
    // last message and a count of 0, so those are kept until one says them.
    // Whether the answer to question ``asked`` says how ``id`` stands: not one that is older than what is known of it.
    // Answers do not come in the order they were asked for, and the page is told of a change only once. ``asked`` is
    // taken as the question goes out; without it the answer counts, and leaves what is known as it was.
    function newest(told, id, asked) {
        if (!asked) return true;
        if (asked < (told.get(String(id)) || 0)) return false;
        told.set(String(id), asked);
        return true;
    }

    function putConversation(c, asked) {
        if (!c || !newest(S.told, c.id, asked)) return;
        if (asked) answered(c.id, asked);
        // A secure room's channel is on the Rooms page only, and known here once it was opened there.
        if (c.room_id && !S.channels.has(String(c.id))) return;
        if (S.channels.has(String(c.id))) {
            const was = S.channels.get(String(c.id));
            neverBack(c, was);
            const now = Object.assign({}, was, c, { last_message: c.last_message || was.last_message || null,
                                                     unread: was.unread || 0 });
            S.channels.set(String(c.id), now);
            S.byId.set(String(c.id), now);
            emit('conversation', c.id);
            return;
        }
        const at = S.conversations.findIndex((x) => x.id === c.id);
        if (c.listed) { putListed(c, S.conversations[at]); return; }
        // Deleted for oneself with nothing new in it: asking about it does not put it into the list again.
        if (c.listed === false && at < 0) {
            if (!inUse(c.id)) return;
            S.byId.set(c.id, c);
            emit('conversation', c.id);
            return;
        }
        neverBack(c, S.conversations[at]);
        if (at >= 0) {
            const was = S.conversations[at];
            S.conversations[at] = Object.assign({}, was, c, {
                last_message: c.last_message || was.last_message || null,
                unread: was.unread || 0,
                missed_calls: was.missed_calls || 0,
            });
        } else S.conversations.unshift(c);
        S.byId.set(c.id, S.conversations[at >= 0 ? at : 0]);
        emit('conversation', c.id);
    }

    function newestFirst(a, b) {
        const at = (c) => Date.parse(c.last_message_at || c.created_at) || 0;
        return at(b) - at(a);
    }

    // The list's own answer for one conversation: its numbers, its last line and its place among the others.
    function putListed(c, was) {
        const now = asItStands(c, was);
        S.conversations = S.conversations.filter((x) => x.id !== c.id).concat(now).sort(newestFirst);
        S.byId.set(c.id, now);
        updateBadge();
        emit('conversation', c.id);
        if (window.Push && typeof window.Push.listed === 'function') window.Push.listed([now]);
        if (S.answered) tellNew([now], new Map([[c.id, was || {}]]));
    }

    function mergeMessages(id, all, where, asked) {
        const t = thread(id);
        const incoming = all.filter((m) => counts(t, m, asked));
        incoming.forEach((m) => { if (m.deleted) t.emptied.add(String(m.id)); });
        incoming.forEach((m) => {
            // The line of a call that nobody answered, before it is drawn and could be taken for read.
            const call = m.kind === 'system' && m.system && m.system.event === 'call' ? m.system.call : null;
            if (call && (call.outcome === 'missed' || call.outcome === 'cancelled') && window.Calls) {
                window.Calls.unanswered(call.id);
            }
        });
        const byKey = new Map(t.messages.map((m) => [m.id || m.client_id, m]));
        incoming.forEach((m) => {
            // A message written here and answered: the bubble shown while it was on its way gives way to it.
            if (m.client_id) {
                const local = t.messages.find((x) => x._local && x.client_id === m.client_id);
                if (local) byKey.delete(local.client_id);
            }
            byKey.set(m.id, m);
        });
        t.messages = Array.from(byKey.values()).sort((a, b) => {
            if (a._local && !b._local) return 1;
            if (b._local && !a._local) return -1;
            return (a.seq || 0) - (b.seq || 0);
        });
        if (where === 'replace') t.loaded = true;
        emit('messages', String(id));
        return incoming.length === all.length;
    }

    function emit(kind, id) {
        S.views.forEach((v) => {
            try { v.changed(kind, id); } catch (e) { console.error('A chat view:', errorKind(e)); }
        });
        if (kind === 'list' || kind === 'conversation') renderList();
    }

    function updateBadge() {
        const n = S.conversations.reduce((sum, c) => sum + (c.muted ? 0 : (c.unread || 0)), 0) + S.invitations.length;
        if (window.Live) window.Live.setCount('chats', n);
        if (S.floatView) S.floatView.changed('conversation', S.floatView.id);
    }

    async function loadConversations() {
        const asked = ++S.listAsked;
        const question = ++S.asks;
        clearTimeout(S.listTimer);                       // one that waited is answered by this one
        S.listTimer = null;
        S.listAt = Date.now();
        if (!S.answered && S.listState !== 'lost') S.listState = 'asked';      // a lost one says so until it is there
        try {
            // A long list is made in its turn. The first is waited for; later ones are asked for again below.
            const out = await api('/chat/conversations', S.answered ? {} : { whenFree: true });
            if (asked < S.listShown) return;             // a later answer came first
            S.listShown = asked;
            S.listFailed = 0;
            S.invitations = out.invitations || [];
            setConversations(out.conversations || [], question);
            askLeft();
        } catch (e) {
            if (e && e.status === 403) { S.listState = null; renderList(); return; }
            console.warn('Chats could not be read:', errorKind(e));
            // An empty list would say that there are none. A later ask still under way has its own answer to come.
            if (asked !== S.listAsked) return;
            if (S.answered) {
                S.listFailed += 1;
                if (S.listFailed > AGAIN_TIMES || S.roomsOnly) return;
                clearTimeout(S.listTimer);
                S.listTimer = setTimeout(loadConversations, later(S.listFailed));
                return;
            }
            S.listState = 'lost';
            renderList();
        }
    }

    function refreshListSoon() {
        if (S.roomsOnly) return;
        clearTimeout(S.listTimer);
        S.listTimer = setTimeout(loadConversations, LIST_REFRESH_MS);
    }

    // Something was heard, or the person is back (``now``): a list from long ago may lack what this page was not told.
    // Asked for already, or waiting to be, it is not asked for a second time.
    function refreshOldList(now) {
        if (!S.answered || S.roomsOnly || Date.now() - S.listAt < LIST_OLD_MS) return;
        if (now) refreshListSoon();
        else if (!S.listTimer) S.listTimer = setTimeout(loadConversations, Math.random() * LIST_SPREAD_MS);
    }

    // The conversation ``c`` of an answer, with its people. The page names the mark of those it has (``kept``, as the
    // question went out); while they are the same the answer leaves them out, and tells how far each has read (``read``,
    // in the order of their ids; null where that is not shown). Kept as text: what the page has is changed as people
    // read (onNudge), and a mark stands for what the vault said.
    function withPeople(c, t, kept) {
        if (!c || !c.people) return c;                                  // a vault that knows of no mark
        const { people, read, ...rest } = c;
        if (rest.members) {
            t.people = { mark: people, text: JSON.stringify({ members: rest.members, invited: rest.invited }) };
            return rest;
        }
        const known = JSON.parse(kept.text);
        [...known.members].sort((a, b) => (a.id < b.id ? -1 : 1)).forEach((p, i) => {
            if (read[i] != null) p.last_read_seq = read[i];
        });
        return Object.assign(rest, known);
    }

    async function loadThread(id, opts) {
        const t = thread(id);
        const o = opts || {};
        if (t.loading) {
            // A load already on its way may have been asked before what this one is for was posted or changed (a nudge
            // that arrives while the conversation is still loading): it runs again once that one lands, for what is
            // newer, or for all of it when something in it changed (``changed``).
            if (o.after == null && !o.changed) return t.loading;
            if (o.changed) t.whole = true;
            if (o.anew) t.anew = true;
            // One follow-up however many nudges arrive meanwhile: it asks for everything at once, and runs whether
            // the load it waited for worked or not. A first load that did not work is the person's to try again.
            if (!t.again) {
                t.again = t.loading.catch(() => null).then(() => {
                    const { whole, anew } = t;
                    t.again = null;
                    t.whole = false;
                    t.anew = false;
                    if (!t.loaded) return null;
                    return loadThread(id, whole ? { changed: true, anew } : { after: lastSeq(id) });
                });
            }
            return t.again;
        }
        let path = `/chat/conversations/${encodeURIComponent(id)}/messages?limit=50`;
        if (o.before) path += `&before=${o.before}`;
        if (o.after != null) path += `&after=${o.after}`;
        const kept = t.people;
        path += `&people=${kept ? kept.mark : ''}`;
        const first = !t.loaded && o.after == null && !o.before;
        if (first) t.lost = false;
        let mine = null;
        const asked = ++S.asks;
        const known = lastSeq(id);
        mine = (async () => {
            try {
                const out = await api(path);
                if (out.conversation) putConversation(withPeople(out.conversation, t, kept), asked);
                if (!o.before) answered(id, asked, true);
                if (o.anew) {
                    // Someone who reads further up keeps what they read, and what is newer follows it without a gap.
                    if (atEnd(id)) dropOlder(t, out.messages || [], known);
                    else if (out.has_older && !(out.messages[0].seq <= known)) {
                        if (t.loading === mine) t.loading = null;
                        return loadThread(id, { after: known });
                    }
                }
                if (o.before || (o.after == null && !reachesBack(t, out.messages || []))) t.hasOlder = !!out.has_older;
                mergeMessages(id, out.messages || [], o.after == null && !o.before ? 'replace' : 'merge', asked);
                if (S.unseen.has(String(id))) lookAgain(String(id));
                if (o.after != null && out.has_newer) {
                    if (t.loading === mine) t.loading = null;
                    const last = lastSeq(id);
                    return loadThread(id, { after: last });
                }
            } catch (e) {
                if (e && e.status === 404) forget(id);
                else {
                    if (first && !t.loaded) t.lost = true;
                    throw e;
                }
            } finally {
                // Only this load's own mark: a load it handed over to (more pages of what is newer) keeps its own.
                if (t.loading === mine) t.loading = null;
            }
            return null;
        })();
        t.loading = mine;
        return mine;
    }

    // Every window that shows the chat stands at its end.
    function atEnd(id) {
        return [...S.views].every((v) => v.id !== String(id) || v.stuckToBottom);
    }

    // Of the messages the page has, up to the last it had when it asked, only those of the answer stay: the others are
    // gone, or further back, and are read anew when somebody goes there.
    function dropOlder(t, answer, known) {
        const there = new Set(answer.map((m) => m.id));
        t.messages = t.messages.filter((m) => m._local || m.seq > known || there.has(m.id));
    }

    // The page has messages from before those of the answer: whether there are older ones is not the answer's to say.
    function reachesBack(t, answer) {
        return answer.length > 0 && t.messages.some((m) => !m._local && m.seq < answer[0].seq);
    }

    function lastSeq(id) {
        const t = thread(id);
        let n = 0;
        t.messages.forEach((m) => { if (!m._local && m.seq > n) n = m.seq; });
        return n;
    }

    function forget(id) {
        const key = String(id);
        S.told.set(key, ++S.asks);              // an answer asked for before this does not bring it back
        clearTimeout((S.asking.get(key) || {}).timer);
        S.asking.delete(key);
        S.heard.delete(key);
        S.unseen.delete(key);
        clearTimeout((S.reads.get(key) || {}).timer);
        S.reads.delete(key);
        S.saying.delete(key);
        S.behind.delete(key);
        S.drafts.delete(key);
        S.threads.delete(key);
        S.channels.delete(key);
        S.conversations = S.conversations.filter((c) => c.id !== key);
        S.byId.delete(key);
        if (S.activeId === key) S.activeId = null;
        if (S.float && S.float.id === key) closeFloat();
        emit('list');
        emit('gone', key);
    }

    // ------------------------------------------------------------------ a message half written

    // The message being written in a conversation: its text, the files chosen, what it answers, and beside them the
    // change being made to a message sent before (``edit``), which leaves the others as they are. One for each
    // conversation, whichever window shows it and wherever the person is meanwhile. In this page's memory only
    // (S.drafts), without what opens the vaults of its files; gone once it is sent, with the conversation, and at
    // sign-out: a new map then, by which an answer that comes later knows that it has nobody to go to.
    function draftOf(id) {
        const kept = id && S.drafts.get(id);
        if (kept) return kept;
        const blank = { text: '', files: [], replyTo: null, edit: null };
        if (id) S.drafts.set(id, blank);
        return blank;
    }

    // Whether the change being made to a message sent before has changed anything yet.
    function editChanged(d) {
        return !!d.edit && d.edit.text.trim() !== String(d.edit.message.text || '').trim();
    }

    // No window shows it any more: a change that changed nothing is over, and a message with nothing in it is not kept.
    function putAway(id) {
        const d = S.drafts.get(id);
        if (!d || [...S.views].some((v) => v.id === id)) return;
        if (!editChanged(d)) d.edit = null;
        if (!d.text.trim() && !d.files.length && !d.replyTo && !d.edit) S.drafts.delete(id);
    }

    // The message it answers, or the one being changed, was deleted since (for everyone, or for this person): there is
    // nothing to answer or change any more, and its text goes from the page. Whether something went.
    function dropDeleted(id) {
        const d = S.drafts.get(id);
        const t = S.threads.get(id);
        if (!d || !t || !t.loaded) return false;
        const held = t.messages.filter((m) => !m._local);
        const gone = (was) => {
            const now = held.find((m) => m.id === was.id);
            // Not among the messages read, though they reach further back than it.
            return now ? now.deleted : !held.length || was.seq >= held[0].seq;
        };
        const answer = d.replyTo && gone(d.replyTo);
        if (answer) d.replyTo = null;
        if (!d.edit || !gone(d.edit.message)) return !!answer;
        if (editChanged(d)) showToast('The message you were changing was deleted.', 'info');
        d.edit = null;
        return true;
    }

    // Drawn again in every window that shows it, after something else than typing in that window changed it.
    function redraw(id) {
        dropDeleted(id);
        S.views.forEach((v) => { if (v.id === id) v.drawDraft(); });
    }

    // Its files alone.
    function redrawFiles(id) {
        S.views.forEach((v) => { if (v.id === id) v.renderChips(); });
    }

    // What is taken out of the message being written: ``files``, and with ``sent`` the text and the answer they were
    // sent with. What was added since the press stays.
    function takeOut(id, files, sent) {
        const d = S.drafts.get(id);
        if (!d) return;
        d.files = d.files.filter((f) => !files.includes(f));
        if (sent) {
            const now = d.text.trim();
            if (now.startsWith(sent.text)) d.text = now.slice(sent.text.length).trimStart();
            if (d.replyTo && sent.replyTo && d.replyTo.id === sent.replyTo.id) d.replyTo = null;
        }
        redraw(id);
        putAway(id);
    }

    // Whether a conversation is in front of the person: in a window of this page that shows, and not on a page they are
    // just leaving (inert, static/js/rooms.js).
    function inFront(id) {
        return [...S.views].some((v) => v.id === id && v.root.getClientRects().length && !v.root.closest('[inert]'));
    }

    // A message that was refused once its conversation is no longer in front of the person: said where they are now,
    // with its files and the conversation's name.
    function refusedElsewhere(id, files, why) {
        const c = conv(id);
        if (!c || inFront(id)) return;
        const what = (files || []).map((f) => `"${f.name}"`).join(', ') || 'Your message';
        showToast(`${what} not sent to "${titleOf(c)}": ${why}`, 'error');
    }

    // ------------------------------------------------------------------ what a question is about

    function titleOf(c) {
        return c.title || (c.channel === 'general' ? 'General' : 'Conversation');
    }

    // A conversation inside a sentence: a chat with one person by that person, the others by their name.
    function chatOf(c) {
        return c.kind === 'direct' ? `your chat with ${titleOf(c)}` : `"${titleOf(c)}"`;
    }

    // A message by how it begins, or by its first file.
    function messageName(m) {
        const file = (m.files || [])[0];
        const text = String(m.text || (file && file.name) || 'Message').replace(/\s+/g, ' ').trim();
        return `"${text.length > 60 ? text.slice(0, 60).trimEnd() + '…' : text}"`;
    }

    // Read, as it is in front of the person (visibleIn): once its messages are there. Until they came, and when they
    // did not, nobody has seen them.
    async function markRead(id) {
        const c = conv(id);
        const t = S.threads.get(String(id));
        if (!c || !t || !t.loaded) return;
        const seq = lastSeq(id);
        if (window.Live) window.Live.seen(`chat:${id}`, seq, true);
        if (S.channels.has(String(id)) && window.Rooms && window.Rooms.channelRead) window.Rooms.channelRead(id);
        heardOf(String(id), (n) => n > seq);         // what is not on the page yet was not read
        if (seq >= lastCounted(c)) S.unseen.delete(String(id));
        if (!seq || seq <= (c.last_read_seq || 0)) {
            if (c.unread) { c.unread = 0; c.missed_calls = 0; updateBadge(); renderList(); }
            return;
        }
        c.last_read_seq = seq;
        c.unread = 0;
        c.missed_calls = 0;
        updateBadge();
        renderList();
        sayUpTo(String(id), seq);
    }

    // The vault is told of the first read at once. What is read after it within a short pause is told together when the
    // pause ends, up to the last, or as the person leaves (sayWaiting): in a chat of many everybody reads every message,
    // and everybody is told of each read. Here it is read at once, and to be told counts as on its way.
    function sayUpTo(id, seq) {
        const next = S.reads.get(id);
        if (next) {
            if (!next.seq) goesOut(id);
            next.seq = seq;
            return;
        }
        pauseReads(id);
        goesOut(id);
        sayRead(id, seq, 0);
    }

    function pauseReads(id) {
        const people = ((conv(id) || {}).members || []).length;
        const ms = Math.min(READ_PAUSE_MOST_MS, Math.max(READ_PAUSE_MS, people * READ_PAUSE_EACH_MS));
        S.reads.set(id, { seq: 0, timer: setTimeout(() => sayWaiting(id), ms) });
    }

    // What was read since is told now. ``leaving``: the page may be gone before the answer.
    function sayWaiting(id, leaving) {
        const next = S.reads.get(id);
        if (!next) return null;
        clearTimeout(next.timer);
        S.reads.delete(id);
        if (!next.seq) return null;
        pauseReads(id);
        return sayRead(id, next.seq, 0, leaving);
    }

    // The rooms' channels that were read here and left a moment ago, and the vault may not know it yet: what still waits
    // there is told now, before the numbers of the rooms are asked for (static/js/rooms.js readCounts). A read the vault
    // keeps not taking is not among them once its pause is over: the numbers are not asked for again and again for it.
    function leftUntold() {
        const left = [...S.reads.keys()].filter((id) => S.saying.has(id) && S.channels.has(id) && !readIn(id));
        left.forEach((id) => sayWaiting(id));
        return left;
    }

    // Every chat's, as the page is hidden, closes or its session ends. Told, or null when there was nothing to tell.
    function sayAllWaiting() {
        const told = [...S.reads.keys()].map((id) => sayWaiting(id, true)).filter(Boolean);
        return told.length ? Promise.all(told) : null;
    }

    function goesOut(id) {
        S.saying.set(id, (S.saying.get(id) || 0) + 1);
    }

    // One the vault did not take because it was too busy, or that did not get there, is said again, unless more was
    // read by then: else what was read here would be new again on the person's other devices, and here after a reload.
    async function sayRead(id, seq, failed, leaving) {
        const { saying, behind } = S;
        const over = () => {
            const left = (saying.get(id) || 1) - 1;
            if (left) { saying.set(id, left); return false; }
            return saying.delete(id) && behind.delete(id);
        };
        try {
            await api(`/chat/conversations/${encodeURIComponent(id)}/read`,
                { method: 'POST', body: JSON.stringify({ seq }), ...(leaving && { keepalive: true }) });
        } catch (e) {
            if (failed >= AGAIN_TIMES || (e && e.status && e.status < 500 && e.status !== 429)) { over(); return; }
            const { me } = S;
            setTimeout(() => {
                const c = conv(id);
                if (c && S.me === me && c.last_read_seq === seq) sayRead(id, seq, failed + 1);
                else over();
            }, later(failed + 1));
            return;
        }
        if (over() && saying === S.saying && conv(id)) askSoon(id, LIST_REFRESH_MS);
    }

    // ------------------------------------------------------------------ live updates

    // The page has the conversation's messages, or is reading them for the first time.
    function holds(id) {
        const t = S.threads.get(id);
        return !!t && (t.loaded || !!t.loading);
    }

    async function onNudge(ev) {
        if (!S.ready || !ev) return;
        const id = String(ev.conversation_id || '');
        if (!id) return;
        refreshOldList(false);
        const mine = S.me && String(ev.actor_id) === String(S.me);
        const kind = ev.chat_event;
        // A channel of a secure room: what this page holds of it follows, if it is open here; the Chats list has none
        // of it, and the Rooms page keeps its numbers (static/js/rooms.js).
        const inRoom = !!ev.room_id;
        if (inRoom && !S.channels.has(id)) return;
        if (kind === 'typing') {
            if (!mine) showTyping(id, String(ev.actor_id));
            return;
        }
        if (kind === 'message') {
            clearTyping(id, String(ev.actor_id));
            if (!inRoom) arrived(id, ev, mine);
            changed(id, inRoom, NEW);
            return;
        }
        if (kind === 'update') {
            changed(id, inRoom, ev.message_id ? String(ev.message_id) : ALL);
            return;
        }
        if (kind === 'read') {
            if (!mine) { readByOther(id, ev); return; }
            // Read here: known already. On another of the person's devices, or muted there (no number): asked.
            if (inRoom || (ev.seq && ((conv(id) || {}).last_read_seq || 0) >= Number(ev.seq))) return;
            if (!conv(id)) refreshListSoon();
            else if (!readElsewhere(id, Number(ev.seq) || 0)) askSoon(id, 0);
            return;
        }
        if (kind === 'members') {
            // Somebody else came, went or was made something else: one question, as for what is said. What this person
            // did, and a conversation this page does not know, are a matter of the list.
            if (conv(id) && !mine) { askSoon(id, shownIn(id) ? 0 : spread(id), PEOPLE); return; }
            // An invitation of theirs that changed or went (nobody is named): the group is not theirs to ask about.
            if (!conv(id) && !ev.actor_id) { refreshListSoon(); return; }
            const known = conv(id);
            const asked = ++S.asks;
            let read = false;
            try {
                const out = await api(`/chat/conversations/${encodeURIComponent(id)}`);
                putConversation(out.conversation, asked);
                if (!known && !mine) tellGroup(out.conversation, 'You were added to');
                read = await readChanged(id, NEW);
            } catch (e) { if (e && e.status === 404) forget(id); }
            if (!read && conv(id)) askSoon(id, later(1), NEW);
            if (!inRoom) refreshListSoon();
        }
    }

    // Something was said or changed in a conversation (``what``: as askSoon). On the screen it is read at once, else
    // after a wait. One this page does not know is in the list the server answers.
    function changed(id, inRoom, what) {
        const read = () => readChanged(id, what).then((ok) => { if (!ok && holds(id)) askSoon(id, later(1), what); });
        if (!conv(id)) {
            if (!inRoom) refreshListSoon();
            // A group deleted for oneself on another device while its window is open here.
            if (holds(id)) read();
            return;
        }
        const wait = shownIn(id) ? 0 : spread(id);
        if (wait || !holds(id)) {
            if (!inRoom || holds(id)) askSoon(id, wait, what);
            return;
        }
        const { loaded } = S.threads.get(id);
        read();
        // Its numbers and last line come with its messages, but not with one message, nor before the first answer.
        if (!inRoom && (!loaded || (what !== NEW && what !== ALL))) askSoon(id, Math.max(LIST_REFRESH_MS, spread(id)));
    }

    // The person wrote or deleted something here. The event of it asks (changed); this is for one that does not come.
    function didHere(id) {
        if (!S.channels.has(String(id)) && conv(id)) askSoon(String(id), LIST_REFRESH_MS);
    }

    // Someone put this person into a group or took them out of it: one line, without a sound.
    function tellGroup(c, words) {
        if (!window.Live || c.kind !== 'group' || c.room_id || visibleIn(c.id)) return;
        window.Live.news({ key: `group:${c.id}`, title: 'Chats', text: `${words} ${c.title || 'a group'}`,
                           open: () => { if (conv(c.id)) want(c.id); navigateToSection('chats'); } });
    }

    // Shown in front of the person (static/js/live.js, inFront).
    function visibleIn(id) {
        return !!viewOf(id);
    }

    // The window that shows it there; true for the page's own before it is drawn, null for none.
    function viewOf(id) {
        if (window.Live ? !window.Live.inFront() : document.hidden) return null;
        const rooms = document.getElementById('rooms-section');
        // A room's page drawn again leaves the view it had behind: what comes into that one nobody has seen.
        if (S.channelView && S.channelView.id === id && S.channelView.root.isConnected
            && rooms && rooms.classList.contains('active')) return S.channelView;
        if (S.floatView && S.floatView.id === id && !S.float.minimized) return S.floatView;
        const page = document.getElementById('chats-section');
        if (!page || !page.classList.contains('active') || S.activeId !== id) return null;
        if (S.wanted && S.wanted !== id) return null;             // passed by on the way to another one (want)
        return [...S.views].find((v) => v.id === id && v !== S.floatView && v !== S.channelView) || true;
    }

    // In front of the person with what was said in it, at its end: nothing in it is new. Not while its messages are on
    // their way, nor when they could not be read, nor for somebody who reads further up: what comes then stands below
    // what they see, and is new until they go there.
    function readIn(id) {
        const t = S.threads.get(String(id));
        const view = t && t.loaded ? viewOf(id) : null;
        return !!view && view.stuckToBottom !== false;
    }

    function showTyping(id, userId) {
        if (!S.typing.has(id)) S.typing.set(id, new Map());
        const m = S.typing.get(id);
        clearTimeout(m.get(userId));
        m.set(userId, setTimeout(() => clearTyping(id, userId), TYPING_SHOWN_MS));
        emit('typing', id);
    }

    function clearTyping(id, userId) {
        const m = S.typing.get(id);
        if (!m || !m.has(userId)) return;
        clearTimeout(m.get(userId));
        m.delete(userId);
        emit('typing', id);
    }

    function typingNames(id) {
        const m = S.typing.get(id);
        const c = conv(id);
        if (!m || !m.size || !c) return [];
        return Array.from(m.keys()).map((uid) => {
            const p = (c.members || []).find((x) => x.id === uid);
            return p ? p.username : null;
        }).filter(Boolean);
    }

    // ------------------------------------------------------------------ sending

    async function send(id, text, extra) {
        const e = extra || {};
        const { drafts } = S;
        const clientId = newClientId();
        const local = {
            _local: true, id: null, client_id: clientId, seq: 0, conversation_id: id, kind: 'text',
            sender_id: S.me, sender_name: currentUser.username, text, created_at: new Date().toISOString(),
            files: (e.files || []).map((f) => ({ id: 'local-' + (f.file_id || f.key), name: f.name, size: f.size, mime: f.mime,
                state: 'sending' })),
            reply_to: e.replyTo ? { id: e.replyTo.id, text: e.replyTo.text, sender_name: e.replyTo.sender_name } : null,
            _state: 'sending',
            _picked: (e.files || []).filter((f) => f.file_id)
                .map((f) => ({ vault_id: f.vault_id, file_id: f.file_id })),
        };
        const t = thread(id);
        t.messages.push(local);
        emit('messages', id);
        const body = { text, client_id: clientId };
        if (e.replyTo) body.reply_to = e.replyTo.id;
        if (e.files && e.files.length) {
            body.files = e.files.filter((f) => f.file_id).map((f) => ({ vault_id: f.vault_id, file_id: f.file_id }));
            local._keys = Object.assign({}, e.keys);
        }
        try {
            // A room's channel: its files from this computer go up first, and join body.files (sendInChannel).
            if (e.prepare) await e.prepare(local, body);
            const asked = ++S.asks;
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}/messages`, {
                method: 'POST', body: JSON.stringify(withKeys(body, local._keys)),
            });
            mergeMessages(id, [out.message], 'merge', asked);
            const c = conv(id);
            if (c) { c.last_read_seq = Math.max(c.last_read_seq || 0, out.message.seq); }
            didHere(id);
            return true;
        } catch (err) {
            local._body = body;
            local._prepare = e.prepare || null;
            await notSent(id, local, err);
            emit('messages', id);
            if (S.drafts === drafts) refusedElsewhere(id, e.files, local._error);
            return false;
        }
    }

    // A message as it is sent, with what opens the vaults its files are in, as each vault gave it last.
    function withKeys(body, keys) {
        const out = Object.assign({}, body);
        const put = (name, vaultId, value) => { out[name] = Object.assign({}, out[name], { [vaultId]: value }); };
        for (const [vaultId, key] of Object.entries(keys || {})) {
            if (key.receipt) put('vault_receipts', vaultId, key.receipt);
            else if (key.password) put('vault_passwords', vaultId, key.password);
        }
        return out;
    }

    async function retry(id, local) {
        if (!local || !local._body || local._gone) return;
        const { drafts } = S;
        if (local._passwordRefused && !(await askPasswordsAgain(local))) return;
        local._passwordRefused = false;
        local._state = 'sending';
        emit('messages', id);
        try {
            if (local._prepare) await local._prepare(local, local._body);
            const asked = ++S.asks;
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}/messages`, {
                method: 'POST', body: JSON.stringify(withKeys(local._body, local._keys)),
            });
            mergeMessages(id, [out.message], 'merge', asked);
            didHere(id);
        } catch (err) {
            await notSent(id, local, err);
            emit('messages', id);
            if (S.drafts === drafts) refusedElsewhere(id, local.files, local._error);
        }
    }

    // Why a message was not sent, kept with its bubble. ``_gone``: a file it names is not there any more, or the whole
    // vault it was picked from, and no number of tries sends it as it is.
    const NO_LONGER_THERE =
        /^(No such file|A file you picked is no longer there|A vault you picked files from is not there)\.$/;
    async function notSent(id, local, err) {
        const why = (err && err.message) || 'Not sent';
        const gone = NO_LONGER_THERE.test(why) && await pickedGone(id, local);
        local._state = 'failed';
        local._error = why;
        local._passwordRefused = passwordRefused(err);
        local._gone = gone;
    }

    // Whether it is a file picked from a vault that is not there, in a message refused for one. A file from this
    // computer goes up again at the next try (uploadIntoChannel), so a message with one may still be sent. A channel
    // says of each file whether it is there: the one that is not says so on its card.
    async function pickedGone(id, local) {
        const c = conv(id);
        const picked = local._picked;
        const there = c && c.room_id ? await Promise.all(picked.map((f) => stillUp(id, f))) : picked.map(() => true);
        picked.forEach((f, i) => {
            const card = local.files.find((x) => x.id === `local-${f.file_id}`);
            if (card && (!there[i] || (picked.length === 1 && !local._prepare))) {
                Object.assign(card, { state: 'failed', note: 'No longer there' });
            }
        });
        return !local._prepare || there.includes(false);
    }

    // Said on a message that names a file which is gone, in the place of "Try again".
    function goneText(m) {
        const vault = /^A vault /.test(m._error);
        const what = vault ? 'The vault this message’s files are in is no longer there.'
            : (m.files.length === 1 ? 'The file of this message is no longer there.'
                : 'A file of this message is no longer there.');
        const without = vault ? 'them' : (m.files.length === 1 ? 'it' : 'that file');
        return `${what} Trying again will not help: ${m.text ? 'copy the text, ' : ''}discard this message and `
            + `write it again without ${without}.`;
    }

    // The message was refused for the password of a vault its files are in (app/core/chat.py _open_vault). Sent again
    // as it is, the same password would count as another wrong try and lock the person out of the vault.
    function passwordRefused(err) {
        return /^(The password of a vault you picked files from is|A vault you picked files from needs its) /
            .test((err && err.message) || '');
    }

    // The passwords of the vaults a message's files are in, asked again before it is sent again. False: not given.
    async function askPasswordsAgain(local) {
        const before = Object.keys(local._keys || {});
        const vaults = before.length ? before : [...new Set((local._body.files || []).map((f) => f.vault_id))];
        const keys = {};
        for (const vaultId of vaults) {
            const known = (state.allVaults || []).find((v) => String(v.id) === String(vaultId));
            const password = await showPrompt('Enter the password of the vault the files of this message are in.',
                known ? `Unlock "${known.name}"` : 'Vault password', { password: true, placeholder: 'Vault password' });
            if (!password) return false;
            try {
                keys[vaultId] = await vaultKeyFrom(vaultId, { password }, { store: false });
            } catch (e) {
                showToast((e && e.message) || 'That is not the vault’s password.', 'error');
                return false;
            }
        }
        local._keys = keys;
        return true;
    }

    function discard(id, local) {
        const t = thread(id);
        t.messages = t.messages.filter((m) => m !== local);
        emit('messages', id);
    }

    // When each conversation last heard that this person types (typing in one says nothing about another).
    const typingSentAt = new Map();
    function typed(id) {
        if (!setting('typing_indicators', true)) return;
        const now = Date.now();
        if (now - (typingSentAt.get(id) || 0) < TYPING_SEND_EVERY_MS) return;
        typingSentAt.set(id, now);
        api(`/chat/conversations/${encodeURIComponent(id)}/typing`, { method: 'POST' }).catch(() => {});
    }

    async function editMessage(id, message, text) {
        const { drafts } = S;
        const asked = ++S.asks;
        try {
            const out = await api(`/chat/messages/${encodeURIComponent(message.id)}`, {
                method: 'PATCH', body: JSON.stringify({ text }),
            });
            // The message was read after this went out, by an answer that may or may not have the new text.
            if (!mergeMessages(id, [out.message], 'merge', asked)) await readMessage(id, message.id);
            return true;
        } catch (err) {
            const c = conv(id);
            if (S.drafts !== drafts || !c) return false;        // signed out meanwhile, or not in it any more
            const why = err.message || 'The message was not changed';
            // Where they are by now, with which message it was; the new text waits in its conversation (draftOf).
            const which = `${messageName(message)} in ${chatOf(c)}`;
            // A vault that cannot tell whether it was saved says so in its sentence: that one alone.
            showToast(inFront(id) || err.unsure ? why : `Your change to ${which} was not saved: ${why}`, 'error');
            return false;
        }
    }

    async function deleteMessage(id, message) {
        const c = conv(id);
        if (!c) return;
        const which = `${messageName(message)}, in ${chatOf(c)}`;
        const own = String(message.sender_id) === String(S.me) && message.kind === 'text';
        const forAll = own && !c.closed && setting('allow_delete_for_everyone', true)
            && withinWindow(message, 'delete_window_minutes');
        let scope = 'me';
        if (forAll) {
            scope = await chooseDeleteScope(which);
            if (!scope) return;
        } else {
            const ok = await showConfirm(`${which}: removed from your view of it. ${c.kind === 'direct'
                ? `${titleOf(c)} still sees it.` : 'The others still see it.'}`, 'Delete this message for you?', null,
                'Delete for me');
            if (!ok) return;
        }
        try {
            await api(`/chat/messages/${encodeURIComponent(message.id)}/delete`, {
                method: 'POST', body: JSON.stringify({ scope }),
            });
            if (scope === 'me') takeAway(id, message.id);
            else emptied(id, message);
            emit('messages', id);
            didHere(id);
        } catch (err) {
            showToast(err.message || 'The message was not deleted', 'error');
        }
    }

    function withinWindow(message, key) {
        const minutes = setting(key, 0);
        if (!minutes) return true;
        const at = serverTime(message.created_at);
        return !isNaN(at.getTime()) && (Date.now() - at.getTime()) <= minutes * 60000;
    }

    // Delete for me, or for everyone: a small dialog of its own (the shared confirm offers one choice). ``which``: the
    // message, and the conversation it is in.
    function chooseDeleteScope(which) {
        return new Promise((resolve) => {
            const opener = document.activeElement;
            const modal = el('div', 'modal chat-delete-modal');
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', 'chat-delete-title');
            const box = el('div', 'modal-content');
            const head = el('div', 'modal-header');
            head.appendChild(el('h3', null, 'Delete message?'));
            head.lastChild.id = 'chat-delete-title';
            const body = el('div', 'modal-body');
            body.appendChild(el('p', 'chat-delete-which', which));
            body.appendChild(el('p', 'text-secondary',
                'For everyone: the others see only that a message was deleted. For me: the others can still read it.'));
            const foot = el('div', 'modal-footer');
            const cancel = button('btn btn-outline', 'Cancel');
            const me = button('btn btn-outline', 'Delete for me');
            const all = button('btn btn-danger', 'Delete for everyone');
            foot.append(cancel, me, all);
            box.append(head, body, foot);
            modal.appendChild(box);
            document.body.appendChild(modal);
            const done = (v) => {
                modal.classList.remove('active');
                document.removeEventListener('keydown', onKey, true);
                setTimeout(() => modal.remove(), 0);
                if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus({ preventScroll: true });
                resolve(v);
            };
            // Escape cancels; Tab goes round the dialog's three buttons and never behind it.
            const order = [cancel, me, all];
            const onKey = (e) => {
                if (e.key === 'Escape') { e.stopPropagation(); done(null); return; }
                if (e.key !== 'Tab') return;
                const at = order.indexOf(document.activeElement);
                e.preventDefault();
                order[(at + (e.shiftKey ? order.length - 1 : 1) + order.length) % order.length].focus();
            };
            document.addEventListener('keydown', onKey, true);
            cancel.addEventListener('click', () => done(null));
            me.addEventListener('click', () => done('me'));
            all.addEventListener('click', () => done('everyone'));
            modal.addEventListener('click', (e) => { if (Dialogs.backdropRelease(e, modal)) done(null); });
            modal.classList.add('active');
            // The focus starts on Cancel: Enter on opening deletes nothing.
            cancel.focus();
        });
    }

    // A small menu of actions, at a point (a right click) or under a button. Arrow keys move, Enter runs, Escape
    // closes and gives the focus back. items: [{label, icon, run, danger}] (falsy entries are skipped).
    let openMenuNode = null;
    function closeMenu(restore) {
        if (!openMenuNode) return;
        const m = openMenuNode;
        openMenuNode = null;
        if (m.cleanup) m.cleanup();
        m.remove();
        if (restore && m.opener && m.opener.isConnected) m.opener.focus({ preventScroll: true });
    }

    function popMenu(items, where) {
        closeMenu(false);
        const list = items.filter(Boolean);
        if (!list.length) return;
        const menu = el('div', 'chat-menu');
        menu.setAttribute('role', 'menu');
        menu.opener = where.opener || document.activeElement;
        list.forEach((it) => {
            const b = button('chat-menu-item' + (it.danger ? ' is-danger' : ''), it.label, it.icon);
            b.setAttribute('role', 'menuitem');
            b.tabIndex = -1;
            b.addEventListener('click', () => { closeMenu(false); it.run(); });
            menu.appendChild(b);
        });
        document.body.appendChild(menu);
        const r = where.anchor ? where.anchor.getBoundingClientRect() : null;
        const w = menu.offsetWidth;
        const h = menu.offsetHeight;
        let x = r ? (where.alignEnd ? r.right - w : r.left) : where.x;
        let y = r ? r.bottom + 4 : where.y;
        if (r && y + h > window.innerHeight - 8) y = r.top - h - 4;
        x = Math.max(8, Math.min(x, window.innerWidth - w - 8));
        y = Math.max(8, Math.min(y, window.innerHeight - h - 8));
        menu.style.left = x + 'px';
        menu.style.top = y + 'px';
        const entries = () => Array.from(menu.querySelectorAll('.chat-menu-item'));
        menu.addEventListener('keydown', (e) => {
            const all = entries();
            const at = all.indexOf(document.activeElement);
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeMenu(true); }
            else if (e.key === 'ArrowDown') { e.preventDefault(); all[(at + 1) % all.length].focus(); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); all[(at - 1 + all.length) % all.length].focus(); }
            else if (e.key === 'Home') { e.preventDefault(); all[0].focus(); }
            else if (e.key === 'End') { e.preventDefault(); all[all.length - 1].focus(); }
            else if (e.key === 'Tab') { e.preventDefault(); closeMenu(true); }
        });
        const away = (e) => { if (!menu.contains(e.target)) closeMenu(false); };
        const gone = () => closeMenu(false);
        document.addEventListener('pointerdown', away, true);
        window.addEventListener('resize', gone);
        // The person's own scrolling, not that of the list as a message arrives: the menu went away under the pointer.
        document.addEventListener('wheel', gone, { capture: true, passive: true });
        menu.cleanup = () => {
            document.removeEventListener('pointerdown', away, true);
            window.removeEventListener('resize', gone);
            document.removeEventListener('wheel', gone, { capture: true });
        };
        openMenuNode = menu;
        entries()[0].focus({ preventScroll: true });
    }

    // ------------------------------------------------------------------ the conversation view

    class ConversationView {
        constructor(root, opts) {
            this.root = root;
            this.compact = !!(opts && opts.compact);
            this.vaultHost = (opts && opts.vault) || null;     // the vault beside the conversation, where it has one
            this.id = null;
            this.keys = {};             // of the vaults its files were picked from ({vault id: key})
            this.stuckToBottom = true;
            this.nodes = new Map();
            this.build();
            wireDrops(this, (opts && opts.dropZone) || root);
            S.views.add(this);
        }

        // The message being written in the conversation shown (draftOf).
        get draft() { return draftOf(this.id); }
        get files() { return this.draft.files; }
        get replyTo() { return this.draft.replyTo; }
        get editing() { const { edit } = this.draft; return edit && edit.message; }

        destroy() {
            S.views.delete(this);
            putAway(this.id);
            if (window.GroupCalls) window.GroupCalls.detach(this.groupBar);
            if (this.composerSize) this.composerSize.disconnect();
            if (this.scrollerSize) this.scrollerSize.disconnect();
        }

        build() {
            const r = this.root;
            r.replaceChildren();
            r.classList.add('chat-conv');
            this.empty = el('div', 'chat-empty');
            this.scroller = el('div', 'chat-scroll');
            // The list is redrawn whole on each change, so it is not itself read out: each new message from someone
            // else is said once in a region of its own (this.announcer).
            this.scroller.setAttribute('role', 'log');
            this.scroller.setAttribute('aria-live', 'off');
            this.announcer = el('div', 'sr-only');
            this.announcer.setAttribute('aria-live', 'polite');
            this.announcer.setAttribute('aria-atomic', 'true');
            this.older = button('btn btn-ghost btn-sm chat-older', 'Earlier messages');
            this.older.hidden = true;
            this.older.addEventListener('click', () => this.loadOlder());
            this.list = el('div', 'chat-messages');
            // Arrow keys move between messages once one has the focus (Shift+Tab from the message box reaches the
            // list); the context-menu key or Shift+F10 opens its actions; Escape goes back to the message box.
            this.list.tabIndex = 0;
            this.list.setAttribute('aria-label', 'Messages. Use the arrow keys to move between them.');
            this.list.addEventListener('focus', (e) => {
                if (e.target !== this.list) return;
                const rows = this.rows();
                const last = rows[rows.length - 1];
                if (last) last.focus({ preventScroll: false });
            });
            this.list.addEventListener('keydown', (e) => this.listKeys(e));
            this.scroller.append(this.older, this.list);
            this.findBar = this.buildFind();
            this.typingLine = el('div', 'chat-typing');
            this.typingLine.setAttribute('aria-live', 'polite');
            this.composer = this.buildComposer();
            // The vault's overlay on a medium screen stops above the message box (chat.css): its height, kept.
            if ('ResizeObserver' in window) {
                this.composerSize = new ResizeObserver(() => {
                    const shell = this.root.closest('.chat-shell, .chat-channel-shell');
                    if (shell) shell.style.setProperty('--chat-composer-h', this.composer.offsetHeight + 'px');
                });
                this.composerSize.observe(this.composer);
                // Someone at the newest message stays there when the list gets shorter (a call's card above it, a
                // message of several lines being written below it); someone reading further up is left where they are.
                this.scrollerSize = new ResizeObserver(() => {
                    this.widthSeen = this.scroller.clientWidth;
                    if (this.stuckToBottom) this.scroller.scrollTop = this.scroller.scrollHeight;
                });
                this.scrollerSize.observe(this.scroller);
            }
            this.jump = button('chat-jump', null, 'chevron-down', 'Go to the newest message');
            this.jump.hidden = true;
            this.jump.addEventListener('click', () => this.scrollToEnd(true));
            // A group call's bar (static/js/group_calls.js): start one, or join the one going on.
            this.groupBar = el('div', 'group-call-bar');
            this.groupBar.hidden = true;
            // In the composer's place in a room that is closed.
            this.closedLine = el('p', 'chat-closed', 'This room was closed.');
            this.closedLine.hidden = true;
            this.closedDraft = el('div', 'chat-closed-draft');
            this.closedDraft.hidden = true;
            r.append(this.empty, this.findBar, this.groupBar, this.scroller, this.jump, this.typingLine, this.composer,
                this.closedLine, this.closedDraft, this.announcer);
            this.scroller.addEventListener('scroll', () => {
                const s = this.scroller;
                // The list has a width the observer above has not seen yet (a phone turned): the browser moved it by itself,
                // as its lines wrap otherwise, and that says nothing of where the person was reading. Another height
                // alone wraps nothing: a move at that moment is the person's.
                if (this.widthSeen && this.widthSeen !== s.clientWidth) return;
                this.stuckToBottom = s.scrollHeight - s.scrollTop - s.clientHeight < 48;
                this.jump.hidden = this.stuckToBottom;
                if (this.stuckToBottom && this.id && visibleIn(this.id)) markRead(this.id);
            });
            this.show(null);
        }

        buildComposer() {
            const box = el('div', 'chat-composer');
            this.banner = el('div', 'chat-composer-banner');
            this.banner.hidden = true;
            this.chips = el('div', 'chat-chips');
            this.chipOf = new Map();            // the chip of each file (renderChips)
            this.chips.hidden = true;
            const row = el('div', 'chat-composer-row');
            this.attach = button('chat-tool', null, 'paperclip', 'Attach files');
            this.attach.setAttribute('aria-haspopup', 'menu');
            this.attach.addEventListener('click', () => popMenu(channelAttachMenu(this) || [
                { label: 'From your vaults', icon: 'vault', run: () => this.pickFiles() },
                { label: 'Upload from this computer', icon: 'upload', run: () => this.fileInput.click() },
            ], { anchor: this.attach, opener: this.attach }));
            this.fileInput = el('input');
            this.fileInput.type = 'file';
            this.fileInput.multiple = true;
            this.fileInput.hidden = true;
            this.fileInput.addEventListener('change', () => {
                const chosen = Array.from(this.fileInput.files || []);
                this.fileInput.value = '';
                if (chosen.length) this.uploadFiles(chosen);
            });
            this.vaultBtn = vaultButton(this);
            this.emoji = button('chat-tool', null, 'smile', 'Emoji');
            this.emoji.addEventListener('click', () => {
                if (!window.ChatEmoji) return;
                window.ChatEmoji.open(this.emoji, (e) => this.insertText(e));
            });
            this.input = el('textarea', 'chat-input');
            this.input.rows = 1;
            this.input.placeholder = 'Write a message';
            this.input.setAttribute('aria-label', 'Message');
            if (window.DockVaultTab) DockVaultTab.notKept(this.input);     // half a message is not the browser's to keep
            this.input.addEventListener('input', () => {
                this.wrote();
                if (this.id && this.input.value.trim() && !this.editing) typed(this.id);
            });
            this.input.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
                    e.preventDefault();
                    this.sendNow();
                } else if (e.key === 'Escape' && (this.editing || this.replyTo)) {
                    e.preventDefault();
                    this.cancelMode();
                } else if (e.key === 'ArrowUp' && !this.input.value && !this.editing) {
                    const mine = thread(this.id).messages.slice().reverse()
                        .find((m) => !m._local && !m.deleted && m.kind === 'text' && String(m.sender_id) === String(S.me));
                    if (mine && this.mayEdit(mine)) { e.preventDefault(); this.startEdit(mine); }
                }
            });
            this.sendBtn = button('chat-send', null, 'send', 'Send (Enter)');
            this.sendBtn.addEventListener('click', () => this.sendNow());
            const tools = el('div', 'chat-composer-tools');
            tools.append(this.attach, this.vaultBtn, this.emoji);
            row.append(this.input, tools, this.sendBtn);
            const foot = el('div', 'chat-composer-foot');
            const hint = el('span', 'chat-hint');
            hint.append(el('kbd', null, 'Enter'), document.createTextNode(' to send · '), el('kbd', null, 'Shift'),
                document.createTextNode(' + '), el('kbd', null, 'Enter'), document.createTextNode(' for a new line'));
            this.counter = el('span', 'chat-counter');
            foot.append(hint, this.counter);
            // Says what was added to the message (from the vault beside it, or dropped on it).
            this.addedLine = el('div', 'sr-only chat-added');
            this.addedLine.setAttribute('aria-live', 'polite');
            box.append(this.banner, this.chips, row, foot, this.fileInput, this.addedLine);
            return box;
        }

        insertText(t) {
            const i = this.input;
            if (i.disabled) return;
            const a = i.selectionStart == null ? i.value.length : i.selectionStart;
            const b = i.selectionEnd == null ? a : i.selectionEnd;
            i.value = i.value.slice(0, a) + t + i.value.slice(b);
            const at = a + t.length;
            i.focus();
            i.setSelectionRange(at, at);
            this.wrote();
        }

        // What is in the box now, kept as it is written; another window with the same conversation shows it too.
        wrote() {
            const d = this.draft;
            (d.edit || d).text = this.input.value;
            S.views.forEach((v) => { if (v !== this && v.id === this.id) v.drawDraft(); });
            this.autosize();
            this.updateSend();
        }

        // What was being written as the room was closed: it cannot be sent any more, and can be copied.
        drawClosedDraft(closed) {
            const d = this.draft;
            const left = closed ? [d.text, editChanged(d) ? d.edit.text : ''].filter((text) => text.trim()) : [];
            this.closedDraft.hidden = !left.length;
            this.closedDraft.replaceChildren(...left.map((text) => {
                const row = el('div', 'chat-closed-row');
                const copy = button('btn btn-outline btn-sm', 'Copy');
                copy.setAttribute('aria-label', 'Copy what you were writing');
                copy.addEventListener('click', () => copyText(text));
                row.append(el('div', 'chat-closed-text', text), copy);
                return row;
            }));
            if (left.length) this.closedDraft.prepend(el('p', null, 'What you were writing was not sent:'));
        }

        // The message being written, or the change being made, as it is now.
        drawDraft() {
            const d = this.draft;
            const { text } = d.edit || d;
            if (this.input.value !== text) this.input.value = text;
            this.updatePlaceholder();
            this.renderBanner();
            this.renderChips();
            this.autosize();
        }

        // Whether this person can write here: not to an account that is no longer active.
        writable() {
            const c = conv(this.id);
            if (!c || c.kind !== 'direct') return { ok: true };
            const other = (c.members || []).find((p) => p.id !== String(S.me));
            if (other && !other.active) return { ok: false, why: `${other.username}'s account is no longer active` };
            return { ok: true, name: other ? other.username : '' };
        }

        updatePlaceholder() {
            const w = this.writable();
            this.input.disabled = !w.ok;
            this.composer.classList.toggle('is-closed', !w.ok);
            const c = conv(this.id);
            this.input.placeholder = !w.ok ? w.why
                : (this.editing ? 'Edit your message' : (c && c.kind === 'group' ? `Message ${c.title || 'the group'}`
                    : (w.name ? `Message ${w.name}` : 'Write a message')));
        }

        // Files chosen on this computer: put in the person's main vault (its top folder), then attached as files of
        // the vault are. Shown as chips from the moment they are chosen: a message sent while the vault is still being
        // asked about would go without them.
        async uploadFiles(list) {
            if (inChannel(this)) { await addComputerFiles(this, list); return; }
            const conversation = this.id;       // they go into its message, wherever the person is by then
            const { drafts } = S;
            const message = this.draft;
            const take = asManyAsFit(message, list);
            if (!take.length) return;
            const chips = take.map((f) => ({ name: f.name, size: f.size, mime: f.type || '', uploading: true }));
            message.files.push(...chips);
            redrawFiles(conversation);
            const none = (why, kind) => { takeOut(conversation, chips); showToast(why, kind || 'info'); };
            const main = window.MainVault ? await window.MainVault.main() : { available: false };
            if (!main) {
                none('Your main vault could not be loaded, so nothing was added. Try again in a moment.', 'error');
                return;
            }
            if (!main.available) {
                none(main.detail || 'You have no main vault to upload into. Attach files from your vaults.');
                return;
            }
            if (typeof uploadManager === 'undefined' || typeof uploadManager.enqueueNamed !== 'function') {
                none('Uploading is not available here. Attach files from your vaults.');
                return;
            }
            // A main vault given a password takes no upload from here: the password is asked only on the vault's own
            // page, and an upload sent without it would only fail (and count against the vault's password limit).
            try {
                const v = await api(`/vaults/${encodeURIComponent(main.vault_id)}`);
                if (v && v.has_password) {
                    none('Your main vault has a password. Upload the files there, then attach them from your vaults.');
                    return;
                }
            } catch (_) { /* the upload itself says what is wrong */ }
            // Through the vault's own uploader (in parts, resumable, shown in the upload tray), into the root of the
            // main vault, under a name no file there has: an upload never replaces a file of the person's.
            let taken = new Set();
            try {
                const root = await api(`/vaults/${encodeURIComponent(main.vault_id)}/files`);
                taken = new Set(((root && root.items) || []).map((i) => i.name));
            } catch (_) { /* the server refuses a clash anyway */ }
            if (S.drafts !== drafts || !conv(conversation)) return;     // signed out meanwhile, or not in it any more
            const entries = [];
            take.forEach((f, i) => {
                const chip = chips[i];
                if (!message.files.includes(chip)) return;      // taken out again before it went up
                const name = typeof uniqueUploadName === 'function' ? uniqueUploadName(f.name, taken) : f.name;
                taken.add(name);
                chip.name = name;
                const settle = () => redrawFiles(conversation);
                entries.push({ file: f, name, watch: {
                    done: (up) => {
                        if (!up || !up.id) { takeOut(conversation, [chip]); return; }
                        Object.assign(chip, { vault_id: main.vault_id, file_id: up.id, name: up.name || name,
                            size: up.size || f.size, mime: up.mime_type || f.type || '', uploading: false });
                        settle();
                    },
                    failed: (why) => {
                        takeOut(conversation, [chip]);
                        showToast(`${name}: ${why || 'could not be uploaded'}`, 'error');
                    },
                } });
            });
            redrawFiles(conversation);
            uploadManager.enqueueNamed(entries, { vaultId: main.vault_id, folderId: null });
        }

        autosize() {
            const t = this.input;
            t.style.height = 'auto';
            t.style.height = Math.min(t.scrollHeight, this.compact ? 120 : 180) + 'px';
        }

        updateSend() {
            const text = this.input.value.trim();
            const most = setting('max_message_length', 4000);
            const over = this.input.value.length > most;
            const files = this.editing ? [] : this.files;
            this.sendBtn.disabled = (!text && !files.length) || over || files.some((f) => f.uploading)
                || this.input.disabled || (!this.editing && S.checking.has(this.id));
            const left = most - this.input.value.length;
            this.counter.textContent = left < 200 ? `${left} characters left` : '';
            this.counter.classList.toggle('is-over', over);
            // A room's channel takes the room's files, where the view shows them beside it (mountChannel).
            const c = this.id ? conv(this.id) : null;
            this.attach.hidden = !setting('attachments', true) || !!this.editing || !!(c && c.room_id && !inChannel(this));
            syncVaultButton(this);
            this.composer.classList.toggle('is-ready', !this.sendBtn.disabled);
        }

        show(id) {
            const before = this.id;
            this.id = id ? String(id) : null;
            if (before !== this.id) { closeMenu(false); putAway(before); sayWaiting(before); }
            this.keys = {};             // of the vaults its files were picked from ({vault id: key})
            this.nodes.clear();
            this.list.replaceChildren();
            if (this.id) dropDeleted(this.id);
            this.drawDraft();
            const has = !!this.id;
            this.empty.hidden = has;
            this.scroller.hidden = !has;
            const closed = has && !!(conv(this.id) || {}).closed;
            this.composer.hidden = !has || closed;
            this.closedLine.hidden = !closed;
            this.drawClosedDraft(closed);
            this.typingLine.hidden = !has;
            this.root.classList.toggle('is-empty', !has);
            if (window.GroupCalls) window.GroupCalls.attach(this.groupBar, this.id);
            if (!has) {
                const art = el('div', 'chat-empty-art');
                art.appendChild(icon('message', 'icon-lg'));
                const acts = el('div', 'chat-empty-actions');
                const find = button('btn btn-primary btn-sm', 'New message', 'message');
                find.addEventListener('click', () => {
                    const q = document.querySelector('#chats-section .chat-search');
                    if (q) q.focus();
                });
                acts.appendChild(find);
                if (setting('groups', true) && !this.compact) {
                    const grp = button('btn btn-outline btn-sm', 'New group', 'users');
                    grp.addEventListener('click', () => startGroup());
                    acts.appendChild(grp);
                }
                this.empty.replaceChildren(art, el('p', 'chat-empty-title', 'Pick a conversation'),
                    el('p', 'chat-empty-sub', 'Or start one: search for a person by name, or make a group.'), acts);
                return;
            }
            this.stuckToBottom = true;
            const t = thread(this.id);
            if (t.loaded) this.render();
            else this.skeleton();
            this.read();
            this.renderTyping();
        }

        // The conversation's messages, read and drawn. When the first answer does not come, the place where they would
        // stand says so (render), and offers to ask again: a page left with nothing on it looks like a chat with
        // nothing in it.
        read() {
            const { id } = this;
            const here = () => !!id && this.id === id;
            return loadThread(id).then(() => {
                if (here()) { this.render(); this.scrollToEnd(); }
            }).catch((e) => {
                if (!here()) return;
                this.why = e && e.status >= 400 && e.status < 500 ? e.message : '';
                if (thread(id).lost) this.render();
                else showToast((e && e.message) || 'The conversation could not be opened', 'error');
            });
        }

        // Pressed under the line saying that the messages could not be read.
        readAgain() {
            this.skeleton();
            this.read().then(() => {
                if (document.activeElement !== document.body) return;
                (this.list.querySelector('.chat-again') || this.list).focus({ preventScroll: true });
            });
        }

        changed(kind, id) {
            if (!this.id) return;
            if (kind === 'gone' && id === this.id) { this.show(null); return; }
            if (id && id !== this.id) return;
            if (kind === 'messages') { if (dropDeleted(this.id)) redraw(this.id); this.render(); }
            else if (kind === 'typing') this.renderTyping();
            else if (kind === 'conversation') this.renderReceipts();
        }

        async loadOlder() {
            const t = thread(this.id);
            const first = t.messages.find((m) => !m._local);
            if (!first) return;
            const before = this.scroller.scrollHeight - this.scroller.scrollTop;
            this.older.disabled = true;
            // One read at a time (loadThread): a press meanwhile waits for it, or it would be given that one's answer.
            while (t.loading) await t.loading.catch(() => {});
            try { await loadThread(this.id, { before: first.seq }); } catch (_) { /* button stays */ }
            this.older.disabled = false;
            this.scroller.scrollTop = this.scroller.scrollHeight - before;
        }

        scrollToEnd(smooth) {
            const s = this.scroller;
            if (smooth && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
                s.scrollTo({ top: s.scrollHeight, behavior: 'smooth' });
            } else s.scrollTop = s.scrollHeight;
            this.stuckToBottom = true;
            this.jump.hidden = true;
            if (this.id && visibleIn(this.id)) markRead(this.id);
        }

        rows() {
            return Array.from(this.list.querySelectorAll('.chat-row[data-message-id]'));
        }

        listKeys(e) {
            const row = e.target.closest ? e.target.closest('.chat-row') : null;
            if (!row || e.target !== row) return;
            const rows = this.rows();
            const at = rows.indexOf(row);
            const go = (i) => {
                const to = rows[Math.max(0, Math.min(rows.length - 1, i))];
                if (!to) return;
                to.focus();
                // Firefox leaves the list where it is when part of the message is in view already.
                to.scrollIntoView({ block: 'nearest' });
            };
            if (e.key === 'ArrowDown') { e.preventDefault(); go(at + 1); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); go(at - 1); }
            else if (e.key === 'Home') { e.preventDefault(); go(0); }
            else if (e.key === 'End') { e.preventDefault(); go(rows.length - 1); }
            else if (e.key === 'Escape') { e.preventDefault(); if (!this.input.disabled) this.input.focus(); }
            else if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey) || e.key === 'Enter') {
                const more = row.querySelector('.chat-act[aria-haspopup]');
                if (more) { e.preventDefault(); more.click(); }
            }
        }

        // Search in this conversation: the messages loaded on the page, older ones loaded on request. The text never
        // leaves the browser for this (it is stored encrypted, one key per message).
        buildFind() {
            const bar = el('div', 'chat-find');
            bar.hidden = true;
            bar.setAttribute('role', 'search');
            const ic = icon('search');
            this.findInput = el('input', 'chat-find-input');
            this.findInput.type = 'search';
            this.findInput.placeholder = 'Search in this conversation';
            this.findInput.setAttribute('aria-label', 'Search in this conversation');
            this.findInput.autocomplete = 'off';
            this.findCount = el('span', 'chat-find-count');
            this.findCount.setAttribute('aria-live', 'polite');
            const prev = button('chat-tool', null, 'chevron-up', 'Previous match');
            const next = button('chat-tool', null, 'chevron-down', 'Next match');
            this.findMore = button('chat-link chat-find-more', 'Search older messages');
            this.findMore.hidden = true;
            const close = button('chat-tool', null, 'x', 'Close search');
            bar.append(ic, this.findInput, this.findCount, this.findMore, prev, next, close);
            let timer = null;
            this.findInput.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => this.runFind(true), 120); });
            this.findInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') { e.preventDefault(); this.stepFind(e.shiftKey ? -1 : 1); }
                else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); this.closeFind(); }
            });
            prev.addEventListener('click', () => this.stepFind(-1));
            next.addEventListener('click', () => this.stepFind(1));
            close.addEventListener('click', () => this.closeFind());
            this.findMore.addEventListener('click', async () => {
                await this.loadOlder();
                this.runFind(false);
            });
            this.found = [];
            this.foundAt = -1;
            return bar;
        }

        openFind() {
            if (!this.id) return;
            this.findBar.hidden = false;
            this.findInput.focus();
            this.findInput.select();
            this.runFind(true);
        }

        closeFind() {
            this.findBar.hidden = true;
            this.findInput.value = '';
            this.runFind(true);
            if (!this.input.disabled) this.input.focus();
        }

        runFind(jump) {
            const q = this.findBar.hidden ? '' : this.findInput.value.trim().toLowerCase();
            this.list.querySelectorAll('.chat-row.is-match').forEach((n) => n.classList.remove('is-match', 'is-current'));
            const marks = [];
            this.found = [];
            if (q) {
                this.rows().forEach((row) => {
                    const text = row.querySelector('.chat-text');
                    if (!text || !text.firstChild) return;
                    const hay = text.textContent.toLowerCase();
                    let i = hay.indexOf(q);
                    if (i < 0) return;
                    this.found.push(row);
                    row.classList.add('is-match');
                    while (i >= 0 && marks.length < 500) {
                        try {
                            const range = new Range();
                            range.setStart(text.firstChild, i);
                            range.setEnd(text.firstChild, i + q.length);
                            marks.push(range);
                        } catch (_) { break; }
                        i = hay.indexOf(q, i + q.length);
                    }
                });
            }
            if (window.CSS && CSS.highlights && typeof Highlight === 'function') {
                if (marks.length) CSS.highlights.set('chat-find', new Highlight(...marks));
                else CSS.highlights.delete('chat-find');
            }
            const t = thread(this.id);
            this.findMore.hidden = !q || !t.hasOlder;
            if (jump) this.foundAt = this.found.length - 1;
            else this.foundAt = Math.min(this.foundAt, this.found.length - 1);
            this.showFound();
        }

        stepFind(dir) {
            if (!this.found.length) return;
            this.foundAt = (this.foundAt + dir + this.found.length) % this.found.length;
            this.showFound();
        }

        showFound() {
            const q = this.findInput.value.trim();
            this.found.forEach((n) => n.classList.remove('is-current'));
            if (!q) { this.findCount.textContent = ''; return; }
            if (!this.found.length) { this.findCount.textContent = 'No matches'; return; }
            const row = this.found[this.foundAt];
            row.classList.add('is-current');
            row.scrollIntoView({ block: 'center', behavior: reducedMotion() ? 'auto' : 'smooth' });
            this.findCount.textContent = `${this.foundAt + 1} of ${this.found.length}`;
        }

        // While a conversation loads: the outline of a few messages, not an empty page.
        skeleton() {
            const frag = document.createDocumentFragment();
            [['', 46], ['', 30], ['is-mine', 38], ['', 58], ['is-mine', 26]].forEach(([side, w]) => {
                const row = el('div', 'chat-skel ' + side);
                const bar = el('span', 'chat-skel-bar');
                bar.style.width = w + '%';
                row.appendChild(bar);
                frag.appendChild(row);
            });
            this.list.replaceChildren(frag);
            this.list.setAttribute('aria-busy', 'true');
        }

        render() {
            if (!this.id) return;
            const { id } = this;
            if (Follow.hold(this.list, () => { if (this.id === id) this.render(); })) return;
            this.list.removeAttribute('aria-busy');
            const t = thread(id);
            const c = conv(id);
            this.older.hidden = !t.hasOlder;
            const wasAtEnd = this.stuckToBottom;
            // What had the focus in the list (a message's button), found again in the message's new node. By what it
            // is, never by its number: a message has more buttons once its file arrived, and fewer once it is too old
            // to edit, and Reply must not turn into Delete under someone's Enter. A button that is gone leaves the
            // focus on its message.
            const active = document.activeElement;
            let restore = null;
            if (active && this.list.contains(active)) {
                for (const [k, n] of this.nodes) {
                    if (n.contains(active)) { restore = { k, find: Follow.again(focusablesIn(n), active) }; break; }
                }
            }
            const said = [];
            // New is newer than the newest shown: earlier messages loaded above are not news.
            const before = this.nodes.size ? (this.newestSeq || 0) : Infinity;
            let newest = 0;
            const frag = document.createDocumentFragment();
            const fresh = new Map();
            if (t.lost) {
                frag.appendChild(lostNote(['The messages could not be loaded.', this.why].filter(Boolean).join(' '),
                    () => this.readAgain()));
            }
            let prev = null;
            let lastDay = '';
            t.messages.forEach((m) => {
                const at = serverTime(m.created_at);
                const day = isNaN(at.getTime()) ? '' : at.toDateString();
                if (day && day !== lastDay) {
                    const sep = el('div', 'chat-day');
                    sep.appendChild(el('span', null, dayLabel(at)));
                    frag.appendChild(sep);
                    lastDay = day;
                    prev = null;
                }
                if (m.kind === 'system') {
                    frag.appendChild(this.systemLine(m));
                    prev = null;
                    return;
                }
                const grouped = prev && prev.sender_id === m.sender_id && !prev.deleted &&
                    (at - serverTime(prev.created_at)) < GROUP_GAP_MS;
                const key = m.id || m.client_id;
                const node = this.bubble(m, c, grouped);
                if (m.seq > newest) newest = m.seq;
                if (this.nodes.size && !this.nodes.has(key) && (!m.seq || m.seq > before)) {
                    node.classList.add('is-new');
                    if (String(m.sender_id) !== String(S.me) && !m.deleted) {
                        const files = (m.files || []).length;
                        said.push(`${m.sender_name || 'Someone'}: ${m.text ? m.text.slice(0, 300) : (files ? `sent ${files === 1 ? 'a file' : files + ' files'}` : '')}`);
                    }
                }
                fresh.set(key, node);
                frag.appendChild(node);
                prev = m;
            });
            this.nodes = fresh;
            this.newestSeq = newest;
            this.list.replaceChildren(frag);
            // The last message of a run from one person shows its time; the others show it on hover.
            const rows = Array.from(this.list.children);
            rows.forEach((n, i) => {
                if (!n.classList.contains('chat-row')) return;
                const next = rows[i + 1];
                if (!next || !next.classList.contains('chat-row') || !next.classList.contains('is-grouped')) n.classList.add('is-tail');
            });
            if (!this.findBar.hidden) this.runFind(false);
            if (restore) {
                const n = fresh.get(restore.k);
                const target = n && (restore.find(focusablesIn(n)) || n);
                if (target) target.focus({ preventScroll: true });
            }
            if (said.length) {
                // Said once, and gone a little later: a message can be deleted, and stands in the list until then.
                const words = said.join('. ');
                this.announcer.textContent = words;
                setTimeout(() => { if (this.announcer.textContent === words) this.announcer.textContent = ''; }, 10000);
            }
            this.renderReceipts();
            if (wasAtEnd) this.scrollToEnd();
            else this.jump.hidden = false;
        }

        systemLine(m) {
            const s = m.system || {};
            if (s.event === 'call') return callLine(Object.assign({ conversation_id: this.id }, m));
            const who = s.actor_name || 'Someone';
            const gc = s.call || {};
            const took = gc.people === 1 ? '1 person' : `${gc.people || 0} people`;
            const names = (s.targets || []).map((x) => x.username || 'someone').join(', ');
            const text = {
                created: `${who} started the group “${s.title || ''}”`,
                renamed: `${who} named the group “${s.title || ''}”`,
                // Someone who accepted an invitation came in themselves.
                added: (s.targets || []).some((p) => String(p.id) === String(s.actor))
                    ? `${who} joined` : `${who} added ${names}`,
                removed: s.actor ? `${who} removed ${names}` : `${names} was taken out`,
                left: `${who} left`,
                room_closed: `${who} closed the room. Nothing more can be added to it.`,
                room_taken_over: `${who}, an administrator of this vault, made themselves an admin of the room`,
                room_handed_over: `${who}, an administrator of this vault, handed the room over to ${names}, now one of its admins`,
                group_call: `${who} started a group ${gc.kind === 'video' ? 'video ' : ''}call · ${callLength(gc.seconds || 0)} · ${took}`,
            }[s.event] || 'The conversation changed';
            const line = el('div', 'chat-system', text);
            line.dataset.seq = String(m.seq || '');
            return line;
        }

        bubble(m, c, grouped) {
            const mine = String(m.sender_id) === String(S.me);
            const row = el('div', 'chat-row' + (mine ? ' is-mine' : '') + (grouped ? ' is-grouped' : ''));
            if (m.id) { row.dataset.messageId = m.id; row.tabIndex = -1; }
            if (m.seq) row.dataset.seq = String(m.seq);
            // The gutter beside the bubble: the sender's picture on the first message of a run, else the time, shown
            // on hover. The first message of a run says when (and, in a group, who) above it.
            const at = serverTime(m.created_at);
            const timed = !isNaN(at.getTime());
            const stamp = () => {
                const t = el('time', 'chat-time', clock(at));
                t.dateTime = m.created_at;
                t.title = at.toLocaleString();
                return t;
            };
            const gutter = el('div', 'chat-avatar');
            if (!mine && !grouped) {
                gutter.appendChild(avatar({ id: m.sender_id, username: m.sender_name || '?', photo: photoIn(c, m.sender_id) }, true));
            } else if (grouped && timed) gutter.appendChild(stamp()).classList.add('chat-stamp');
            row.appendChild(gutter);
            const col = el('div', 'chat-col');
            if (!grouped) {
                const head = el('div', 'chat-msg-head');
                if (!mine && c && c.kind === 'group') {
                    head.appendChild(People.card(el('span', 'chat-sender', m.sender_name || 'Someone'),
                        { id: m.sender_id, username: m.sender_name, photo: photoIn(c, m.sender_id) }));
                }
                if (timed) head.appendChild(stamp());
                col.appendChild(head);
            }
            const bub = el('div', 'chat-bubble' + (m.deleted ? ' is-deleted' : '') + (m._state === 'failed' ? ' is-failed' : ''));
            if (m.reply_to && !m.deleted) bub.appendChild(this.quote(m.reply_to));
            if (m.deleted) {
                bub.appendChild(el('span', 'chat-deleted', mine ? 'You deleted this message' : 'This message was deleted'));
            } else if (m.text) {
                bub.appendChild(el('div', 'chat-text', m.text));
            }
            if (!m.deleted && m.files && m.files.length) {
                const files = el('div', 'chat-files');
                // In a message that was not sent, nothing is on its way.
                const kept = (f) => (m._state === 'failed' && f.state === 'sending' ? { ...f, state: 'kept' } : f);
                m.files.forEach((f) => files.appendChild(this.fileCard(kept(f), mine)));
                bub.appendChild(files);
            }
            const meta = el('div', 'chat-meta');
            if (m.edited_at && !m.deleted) {
                const ed = el('span', 'chat-edited', 'Edited');
                ed.title = 'Edited ' + serverTime(m.edited_at).toLocaleString();
                meta.appendChild(ed);
            }
            if (m._state === 'sending') meta.appendChild(el('span', 'chat-state', 'Sending…'));
            if (meta.children.length) bub.appendChild(meta);
            col.appendChild(bub);
            if (mine && !m._local) col.appendChild(el('span', 'chat-receipt'));
            if (m._state === 'failed') {
                const fail = el('div', 'chat-failed');
                fail.setAttribute('role', 'alert');
                fail.appendChild(icon('alert-triangle'));
                fail.appendChild(el('span', null, m._gone ? goneText(m) : (m._error || 'Not sent')));
                const again = m._gone ? null : button('chat-link', 'Try again');
                if (again) again.addEventListener('click', () => retry(this.id, m));
                const copy = m.text ? button('chat-link', 'Copy text') : null;
                if (copy) copy.addEventListener('click', () => copyText(m.text));
                const drop = button('chat-link', 'Discard');
                drop.addEventListener('click', () => discard(this.id, m));
                fail.append(...[again, copy, drop].filter(Boolean));
                col.appendChild(fail);
            }
            row.appendChild(col);
            if (!m._local && !m.deleted) {
                row.appendChild(this.actions(m, mine));
                row.addEventListener('contextmenu', (e) => {
                    if (e.target.closest('a, input, textarea') || String(window.getSelection() || '')) return;
                    e.preventDefault();
                    popMenu(this.messageMenu(m, mine), { x: e.clientX, y: e.clientY,
                        opener: row.querySelector('.chat-act[aria-haspopup]') });
                });
            }
            return row;
        }

        quote(r) {
            const q = el('div', 'chat-quote');
            if (r.missing) { q.appendChild(el('span', 'chat-quote-text', 'An earlier message')); return q; }
            q.appendChild(el('span', 'chat-quote-who', r.sender_name || 'Someone'));
            const text = r.deleted ? 'This message was deleted' : (r.text || (r.files ? 'Files' : ''));
            q.appendChild(el('span', 'chat-quote-text', text));
            if (r.id) {
                q.tabIndex = 0;
                q.setAttribute('role', 'button');
                q.title = 'Show that message';
                const go = () => this.flash(r.id);
                q.addEventListener('click', go);
                q.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
            }
            return q;
        }

        flash(messageId) {
            const node = this.list.querySelector(`[data-message-id="${CSS.escape(String(messageId))}"] .chat-bubble`);
            if (!node) return;
            node.scrollIntoView({ block: 'center', behavior: 'smooth' });
            node.classList.remove('is-pulsed');
            void node.offsetWidth;
            node.classList.add('is-pulsed');
        }

        fileCard(f, mine) {
            const card = el('div', 'chat-file is-' + (f.state || 'sending'));
            const ic = el('span', 'chat-file-icon is-' + fileIcon(f));
            ic.appendChild(icon(fileIcon(f), 'icon'));
            const text = el('div', 'chat-file-text');
            text.appendChild(el('span', 'chat-file-name', f.name || 'file'));
            const sub = el('span', 'chat-file-sub');
            if (f.note) sub.textContent = f.note;          // a file from this computer, in a channel (sendInChannel)
            else if (f.state === 'pending' || f.state === 'sending') sub.textContent = mine ? 'Sending…' : 'Arriving…';
            else if (f.state === 'failed') sub.textContent = REASONS[f.reason] || REASONS.error;
            else if (outOfReach(f)) {
                sub.textContent = [bytes(f.size), outOfReachText(f)].filter(Boolean).join(' · ');
                card.classList.add('is-out-of-reach');
            } else sub.textContent = [fileKind(f), bytes(f.size), f.state === 'delivered' && f.in_shared ? 'in your Shared folder' : '',
                f.state === 'ref' && f.vault_label ? 'in ' + f.vault_label : ''].filter(Boolean).join(' · ');
            text.appendChild(sub);
            if ((f.undelivered || []).length) text.appendChild(notDelivered(f.undelivered));
            card.append(ic, text);
            if (f.available && isImage(f) && !String(f.id).startsWith('local-')) thumbnail(f, card, ic);
            if (f.available && !String(f.id).startsWith('local-')) {
                // The card itself opens the file here, over the chat; the folder button goes to it in the vault.
                card.classList.add('is-openable');
                card.tabIndex = 0;
                card.setAttribute('role', 'button');
                card.setAttribute('aria-label', `Preview ${f.name || 'file'}`);
                card.title = 'Preview';
                card.addEventListener('click', (e) => { if (!e.target.closest('.chat-file-actions')) previewFile(f.id); });
                card.addEventListener('keydown', (e) => {
                    if ((e.key === 'Enter' || e.key === ' ') && e.target === card) { e.preventDefault(); previewFile(f.id); }
                });
                const acts = el('div', 'chat-file-actions');
                const down = button('chat-file-btn', null, 'download', `Download ${f.name || 'file'}`);
                down.addEventListener('click', () => downloadAttachment(f.id));
                const show = button('chat-file-btn', null, 'folder', f.state === 'delivered' && f.in_shared ? 'Show in Shared' : 'Show in its vault');
                show.addEventListener('click', () => openFile(f.id, {}));
                // A room's read-only vault lets someone from outside view a file, not download it (the list says).
                if (f.can_download !== false) acts.append(down);
                if (f.state === 'delivered' && f.can_move !== false) acts.appendChild(fileItButton(f));
                acts.appendChild(show);
                card.appendChild(acts);
            }
            return card;
        }

        // Beside a message, on hover or focus: Reply, Edit (one's own), Delete, and More (everything, also on a right
        // click or the context-menu key). On a phone only More, always there (chat.css).
        actions(m, mine) {
            const bar = el('div', 'chat-actions');
            bar.setAttribute('role', 'toolbar');
            bar.setAttribute('aria-label', 'Message actions');
            if (!this.isClosed()) {
                const reply = button('chat-act', null, 'reply', 'Reply');
                reply.addEventListener('click', () => this.startReply(m));
                bar.appendChild(reply);
            }
            if (mine && m.kind === 'text' && this.mayEdit(m)) {
                const edit = button('chat-act', null, 'edit', 'Edit');
                edit.addEventListener('click', () => this.startEdit(m));
                bar.appendChild(edit);
            }
            if (m.kind === 'text') {
                const del = button('chat-act', null, 'trash', 'Delete');
                del.addEventListener('click', () => deleteMessage(this.id, m));
                bar.appendChild(del);
            }
            const more = button('chat-act', null, 'more-h', 'More actions');
            more.setAttribute('aria-haspopup', 'menu');
            more.addEventListener('click', () => popMenu(this.messageMenu(m, mine), { anchor: more, alignEnd: mine, opener: more }));
            bar.appendChild(more);
            bar.addEventListener('keydown', (e) => {
                if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) {
                    e.preventDefault();
                    popMenu(this.messageMenu(m, mine), { anchor: more, alignEnd: mine, opener: more });
                }
            });
            return bar;
        }

        messageMenu(m, mine) {
            const files = (m.files || []).filter((f) => f.available && !String(f.id).startsWith('local-'));
            return [
                !this.isClosed() && { label: 'Reply', icon: 'reply', run: () => this.startReply(m) },
                m.text && { label: 'Copy text', icon: 'copy', run: () => copyText(m.text) },
                mine && m.kind === 'text' && this.mayEdit(m) && { label: 'Edit', icon: 'edit', run: () => this.startEdit(m) },
                files.length === 1 && files[0].can_download !== false
                    && { label: 'Download', icon: 'download', run: () => downloadAttachment(files[0].id) },
                // Where the card says it is: a received copy moved out of Shared is in its vault.
                files.length === 1 && { label: files[0].state === 'delivered' && files[0].in_shared
                    ? 'Show in Shared' : 'Show in its vault', icon: 'folder', run: () => openFile(files[0].id, {}) },
                m.kind === 'text' && { label: 'Delete…', icon: 'trash', danger: true, run: () => deleteMessage(this.id, m) },
            ];
        }

        // A room that was closed: there is nowhere to write, and the vault takes no answer and no change.
        isClosed() { return !!(conv(this.id) || {}).closed; }

        mayEdit(m) {
            return !this.isClosed() && setting('allow_edit', true) && withinWindow(m, 'edit_window_minutes')
                && !!m.text;
        }

        renderReceipts() {
            if (!this.id) return;
            const c = conv(this.id);
            const receipts = this.list.querySelectorAll('.chat-row.is-mine .chat-receipt');
            receipts.forEach((r) => { r.textContent = ''; r.title = ''; });
            if (!c || !setting('read_receipts', true) || !c.members) return;
            const others = c.members.filter((p) => p.id !== String(S.me));
            if (!others.length) return;
            const mine = Array.from(this.list.querySelectorAll('.chat-row.is-mine[data-seq]'));
            const last = mine[mine.length - 1];
            if (!last) return;
            const seq = Number(last.dataset.seq);
            const seen = others.filter((p) => (p.last_read_seq || 0) >= seq);
            const r = last.querySelector('.chat-receipt');
            if (!r || !seen.length) return;
            r.textContent = c.kind === 'direct' ? 'Seen' : (seen.length === others.length ? 'Seen by everyone' : `Seen by ${seen.length}`);
            r.title = 'Seen by ' + seen.map((p) => p.username).join(', ');
        }

        renderTyping() {
            if (!this.id) return;
            const names = typingNames(this.id);
            this.typingLine.replaceChildren();
            this.typingLine.classList.toggle('is-on', !!names.length);
            if (!names.length) return;
            const dots = el('span', 'chat-dots');
            dots.append(el('i'), el('i'), el('i'));
            const who = names.length === 1 ? `${names[0]} is typing` :
                names.length === 2 ? `${names[0]} and ${names[1]} are typing` : 'Several people are typing';
            this.typingLine.append(dots, el('span', null, who));
        }

        // The change being made to a message ends before an answer or another change begins, and the message written
        // before it is there again: asked first when that would lose what was changed. False: it goes on.
        async endEdit() {
            const d = this.draft;
            if (editChanged(d)) {
                const ok = await showConfirm(`What you changed in ${messageName(d.edit.message)} is not saved.`,
                    'Stop editing?', null, 'Stop editing');
                if (!ok || this.draft !== d) return false;
            }
            d.edit = null;
            return true;
        }

        async startReply(m) {
            if (!(await this.endEdit())) return;
            this.draft.replyTo = m;
            redraw(this.id);
            this.input.focus();
        }

        async startEdit(m) {
            if (!(this.editing && this.editing.id === m.id)) {
                if (!(await this.endEdit())) return;
                this.draft.edit = { message: m, text: m.text || '' };
                redraw(this.id);
            }
            this.input.focus();
            this.input.setSelectionRange(this.input.value.length, this.input.value.length);
        }

        // Escape, or the cross beside it: the change ends, and with none the answer.
        cancelMode() {
            const d = this.draft;
            if (d.edit) d.edit = null;
            else d.replyTo = null;
            redraw(this.id);
        }

        renderBanner() {
            const b = this.banner;
            b.replaceChildren();
            const m = this.editing || this.replyTo;
            b.hidden = !m;
            if (!m) return;
            b.classList.toggle('is-edit', !!this.editing);
            const mark = el('span', 'chat-banner-icon');
            mark.appendChild(icon(this.editing ? 'edit' : 'reply'));
            b.appendChild(mark);
            const what = el('div', 'chat-banner-text');
            what.appendChild(el('strong', null, this.editing ? 'Editing your message' : `Replying to ${m.sender_name || 'someone'}`));
            if (!this.editing) what.appendChild(el('span', null, m.text || (m.files && m.files.length ? 'Files' : '')));
            const x = button('chat-tool', null, 'x', this.editing ? 'Stop editing' : 'Stop replying');
            x.addEventListener('click', () => this.cancelMode());
            b.append(what, x);
        }

        renderChips() {
            const box = this.chips;
            if (Follow.hold(box, () => this.renderChips())) { this.updateSend(); return; }
            const files = this.editing ? [] : this.files;       // a change is to the text alone
            const at = Array.from(box.children).findIndex((n) => n.contains(document.activeElement));
            // A file's chip, and its Remove with it, stays the same element for as long as the file is in the message:
            // the keyboard on it, or a press under way, is not lost when an upload ends.
            const chips = new Map(files.map((f) => [f, this.chipOf.get(f) || this.newChip(f)]));
            this.chipOf = chips;
            const kept = new Set(chips.values());
            Array.from(box.children).forEach((n) => { if (!kept.has(n)) n.remove(); });
            files.forEach((f, i) => {
                const chip = chips.get(f);
                const x = chip.querySelector('.chat-chip-x');
                chip.className = 'chat-chip' + (f.uploading ? ' is-uploading' : '') + (f.why ? ' is-refused' : '');
                chip.querySelectorAll(':scope > :not(.chat-chip-x)').forEach((n) => n.remove());
                x.before(icon(fileIcon(f), 'icon-sm'), el('span', 'chat-chip-name', f.name),
                    el('span', 'chat-chip-size', f.uploading ? 'Uploading…' : bytes(f.size)));
                // Why the message's files were refused at Send (sendInChannel): nothing was sent or uploaded.
                if (f.why) x.before(el('span', 'chat-chip-why', f.why));
                x.setAttribute('aria-label', `Remove ${f.name}`);
                x.title = `Remove ${f.name}`;
                if (box.children[i] !== chip) box.insertBefore(chip, box.children[i] || null);
            });
            box.hidden = !files.length;
            this.updateSend();
            // The file the keyboard was on is gone: it goes to the one in its place, else to the message.
            if (at >= 0 && !box.contains(document.activeElement)) {
                const next = box.children[Math.min(at, files.length - 1)];
                (next ? next.querySelector('.chat-chip-x') : this.input).focus({ preventScroll: true });
            }
        }

        newChip(f) {
            const chip = el('span', 'chat-chip');
            const x = button('chat-chip-x', null, 'x', `Remove ${f.name}`);
            x.addEventListener('click', () => {
                this.draft.files = this.files.filter((other) => other !== f);
                redrawFiles(this.id);
            });
            chip.appendChild(x);
            return chip;
        }

        async pickFiles() {
            if (!window.ChatPicker) return;
            const most = setting('max_files_per_message', 10);
            const conversation = this.id;
            const out = await window.ChatPicker.open({ max: most, already: this.files, keys: this.keys });
            if (!out || this.id !== conversation) return;
            this.draft.files = out.files;
            this.keys = Object.assign({}, this.keys, out.keys);
            redrawFiles(this.id);
            this.input.focus();
        }

        async sendNow() {
            if (!this.id) return;
            const text = this.input.value.trim();
            const { id, draft } = this;
            const { edit } = draft;
            if (edit) {
                if (!text) return;
                if (text === edit.message.text) { this.cancelMode(); return; }
                this.sendBtn.disabled = true;
                // Over wherever the person is by then; not saved, the new text stays where it was written.
                if (await editMessage(id, edit.message, text) && draft.edit === edit) {
                    draft.edit = null;
                    redraw(id);
                    putAway(id);
                }
                this.updateSend();
                return;
            }
            if (!text && !this.files.length) return;
            if (text.length > setting('max_message_length', 4000)) return;
            if (this.files.some((f) => f.uploading)) { showToast('Wait for the upload to finish, then send.', 'info'); return; }
            if (this.files.length && inChannel(this)) { await sendInChannel(this, text); return; }
            // Of each window that shows it: a file can come from either.
            const keysOf = [...S.views].filter((v) => v.id === id).map((v) => v.keys);
            const extra = { replyTo: draft.replyTo, files: draft.files, keys: Object.assign({}, ...keysOf) };
            Object.assign(draft, { text: '', replyTo: null, files: [] });
            redraw(id);
            this.stuckToBottom = true;
            await send(id, text, extra);
        }
    }

    // Under a file one sent: who did not get it, and what helps. Why is told to them alone, unless it only broke off.
    function notDelivered(missed) {
        const names = missed.map((p) => p.username);
        const who = names.length > 3 ? `${names.length} people` : names.join(', ').replace(/, ([^,]*)$/, ' and $1');
        const line = el('span', 'chat-file-missed', `Not delivered to ${who}. ` + (missed.some((p) => p.again)
            ? 'Send it again.' : `${names.length === 1 ? 'Their chat says' : 'Their chats say'} why.`));
        if (names.length > 3) line.title = names.join(', ');
        return line;
    }

    function isImage(f) {
        return /^image\/(png|jpe?g|gif|webp|avif|bmp)$/i.test(String(f.mime || ''));
    }

    // What kind of file, in a word: the extension in capitals ("PDF", "DOCX"), else the kind of its type.
    function fileKind(f) {
        const m = String(f.name || '').match(/\.([a-z0-9]{1,6})$/i);
        if (m) return m[1].toUpperCase();
        const mime = String(f.mime || '');
        return mime ? mime.split('/')[0].replace(/^./, (c) => c.toUpperCase()) : '';
    }

    function reducedMotion() {
        return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    }

    function copyText(text) {
        const done = () => showToast('Copied', 'success');
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(done, () => showToast('Could not copy', 'error'));
        } else showToast('Copying is not available in this browser', 'info');
    }

    // A small picture of an image file, drawn once it scrolls into view and kept for this page: read through the
    // vault's preview route (the same gates and record as opening it), never for a vault that asks a password, and
    // only up to THUMB_MAX.
    const THUMB_MAX = 8 * 1024 * 1024;
    const thumbs = new Map();
    let thumbWatch = null;
    function thumbnail(f, card, ic) {
        if ((f.size || 0) > THUMB_MAX) return;
        const put = (url) => {
            if (!url || !ic.isConnected) return;
            const img = el('img', 'chat-file-thumb');
            img.alt = '';
            img.draggable = false;          // a picture of a message is never dragged off as a file
            img.src = url;
            ic.replaceChildren(img);
            ic.classList.add('has-thumb');
        };
        if (thumbs.has(f.id)) {
            const got = thumbs.get(f.id);
            if (typeof got === 'string') setTimeout(() => put(got), 0);
            else if (got && got.then) got.then(put);
            return;
        }
        if (!('IntersectionObserver' in window)) return;
        if (!thumbWatch) {
            thumbWatch = new IntersectionObserver((entries) => {
                entries.forEach((e) => {
                    if (!e.isIntersecting) return;
                    thumbWatch.unobserve(e.target);
                    const job = e.target.thumbJob;
                    if (job) job();
                });
            }, { rootMargin: '200px' });
        }
        card.thumbJob = () => {
            if (thumbs.has(f.id)) { const got = thumbs.get(f.id); if (typeof got === 'string') put(got); return; }
            const gen = thumbGen;
            const task = thumbSlot(async () => {
                try {
                    const a = (await api(`/chat/attachments/${encodeURIComponent(f.id)}`)).attachment;
                    if (!a.available || !a.thumbnail || a.vault_has_password || (a.size || 0) > THUMB_MAX) return null;
                    if (gen !== thumbGen) return null;
                    const resp = await fetch(`${API_BASE}/vaults/${encodeURIComponent(a.vault_id)}/files/${encodeURIComponent(a.file_id)}/preview`,
                        { headers: authHeaders(authToken) });
                    if (!resp.ok) return null;
                    const blob = await resp.blob();
                    // Only a raster picture, re-made under its own fixed type: an SVG (which can carry script) or
                    // any other type is not drawn, so the address can never open as a page of this origin.
                    const raster = String(blob.type || '').split(';')[0].trim().toLowerCase();
                    if (!/^image\/(png|jpeg|gif|webp|avif|bmp)$/.test(raster)) return null;
                    if (gen !== thumbGen) return null;
                    return URL.createObjectURL(new Blob([blob], { type: raster }));
                } catch (_) { return null; }
            });
            thumbs.set(f.id, task);
            task.then((url) => {
                // Signed out (or the list forgotten) while it was on its way: the address is let go, not kept.
                if (gen !== thumbGen) { if (url) URL.revokeObjectURL(url); return; }
                thumbs.set(f.id, url);
                put(url);
            });
        };
        thumbWatch.observe(card);
    }

    // Thumbnails are fetched two at a time, so a conversation full of pictures never takes every transfer the page
    // may run (a real download or upload waits behind them otherwise).
    let thumbGen = 0;
    let thumbsRunning = 0;
    const thumbQueue = [];
    function thumbSlot(job) {
        return new Promise((resolve) => {
            thumbQueue.push(() => {
                thumbsRunning += 1;
                job().then(resolve, () => resolve(null)).finally(() => {
                    thumbsRunning -= 1;
                    const next = thumbQueue.shift();
                    if (next) next();
                });
            });
            if (thumbsRunning < 2) thumbQueue.shift()();
        });
    }

    function forgetThumbs() {
        thumbGen += 1;
        thumbQueue.length = 0;
        thumbs.forEach((u) => { if (typeof u === 'string') URL.revokeObjectURL(u); });
        thumbs.clear();
        if (thumbWatch) { thumbWatch.disconnect(); thumbWatch = null; }
    }

    function fileIcon(f) {
        const mime = String(f.mime || '');
        const name = String(f.name || '').toLowerCase();
        if (mime.startsWith('image/')) return 'image';
        if (mime.startsWith('video/')) return 'film';
        if (mime.startsWith('audio/')) return 'music';
        if (/\.(zip|7z|tar|gz|rar)$/.test(name)) return 'archive';
        if (mime.startsWith('text/') || /\.(pdf|docx?|txt|md|odt)$/.test(name)) return 'file-text';
        return 'file';
    }

    // The keys of the vaults files were opened from here ({vault id: key}, static/js/vault-receipts.js), in this page
    // until sign-out, or until the vault asks for its password again.
    const openedVaults = new Map();
    // Above this a preview's Download fetches nothing here: "Show in Shared" leads to the vault's own download.
    const CHAT_DOWNLOAD_MAX = 100 * 1024 * 1024;

    // The file of a message, shown over the chat (app.js openFilePreview, with the vault it is in), with a button
    // that takes the person to it in their Shared folder (or in its vault, for the sender).
    async function previewFile(attachmentId) {
        let a;
        try {
            a = (await api(`/chat/attachments/${encodeURIComponent(attachmentId)}`)).attachment;
        } catch (e) {
            showToast((e && e.message) || 'The file could not be opened', 'error');
            return;
        }
        if (!a.available) { learnOutOfReach(attachmentId, a); return; }
        if (typeof openFilePreview !== 'function') { openFile(attachmentId, { preview: true }); return; }
        const key = await unlock(a, 'preview it');
        if (key === false) return;
        const inShared = a.folder_role === 'shared';
        openFilePreview(a.file_id, a.name || 'file', a.mime || '', {
            vault: { id: a.vault_id, has_password: !!a.vault_has_password, type: 'standard' },
            key,
            size: a.size || 0,
            download: a.can_download !== false && (a.size || 0) <= CHAT_DOWNLOAD_MAX
                ? () => (a.vault_has_password ? downloadAttachment(attachmentId) : downloadHere(a, null)) : null,
            go: {
                label: inShared ? 'Show in Shared' : 'Show in its vault',
                icon: 'folder',
                run: () => { if (window.MainVault) window.MainVault.reveal(a, { from: openedFrom(a) }); },
            },
        });
    }

    // The key of the vault a file is in, when that has a password: the one of a file opened before on this page, the
    // vault page's own, or one by the password asked for now. null: the vault has none; false: not given, or refused
    // (said).
    async function unlock(a, what) {
        if (!a.vault_has_password) return null;
        const before = openedVaults.get(a.vault_id);
        if (before && before.good) return before;
        openedVaults.delete(a.vault_id);
        try {
            const key = await askVaultKey(a.vault_id,
                `The file is in a password-protected vault. Enter its password to ${what}.`,
                `Unlock "${a.vault_name || 'vault'}"`);
            if (!key) return false;
            openedVaults.set(a.vault_id, key);
            return key;
        } catch (e) {
            // The vault's own answer (a wrong password, too many tries) says what happened.
            showToast((e && e.message) || 'That is not the vault’s password.', 'error');
            return false;
        }
    }

    // The Download of a file card: straight to the browser's downloads, or, above CHAT_DOWNLOAD_MAX, to the file in
    // its vault (whose download streams it).
    async function downloadAttachment(attachmentId) {
        let a;
        try {
            a = (await api(`/chat/attachments/${encodeURIComponent(attachmentId)}`)).attachment;
        } catch (e) {
            showToast((e && e.message) || 'The file could not be downloaded', 'error');
            return;
        }
        if (!a.available) { learnOutOfReach(attachmentId, a); return; }
        if (a.can_download === false) { showToast('You can view this file, but not download it.', 'info'); return; }
        if ((a.size || 0) > CHAT_DOWNLOAD_MAX) {
            showToast('A large file is downloaded from its vault: opening it there.', 'info');
            if (window.MainVault) window.MainVault.reveal(a, { from: openedFrom(a) });
            return;
        }
        const key = await unlock(a, 'download it');
        if (key !== false) downloadHere(a, key);
    }

    // A browser download of a file opened from a chat, from the vault's download route (the same gates as a download
    // from the vault page).
    async function downloadHere(a, key) {
        const headers = Object.assign(authHeaders(authToken), key && key.headers());
        try {
            const resp = await fetchFromVault(`${API_BASE}/vaults/${encodeURIComponent(a.vault_id)}`
                + `/files/${encodeURIComponent(a.file_id)}/download`, { headers });
            if (!resp.ok) {
                let why = 'The file could not be downloaded';
                try { const j = await resp.json(); if (j && typeof j.detail === 'string') why = j.detail; } catch (_) { /* not JSON */ }
                throw new Error(why);
            }
            const blob = await resp.blob();
            const url = URL.createObjectURL(new Blob([blob], { type: 'application/octet-stream' }));
            const link = document.createElement('a');
            link.href = url;
            link.download = a.name || 'file';
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 30000);
        } catch (e) {
            showToast((e && e.message) || 'The file could not be downloaded', 'error');
        }
    }

    async function openFile(attachmentId, opts) {
        try {
            const out = await api(`/chat/attachments/${encodeURIComponent(attachmentId)}`);
            const a = out.attachment;
            if (!a.available) { learnOutOfReach(attachmentId, a); return; }
            if (window.MainVault) window.MainVault.reveal(a, Object.assign({ from: openedFrom(a) }, opts || {}));
        } catch (e) {
            showToast((e && e.message) || 'The file could not be opened', 'error');
        }
    }

    // ------------------------------------------------------------------ a file out of reach, and filing a copy

    // A file a card can no longer open: gone (deleted, expired, or moved to another vault), or in a vault that no
    // longer lets the reader in. The card keeps the name and size it was sent with, and offers nothing.
    function outOfReach(f) {
        return (f.state === 'source' || f.state === 'delivered' || f.state === 'ref') && !f.available
            && !String(f.id).startsWith('local-');
    }

    function outOfReachText(f) {
        return f.gone === false ? 'You cannot open this file' : 'This file was moved or deleted';
    }

    // Opening a card told that its file is out of reach: said, and every card of it drawn so.
    function learnOutOfReach(attachmentId, a) {
        showToast(outOfReachText(a) + '.', 'info');
        let where = null;
        S.threads.forEach((t, cid) => t.messages.forEach((m) => (m.files || []).forEach((f) => {
            if (String(f.id) !== String(attachmentId)) return;
            Object.assign(f, { available: false, gone: a.gone !== false, can_download: false });
            where = cid;
        })));
        if (where) emit('messages', where);
    }

    // "Move to a folder…" of a copy received: one of the folders of the vault it is in (the main vault), then the
    // vault's own move. A move within one vault keeps the file and the record of who sent it, so the card goes on
    // opening it, and the vault holds no more than before.
    function fileItButton(f) {
        const b = button('chat-file-btn', null, 'move', `Move ${f.name || 'file'} to a folder`);
        b.title = 'Move to a folder…';
        b.addEventListener('click', () => fileIt(f));
        return b;
    }

    async function fileIt(f) {
        let a;
        try {
            a = (await api(`/chat/attachments/${encodeURIComponent(f.id)}`)).attachment;
        } catch (e) {
            showToast((e && e.message) || 'The file could not be opened', 'error');
            return;
        }
        if (!a.available) { learnOutOfReach(f.id, a); return; }
        if (!window.ChatPicker || !window.ChatPicker.chooseFolder) return;
        const key = await unlock(a, 'move it');
        if (key === false) return;
        const to = await window.ChatPicker.chooseFolder({
            vault_id: a.vault_id, vault_name: a.vault_name || 'Main vault', key,
            title: `Move "${a.name || 'file'}" to a folder`, action: 'Move here',
        });
        if (!to) return;
        if (String(to.folder_id || '') === String(a.folder_id || '')) { showToast('It is in that folder already.', 'info'); return; }
        const headers = key ? Object.assign(key.headers(), key.headers(true)) : {};
        try {
            await api(`/vaults/${encodeURIComponent(a.vault_id)}/files/${encodeURIComponent(a.file_id)}/move`, {
                method: 'POST', headers,
                body: JSON.stringify({ dest_vault_id: a.vault_id, dest_folder_id: to.folder_id || null, replace_same_name: false }),
            });
        } catch (e) {
            showToast((e && e.message) || 'The file could not be moved', 'error');
            return;
        }
        showToast(to.folder_id ? `Moved to ${to.name}` : 'Moved to the top of the vault', 'success');
        // Where the copy is now, as the server says (moved back into Shared, it says so again).
        let inShared = false;
        try {
            const now = (await api(`/chat/attachments/${encodeURIComponent(f.id)}`)).attachment;
            inShared = !!now && now.folder_role === 'shared';
        } catch (_) { inShared = false; }
        let where = null;
        S.threads.forEach((t, cid) => t.messages.forEach((m) => (m.files || []).forEach((x) => {
            if (String(x.id) === String(f.id)) { x.in_shared = inShared; where = cid; }
        })));
        if (where) emit('messages', where);
    }

    // ------------------------------------------------------------------ files dropped on a conversation

    // What a drag over a conversation would add to the message being written: a file of the vault beside it
    // ('vault'), files from the computer ('computer'), or nothing (null). Nothing while no conversation is open, while
    // a message is being edited, where the person cannot write or files are turned off; in a room's channel, what
    // channelDropKind says. A
    // drag that started in the page (a picture in a message) is never files from the computer (app.js
    // dragHasComputerFiles); what is not taken here, the page's guard (app.js guardPageDrops) makes do nothing.
    function dropKind(view, e) {
        if (!view.id || view.editing || view.input.disabled || view.composer.hidden) return null;
        if (!setting('attachments', true)) return null;
        const c = conv(view.id);
        if (c && c.room_id) return channelDropKind(view, e);
        const types = Array.from((e.dataTransfer && e.dataTransfer.types) || []);
        if (window.ChatPicker && types.includes(window.ChatPicker.TYPE)) return 'vault';
        if (typeof dragHasComputerFiles === 'function' && dragHasComputerFiles(e)) return 'computer';
        return null;
    }

    // The whole conversation (``zone``) takes the drop, with a veil saying so while a drag is over it. A zone keeps
    // its listeners when a new view is drawn into it (a room's channel opened again): they act for the latest view.
    function wireDrops(view, zone) {
        if (!zone) return;
        zone._dropView = view;
        let veil = zone.querySelector(':scope > .chat-drop-veil');
        if (!veil) {
            veil = el('div', 'chat-drop-veil');
            veil.hidden = true;
            const words = el('div', 'chat-drop-veil-inner');
            words.append(icon('upload', 'icon'), el('span', null, 'Drop to add to your message'));
            veil.appendChild(words);
            zone.appendChild(veil);
        }
        if (zone.dataset.dropWired) return;
        zone.dataset.dropWired = '1';
        zone.classList.add('chat-drop-zone');
        const shown = (on) => {
            const v = zone.querySelector(':scope > .chat-drop-veil');
            if (v) v.hidden = !on;
        };
        zone.addEventListener('dragover', (e) => {
            if (!dropKind(zone._dropView, e)) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'copy';
            shown(true);
        });
        zone.addEventListener('dragleave', (e) => {
            if (!e.relatedTarget || !zone.contains(e.relatedTarget)) shown(false);
        });
        zone.addEventListener('drop', (e) => {
            shown(false);
            const view = zone._dropView;
            const kind = dropKind(view, e);
            if (!kind) return;
            e.preventDefault();
            takeDrop(view, kind, e);
        });
    }

    // A drop adds its files to the message; the text box keeps the focus and the caret where they were, so the person
    // goes on writing.
    function takeDrop(view, kind, e) {
        const input = view.input;
        const at = [input.selectionStart, input.selectionEnd];
        const keep = () => {
            if (!input.isConnected || input.disabled) return;
            input.focus({ preventScroll: true });
            try { input.setSelectionRange(at[0], at[1]); } catch (_) { /* not a text field now */ }
        };
        if (kind === 'computer') {
            const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
            if (files.length) Promise.resolve(view.uploadFiles(files)).finally(keep);
        } else if (kind === 'vault') {
            // Only a token this page gave a row of its vault panel, while that drag lasts: one from another tab or
            // site, or made up, is nothing.
            const f = window.ChatPicker.dragged(e.dataTransfer.getData(window.ChatPicker.TYPE));
            if (f) addVaultFile(view, f);
        }
        keep();
    }

    // ------------------------------------------------------------------ the vault beside the conversation

    // A file of the person's vaults, added to the message being written (from the panel's Add button or a row
    // dragged in). At most the files a message carries; one file once.
    function addVaultFile(view, f) {
        if (!view.id || view.editing || !setting('attachments', true)) return false;
        const say = (text) => { view.addedLine.textContent = ''; setTimeout(() => { view.addedLine.textContent = text; }, 30); };
        if (view.files.some((x) => x.file_id && String(x.file_id) === String(f.file_id))) {
            say(`${f.name} is already in your message`);
            return false;
        }
        const most = setting('max_files_per_message', 10);
        if (view.files.length >= most) {
            showToast(`A message carries at most ${most} files.`, 'info');
            return false;
        }
        view.files.push({ vault_id: f.vault_id, file_id: f.file_id, name: f.name, size: f.size, mime: f.mime || '' });
        if (f.key) view.keys[f.vault_id] = f.key;
        redrawFiles(view.id);
        say(`Added ${f.name} to your message`);
        return true;
    }

    // The composer's Vault button: where the conversation has a vault beside it, files may be sent, and no message
    // is being edited.
    function vaultButton(view) {
        const b = button('chat-tool chat-vault-toggle', null, 'folder', 'Vault');
        b.hidden = true;
        b.setAttribute('aria-expanded', 'false');
        b.addEventListener('click', () => { if (view.vaultHost) view.vaultHost.toggle(view); });
        return b;
    }

    function syncVaultButton(view) {
        const b = view.vaultBtn;
        if (!b) return;
        const c = view.id ? conv(view.id) : null;
        b.hidden = !view.vaultHost || !setting('attachments', true) || !!view.editing || !!(c && c.room_id && !inChannel(view));
        const open = !!(view.vaultHost && view.vaultHost.isOpen());
        b.setAttribute('aria-expanded', String(open));
        b.classList.toggle('is-on', open);
        if (view.vaultHost && view.vaultHost.panelId) b.setAttribute('aria-controls', view.vaultHost.panelId);
    }

    // The Chats page's vault panel: docked in the third column on a wide screen (in place of the details), an
    // overlay on the right side on a medium one, a sheet over the conversation on a phone (static/css/chat.css).
    let vaultPanel = null;
    const VAULT_KEY = 'dockvault.chat.vault';

    function vaultPanelEl() { return document.getElementById('chat-vault-panel'); }

    function vaultPanelOpen() {
        const p = vaultPanelEl();
        return !!(p && !p.hidden);
    }

    function setVaultPanel(on, quiet) {
        const shell = document.querySelector('#chats-section .chat-shell');
        const host = vaultPanelEl();
        if (!shell || !host) return;
        if (on && !vaultPanel) {
            vaultPanel = window.ChatPicker.mount(host, {
                title: 'Your vaults',
                onAdd: (f) => { if (pageView) addVaultFile(pageView, f); },
                onClose: () => {
                    setVaultPanel(false);
                    if (pageView && pageView.vaultBtn && !pageView.vaultBtn.hidden) pageView.vaultBtn.focus();
                },
            });
        }
        host.hidden = !on;
        shell.classList.toggle('files-open', !!on);
        // The panel and the details share the third column: opening one closes the other.
        if (on) shell.classList.add('detail-closed');
        if (on && vaultPanel) vaultPanel.open();
        if (!quiet) { try { localStorage.setItem(VAULT_KEY, on ? 'open' : 'closed'); } catch (_) {} }
        if (pageView) syncVaultButton(pageView);
        renderHead();
    }

    function forgetVaultPanel() {
        if (vaultPanel) vaultPanel.forget();
        vaultPanel = null;
        const host = vaultPanelEl();
        if (host) host.hidden = true;
        const shell = document.querySelector('#chats-section .chat-shell');
        if (shell) shell.classList.remove('files-open');
    }

    // ------------------------------------------------------------------ files in a room's channel
    //
    // A channel's message points at files of the room's vaults where they are (no copy): its own vault ("Channel
    // files") and the room's vaults, listed in the panel beside it. Files from this computer become chips and go up
    // only at Send, in order, each step only once the one before has passed: the check (nothing is uploaded or written
    // when it refuses, and the chips say why), the channel's vault (got, or made the first time), the uploads (under a
    // free name, never replacing a file), the message. A message that fails after its files went up keeps them in the
    // channel's files; Try again sends the message with them.

    const CHANNEL_VAULT_KEY = 'dockvault.rooms.vault';
    const NAME_TAKEN = /already exists/i;

    // The view shows a room's channel, with the room's files beside it (mountChannel).
    function inChannel(view) {
        const c = view && view.id ? conv(view.id) : null;
        return !!(c && c.room_id && view.vaultHost && view.vaultHost.channel);
    }

    // What the room says of the channel shown: whether it is open, its vaults this person reaches, and the channel's
    // own vault among them (none until someone adds the first file).
    async function loadChannelInfo(view) {
        const c = view && view.id ? conv(view.id) : null;
        if (!c || !c.room_id) return null;
        const { id } = view;
        let info;
        try {
            const enc = encodeURIComponent;
            const [room, out] = await Promise.all([api(`/rooms/${enc(c.room_id)}`), api(`/rooms/${enc(c.room_id)}/vaults`)]);
            const vaults = (out && out.vaults) || [];
            info = { id, room_id: String(c.room_id), open: !!(room && room.state === 'active'), vaults,
                own: vaults.find((v) => String(v.channel_id) === id) || null };
        } catch (_) {
            info = { id, room_id: String(c.room_id), open: false, vaults: [], own: null };
        }
        if (view.id === id) {
            view.channelInfo = info;
            view.updateSend();
        }
        return info;
    }

    // Files from this computer can go into the channel's vault: the room is open, and the person adds files to it,
    // or it is not made yet (the check at Send says when they cannot make it).
    function channelTakesUploads(view) {
        return inChannel(view) && channelKnown(view) && takesUploads(view.channelInfo);
    }

    const takesUploads = (info) => !!info && info.open && (info.own ? !!info.own.can_add : true);
    const channelKnown = (view) => !!view.channelInfo && view.channelInfo.id === view.id;

    // What loadChannelInfo says of the channel shown now, waited for when it is still being read; of that channel also
    // when the person has gone elsewhere by then.
    async function channelInfo(view) {
        return channelKnown(view) ? view.channelInfo : (view.channelLoading || loadChannelInfo(view));
    }

    // Files from this computer are taken while what the channel allows is still being read, and decided once known.
    function channelDropKind(view, e) {
        if (!inChannel(view)) return null;
        const types = Array.from((e.dataTransfer && e.dataTransfer.types) || []);
        if (window.ChatPicker && types.includes(window.ChatPicker.TYPE)) return 'vault';
        if ((!channelKnown(view) || channelTakesUploads(view)) && typeof dragHasComputerFiles === 'function'
            && dragHasComputerFiles(e)) return 'computer';
        return null;
    }

    // The paperclip in a channel: the room's files beside the conversation, and files from this computer where they
    // can go. null outside a channel.
    function channelAttachMenu(view) {
        if (!inChannel(view)) return null;
        return [
            { label: 'From the room’s files', icon: 'vault', run: () => view.vaultHost.toggle(view, true) },
            channelTakesUploads(view) && { label: 'Upload from this computer', icon: 'upload', run: () => view.fileInput.click() },
        ];
    }

    // As many of ``list`` as the message still takes; says so when that is not all of them.
    function asManyAsFit(message, list) {
        const most = setting('max_files_per_message', 10);
        const room = most - message.files.length;
        if (room <= 0) showToast(`A message carries at most ${most} files.`, 'info');
        else if (list.length > room) showToast(`A message carries at most ${most} files: ${room} added.`, 'info');
        return list.slice(0, Math.max(0, room));
    }

    // Files from this computer, as chips of the message: nothing goes up before Send. They are in the message from the
    // moment they are chosen, also while what the channel allows is still being read: sent meanwhile, the message
    // waits for that (sendInChannel) and has them. Where the channel takes none they are taken out again.
    async function addComputerFiles(view, list) {
        const { id, draft } = view;
        const { drafts } = S;
        const take = asManyAsFit(draft, list);
        if (!take.length) return;
        const chips = take.map((f) => ({ key: newClientId(), local: f, name: f.name, size: f.size, mime: f.type || '' }));
        draft.files.push(...chips);
        redrawFiles(id);
        const info = await channelInfo(view);
        if (S.drafts !== drafts || !conv(id)) return;
        if (!takesUploads(info)) {
            takeOut(id, chips);
            showToast(inFront(id) ? 'You cannot add files to this channel’s files.'
                : `You cannot add files to the files of "${titleOf(conv(id))}".`, 'info');
            return;
        }
        if (view.id !== id) return;
        view.addedLine.textContent = '';
        const said = take.length === 1 ? `Added ${take[0].name} to your message` : `Added ${take.length} files to your message`;
        setTimeout(() => { view.addedLine.textContent = said; }, 30);
    }

    // Sent wherever the person goes while its files are checked: the message is the one of the press, to the channel it
    // was written in. Until it is sent it stays in that channel's box, and so it does when it is refused.
    async function sendInChannel(view, text) {
        const { id, draft } = view;
        const c = conv(id);
        const { drafts, checking } = S;
        const { replyTo } = draft;
        const chips = draft.files.slice();
        const ups = chips.filter((f) => f.local);
        if (checking.has(id)) return;       // Enter again while the check runs sends nothing twice
        chips.forEach((f) => { delete f.why; });
        checking.add(id);
        view.updateSend();
        try {
            const info = ups.length ? await channelInfo(view) : null;
            // Signed out, or the channel takes no files after all: they are out of the message, and it was said
            // (addComputerFiles).
            if (S.drafts !== drafts || chips.some((f) => !draft.files.includes(f))) return;
            const names = await uploadNames(info, ups);
            await api(`/chat/conversations/${encodeURIComponent(id)}/files/check`, {
                method: 'POST',
                body: JSON.stringify({
                    files: chips.filter((f) => !f.local).map((f) => ({ vault_id: f.vault_id, file_id: f.file_id })),
                    // Of a file from this computer only its size and the part after the last dot of the name it
                    // goes up under.
                    uploads: ups.map((f, i) => ({ size: f.size || 0,
                        extension: names[i].includes('.') ? names[i].split('.').pop().toLowerCase() : '' })),
                }),
            });
        } catch (e) {
            let why = (e && e.message) || 'These files cannot be sent here.';
            let refused = chips;
            if (NO_LONGER_THERE.test(why)) {
                // Which of those picked from the channel's files is gone: the others go once that one is taken out.
                const picked = chips.filter((f) => !f.local);
                const there = await Promise.all(picked.map(
                    (f) => stillUp(id, { vault_id: f.vault_id, file_id: f.file_id })));
                if (there.includes(false)) {
                    refused = picked.filter((f, i) => !there[i]);
                    why = 'This file is no longer there. Take it out to send your message.';
                }
            }
            refused.forEach((f) => { f.why = why; });
            if (S.drafts !== drafts) return;                            // signed out meanwhile
            redrawFiles(id);
            const shown = S.channelView;
            if (shown && shown.id === id) {
                shown.addedLine.textContent = '';
                setTimeout(() => { shown.addedLine.textContent = why; }, 30);
            }
            refusedElsewhere(id, refused, why);
            return;
        } finally {
            checking.delete(id);
            S.views.forEach((v) => { if (v.id === id) v.updateSend(); });
        }
        if (S.drafts !== drafts || !conv(id)) return;                   // nobody's to send any more
        takeOut(id, chips, { text, replyTo });
        S.views.forEach((v) => { if (v.id === id) v.stuckToBottom = true; });
        await send(id, text, { replyTo, files: chips,
            prepare: ups.length ? (local, body) => uploadIntoChannel(c.room_id, id, chips, local, body) : null });
    }

    // Before a channel's message is posted: its files from this computer into the channel's vault's top folder,
    // then the message's files in the order of its chips. A file already up (a Try again) is not sent again while it is
    // still there; the first that fails stops the message, which keeps Try again (send, retry).
    async function uploadIntoChannel(roomId, cid, chips, local, body) {
        const shown = (chip) => (local.files || []).find((x) => x.id === 'local-' + (chip.file_id || chip.key)) || {};
        const say = () => emit('messages', cid);
        // Up since an earlier try, and deleted there meanwhile: the page still holds the file, and it goes up again.
        await Promise.all(chips.filter((chip) => chip.sentAs).map(async (chip) => {
            if (!(await stillUp(cid, chip.sentAs))) delete chip.sentAs;
        }));
        const left = chips.filter((chip) => chip.local && !chip.sentAs);
        if (left.length) {
            left.forEach((chip) => Object.assign(shown(chip), { state: 'sending', note: 'Uploading…' }));
            say();
            let outcomes;
            try {
                if (typeof uploadManager === 'undefined' || typeof uploadManager.enqueueNamed !== 'function') {
                    throw new Error('Uploading is not available here.');
                }
                const enc = encodeURIComponent;
                const vault = await api(`/rooms/${enc(roomId)}/channels/${enc(cid)}/vault`, { method: 'POST' });
                const taken = await namesIn(vault.id);
                outcomes = await Promise.all(left.map((chip) => uploadOne(vault.id, chip, taken)));
                outcomes.forEach((o) => { if (o.file) o.vault_id = vault.id; });
            } catch (e) {
                const why = (e && e.message) || 'The file could not be uploaded.';
                left.forEach((chip) => Object.assign(shown(chip), { state: 'failed', note: why }));
                say();
                throw e;
            }
            let why = null;
            outcomes.forEach((o, i) => {
                const chip = left[i];
                if (o.file) {
                    chip.sentAs = { vault_id: o.vault_id, file_id: o.file.id };
                    Object.assign(shown(chip), { name: o.file.name, state: 'sending', note: 'Already in Channel files' });
                } else {
                    why = why || o.why;
                    Object.assign(shown(chip), { state: 'failed', note: o.why });
                }
            });
            say();
            if (outcomes.some((o) => o.file)) channelFilesChanged(cid);
            if (why) throw new Error(why);
        }
        body.files = chips.map((f) => (f.local ? f.sentAs : { vault_id: f.vault_id, file_id: f.file_id }));
    }

    // Whether a file a message of the channel names is there; true as well when it cannot be said.
    async function stillUp(cid, file) {
        try {
            await api(`/chat/conversations/${encodeURIComponent(cid)}/files/check`, {
                method: 'POST', body: JSON.stringify({ files: [file], uploads: [] }),
            });
            return true;
        } catch (e) { return !(e && e.status === 404); }
    }

    // The channel's files changed (a file went up): the panel and what the composer offers follow.
    function channelFilesChanged(cid) {
        const view = S.channelView;
        if (!view || view.id !== cid) return;
        loadChannelInfo(view).then(() => { if (channelPanel && view.id === cid) channelPanel.refresh(); });
    }

    // The names the files from this computer go up under, in order, as uploadOne gives them: each free in the
    // channel's vault's top folder and among those before it (a second ".env" goes up as ".env - 1", which the
    // vault's file types judge by its own last dot). One already up keeps its name.
    async function uploadNames(info, ups) {
        const own = info && info.own;
        const taken = own && ups.some((f) => !f.sentAs) ? await namesIn(own.id) : new Set();
        return ups.map((f) => {
            if (f.sentAs) return f.name || '';
            const name = typeof uniqueUploadName === 'function' ? uniqueUploadName(f.name || '', taken) : (f.name || '');
            taken.add(name);
            return name;
        });
    }

    // The names in a vault's top folder (an upload never takes one of them).
    async function namesIn(vaultId) {
        try {
            const root = await api(`/vaults/${encodeURIComponent(vaultId)}/files`);
            return new Set(((root && root.items) || []).map((i) => i.name));
        } catch (_) {
            return new Set();
        }
    }

    // One file through the vault's own uploader, under a free name; a name taken while it went up is tried once
    // more, under the next free one. {file: {id, name}} or {why}.
    function uploadOne(vaultId, chip, taken) {
        return new Promise((resolve) => {
            let tries = 0;
            const go = () => {
                tries += 1;
                const name = typeof uniqueUploadName === 'function' ? uniqueUploadName(chip.name, taken) : chip.name;
                taken.add(name);
                uploadManager.enqueueNamed([{ file: chip.local, name, watch: {
                    done: (up) => resolve(up && up.id ? { file: { id: up.id, name: up.name || name } }
                        : { why: 'The file could not be uploaded.' }),
                    failed: (why) => {
                        if (tries < 2 && NAME_TAKEN.test(String(why || ''))) {
                            namesIn(vaultId).then((names) => { names.forEach((n) => taken.add(n)); go(); });
                            return;
                        }
                        // Here "Try again" sends it, not the "Resume" of the upload's own row.
                        resolve({ why: why === VAULT_NOT_REACHED ? NOT_REACHED
                            : why || 'The file could not be uploaded.' });
                    },
                } }], { vaultId, folderId: null });
            };
            go();
        });
    }

    // Where a file a card opens was sent: a room's channel goes back to the room (app.js VAULT_ORIGIN_SECTIONS).
    function openedFrom(a) {
        return a && a.state === 'ref' ? 'rooms' : 'chats';
    }

    // The room's files beside a channel: a right column on a wide screen, an overlay on a medium one, a sheet on a
    // phone (static/css/chat.css), in the channel's own part of the page (static/js/rooms.js showChannel).
    let channelPanel = null;

    function channelParts(root) {
        if (root._chatParts && root._chatParts.conv.parentNode === root) return root._chatParts;
        root.replaceChildren();
        root.classList.add('chat-channel-shell');
        const convEl = el('div', 'chat-channel-conv');
        const panel = el('aside', 'chat-vault-panel');
        panel.id = 'chat-channel-vault-panel';
        panel.hidden = true;
        root.append(convEl, panel);
        root._chatParts = { root, conv: convEl, panel };
        return root._chatParts;
    }

    function channelVaultHost(parts) {
        return {
            channel: true,
            panelId: parts.panel.id,
            isOpen: () => !parts.panel.hidden,
            toggle: (view, on) => {
                const open = on === undefined ? parts.panel.hidden : !!on;
                setChannelPanel(view, parts, open);
                if (open) setTimeout(() => { const f = parts.panel.querySelector('.chat-vault-close'); if (f) f.focus(); }, 0);
            },
        };
    }

    function setChannelPanel(view, parts, on, quiet) {
        if (!window.ChatPicker) on = false;
        if (on && !channelPanel) {
            channelPanel = window.ChatPicker.mount(parts.panel, {
                title: 'Room files',
                homeLabel: 'Room files',
                sources: () => channelSources(view),
                onAdd: (f) => addVaultFile(view, f),
                onClose: () => {
                    setChannelPanel(view, parts, false);
                    if (view.vaultBtn && !view.vaultBtn.hidden) view.vaultBtn.focus();
                },
            });
        }
        parts.panel.hidden = !on;
        parts.root.classList.toggle('files-open', !!on);
        if (on && channelPanel) channelPanel.open();
        if (!quiet) { try { localStorage.setItem(CHANNEL_VAULT_KEY, on ? 'open' : 'closed'); } catch (_) {} }
        syncVaultButton(view);
    }

    // The panel's sections in a channel: its own vault, then the room's vaults (never another channel's, which the
    // room does not list to people outside it and a message here may not point at).
    async function channelSources(view) {
        const info = await loadChannelInfo(view);
        if (!info) return [];
        const row = (v, name) => ({ id: v.id, name, type: 'standard', has_password: false, file_count: v.files,
            note: v.can_download === false ? 'View only' : '' });
        return [
            { title: 'This channel', empty: 'No files in this channel yet', vaults: info.own ? [row(info.own, 'Channel files')] : [] },
            { title: 'Room vaults', vaults: info.vaults.filter((v) => !v.channel_id).map((v) => row(v, v.name || 'Room files')) },
        ];
    }

    function forgetChannelPanel() {
        if (channelPanel) channelPanel.forget();
        channelPanel = null;
    }

    // ------------------------------------------------------------------ the page

    function page() { return document.getElementById('chats-section'); }

    // The panel left open last time opens again when the Chats page is first shown, not at sign-in: a person who
    // goes elsewhere does not have their vaults listed for a panel they do not see.
    function vaultPanelOnShow() {
        const p = page();
        if (!p) return;
        const open = () => { if (window.innerWidth > 760 && setting('attachments', true)) setVaultPanel(true, true); };
        if (p.classList.contains('active')) { open(); return; }
        if (S.vaultWatch) S.vaultWatch.disconnect();
        S.vaultWatch = new MutationObserver(() => {
            if (!p.classList.contains('active')) return;
            S.vaultWatch.disconnect();
            S.vaultWatch = null;
            open();
        });
        S.vaultWatch.observe(p, { attributes: true, attributeFilter: ['class'] });
    }

    let pageView = null;
    let detail = null;

    function buildPage() {
        const root = page();
        if (!root || root.dataset.built) return;
        root.dataset.built = '1';
        const shell = root.querySelector('.chat-shell');
        const rail = shell.querySelector('.chat-rail');
        const main = shell.querySelector('.chat-main');
        detail = shell.querySelector('.chat-detail');

        const head = el('div', 'chat-rail-head');
        const collapse = button('chat-tool chat-collapse', null, 'sidebar', 'Collapse the conversation list');
        collapse.addEventListener('click', () => setRailCollapsed(!shell.classList.contains('rail-collapsed')));
        head.appendChild(collapse);
        head.appendChild(el('h2', 'chat-rail-title', 'Chats'));
        const headTools = el('div', 'chat-rail-tools');
        const newGroup = button('chat-tool', null, 'users', 'New group');
        newGroup.addEventListener('click', () => startGroup());
        newGroup.hidden = !setting('groups', true);
        const mine = button('chat-tool', null, 'more-h', 'Chat options');
        mine.setAttribute('aria-haspopup', 'menu');
        mine.addEventListener('click', () => {
            const shown = !(S.config && S.config.show_online === false);
            popMenu([
                { label: 'New group', icon: 'users', run: () => startGroup() },
                activityShown() && {
                    label: shown ? 'Hide when I am online' : 'Show when I am online', icon: 'eye',
                    run: () => setShowOnline(!shown),
                },
            ], { anchor: mine, alignEnd: true, opener: mine });
        });
        headTools.append(newGroup, mine);
        head.appendChild(headTools);
        const search = el('input', 'form-control chat-search');
        search.type = 'search';
        search.placeholder = 'Search conversations or people';
        search.setAttribute('aria-label', 'Search conversations or people');
        search.autocomplete = 'off';
        search.spellcheck = false;
        search.addEventListener('input', () => { S.search = search.value; renderList(); findPeople(); });
        const list = el('div', 'chat-list');
        list.id = 'chat-list';
        rail.append(head, search, list);
        const vault = el('aside', 'chat-vault-panel');
        vault.id = 'chat-vault-panel';
        vault.hidden = true;
        shell.appendChild(vault);

        const top = el('div', 'chat-main-head');
        top.id = 'chat-main-head';
        const body = el('div', 'chat-main-body');
        main.append(top, body);
        pageView = new ConversationView(body, { dropZone: main, vault: {
            panelId: 'chat-vault-panel',
            isOpen: vaultPanelOpen,
            toggle: () => {
                const on = !vaultPanelOpen();
                setVaultPanel(on);
                if (on) setTimeout(() => { const p = vaultPanelEl(); const f = p && p.querySelector('.chat-vault-close'); if (f) f.focus(); }, 0);
            },
        } });
        let collapsed = false;
        try { collapsed = localStorage.getItem('dockvault.chat.rail') === 'collapsed'; } catch (_) { collapsed = false; }
        setRailCollapsed(collapsed, true);
        renderHead();
    }

    function setRailCollapsed(on, quiet) {
        const shell = document.querySelector('#chats-section .chat-shell');
        if (!shell) return;
        shell.classList.toggle('rail-collapsed', !!on);
        const b = shell.querySelector('.chat-collapse');
        if (b) {
            const words = on ? 'Expand the conversation list' : 'Collapse the conversation list';
            b.title = words;
            b.setAttribute('aria-label', words);
            b.setAttribute('aria-expanded', String(!on));
        }
        if (!quiet) { try { localStorage.setItem('dockvault.chat.rail', on ? 'collapsed' : 'open'); } catch (_) {} }
    }

    function filteredConversations() {
        const q = S.search.trim().toLowerCase();
        if (!q) return S.conversations;
        return S.conversations.filter((c) => String(c.title || '').toLowerCase().includes(q) ||
            (c.members || []).some((p) => String(p.username || '').toLowerCase().includes(q)));
    }

    function renderList() {
        const list = document.getElementById('chat-list');
        if (!list || Follow.hold(list, renderList)) return;
        const convs = filteredConversations();
        const inviting = drawInvitations(list, !S.search.trim());
        // A conversation that had the focus keeps it through the redraw.
        const active = document.activeElement;
        const focusedId = active && list.contains(active) && active.dataset ? active.dataset.conversationId : null;
        const triedAgain = !!active && list.contains(active) && active.matches('.chat-again');
        Array.from(list.children).forEach((n) => { if (n !== invitationsBox) n.remove(); });
        if (inviting && convs.length) list.appendChild(el('div', 'chat-list-label', 'Conversations'));
        if (convs.length) list.appendChild(listBox('Conversations', convs.map(listItem)));
        if (focusedId) {
            const again = Array.from(list.querySelectorAll('.chat-item')).find((n) => n.dataset.conversationId === focusedId);
            if (again) again.focus({ preventScroll: true });
        }
        const known = new Set();
        convs.forEach((c) => { if (c.kind === 'direct') (c.members || []).forEach((p) => known.add(p.id)); });
        const people = S.people.filter((p) => !known.has(p.id));
        if (S.search.trim() && people.length) {
            list.appendChild(el('div', 'chat-list-label', 'People'));
            list.appendChild(listBox('People', people.map(personItem)));
        }
        if (S.search.trim() && S.peopleLimited) {
            // The lookup's limits, not "nobody": people may well be there.
            const note = el('div', 'chat-list-empty chat-people-limited');
            note.appendChild(el('p', null, PEOPLE_LIMITED));
            list.appendChild(note);
        }
        if (S.search.trim() && S.peopleLost) list.appendChild(lostNote(PEOPLE_LOST, findPeople));
        const bare = () => !inviting && !list.querySelector(':scope > :not(.chat-invitations)');
        if (S.listState === 'lost') {
            list.appendChild(lostNote('Your chats could not be loaded.', openPage));
        } else if (S.listState === 'asked' && bare()) {
            list.appendChild(el('div', 'chat-list-empty', 'Loading…'));
        }
        if (triedAgain) {
            const to = list.querySelector('.chat-again, .chat-item')
                || document.querySelector('#chats-section .chat-search');
            if (to) to.focus({ preventScroll: true });
        }
        if (bare()) {
            const none = el('div', 'chat-list-empty');
            if (S.search.trim()) {
                none.appendChild(el('p', null, 'Nobody found.'));
                none.appendChild(el('p', 'text-secondary text-sm', searchHint()));
            } else {
                none.appendChild(el('p', null, 'No conversations yet.'));
                none.appendChild(el('p', 'text-secondary text-sm', 'Search for someone above to send them a message.'));
            }
            list.appendChild(none);
        }
        renderHead();
    }

    // Things to choose from, as a screen reader is told of them: a list box with nothing in it but its choices.
    function listBox(name, items) {
        const box = el('div', 'chat-choices');
        box.setAttribute('role', 'listbox');
        box.setAttribute('aria-label', name);
        box.append(...items);
        return box;
    }

    // The invitations, over the conversations. The list is drawn again at every message, and a button that is taken
    // out of the page, if only for a moment, loses the keyboard and the press that is under way on it: so one that did
    // not change stays where it is, and only what changed comes or goes. Returns whether any shows.
    let invitationsBox = null;
    let answering = null;                // the one being answered from the keyboard, which its greyed button lost
    const invitationSays = new WeakMap();
    function drawInvitations(list, shown) {
        if (!invitationsBox || invitationsBox.parentNode !== list) {
            invitationsBox = el('div', 'chat-invitations');
            invitationsBox.appendChild(el('div', 'chat-list-label', 'Invitations'));
            list.prepend(invitationsBox);
        }
        const wanted = new Map(S.invitations.map(
            (i) => [JSON.stringify([i.conversation_id, i.title, i.invited_by]), i]));
        const there = new Map();
        const items = Array.from(invitationsBox.querySelectorAll('.chat-invitation'));
        const nowhere = document.activeElement === document.body;
        const at = items.findIndex((n) => n.contains(document.activeElement) || (nowhere && n === answering));
        const which = at < 0 ? -1 : Array.from(items[at].querySelectorAll('button')).indexOf(document.activeElement);
        items.forEach((n) => {
            const says = invitationSays.get(n);
            if (wanted.has(says)) there.set(says, n); else n.remove();
        });
        let last = invitationsBox.firstChild;
        wanted.forEach((i, says) => {
            const item = there.get(says) || invitationItem(i);
            invitationSays.set(item, says);
            item.dataset.conversation = i.conversation_id;
            if (last.nextSibling !== item) last.after(item);
            last = item;
        });
        invitationsBox.hidden = !shown || !wanted.size;
        // The one the keyboard was in is gone. One drawn as it is now has it on the same button; else it goes to the
        // invitation in that place, itself and not a button of it (the next press was meant for the one before), and
        // with none left to the search over the list.
        if (at >= 0 && !items[at].isConnected) {
            const left = Array.from(invitationsBox.querySelectorAll('.chat-invitation'));
            const same = left.find((n) => n.dataset.conversation === items[at].dataset.conversation);
            const next = left[Math.min(at, left.length - 1)];
            if (next) next.tabIndex = -1;
            const to = (same && same.querySelectorAll('button')[which]) || next
                || document.querySelector('#chats-section .chat-search');
            if (to) to.focus({ preventScroll: true });
        }
        return !invitationsBox.hidden;
    }

    function searchHint() {
        const reach = setting('reach', 'directory');
        if (reach === 'contacts') return 'You can message your contacts. Add someone as a contact first.';
        const mode = setting('discovery', 'prefix');
        if (reach === 'directory' && mode === 'exact_username') return 'Type someone’s exact username.';
        if (reach === 'directory' && mode === 'off') return 'You can message your contacts.';
        return 'Type at least the first letters of a username or email address.';
    }

    function listItem(c) {
        const item = el('div', 'chat-item' + (c.id === S.activeId ? ' is-active' : '') + (c.unread && !c.muted ? ' is-unread' : ''));
        item.setAttribute('role', 'option');
        item.setAttribute('aria-selected', String(c.id === S.activeId));
        item.tabIndex = 0;
        item.dataset.conversationId = c.id;
        const av = el('div', 'chat-item-avatar');
        av.appendChild(conversationAvatar(c));
        const text = el('div', 'chat-item-text');
        const line1 = el('div', 'chat-item-line');
        line1.appendChild(el('span', 'chat-item-title', c.title || 'Conversation'));
        line1.appendChild(el('span', 'chat-item-time', listTime(c.last_message ? c.last_message.created_at : c.created_at)));
        const line2 = el('div', 'chat-item-line');
        line2.appendChild(el('span', 'chat-item-preview' + (typingNames(c.id).length ? ' is-typing' : ''), preview(c)));
        if (c.muted) {
            const m = el('span', 'chat-item-muted');
            m.appendChild(icon('bell', 'icon-xs'));
            m.title = 'Muted';
            m.setAttribute('aria-label', 'Muted');
            line2.appendChild(m);
        } else if (c.unread) {
            line2.appendChild(el('span', 'chat-item-count', c.unread > 99 ? '99+' : String(c.unread)));
        }
        text.append(line1, line2);
        item.append(av, text);
        const go = () => openConversation(c.id);
        item.addEventListener('click', go);
        item.addEventListener('keydown', (e) => listItemKeys(e, go));
        return item;
    }

    // A group chat someone asks this person to join: its name and who asks, all there is to know of it before they do.
    function invitationItem(i) {
        const item = el('div', 'chat-invitation');
        item.setAttribute('role', 'group');
        const by = (i.invited_by && i.invited_by.username) || 'Someone';
        const title = i.title || 'Group chat';
        item.setAttribute('aria-label', `Invitation to ${title} from ${by}`);
        item.appendChild(el('div', 'chat-item-title', title));
        const asks = el('div', 'chat-invitation-by');
        asks.append(People.name(by, i.invited_by && i.invited_by.username && i.invited_by.id),
            ' invites you to this group chat.');
        item.appendChild(asks);
        const row = el('div', 'chat-invitation-actions');
        const yes = button('btn btn-primary btn-sm', 'Join');
        const no = button('btn btn-outline btn-sm', 'Decline');
        const answer = async (how) => {
            const pressed = item.contains(document.activeElement) ? document.activeElement : null;
            if (pressed) answering = item;
            yes.disabled = true;
            no.disabled = true;
            try {
                const out = await api(`/chat/invitations/${encodeURIComponent(i.conversation_id)}/${how}`,
                    { method: 'POST' });
                S.invitations = S.invitations.filter((x) => x.conversation_id !== i.conversation_id);
                if (out.conversation) {
                    putConversation(out.conversation);
                    openConversation(out.conversation.id);
                }
                updateBadge();
                renderList();
            } catch (e) {
                showToast((e && e.message) || 'Not answered', 'error');
                await loadConversations();       // it may be gone: the list says what there is now
                yes.disabled = false;
                no.disabled = false;
                if (pressed && pressed.isConnected && document.activeElement === document.body) pressed.focus();
            }
            if (answering === item) answering = null;
        };
        yes.addEventListener('click', () => answer('accept'));
        no.addEventListener('click', () => answer('decline'));
        row.append(yes, no);
        item.appendChild(row);
        return item;
    }

    // What happened to the people a group's owner chose, where some ask to be asked first: they are invited.
    function sayInvited(out, chosen) {
        const ids = new Set((out.invited || []).map(String));
        if (!ids.size) return;
        const names = chosen.filter((p) => ids.has(String(p.id))).map((p) => p.username);
        showToast(ids.size === 1 ? `${names[0] || 'One person'} was invited, and joins by accepting.`
            : `${ids.size} people were invited, and join by accepting.`, 'info');
    }

    function listItemKeys(e, go) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); return; }
        const all = Array.from(document.querySelectorAll('#chat-list .chat-item'));
        const at = all.indexOf(e.currentTarget);
        const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1 }[e.key];
        if (to === undefined) return;
        e.preventDefault();
        const n = all[Math.max(0, Math.min(all.length - 1, to))];
        if (n) n.focus();
    }

    // A conversation's picture: the other person (with whether they are online), or for a group up to two of its
    // people stacked, with how many more.
    function conversationAvatar(c, big) {
        const others = (c.members || []).filter((p) => p.id !== String(S.me));
        const box = el('span', 'chat-cavatar' + (big ? ' is-big' : ''));
        if (c.kind === 'group') {
            box.classList.add('is-group');
            const shown = others.filter((p) => p.active).slice(0, 2);
            if (!shown.length) {
                const g = el('span', 'chat-group-avatar');
                g.appendChild(icon('users', 'icon-sm'));
                box.appendChild(g);
            } else {
                shown.forEach((p, i) => {
                    const a = el('span', 'chat-stack chat-stack-' + i);
                    a.appendChild(avatar(p, true));
                    box.appendChild(a);
                });
                if (others.length > 2) box.appendChild(el('span', 'chat-stack-more', '+' + (others.length - 2)));
            }
        } else if (others[0]) {
            box.appendChild(avatar(others[0]));
            if (others[0].active) box.appendChild(presenceDot(others[0].id));
        }
        return box;
    }

    function preview(c) {
        const m = c.last_message;
        if (!m) return c.kind === 'group' ? 'Group created' : 'No messages yet';
        if (typingNames(c.id).length) return 'typing…';
        const mine = String(m.sender_id) === String(S.me);
        const who = mine ? 'You: ' : (c.kind === 'group' && m.sender_name ? m.sender_name + ': ' : '');
        if (m.kind === 'system' && m.system && m.system.event === 'call') {
            const k = m.system.call || {};
            const theirs = String(m.system.actor) !== String(S.me);
            if (k.outcome === 'answered') return k.kind === 'video' ? 'Video call' : 'Call';
            if (theirs && ['missed', 'busy', 'cancelled'].includes(k.outcome)) return k.kind === 'video' ? 'Missed video call' : 'Missed call';
            return 'Call not connected';
        }
        if (m.kind === 'system' && m.system && m.system.event === 'group_call') return 'Group call';
        if (m.kind === 'system') return 'Group updated';
        if (m.deleted) return who + 'Message deleted';
        if (m.text) return who + m.text.replace(/\s+/g, ' ');
        if (m.files) return who + (m.files === 1 ? 'Sent a file' : `Sent ${m.files} files`);
        return '';
    }

    function personItem(p) {
        const item = el('div', 'chat-item chat-person');
        item.setAttribute('role', 'option');
        item.tabIndex = 0;
        const av = el('div', 'chat-item-avatar');
        const box = el('span', 'chat-cavatar');
        box.appendChild(avatar(p));
        av.appendChild(box);
        const text = el('div', 'chat-item-text');
        const l1 = el('div', 'chat-item-line');
        l1.appendChild(People.card(el('span', 'chat-item-title', p.username), p));
        const l2 = el('div', 'chat-item-line');
        l2.appendChild(el('span', 'chat-item-preview', p.contact ? 'Contact · start a conversation' : 'Start a conversation'));
        text.append(l1, l2);
        item.append(av, text);
        const go = () => startDirect(p);
        item.addEventListener('click', go);
        item.addEventListener('keydown', (e) => listItemKeys(e, go));
        return item;
    }

    let peopleTimer = null;
    function findPeople() {
        clearTimeout(peopleTimer);
        const q = S.search.trim();
        if (!q) { S.people = []; S.peopleLimited = false; S.peopleLost = false; renderList(); return; }
        peopleTimer = setTimeout(async () => {
            const seq = ++S.searchSeq;
            try {
                const out = await api('/chat/people?q=' + encodeURIComponent(q));
                if (seq !== S.searchSeq) return;
                S.people = out.people || [];
                S.peopleLimited = false;
                S.peopleLost = false;
            } catch (e) {
                if (seq !== S.searchSeq) return;
                S.people = [];
                S.peopleLimited = lookupLimited(e);
                S.peopleLost = lookupLost(e);
            }
            renderList();
        }, 250);
    }

    // Someone the people search found, by their username, as it found them: under the directory's rules the server
    // takes an account id only from someone whose name the caller could find anyway.
    function naming(person) {
        return person && person.username ? { usernames: [person.username] } : { people: [String(person.id)] };
    }

    async function startDirect(person) {
        try {
            const out = await api('/chat/conversations', { method: 'POST', body: JSON.stringify(naming(person)) });
            putConversation(out.conversation);
            const search = document.querySelector('#chats-section .chat-search');
            if (search) search.value = '';
            S.search = '';
            S.people = [];
            openConversation(out.conversation.id);
        } catch (e) {
            showToast((e && e.message) || 'The conversation could not be started', 'error');
        }
    }

    async function startGroup() {
        if (!setting('groups', true)) { showToast('Group chats are turned off on this vault.', 'info'); return; }
        const chosen = await choosePeople({ title: 'New group', action: 'Create group', askName: true });
        if (!chosen) return;
        try {
            const out = await api('/chat/conversations', {
                method: 'POST', body: JSON.stringify({ title: chosen.name, usernames: chosen.people.map((p) => p.username) }),
            });
            putConversation(out.conversation);
            openConversation(out.conversation.id);
            sayInvited(out, chosen.people);
        } catch (e) {
            showToast((e && e.message) || 'The group could not be created', 'error');
        }
    }

    // A dialog to pick people (and, for a new group, its name): search as the side search does.
    function choosePeople(opts) {
        return new Promise((resolve) => {
            const picked = new Map();
            const modal = el('div', 'modal chat-people-modal');
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            const box = el('div', 'modal-content');
            const head = el('div', 'modal-header');
            const h = el('h3', null, opts.title);
            h.id = 'chat-people-title';
            modal.setAttribute('aria-labelledby', h.id);
            head.appendChild(h);
            const body = el('div', 'modal-body');
            let nameInput = null;
            if (opts.askName) {
                const g = el('div', 'form-group');
                const lab = el('label', 'form-label', 'Group name');
                lab.htmlFor = 'chat-group-name';
                nameInput = el('input', 'form-control');
                nameInput.id = 'chat-group-name';
                nameInput.maxLength = 80;
                nameInput.autocomplete = 'off';
                g.append(lab, nameInput);
                body.appendChild(g);
            }
            const lab2 = el('label', 'form-label', 'People');
            lab2.htmlFor = 'chat-people-q';
            const q = el('input', 'form-control');
            q.id = 'chat-people-q';
            q.type = 'search';
            q.autocomplete = 'off';
            q.placeholder = 'Search by username';
            const chips = el('div', 'chat-picked');
            const results = el('div', 'chat-people-results');
            const hint = el('p', 'text-secondary text-sm', searchHint());
            body.append(lab2, chips, q, results, hint);
            const foot = el('div', 'modal-footer');
            const cancel = button('btn btn-outline', 'Cancel');
            const ok = button('btn btn-primary', opts.action);
            foot.append(cancel, ok);
            box.append(head, body, foot);
            modal.appendChild(box);
            document.body.appendChild(modal);
            const most = Math.max(1, setting('max_group_members', 50) - 1 - (opts.present || 0));
            const exclude = new Set(opts.exclude || []);
            const refresh = () => {
                chips.replaceChildren();
                picked.forEach((p) => {
                    const c = el('span', 'chat-chip');
                    c.appendChild(avatar(p, true));
                    c.appendChild(el('span', 'chat-chip-name', p.username));
                    const x = button('chat-chip-x', null, 'x', `Remove ${p.username}`);
                    x.addEventListener('click', () => { picked.delete(p.id); refresh(); });
                    c.appendChild(x);
                    chips.appendChild(c);
                });
                ok.disabled = !picked.size || (nameInput && !nameInput.value.trim());
                Dialogs.unsaved(modal, picked.size > 0);
            };
            let seq = 0;
            let timer = null;
            const look = () => {
                clearTimeout(timer);
                timer = setTimeout(async () => {
                    const mine = ++seq;
                    let found = [];
                    let limited = false;
                    let lost = false;
                    try {
                        found = (await api('/chat/people?q=' + encodeURIComponent(q.value.trim()))).people || [];
                    } catch (e) { found = []; limited = lookupLimited(e); lost = lookupLost(e); }
                    if (mine !== seq) return;
                    const held = results.contains(document.activeElement);
                    results.replaceChildren();
                    if (lost) results.appendChild(lostNote(PEOPLE_LOST, look));
                    if (held) (results.querySelector('.chat-again') || q).focus();
                    found.filter((p) => !exclude.has(p.id)).forEach((p) => {
                        const r = button('chat-people-row');
                        r.appendChild(avatar(p, true));
                        r.appendChild(People.card(el('span', null, p.username), p));
                        if (picked.has(p.id)) r.classList.add('is-picked');
                        r.addEventListener('click', () => {
                            if (picked.has(p.id)) picked.delete(p.id);
                            else if (picked.size < most) picked.set(p.id, p);
                            else showToast(`A group holds at most ${setting('max_group_members', 50)} people.`, 'info');
                            r.classList.toggle('is-picked', picked.has(p.id));
                            refresh();
                        });
                        results.appendChild(r);
                    });
                    if (!results.children.length && q.value.trim()) {
                        results.appendChild(el('p', 'text-secondary text-sm', limited ? PEOPLE_LIMITED : 'Nobody found.'));
                    }
                }, 250);
            };
            q.addEventListener('input', look);
            if (nameInput) nameInput.addEventListener('input', refresh);
            const done = (v) => {
                modal.classList.remove('active');
                document.removeEventListener('keydown', onKey, true);
                setTimeout(() => modal.remove(), 0);
                resolve(v);
            };
            const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); done(null); } };
            document.addEventListener('keydown', onKey, true);
            cancel.addEventListener('click', () => done(null));
            ok.addEventListener('click', () => done({ name: nameInput ? nameInput.value.trim() : null, people: Array.from(picked.values()) }));
            modal.addEventListener('click', (e) => { if (Dialogs.backdropRelease(e, modal)) done(null); });
            refresh();
            modal.classList.add('active');
            (nameInput || q).focus();
        });
    }

    let opened = 0;                                   // how many times a conversation was opened on the page

    function openConversation(id) {
        opened += 1;
        S.wanted = null;                                          // whatever was, this is the one now
        S.activeId = id ? String(id) : null;
        try { sessionStorage.setItem('dockvault.chat.active', S.activeId || ''); } catch (_) {}
        renderList();
        if (pageView) pageView.show(S.activeId);
        renderDetail();
        setTimeout(() => { if (pageView && pageView.input && S.activeId) pageView.input.focus(); }, 0);
    }

    function renderHead() {
        const head = document.getElementById('chat-main-head');
        if (!head || Follow.hold(head, renderHead)) return;
        head.replaceChildren();
        const c = conv(S.activeId);
        if (!c) { head.hidden = true; return; }
        head.hidden = false;
        const others = (c.members || []).filter((p) => p.id !== String(S.me));
        // On a phone the list and the conversation take turns: back to the list.
        const back = button('chat-tool chat-back', null, 'chevron-left', 'Back to conversations');
        back.addEventListener('click', () => openConversation(null));
        head.appendChild(back);
        const av = el('div', 'chat-head-avatar');
        av.appendChild(conversationAvatar(c, true));
        const text = el('div', 'chat-head-text');
        const owner = c.kind === 'group' && c.role === 'owner';
        const title = owner ? button('chat-head-title is-editable', c.title || 'Conversation', null, null)
            : el('div', 'chat-head-title');
        if (!owner) {
            // The other person of a conversation between two is named here: their name opens their card.
            const name = el('span', 'chat-head-name', c.title || 'Conversation');
            title.appendChild(c.kind === 'direct' && others[0] ? People.card(name, others[0]) : name);
        }
        if (owner) {
            title.title = 'Rename the group';
            title.addEventListener('click', () => editTitle(c, title));
        }
        text.appendChild(title);
        let sub;
        if (c.kind === 'group') {
            const names = (c.members || []).filter((p) => p.id !== String(S.me)).map((p) => p.username);
            const words = `${(c.members || []).length} people · ` + (names.length > 3 ? names.slice(0, 3).join(', ') + ` and ${names.length - 3} more` : ['You'].concat(names).join(', '));
            sub = button('chat-head-sub is-link', words);
            sub.title = 'Show the people in this group';
            sub.addEventListener('click', () => { toggleDetail(true); renderHead(); renderDetail(); });
        } else if (others[0] && !others[0].active) {
            sub = el('div', 'chat-head-sub', 'Account no longer active');
        } else {
            sub = el('div', 'chat-head-sub');
            if (others[0]) {
                sub.dataset.presenceText = others[0].id;
                sub.textContent = presenceWords(others[0].id);
            }
        }
        text.appendChild(sub);
        const tools = el('div', 'chat-head-tools');
        callButtons(c).forEach((b) => tools.appendChild(b));
        if (callButtons(c).length) tools.appendChild(el('span', 'chat-head-sep'));
        const find = button('chat-tool', null, 'search', 'Search in this conversation');
        find.addEventListener('click', () => { if (pageView) pageView.openFind(); });
        const info = button('chat-tool' + (detailOpen() ? ' is-on' : ''), null, 'info', 'Details');
        info.setAttribute('aria-pressed', String(detailOpen()));
        info.addEventListener('click', () => { toggleDetail(); renderHead(); });
        const more = button('chat-tool', null, 'more-h', 'More options');
        more.setAttribute('aria-haspopup', 'menu');
        more.addEventListener('click', () => popMenu([
            { label: 'Open in a floating window', icon: 'window', run: () => openFloat(c.id) },
            { label: 'Copy link to this conversation', icon: 'link', run: () => copyLink(c) },
            { label: c.muted ? 'Unmute' : 'Mute', icon: 'bell', run: () => toggleMute(c) },
            owner && { label: 'Rename group', icon: 'edit', run: () => renameGroup(c) },
            owner && { label: 'Add people', icon: 'plus', run: () => addPeople(c) },
            c.kind === 'group' && { label: 'People in this group', icon: 'users', run: () => { toggleDetail(true); renderHead(); renderDetail(); } },
            { label: 'Delete chat for me…', icon: 'trash', danger: true, run: () => clearForMe(c) },
            c.kind === 'group' && { label: 'Leave group…', icon: 'log-out', danger: true, run: () => leaveGroup(c) },
        ], { anchor: more, alignEnd: true, opener: more }));
        tools.append(find, info, more);
        head.append(av, text, tools);
    }

    // The group's name, edited where it is shown: Enter keeps it, Escape (or leaving it unchanged) puts it back.
    function editTitle(c, node) {
        const input = el('input', 'chat-head-edit');
        input.value = c.title || '';
        input.maxLength = 80;
        input.autocomplete = 'off';
        input.setAttribute('aria-label', 'Group name');
        node.replaceWith(input);
        input.focus();
        input.select();
        let done = false;
        const finish = async (save) => {
            if (done) return;
            done = true;
            const v = input.value.trim();
            if (save && v && v !== c.title) {
                const ok = await renameGroup(c, v);
                if (ok) return;
            }
            renderHead();
            const again = document.querySelector('#chat-main-head .chat-head-title');
            if (again) again.focus();
        };
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); finish(true); }
            else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(false); }
        });
        input.addEventListener('blur', () => finish(true));
    }

    // Audio and video call buttons (static/js/calls.js), for a conversation between two people while calls are on.
    function callButtons(c) {
        if (!c || c.kind !== 'direct' || !window.Calls || !setting('calls', false)) return [];
        const other = (c.members || []).find((p) => p.id !== String(S.me));
        if (!other || !other.active) return [];
        const out = [];
        const cfg = window.Calls.config();
        const make = (kind) => {
            const b = button('chat-tool chat-call-btn', null, kind === 'video' ? 'video' : 'phone',
                kind === 'video' ? `Video call ${other.username}` : `Call ${other.username}`);
            b.dataset.call = kind;
            b.addEventListener('click', () => window.Calls.start(c.id, kind));
            return b;
        };
        if (!cfg || cfg.video !== false) out.push(make('video'));
        out.push(make('audio'));
        return out;
    }

    function callLength(len) {
        // Whole minutes past the first, so an hour never reads "1 h 60 min".
        const mins = Math.round(len / 60);
        return len < 60 ? `${len} s` : (mins < 60 ? `${mins} min` : `${Math.floor(mins / 60)} h ${mins % 60} min`);
    }

    function callLine(m) {
        const s = m.system || {};
        const call = s.call || {};
        const mine = String(s.actor) === String(S.me);
        const video = call.kind === 'video';
        const human = callLength(call.seconds || 0);
        let text;
        let tone = '';
        if (call.outcome === 'answered') text = `${video ? 'Video call' : 'Call'} · ${human}`;
        else if (call.outcome === 'missed' || call.outcome === 'busy') {
            text = mine ? `${s.targets && s.targets[0] && s.targets[0].username ? s.targets[0].username : 'They'} did not answer` : `Missed ${video ? 'video call' : 'call'}`;
            tone = mine ? '' : ' is-missed';
        } else if (call.outcome === 'declined') text = mine ? 'Call declined' : 'You declined a call';
        else if (call.outcome === 'cancelled') { text = mine ? 'Call cancelled' : `Missed ${video ? 'video call' : 'call'}`; tone = mine ? '' : ' is-missed'; }
        else text = 'Call not connected';
        const line = el('div', 'chat-call-line' + tone);
        line.dataset.seq = String(m.seq || '');
        const pill = el('div', 'chat-call-pill');
        const ic = el('span', 'chat-call-icon');
        ic.appendChild(icon(video ? 'video' : (tone ? 'phone-off' : 'phone'), 'icon-sm'));
        pill.appendChild(ic);
        const words = el('div', 'chat-call-words');
        words.appendChild(el('span', 'chat-call-text', text));
        const at = serverTime(m.created_at);
        if (!isNaN(at.getTime())) words.appendChild(el('span', 'chat-call-time', at.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })));
        pill.appendChild(words);
        const conversationId = m.conversation_id || S.activeId;
        if (window.Calls && setting('calls', false) && conversationId) {
            const again = button('chat-call-again', mine ? 'Call again' : 'Call back');
            again.addEventListener('click', () => window.Calls.start(conversationId, video ? 'video' : 'audio'));
            pill.appendChild(again);
        }
        line.appendChild(pill);
        return line;
    }

    // ------------------------------------------------------------------ conversation actions (header menu, details)

    async function renameGroup(c, value) {
        const v = value !== undefined ? value
            : await showPrompt('The new name, seen by everyone in the group.', `Rename "${titleOf(c)}"`,
                { defaultValue: c.title || '' });
        if (!v || !v.trim() || v.trim() === c.title) return false;
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}`, { method: 'PATCH', body: JSON.stringify({ title: v.trim() }) });
            putConversation(out.conversation);
            renderDetail();
            renderHead();
            return true;
        } catch (e) { showToast(e.message || 'The group was not renamed', 'error'); return false; }
    }

    async function addPeople(c) {
        const ids = (c.members || []).concat(c.invited || []).map((p) => p.id);
        const chosen = await choosePeople({ title: `Add people to "${titleOf(c)}"`, action: 'Add', exclude: ids,
            present: ids.length - 1 });
        if (!chosen) return;
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}/members`, {
                method: 'POST', body: JSON.stringify({ usernames: chosen.people.map((p) => p.username) }),
            });
            putConversation(out.conversation);
            renderDetail();
            renderHead();
            sayInvited(out, chosen.people);
        } catch (e) { showToast(e.message || 'Nobody was added', 'error'); }
    }

    async function toggleMute(c) {
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}`, { method: 'PATCH', body: JSON.stringify({ muted: !c.muted }) });
            putConversation(out.conversation);
            updateBadge();
            renderDetail();
            renderHead();
            showToast(out.conversation.muted ? 'Muted: no count or sound for this chat.' : 'Unmuted', 'info');
        } catch (e) { showToast(e.message || 'Not changed', 'error'); }
    }

    async function clearForMe(c) {
        // What was on the page as the question was asked: a message that arrives meanwhile stays.
        const seq = lastSeq(c.id) || c.last_seq || 0;
        const others = c.kind === 'direct' ? `${titleOf(c)} keeps` : 'The others keep';
        const ok = await showConfirm(`Everything said so far is removed from your view. ${others} the chat as it is, `
            + 'and it comes back to your list when someone writes in it again.',
            `Delete ${chatOf(c)} for you?`, null, 'Delete for me');
        if (!ok) return;
        try {
            await api(`/chat/conversations/${encodeURIComponent(c.id)}/clear`,
                { method: 'POST', body: JSON.stringify({ seq }) });
            forget(c.id);
            renderDetail();
            refreshListSoon();
        } catch (e) { showToast(e.message || 'Not deleted', 'error'); }
    }

    async function leaveGroup(c) {
        const ok = await showConfirm('You stop seeing this group and its messages. Someone in it can add you again.',
            `Leave "${titleOf(c)}"?`, null, 'Leave');
        if (!ok) return;
        try {
            await api(`/chat/conversations/${encodeURIComponent(c.id)}/leave`, { method: 'POST' });
            forget(c.id);
            renderDetail();
        } catch (e) { showToast(e.message || 'You did not leave', 'error'); }
    }

    // A link to the conversation, for the people in it: it opens the chat after their sign-in; anyone else is told
    // it is not one of theirs (nothing about it is shown).
    function copyLink(c) {
        copyText(`${location.origin}${location.pathname}#chat=${c.id}`);
    }

    // ------------------------------------------------------------------ who is online

    const PRESENCE_EVERY_MS = 55 * 1000;

    function presenceShown() {
        return !!(S.config && S.config.settings && S.config.settings.presence && S.config.show_online !== false);
    }

    async function heartbeat() {
        clearTimeout(S.presenceTimer);
        if (!S.ready || S.roomsOnly) return;
        S.presenceTimer = setTimeout(heartbeat, PRESENCE_EVERY_MS);
        if (!setting('presence', false)) { setOnline([]); return; }
        const who = S.me;
        try {
            const out = await api('/chat/presence', { method: 'POST' });
            // The account that asked is still the one signed in: an answer for the last one is not shown to the next.
            if (!S.ready || S.me !== who) return;
            if (S.config) {
                S.config.settings.presence = !!out.enabled;
                S.config.show_online = out.shown !== false;
            }
            setOnline(out.online || []);
        } catch (_) { /* a hint only: the next beat tries again */ }
    }

    function setOnline(ids) {
        const next = new Set(ids.map(String));
        const same = next.size === S.online.size && Array.from(next).every((i) => S.online.has(i));
        S.online = next;
        if (!same) paintPresence();
    }

    function isOnline(id) { return presenceShown() && S.online.has(String(id)); }

    // A dot on an avatar, kept in step by paintPresence without redrawing anything.
    function presenceDot(personId) {
        const d = el('span', 'chat-presence');
        d.dataset.presence = String(personId);
        d.setAttribute('aria-hidden', 'true');
        if (isOnline(personId)) d.classList.add('is-online');
        return d;
    }

    function paintPresence() {
        const on = presenceShown();
        document.querySelectorAll('.chat-presence[data-presence]').forEach((d) => {
            d.classList.toggle('is-online', on && S.online.has(d.dataset.presence));
            d.hidden = !on;
        });
        document.querySelectorAll('[data-presence-text]').forEach((n) => {
            n.textContent = presenceWords(n.dataset.presenceText);
        });
    }

    function presenceWords(id) {
        if (!presenceShown()) return 'Direct message';
        return S.online.has(String(id)) ? 'Online' : 'Offline';
    }

    // Whether anything of what a person does shows to others here: online, typing, or having read. "Hide when I am
    // online" hides them all, so it is offered while any one of them is on.
    function activityShown() {
        return setting('presence', false) || setting('typing_indicators', true) || setting('read_receipts', true);
    }

    // What the choice does, naming only what this vault shows at all.
    function showOnlineWords(show) {
        const what = [setting('presence', false) && 'when you are online',
            setting('typing_indicators', true) && 'when you type', setting('read_receipts', true) && 'what you have read'].filter(Boolean);
        const said = what.length > 1 ? `${what.slice(0, -1).join(', ')} and ${what[what.length - 1]}` : (what[0] || '');
        if (show) return `The people you may message now see ${said}.`;
        return `Nobody sees ${said}.` + (setting('presence', false) ? ' You do not see who is online either.' : '');
    }

    async function setShowOnline(show) {
        try {
            const out = await api('/chat/me', { method: 'PUT', body: JSON.stringify({ show_online: !!show }) });
            if (S.config) S.config.show_online = out.show_online !== false;
            showToast(showOnlineWords(out.show_online), 'info');
            heartbeat();
            paintPresence();
            renderHead();
        } catch (e) { showToast(e.message || 'Not changed', 'error'); }
    }

    function detailOpen() {
        const shell = document.querySelector('#chats-section .chat-shell');
        return !!(shell && !shell.classList.contains('detail-closed'));
    }

    function toggleDetail(force) {
        const shell = document.querySelector('#chats-section .chat-shell');
        if (!shell) return;
        const open = force !== undefined ? force : shell.classList.contains('detail-closed');
        if (open && vaultPanelOpen()) setVaultPanel(false);
        shell.classList.toggle('detail-closed', !open);
        try { localStorage.setItem('dockvault.chat.detail', open ? 'open' : 'closed'); } catch (_) {}
    }

    // After its people were changed here. A read that fails says nothing of the change, which is made: the list tells it.
    async function showPeopleNow(id) {
        const asked = ++S.asks;
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}`, { whenFree: true });
            putConversation(out.conversation, asked);
        } catch (_) { refreshListSoon(); }
        renderDetail();
    }

    function renderDetail() {
        if (!detail || Follow.hold(detail, renderDetail)) return;
        detail.replaceChildren();
        const c = conv(S.activeId);
        if (!c) return;
        const head = el('div', 'chat-detail-head');
        head.appendChild(el('h3', null, 'Details'));
        const close = button('chat-tool', null, 'x', 'Close details');
        close.addEventListener('click', () => { toggleDetail(false); renderHead(); });
        head.appendChild(close);
        detail.appendChild(head);

        if (c.kind === 'group') {
            const name = el('section', 'chat-detail-section');
            name.appendChild(el('h4', null, 'Group name'));
            const row = el('div', 'chat-detail-row');
            row.appendChild(el('span', 'chat-detail-value', c.title || ''));
            const rename = button('btn btn-ghost btn-sm', 'Rename', 'edit');
            rename.addEventListener('click', () => renameGroup(c));
            row.appendChild(rename);
            name.appendChild(row);
            detail.appendChild(name);
        }

        const people = el('section', 'chat-detail-section');
        const ph = el('div', 'chat-detail-row');
        ph.appendChild(el('h4', null, `People · ${(c.members || []).length}`));
        if (c.kind === 'group' && c.role === 'owner' && setting('groups', true)) {
            const add = button('btn btn-ghost btn-sm', 'Add', 'plus');
            add.addEventListener('click', () => addPeople(c));
            ph.appendChild(add);
        }
        people.appendChild(ph);
        const ul = el('ul', 'chat-members');
        (c.members || []).slice().sort((a, b) => (a.role === 'owner' ? -1 : 0) - (b.role === 'owner' ? -1 : 0) ||
            String(a.username).localeCompare(String(b.username))).forEach((p) => {
            const li = el('li', 'chat-member');
            const chip = el('span', 'chat-member-chip');
            chip.appendChild(People.chip({ id: p.id, username: p.username, photo: p.photo }, { small: true }));
            if (p.id !== String(S.me)) chip.appendChild(presenceDot(p.id));
            li.appendChild(chip);
            const tags = el('span', 'chat-member-tags');
            if (p.id === String(S.me)) tags.appendChild(el('span', 'chat-tag', 'You'));
            if (c.kind === 'group' && p.role === 'owner') tags.appendChild(el('span', 'chat-tag', 'Owner'));
            if (!p.active) tags.appendChild(el('span', 'chat-tag is-muted', 'Inactive'));
            li.appendChild(tags);
            if (c.kind === 'group' && c.role === 'owner' && p.id !== String(S.me)) {
                const rm = button('chat-tool', null, 'x', `Remove ${p.username}`);
                rm.addEventListener('click', async () => {
                    const ok = await showConfirm(`${p.username} stops seeing this group and its new messages.`,
                        `Remove ${p.username} from "${titleOf(c)}"?`, null, 'Remove');
                    if (!ok) return;
                    try {
                        await api(`/chat/conversations/${encodeURIComponent(c.id)}/members/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
                    } catch (e) { showToast(e.message || 'They were not removed', 'error'); return; }
                    await showPeopleNow(c.id);
                });
                li.appendChild(rm);
            }
            ul.appendChild(li);
        });
        // Whom the owner invited and who has not answered: told to the owner only.
        (c.invited || []).forEach((p) => {
            const li = el('li', 'chat-member is-invited');
            const chip = el('span', 'chat-member-chip');
            chip.appendChild(People.chip({ id: p.id, username: p.username }, { small: true }));
            li.appendChild(chip);
            const tags = el('span', 'chat-member-tags');
            tags.appendChild(el('span', 'chat-tag is-muted', 'Invited'));
            li.appendChild(tags);
            const back = button('chat-tool', null, 'x', `Withdraw the invitation of ${p.username}`);
            back.addEventListener('click', async () => {
                back.disabled = true;
                try {
                    await api(`/chat/conversations/${encodeURIComponent(c.id)}/members/${encodeURIComponent(p.id)}`,
                        { method: 'DELETE' });
                } catch (e) { showToast(e.message || 'The invitation was not withdrawn', 'error'); }
                await showPeopleNow(c.id);
            });
            li.appendChild(back);
            ul.appendChild(li);
        });
        people.appendChild(ul);
        detail.appendChild(people);

        const files = el('section', 'chat-detail-section');
        files.appendChild(el('h4', null, 'Files in this chat'));
        const fl = el('ul', 'chat-detail-files');
        thread(c.id).messages.slice().reverse().forEach((m) => {
            (m.files || []).forEach((f) => {
                if (!f.available) return;
                const li = el('li', 'chat-detail-file');
                const b = button('chat-detail-file-btn');
                b.appendChild(icon(fileIcon(f)));
                b.appendChild(el('span', 'chat-detail-file-name', f.name));
                b.title = 'Preview';
                b.addEventListener('click', () => previewFile(f.id));
                li.appendChild(b);
                fl.appendChild(li);
            });
        });
        if (!fl.children.length) fl.appendChild(el('li', 'text-secondary text-sm', 'None in the messages shown.'));
        files.append(fl);
        detail.appendChild(files);

        const acts = el('section', 'chat-detail-section chat-detail-actions');
        const mute = button('btn btn-outline btn-sm', c.muted ? 'Unmute' : 'Mute', 'bell');
        mute.addEventListener('click', () => toggleMute(c));
        const clear = button('btn btn-outline btn-sm', 'Delete chat for me', 'trash');
        clear.addEventListener('click', () => clearForMe(c));
        acts.append(mute, clear);
        if (c.kind === 'group') {
            const leave = button('btn btn-outline btn-sm chat-danger', 'Leave group', 'log-out');
            leave.addEventListener('click', () => leaveGroup(c));
            acts.appendChild(leave);
        }
        detail.appendChild(acts);
    }

    S.views.add({ changed(kind, id) {
        if ((kind === 'conversation' || kind === 'list') && (!id || id === S.activeId)) { renderHead(); renderDetail(); }
        if (kind === 'messages' && id === S.activeId) renderDetail();
    } });

    // ------------------------------------------------------------------ the floating window

    function floatEl() { return document.getElementById('chat-float'); }

    function buildFloat() {
        let f = floatEl();
        if (f) return f;
        f = el('section', 'chat-float');
        f.id = 'chat-float';
        f.setAttribute('aria-label', 'Chat');
        f.hidden = true;
        const bar = el('div', 'chat-float-bar');
        const title = el('button', 'chat-float-title');
        title.type = 'button';
        title.addEventListener('click', () => setMinimized(!S.float.minimized));
        const tools = el('div', 'chat-float-tools');
        const min = button('chat-tool', null, 'chevron-down', 'Minimise');
        min.classList.add('chat-float-min');
        min.addEventListener('click', () => setMinimized(!S.float.minimized));
        const dock = button('chat-tool', null, 'chevron-left', 'Back to Chats');
        dock.addEventListener('click', () => {
            const id = S.float.id;
            closeFloat();
            if (typeof navigateToSection === 'function') navigateToSection('chats');
            setTimeout(() => openConversation(id), 50);
        });
        const close = button('chat-tool', null, 'x', 'Close');
        close.addEventListener('click', () => closeFloat());
        tools.append(min, dock, close);
        bar.append(title, tools);
        const body = el('div', 'chat-float-body');
        f.append(bar, body);
        document.body.appendChild(f);
        S.floatView = new ConversationView(body, { compact: true });
        S.floatView.changed = (function (orig) {
            return function (kind, id) {
                orig.call(this, kind, id);
                if (kind === 'conversation' || kind === 'list') renderFloatTitle();
            };
        })(S.floatView.changed);
        return f;
    }

    function renderFloatTitle() {
        const f = floatEl();
        if (!f || !S.float) return;
        const c = conv(S.float.id);
        const t = f.querySelector('.chat-float-title');
        if (Follow.hold(t.parentElement, renderFloatTitle)) return;
        t.replaceChildren();
        if (c) {
            const others = (c.members || []).filter((p) => p.id !== String(S.me));
            if (c.kind === 'direct' && others[0]) t.appendChild(avatar(others[0], true));
            t.appendChild(el('span', 'chat-float-name', c.title || 'Conversation'));
            if (S.float.minimized && c.unread) t.appendChild(el('span', 'chat-item-count', String(c.unread)));
        }
        t.setAttribute('aria-expanded', String(!S.float.minimized));
        const min = f.querySelector('.chat-float-min');
        if (min) {
            min.replaceChildren(icon(S.float.minimized ? 'chevron-up' : 'chevron-down'));
            min.title = S.float.minimized ? 'Open' : 'Minimise';
            min.setAttribute('aria-label', min.title);
        }
    }

    function openFloat(id, minimized) {
        if (!id) return;
        const f = buildFloat();
        S.float = { id: String(id), minimized: !!minimized };
        saveFloat();
        f.hidden = false;
        f.classList.toggle('is-min', S.float.minimized);
        S.floatView.show(S.float.id);
        renderFloatTitle();
        if (!S.float.minimized) setTimeout(() => S.floatView.input.focus(), 0);
    }

    function setMinimized(min) {
        if (!S.float) return;
        S.float.minimized = !!min;
        saveFloat();
        const f = floatEl();
        f.classList.toggle('is-min', S.float.minimized);
        renderFloatTitle();
        if (!min) { S.floatView.scrollToEnd(); markRead(S.float.id); } else sayWaiting(S.float.id);
    }

    function closeFloat() {
        const f = floatEl();
        S.float = null;
        saveFloat();
        if (f) f.hidden = true;
        if (S.floatView) S.floatView.show(null);
    }

    function saveFloat() {
        try {
            if (S.float) sessionStorage.setItem(FLOAT_KEY, JSON.stringify(S.float));
            else sessionStorage.removeItem(FLOAT_KEY);
        } catch (_) { /* storage blocked: the window lasts until the page goes */ }
    }

    function restoreFloat() {
        let saved = null;
        try { saved = JSON.parse(sessionStorage.getItem(FLOAT_KEY) || 'null'); } catch (_) { saved = null; }
        if (saved && saved.id && conv(saved.id)) openFloat(saved.id, saved.minimized);
    }

    // ------------------------------------------------------------------ start, open, reset

    async function start() {
        if (S.ready || S.loading) return S.loading;
        if (!signedIn()) return null;
        S.loading = (async () => {
            let again = false;
            try {
                S.config = await api('/chat/config');
            } catch (e) {
                S.config = null;
                // The vault was busy: whether this account has chats is not known yet, and is asked again.
                again = askAgainForSession('chats', e, startLate);
            }
            const ok = !!(S.config && S.config.available);
            if (!again) navShow('chats', ok);
            // The item is decided: a page restored to the chat opens now, or the dashboard when it is not this account's.
            if (!again && typeof navDecided === 'function') { try { navDecided('chats'); } catch (_) {} }
            if (!ok && S.config && S.config.channels) {
                // The secure rooms' channels only: what a room's page shows of them.
                S.me = String(S.config.me);
                S.roomsOnly = true;
                S.ready = true;
                S.loading = null;
                return null;
            }
            if (!ok) { S.loading = null; return null; }
            S.me = String(S.config.me);
            S.ready = true;
            buildPage();
            const pref = (() => { try { return localStorage.getItem('dockvault.chat.detail'); } catch (_) { return null; } })();
            toggleDetail(pref !== 'closed' && window.innerWidth > 1180);
            const vaultPref = (() => { try { return localStorage.getItem(VAULT_KEY); } catch (_) { return null; } })();
            if (vaultPref === 'open') vaultPanelOnShow();
            await loadConversations();
            restoreFloat();
            heartbeat();
            S.loading = null;
            return null;
        })();
        return S.loading;
    }

    // Answered at last: the search box finds people and channels by the same answer (static/js/search.js).
    async function startLate() {
        await start();
        if (S.config && window.TopSearch) window.TopSearch.start();
    }

    async function openPage() {
        await start();
        if (!S.ready) return;
        buildPage();
        const before = opened;
        await loadConversations();
        // The list never came, and says so: what was asked for is opened by its Try again.
        if (S.listState === 'lost') return;
        // One was opened while the list was on its way: opening it again would take the cursor from where it is now.
        if (opened !== before && !S.wanted) return;
        let wanted = S.activeId;
        if (S.wanted) {
            const asked = S.wanted;
            S.wanted = null;
            if (conv(asked)) wanted = asked;
            else showToast('That conversation is not one of yours.', 'info');
        }
        if (!wanted) { try { wanted = sessionStorage.getItem('dockvault.chat.active') || null; } catch (_) { wanted = null; } }
        if (wanted && conv(wanted)) openConversation(wanted);
        else { renderList(); renderDetail(); }
    }

    // A copied link (#chat=<id>): the Chats page opens on it, when it is one of the person's conversations.
    function want(id) {
        S.wanted = /^[0-9a-f-]{36}$/i.test(String(id || '')) ? String(id).toLowerCase() : null;
    }

    // The answer: what the end of the session waits for (app.js logout), if anything.
    function reset() {
        // What was read is told, while the session still holds its token.
        const told = S.ready && typeof authToken !== 'undefined' && authToken ? sayAllWaiting() : null;
        S.reads.forEach((next) => clearTimeout(next.timer));
        S.reads = new Map();
        // No longer online, now rather than when the mark runs out (while the session still holds its token).
        clearTimeout(S.presenceTimer);
        S.presenceTimer = null;
        if (S.ready && typeof authToken !== 'undefined' && authToken) api('/chat/presence', { method: 'DELETE' }).catch(() => {});
        S.online = new Set();
        S.wanted = null;
        closeMenu(false);
        if (window.ChatEmoji) window.ChatEmoji.close();
        forgetThumbs();
        if (window.CSS && CSS.highlights) CSS.highlights.delete('chat-find');
        if (S.vaultWatch) { S.vaultWatch.disconnect(); S.vaultWatch = null; }
        S.ready = false;
        S.loading = null;
        S.config = null;
        S.me = null;
        S.conversations = [];
        S.invitations = [];
        S.answered = false;
        S.listState = null;
        S.away = false;
        S.byId = new Map();
        S.drafts = new Map();
        S.checking = new Set();
        S.threads = new Map();
        S.told = new Map();
        S.heard = new Map();
        S.asking.forEach((q) => clearTimeout(q.timer));
        S.asking = new Map();
        S.saying = new Map();
        S.behind = new Set();
        S.unseen = new Set();
        S.typing.forEach((m) => m.forEach((t) => clearTimeout(t)));
        S.typing = new Map();
        S.activeId = null;
        S.search = '';
        S.people = [];
        S.peopleLimited = false;
        S.channels = new Map();
        if (S.channelView) { S.channelView.destroy(); S.channelView = null; }
        forgetChannelPanel();               // a channel's files beside it, and their keys, go with the session
        S.roomsOnly = false;
        openedVaults.clear();
        forgetVaultPanel();
        typingSentAt.clear();
        // Nothing of the person who signed out stays on the page for the next one: their search, their chat's head.
        document.querySelectorAll('.chat-search').forEach((input) => { input.value = ''; });
        const head = document.getElementById('chat-main-head');
        if (head) head.replaceChildren();
        clearTimeout(S.listTimer);
        S.listTimer = null;
        try { sessionStorage.removeItem(FLOAT_KEY); sessionStorage.removeItem('dockvault.chat.active'); } catch (_) {}
        const f = floatEl();
        if (f) { if (S.floatView) S.floatView.destroy(); f.remove(); }
        S.float = null;
        S.floatView = null;
        if (pageView) { pageView.show(null); }
        const list = document.getElementById('chat-list');
        if (list) list.replaceChildren();
        if (detail) detail.replaceChildren();
        navShow('chats', false);
        updateBadge();
        return told;
    }

    window.addEventListener('dockvault:chat-invitation', () => { if (S.ready) refreshListSoon(); });
    window.addEventListener('dockvault:chat', (e) => { onNudge(e.detail).catch(() => {}); });
    function catchUpThreads() {
        if (!S.ready) return;
        // Someone with only their rooms' channels has no list of conversations to ask for (the server refuses it).
        if (!S.roomsOnly) {
            S.away = S.answered;
            const page = document.getElementById('chats-section');
            // The list never came: with it comes what the page was opened for.
            if (S.listState === 'lost' && page && page.classList.contains('active')) openPage();
            else loadConversations();
        }
        // What changed in a message that is on the page was told to no one either: the chat in view is read anew. Any
        // other is as it is opened, and gets here what is newer.
        const inView = new Set([...S.views].map((v) => v.id));
        S.threads.forEach((t, id) => {
            if (!t.loaded) return;
            loadThread(id, inView.has(id) ? { changed: true, anew: true } : { after: lastSeq(id) }).catch(() => {});
        });
        S.views.forEach((v) => { if (v.id && thread(v.id).lost) v.read(); });
    }
    window.addEventListener('dockvault:catch-up', catchUpThreads);
    // A message posted between the conversation's first load and the socket's subscription is told to no one: once
    // the socket opens (and has had a moment to subscribe), what is newer is asked again. Not on a line that was only
    // late: it missed nothing.
    window.addEventListener('dockvault:socket', (e) => {
        if (!e.detail || e.detail.state !== 'open' || e.detail.kept) return;
        setTimeout(catchUpThreads, 1500 + (e.detail.spread || 0));
    });
    // Back in front of the person: what shows is read, a room's channel too.
    function cameBack() {
        if (!S.ready) return;
        const shown = [S.channelView && S.channelView.id, S.floatView && S.floatView.id, S.activeId];
        new Set(shown).forEach((id) => {
            if (!id || !visibleIn(id)) return;
            askWaiting(id);
            if (readIn(id)) markRead(id);
        });
        askLeft();
        refreshOldList(true);
    }
    document.addEventListener('visibilitychange', cameBack);
    window.addEventListener('focus', cameBack);
    // Hidden, on a phone perhaps for good, or closed: what was read waits no longer.
    document.addEventListener('visibilitychange', () => { if (document.hidden) sayAllWaiting(); });
    window.addEventListener('pagehide', sayAllWaiting);
    // Used again after a while in which nobody touched the page (static/js/live.js).
    window.addEventListener('dockvault:front', cameBack);

    // Signed in (app.js showScreen): the side menu's item and its count, and a floating window left open in this tab.
    window.addEventListener('dockvault:signed-in', () => { start(); });

    // A secure room's channel in ``root`` (static/js/rooms.js): the room's answer for it, shown with the chat's own
    // conversation view. One at a time; null when the chat is not available to this account.
    async function mountChannel(root, channel) {
        await start();
        if (!S.ready || !root || !root.isConnected || !channel) return null;
        const id = String(channel.id);
        S.channels.set(id, Object.assign({}, S.channels.get(id) || {}, channel));
        S.byId.set(id, S.channels.get(id));
        // The conversation, and the room's files beside it.
        const parts = channelParts(root);
        if (S.channelView && S.channelView.root !== parts.conv) {
            S.channelView.destroy();
            S.channelView = null;
            forgetChannelPanel();
        }
        if (!S.channelView) S.channelView = new ConversationView(parts.conv, { vault: channelVaultHost(parts) });
        const view = S.channelView;
        view.channelInfo = null;
        view.show(id);
        let open = false;
        try { open = localStorage.getItem(CHANNEL_VAULT_KEY) === 'open'; } catch (_) { open = false; }
        forgetChannelPanel();               // the files of the channel shown, never the one before
        // Left open, it opens again beside the conversation, never as a phone's sheet over it (as in Chats).
        setChannelPanel(view, parts, open && window.innerWidth > 760 && setting('attachments', true), true);
        view.channelLoading = loadChannelInfo(view);
        return view;
    }

    // The Rooms page's word that a channel is not this person's any more (static/js/rooms.js): nothing of it is kept.
    function lost(id) {
        if (S.channels.has(String(id))) forget(id);
    }

    function unmountChannel() {
        if (!S.channelView) return;
        S.channelView.show(null);
        S.channelView.destroy();
        S.channelView = null;
        forgetChannelPanel();
    }

    // Whether a message would be lost with this page: one being written or changed in any conversation, files chosen
    // for it, or one the vault has not answered for. Not one in a room that was closed: it cannot be sent any more.
    // Only whether: nothing of it is kept once the session has ended (app.js logout).
    function unsent() {
        return [...S.drafts].some(([id, d]) => (!!d.text.trim() || d.files.length > 0 || editChanged(d))
                && !(conv(id) || {}).closed)
            || Array.from(S.threads.values()).some((t) => t.messages.some((m) => m._local));
    }

    // The texts behind that answer, each with where it belongs: for whoever writes as the session ends by itself
    // (static/js/kept-text.js), who copies them from the page that ended. Read before reset.
    function unsentTexts() {
        const texts = [];
        const add = (id, text) => {
            if (text && text.trim()) texts.push({ from: `Message: ${titleOf(conv(id) || {})}`, text });
        };
        S.drafts.forEach((d, id) => {
            if ((conv(id) || {}).closed) return;
            add(id, d.text);
            if (editChanged(d)) add(id, d.edit.text);
        });
        S.threads.forEach((t, id) => t.messages.forEach((m) => { if (m._local) add(id, m.text); }));
        return texts;
    }

    window.Chat = { start, openPage, reset, openFloat, openConversation, want, mountChannel, unmountChannel,
        visibleIn, readIn, leftUntold, unsent, unsentTexts, lost, _state: S,
        _acts: { send, editMessage, deleteMessage, emptied, loadThread, askSoon, markRead, openConversation } };

    // ------------------------------------------------------------------ for the search box (static/js/search.js)

    // The chat's answer for this account (GET /chat/config) once start has asked it: whether the chat serves it
    // (``available``) and whether its secure rooms' channels do (``channels``). Null until then.
    function config() { return S.config; }

    // A person the search box found (their id and username): their conversation with the caller, the one there is or
    // a new one (as the side search's result opens it), shown on the Chats page. Rejects with the server's words.
    async function messagePerson(userId, username) {
        await start();
        if (!S.ready || S.roomsOnly) throw new Error('Chats are not available to this account.');
        const out = await api('/chat/conversations', { method: 'POST', body: JSON.stringify(naming({ id: userId, username })) });
        putConversation(out.conversation);
        want(out.conversation.id);
        if (typeof navigateToSection === 'function') navigateToSection('chats');
        return out.conversation;
    }

    // Whether calls are offered to this account now: the chat's calls setting, and the calls' own answer once asked.
    function callsOffered() {
        if (!S.ready || S.roomsOnly || !window.Calls || !setting('calls', false)) return false;
        return !window.Calls.config() || window.Calls.available();
    }

    // An audio call to a person the search box found, from their conversation, as its head's call button starts one.
    async function callPerson(userId, username) {
        const c = await messagePerson(userId, username);
        if (window.Calls) window.Calls.start(c.id, 'audio');
        return c;
    }

    // What the chat shows of whether ``id`` is online: 'online' for someone it knows is (a partner online who shows
    // it, while presence is shown), else null. Nothing is known of anyone else: someone away, someone who hides it
    // and someone the caller may no longer message all look alike, so nothing is said of them.
    function presenceOf(id) {
        if (!S.ready || S.roomsOnly || !presenceShown()) return null;
        return S.online.has(String(id)) ? 'online' : null;
    }

    Object.assign(window.Chat, { config, messagePerson, callsOffered, callPerson, presenceOf });
})();
