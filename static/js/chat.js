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

    const S = {
        ready: false,
        loading: null,
        config: null,
        me: null,
        conversations: [],
        byId: new Map(),
        threads: new Map(),      // conversation id -> {messages: [], hasOlder, loaded, loading}
        typing: new Map(),       // conversation id -> Map(user id -> timer)
        activeId: null,          // the conversation open on the page
        views: new Set(),
        listTimer: null,
        search: '',
        searchSeq: 0,
        people: [],
        float: null,             // {id, minimized}
        floatView: null,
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

    function api(path, options) {
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function avatar(person, small) {
        return People.chip({ id: person.id, username: person.username }, { nameless: true, small: !!small });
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
        withdrawn: 'The message was deleted before the file arrived.',
        recipient_gone: 'The account is no longer active.',
        source_gone: 'The file is no longer there, or the sender can no longer read it.',
        no_room: 'There was no room for it in the main vault.',
        zk_required: 'Accounts here must use zero-knowledge vaults, which cannot receive files from a chat yet.',
        no_storage: 'There was no room for a main vault.',
        not_allowed: 'This account may not have a main vault.',
        interrupted: 'The delivery was cut short. Ask for it to be sent again.',
        error: 'The file could not be delivered.',
    };

    // ------------------------------------------------------------------ the store

    function conv(id) { return S.byId.get(String(id)) || null; }

    function thread(id) {
        const key = String(id);
        if (!S.threads.has(key)) S.threads.set(key, { messages: [], hasOlder: false, loaded: false, loading: null });
        return S.threads.get(key);
    }

    function setConversations(list) {
        S.conversations = list || [];
        S.byId = new Map(S.conversations.map((c) => [c.id, c]));
        updateBadge();
        emit('list');
    }

    // A conversation as one route answers it. Only the list's answer carries the last message and the unread count
    // (the others send null and 0), so those are kept from the list until it is read again.
    function putConversation(c) {
        if (!c) return;
        const at = S.conversations.findIndex((x) => x.id === c.id);
        if (at >= 0) {
            const was = S.conversations[at];
            S.conversations[at] = Object.assign({}, was, c, {
                last_message: c.last_message || was.last_message || null,
                unread: was.unread || 0,
            });
        } else S.conversations.unshift(c);
        S.byId.set(c.id, S.conversations[at >= 0 ? at : 0]);
        emit('conversation', c.id);
    }

    function mergeMessages(id, incoming, where) {
        const t = thread(id);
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
    }

    function emit(kind, id) {
        S.views.forEach((v) => { try { v.changed(kind, id); } catch (e) { console.error(e); } });
        if (kind === 'list' || kind === 'conversation') renderList();
    }

    function updateBadge() {
        const n = S.conversations.reduce((sum, c) => sum + (c.muted ? 0 : (c.unread || 0)), 0);
        const badge = document.getElementById('nav-chats-count');
        if (badge) {
            badge.hidden = !n;
            badge.textContent = n > 99 ? '99+' : String(n);
        }
        if (S.floatView) S.floatView.changed('conversation', S.floatView.id);
    }

    async function loadConversations() {
        try {
            const out = await api('/chat/conversations');
            setConversations(out.conversations || []);
        } catch (e) {
            if (e && e.status === 403) return;
            console.warn('Chats could not be read', e && e.message);
        }
    }

    function refreshListSoon() {
        clearTimeout(S.listTimer);
        S.listTimer = setTimeout(loadConversations, LIST_REFRESH_MS);
    }

    async function loadThread(id, opts) {
        const t = thread(id);
        if (t.loading) return t.loading;
        const o = opts || {};
        let path = `/chat/conversations/${encodeURIComponent(id)}/messages?limit=50`;
        if (o.before) path += `&before=${o.before}`;
        if (o.after != null) path += `&after=${o.after}`;
        t.loading = (async () => {
            try {
                const out = await api(path);
                if (out.conversation) putConversation(out.conversation);
                if (o.before) t.hasOlder = !!out.has_older;
                else if (o.after == null) t.hasOlder = !!out.has_older;
                mergeMessages(id, out.messages || [], o.after == null && !o.before ? 'replace' : 'merge');
                if (o.after != null && out.has_newer) {
                    t.loading = null;
                    const last = lastSeq(id);
                    return loadThread(id, { after: last });
                }
            } catch (e) {
                if (e && e.status === 404) forget(id);
                else throw e;
            } finally {
                t.loading = null;
            }
            return null;
        })();
        return t.loading;
    }

    function lastSeq(id) {
        const t = thread(id);
        let n = 0;
        t.messages.forEach((m) => { if (!m._local && m.seq > n) n = m.seq; });
        return n;
    }

    function forget(id) {
        const key = String(id);
        S.threads.delete(key);
        S.conversations = S.conversations.filter((c) => c.id !== key);
        S.byId.delete(key);
        if (S.activeId === key) S.activeId = null;
        if (S.float && S.float.id === key) closeFloat();
        emit('list');
        emit('gone', key);
    }

    async function markRead(id) {
        const c = conv(id);
        if (!c) return;
        const seq = lastSeq(id);
        if (!seq || seq <= (c.last_read_seq || 0)) {
            if (c.unread) { c.unread = 0; updateBadge(); renderList(); }
            return;
        }
        c.last_read_seq = seq;
        c.unread = 0;
        updateBadge();
        renderList();
        try {
            await api(`/chat/conversations/${encodeURIComponent(id)}/read`, { method: 'POST', body: JSON.stringify({ seq }) });
        } catch (_) { /* the next read marks it */ }
    }

    // ------------------------------------------------------------------ live updates

    async function onNudge(ev) {
        if (!S.ready || !ev) return;
        const id = String(ev.conversation_id || '');
        if (!id) return;
        const mine = S.me && String(ev.actor_id) === String(S.me);
        const kind = ev.chat_event;
        if (kind === 'typing') {
            if (!mine) showTyping(id, String(ev.actor_id));
            return;
        }
        if (kind === 'message') {
            clearTyping(id, String(ev.actor_id));
            const t = S.threads.get(id);
            if (t && t.loaded) await loadThread(id, { after: lastSeq(id) }).catch(() => {});
            refreshListSoon();
            if (!mine) notifyNew(id);
            return;
        }
        if (kind === 'update') {
            const t = S.threads.get(id);
            if (t && t.loaded) {
                if (ev.message_id) {
                    try {
                        const out = await api(`/chat/messages/${encodeURIComponent(ev.message_id)}`);
                        mergeMessages(id, [out.message], 'merge');
                    } catch (e) {
                        if (e && e.status === 404) {
                            t.messages = t.messages.filter((m) => m.id !== String(ev.message_id));
                            emit('messages', id);
                        }
                    }
                } else {
                    await loadThread(id).catch(() => {});
                }
            }
            refreshListSoon();
            return;
        }
        if (kind === 'read') {
            if (mine) { refreshListSoon(); return; }
            try {
                const out = await api(`/chat/conversations/${encodeURIComponent(id)}`);
                putConversation(out.conversation);
            } catch (_) { /* next change */ }
            return;
        }
        if (kind === 'members') {
            try {
                const out = await api(`/chat/conversations/${encodeURIComponent(id)}`);
                putConversation(out.conversation);
                const t = S.threads.get(id);
                if (t && t.loaded) await loadThread(id, { after: lastSeq(id) }).catch(() => {});
            } catch (e) {
                if (e && e.status === 404) forget(id);
            }
            refreshListSoon();
        }
    }

    function visibleIn(id) {
        if (document.hidden) return false;
        if (S.floatView && S.floatView.id === id && !S.float.minimized) return true;
        const page = document.getElementById('chats-section');
        return !!(page && page.classList.contains('active') && S.activeId === id);
    }

    function notifyNew(id) {
        if (visibleIn(id)) return;
        setTimeout(() => {
            const c = conv(id);
            if (!c || c.muted || !c.unread) return;
            const who = (c.last_message && c.last_message.sender_name) || c.title || 'someone';
            if (typeof showToast === 'function') {
                showToast(c.kind === 'group' ? `New message in ${c.title} from ${who}` : `New message from ${who}`, 'info');
            }
        }, LIST_REFRESH_MS + 300);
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
        const clientId = newClientId();
        const local = {
            _local: true, id: null, client_id: clientId, seq: 0, conversation_id: id, kind: 'text',
            sender_id: S.me, sender_name: currentUser.username, text, created_at: new Date().toISOString(),
            files: (e.files || []).map((f) => ({ id: 'local-' + f.file_id, name: f.name, size: f.size, state: 'sending' })),
            reply_to: e.replyTo ? { id: e.replyTo.id, text: e.replyTo.text, sender_name: e.replyTo.sender_name } : null,
            _state: 'sending',
        };
        const t = thread(id);
        t.messages.push(local);
        emit('messages', id);
        const body = { text, client_id: clientId };
        if (e.replyTo) body.reply_to = e.replyTo.id;
        if (e.files && e.files.length) {
            body.files = e.files.map((f) => ({ vault_id: f.vault_id, file_id: f.file_id }));
            body.vault_passwords = e.passwords || {};
        }
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}/messages`, {
                method: 'POST', body: JSON.stringify(body),
            });
            mergeMessages(id, [out.message], 'merge');
            const c = conv(id);
            if (c) { c.last_read_seq = Math.max(c.last_read_seq || 0, out.message.seq); }
            refreshListSoon();
            return true;
        } catch (err) {
            local._state = 'failed';
            local._error = (err && err.message) || 'Not sent';
            local._body = body;
            emit('messages', id);
            return false;
        }
    }

    async function retry(id, local) {
        if (!local || !local._body) return;
        local._state = 'sending';
        emit('messages', id);
        try {
            const out = await api(`/chat/conversations/${encodeURIComponent(id)}/messages`, {
                method: 'POST', body: JSON.stringify(local._body),
            });
            mergeMessages(id, [out.message], 'merge');
            refreshListSoon();
        } catch (err) {
            local._state = 'failed';
            local._error = (err && err.message) || 'Not sent';
            emit('messages', id);
        }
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
        try {
            const out = await api(`/chat/messages/${encodeURIComponent(message.id)}`, {
                method: 'PATCH', body: JSON.stringify({ text }),
            });
            mergeMessages(id, [out.message], 'merge');
            return true;
        } catch (err) {
            showToast(err.message || 'The message was not changed', 'error');
            return false;
        }
    }

    async function deleteMessage(id, message) {
        const own = String(message.sender_id) === String(S.me) && message.kind === 'text';
        const forAll = own && setting('allow_delete_for_everyone', true) && withinWindow(message, 'delete_window_minutes');
        let scope = 'me';
        if (forAll) {
            scope = await chooseDeleteScope();
            if (!scope) return;
        } else {
            const ok = await showConfirm('The message is removed from your view of this chat. The others still see it.',
                'Delete for you?', null, 'Delete for me');
            if (!ok) return;
        }
        try {
            await api(`/chat/messages/${encodeURIComponent(message.id)}/delete`, {
                method: 'POST', body: JSON.stringify({ scope }),
            });
            const t = thread(id);
            if (scope === 'me') t.messages = t.messages.filter((m) => m.id !== message.id);
            else {
                message.deleted = true;
                message.text = null;
                message.files = [];
            }
            emit('messages', id);
            refreshListSoon();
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

    // Delete for me, or for everyone: a small dialog of its own (the shared confirm offers one choice).
    function chooseDeleteScope() {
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
            body.appendChild(el('p', 'text-secondary',
                'Delete it for everyone, and the others see that a message was deleted; its text is removed from the ' +
                'server. Delete it for you, and only your view of this chat loses it.'));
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
            modal.addEventListener('click', (e) => { if (e.target === modal) done(null); });
            modal.classList.add('active');
            // The focus starts on Cancel: Enter on opening deletes nothing.
            cancel.focus();
        });
    }

    // ------------------------------------------------------------------ the conversation view

    class ConversationView {
        constructor(root, opts) {
            this.root = root;
            this.compact = !!(opts && opts.compact);
            this.id = null;
            this.replyTo = null;
            this.editing = null;
            this.files = [];
            this.passwords = {};
            this.stuckToBottom = true;
            this.nodes = new Map();
            this.build();
            S.views.add(this);
        }

        destroy() { S.views.delete(this); }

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
            this.scroller.append(this.older, this.list);
            this.typingLine = el('div', 'chat-typing');
            this.typingLine.setAttribute('aria-live', 'polite');
            this.composer = this.buildComposer();
            this.jump = button('chat-jump', null, 'chevron-down', 'Go to the newest message');
            this.jump.hidden = true;
            this.jump.addEventListener('click', () => this.scrollToEnd(true));
            r.append(this.empty, this.scroller, this.jump, this.typingLine, this.composer, this.announcer);
            this.scroller.addEventListener('scroll', () => {
                const s = this.scroller;
                this.stuckToBottom = s.scrollHeight - s.scrollTop - s.clientHeight < 48;
                this.jump.hidden = this.stuckToBottom;
                if (this.stuckToBottom && this.id) markRead(this.id);
            });
            this.show(null);
        }

        buildComposer() {
            const box = el('div', 'chat-composer');
            this.banner = el('div', 'chat-composer-banner');
            this.banner.hidden = true;
            this.chips = el('div', 'chat-chips');
            this.chips.hidden = true;
            const row = el('div', 'chat-composer-row');
            this.attach = button('chat-tool', null, 'plus', 'Attach files from your vaults');
            this.attach.addEventListener('click', () => this.pickFiles());
            this.input = el('textarea', 'chat-input');
            this.input.rows = 1;
            this.input.placeholder = 'Write a message';
            this.input.setAttribute('aria-label', 'Message');
            this.input.addEventListener('input', () => {
                this.autosize();
                if (this.id && this.input.value.trim() && !this.editing) typed(this.id);
                this.updateSend();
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
            this.sendBtn = button('chat-send', null, 'chevron-right', 'Send');
            this.sendBtn.addEventListener('click', () => this.sendNow());
            row.append(this.attach, this.input, this.sendBtn);
            this.counter = el('div', 'chat-counter');
            box.append(this.banner, this.chips, row, this.counter);
            return box;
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
            this.sendBtn.disabled = (!text && !this.files.length) || over;
            const left = most - this.input.value.length;
            this.counter.textContent = left < 200 ? `${left} characters left` : '';
            this.counter.classList.toggle('is-over', over);
            this.attach.hidden = !setting('attachments', true) || !!this.editing;
        }

        show(id) {
            this.id = id ? String(id) : null;
            this.replyTo = null;
            this.editing = null;
            this.files = [];
            this.passwords = {};
            this.input.value = '';
            this.nodes.clear();
            this.list.replaceChildren();
            this.renderBanner();
            this.renderChips();
            this.updateSend();
            this.autosize();
            const has = !!this.id;
            this.empty.hidden = has;
            this.scroller.hidden = !has;
            this.composer.hidden = !has;
            this.typingLine.hidden = !has;
            this.root.classList.toggle('is-empty', !has);
            if (!has) {
                this.empty.replaceChildren(icon('users', 'icon-lg'), el('p', 'chat-empty-title', 'No conversation open'),
                    el('p', 'text-secondary text-sm', 'Pick a conversation, or find someone to message.'));
                return;
            }
            this.stuckToBottom = true;
            const t = thread(this.id);
            if (t.loaded) this.render();
            loadThread(this.id).then(() => { this.render(); this.scrollToEnd(); }).catch((e) => {
                showToast((e && e.message) || 'The conversation could not be opened', 'error');
            });
            this.renderTyping();
        }

        changed(kind, id) {
            if (!this.id) return;
            if (kind === 'gone' && id === this.id) { this.show(null); return; }
            if (id && id !== this.id) return;
            if (kind === 'messages') this.render();
            else if (kind === 'typing') this.renderTyping();
            else if (kind === 'conversation') this.renderReceipts();
        }

        async loadOlder() {
            const t = thread(this.id);
            const first = t.messages.find((m) => !m._local);
            if (!first) return;
            const before = this.scroller.scrollHeight - this.scroller.scrollTop;
            this.older.disabled = true;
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

        render() {
            if (!this.id) return;
            const t = thread(this.id);
            const c = conv(this.id);
            this.older.hidden = !t.hasOlder;
            const wasAtEnd = this.stuckToBottom;
            // What had the focus in the list (a message's button), found again in the message's new node.
            const active = document.activeElement;
            let restore = null;
            if (active && this.list.contains(active)) {
                for (const [k, n] of this.nodes) {
                    if (n.contains(active)) { restore = { k, i: focusablesIn(n).indexOf(active) }; break; }
                }
            }
            const said = [];
            const frag = document.createDocumentFragment();
            const fresh = new Map();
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
                if (!this.nodes.has(key) && this.nodes.size) {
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
            this.list.replaceChildren(frag);
            if (restore) {
                const n = fresh.get(restore.k);
                const target = n && (focusablesIn(n)[restore.i] || focusablesIn(n)[0]);
                if (target) target.focus({ preventScroll: true });
            }
            if (said.length) this.announcer.textContent = said.join('. ');
            this.renderReceipts();
            if (wasAtEnd) this.scrollToEnd();
            else this.jump.hidden = false;
        }

        systemLine(m) {
            const s = m.system || {};
            if (s.event === 'call') return callLine(Object.assign({ conversation_id: this.id }, m));
            const who = s.actor_name || 'Someone';
            const names = (s.targets || []).map((x) => x.username || 'someone').join(', ');
            const text = {
                created: `${who} started the group “${s.title || ''}”`,
                renamed: `${who} named the group “${s.title || ''}”`,
                added: `${who} added ${names}`,
                removed: `${who} removed ${names}`,
                left: `${who} left`,
            }[s.event] || 'The conversation changed';
            const line = el('div', 'chat-system', text);
            line.dataset.seq = String(m.seq || '');
            return line;
        }

        bubble(m, c, grouped) {
            const mine = String(m.sender_id) === String(S.me);
            const row = el('div', 'chat-row' + (mine ? ' is-mine' : '') + (grouped ? ' is-grouped' : ''));
            if (m.id) row.dataset.messageId = m.id;
            if (m.seq) row.dataset.seq = String(m.seq);
            if (!mine) {
                const av = el('div', 'chat-avatar');
                if (!grouped) av.appendChild(avatar({ id: m.sender_id, username: m.sender_name || '?' }, true));
                row.appendChild(av);
            }
            const col = el('div', 'chat-col');
            if (!mine && !grouped && c && c.kind === 'group') col.appendChild(el('div', 'chat-sender', m.sender_name || 'Someone'));
            const bub = el('div', 'chat-bubble' + (m.deleted ? ' is-deleted' : '') + (m._state === 'failed' ? ' is-failed' : ''));
            if (m.reply_to && !m.deleted) bub.appendChild(this.quote(m.reply_to));
            if (m.deleted) {
                bub.appendChild(el('span', 'chat-deleted', mine ? 'You deleted this message' : 'This message was deleted'));
            } else if (m.text) {
                bub.appendChild(el('div', 'chat-text', m.text));
            }
            if (!m.deleted && m.files && m.files.length) {
                const files = el('div', 'chat-files');
                m.files.forEach((f) => files.appendChild(this.fileCard(f, mine)));
                bub.appendChild(files);
            }
            const meta = el('div', 'chat-meta');
            const at = serverTime(m.created_at);
            if (m.edited_at && !m.deleted) {
                const ed = el('span', 'chat-edited', 'edited');
                ed.title = 'Edited ' + serverTime(m.edited_at).toLocaleString();
                meta.appendChild(ed);
            }
            if (!isNaN(at.getTime())) {
                const t = el('time', 'chat-time', clock(at));
                t.dateTime = m.created_at;
                t.title = at.toLocaleString();
                meta.appendChild(t);
            }
            if (m._state === 'sending') meta.appendChild(el('span', 'chat-state', 'Sending'));
            if (mine && !m._local) meta.appendChild(el('span', 'chat-receipt'));
            bub.appendChild(meta);
            col.appendChild(bub);
            if (m._state === 'failed') {
                const fail = el('div', 'chat-failed');
                fail.appendChild(el('span', null, m._error || 'Not sent'));
                const again = button('chat-link', 'Try again');
                again.addEventListener('click', () => retry(this.id, m));
                const drop = button('chat-link', 'Discard');
                drop.addEventListener('click', () => discard(this.id, m));
                fail.append(again, drop);
                col.appendChild(fail);
            }
            row.appendChild(col);
            if (!m._local && !m.deleted) row.appendChild(this.actions(m, mine));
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
            const ic = el('span', 'chat-file-icon');
            ic.appendChild(icon(fileIcon(f), 'icon'));
            const text = el('div', 'chat-file-text');
            text.appendChild(el('span', 'chat-file-name', f.name || 'file'));
            const sub = el('span', 'chat-file-sub');
            if (f.state === 'pending' || f.state === 'sending') sub.textContent = mine ? 'Sending' : 'Arriving';
            else if (f.state === 'failed') sub.textContent = REASONS[f.reason] || REASONS.error;
            else sub.textContent = bytes(f.size) + (f.state === 'delivered' ? ' · in your Shared folder' : '');
            text.appendChild(sub);
            card.append(ic, text);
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
                const show = button('chat-file-btn', null, 'folder', f.state === 'delivered' ? 'Show in Shared' : 'Show in its vault');
                show.addEventListener('click', () => openFile(f.id, {}));
                acts.append(show);
                card.appendChild(acts);
            }
            return card;
        }

        actions(m, mine) {
            const bar = el('div', 'chat-actions');
            const reply = button('chat-act', null, 'chevron-left', 'Reply');
            reply.addEventListener('click', () => this.startReply(m));
            bar.appendChild(reply);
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
            return bar;
        }

        mayEdit(m) {
            return setting('allow_edit', true) && withinWindow(m, 'edit_window_minutes') && !!m.text;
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

        startReply(m) {
            this.editing = null;
            this.replyTo = m;
            this.renderBanner();
            this.input.focus();
        }

        startEdit(m) {
            this.replyTo = null;
            this.editing = m;
            this.files = [];
            this.renderChips();
            this.input.value = m.text || '';
            this.renderBanner();
            this.autosize();
            this.updateSend();
            this.input.focus();
            this.input.setSelectionRange(this.input.value.length, this.input.value.length);
        }

        cancelMode() {
            const wasEditing = !!this.editing;
            this.replyTo = null;
            this.editing = null;
            if (wasEditing) this.input.value = '';
            this.renderBanner();
            this.autosize();
            this.updateSend();
        }

        renderBanner() {
            const b = this.banner;
            b.replaceChildren();
            const m = this.editing || this.replyTo;
            b.hidden = !m;
            if (!m) return;
            const what = el('div', 'chat-banner-text');
            what.appendChild(el('strong', null, this.editing ? 'Editing your message' : `Replying to ${m.sender_name || 'someone'}`));
            if (this.replyTo) what.appendChild(el('span', null, m.text || (m.files && m.files.length ? 'Files' : '')));
            const x = button('chat-tool', null, 'x', this.editing ? 'Stop editing' : 'Stop replying');
            x.addEventListener('click', () => this.cancelMode());
            b.append(what, x);
        }

        renderChips() {
            const box = this.chips;
            box.replaceChildren();
            box.hidden = !this.files.length;
            this.files.forEach((f, i) => {
                const chip = el('span', 'chat-chip');
                chip.appendChild(icon(fileIcon(f), 'icon-sm'));
                chip.appendChild(el('span', 'chat-chip-name', f.name));
                chip.appendChild(el('span', 'chat-chip-size', bytes(f.size)));
                const x = button('chat-chip-x', null, 'x', `Remove ${f.name}`);
                x.addEventListener('click', () => { this.files.splice(i, 1); this.renderChips(); this.updateSend(); });
                chip.appendChild(x);
                box.appendChild(chip);
            });
            this.updateSend();
        }

        async pickFiles() {
            if (!window.ChatPicker) return;
            const most = setting('max_files_per_message', 10);
            const out = await window.ChatPicker.open({ max: most, already: this.files, passwords: this.passwords });
            if (!out) return;
            this.files = out.files;
            this.passwords = Object.assign({}, this.passwords, out.passwords);
            this.renderChips();
            this.input.focus();
        }

        async sendNow() {
            if (!this.id) return;
            const text = this.input.value.trim();
            if (this.editing) {
                if (!text) return;
                const m = this.editing;
                if (text === m.text) { this.cancelMode(); return; }
                this.sendBtn.disabled = true;
                if (await editMessage(this.id, m, text)) { this.input.value = ''; this.cancelMode(); }
                this.updateSend();
                return;
            }
            if (!text && !this.files.length) return;
            if (text.length > setting('max_message_length', 4000)) return;
            const extra = { replyTo: this.replyTo, files: this.files.slice(), passwords: Object.assign({}, this.passwords) };
            this.input.value = '';
            this.replyTo = null;
            this.files = [];
            this.renderBanner();
            this.renderChips();
            this.autosize();
            this.stuckToBottom = true;
            await send(this.id, text, extra);
        }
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

    // Vault passwords typed to preview a file sent from a password-protected vault, kept in this page until sign-out.
    const previewPasswords = new Map();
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
        if (!a.available) { showToast('This file is no longer there: it was deleted or moved to another vault.', 'info'); return; }
        if (typeof openFilePreview !== 'function') { openFile(attachmentId, { preview: true }); return; }
        let password = null;
        if (a.vault_has_password) {
            password = previewPasswords.get(a.vault_id)
                || ((typeof state !== 'undefined' && state.getRememberedVaultPassword) ? state.getRememberedVaultPassword(a.vault_id) : null);
            if (!password) {
                password = await showPrompt('The file is in a password-protected vault. Enter its password to preview it.',
                    `Unlock "${a.vault_name || 'vault'}"`, { password: true, placeholder: 'Vault password' });
                if (!password) return;
            }
            // Kept only once the vault takes it (its folder listed with it), so a wrong one is asked again next time.
            try {
                const where = a.folder_id ? `?folder_id=${encodeURIComponent(a.folder_id)}` : '';
                await api(`/vaults/${encodeURIComponent(a.vault_id)}/files${where}`, { headers: { 'X-Vault-Password': password } });
            } catch (e) {
                previewPasswords.delete(a.vault_id);
                // The vault's own answer (a wrong password, too many tries) says what happened.
                showToast((e && e.message) || 'That is not the vault’s password.', 'error');
                return;
            }
            previewPasswords.set(a.vault_id, password);
        }
        const inShared = a.folder_role === 'shared';
        const headers = { 'Authorization': `Bearer ${authToken}` };
        if (password) headers['X-Vault-Password'] = password;
        openFilePreview(a.file_id, a.name || 'file', a.mime || '', {
            vault: { id: a.vault_id, has_password: !!a.vault_has_password, type: 'standard' },
            password,
            size: a.size || 0,
            download: (a.size || 0) <= CHAT_DOWNLOAD_MAX ? () => downloadHere(a, headers) : null,
            go: {
                label: inShared ? 'Show in Shared' : 'Show in its vault',
                icon: 'folder',
                run: () => { if (window.MainVault) window.MainVault.reveal(a, { from: 'chats' }); },
            },
        });
    }

    // A browser download of a file opened from a chat, from the vault's download route (the same gates as a download
    // from the vault page).
    async function downloadHere(a, headers) {
        try {
            const resp = await fetch(`${API_BASE}/vaults/${encodeURIComponent(a.vault_id)}/files/${encodeURIComponent(a.file_id)}/download`, { headers });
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
            if (!a.available) { showToast('This file is no longer there: it was deleted or moved to another vault.', 'info'); return; }
            if (window.MainVault) window.MainVault.reveal(a, Object.assign({ from: 'chats' }, opts || {}));
        } catch (e) {
            showToast((e && e.message) || 'The file could not be opened', 'error');
        }
    }

    // ------------------------------------------------------------------ the page

    function page() { return document.getElementById('chats-section'); }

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
        head.appendChild(el('h2', 'chat-rail-title', 'Chats'));
        const newGroup = button('btn btn-outline btn-sm', 'New group', 'plus');
        newGroup.addEventListener('click', () => startGroup());
        head.appendChild(newGroup);
        const search = el('input', 'form-control chat-search');
        search.type = 'search';
        search.placeholder = 'Search conversations or people';
        search.setAttribute('aria-label', 'Search conversations or people');
        search.autocomplete = 'off';
        search.spellcheck = false;
        search.addEventListener('input', () => { S.search = search.value; renderList(); findPeople(); });
        const list = el('div', 'chat-list');
        list.setAttribute('role', 'listbox');
        list.setAttribute('aria-label', 'Conversations');
        list.id = 'chat-list';
        rail.append(head, search, list);

        const top = el('div', 'chat-main-head');
        top.id = 'chat-main-head';
        const body = el('div', 'chat-main-body');
        main.append(top, body);
        pageView = new ConversationView(body, {});
        renderHead();
    }

    function filteredConversations() {
        const q = S.search.trim().toLowerCase();
        if (!q) return S.conversations;
        return S.conversations.filter((c) => String(c.title || '').toLowerCase().includes(q) ||
            (c.members || []).some((p) => String(p.username || '').toLowerCase().includes(q)));
    }

    function renderList() {
        const list = document.getElementById('chat-list');
        if (!list) return;
        const convs = filteredConversations();
        // A conversation that had the focus keeps it through the redraw.
        const active = document.activeElement;
        const focusedId = active && list.contains(active) && active.dataset ? active.dataset.conversationId : null;
        list.replaceChildren();
        convs.forEach((c) => list.appendChild(listItem(c)));
        if (focusedId) {
            const again = Array.from(list.querySelectorAll('.chat-item')).find((n) => n.dataset.conversationId === focusedId);
            if (again) again.focus({ preventScroll: true });
        }
        const known = new Set();
        convs.forEach((c) => { if (c.kind === 'direct') (c.members || []).forEach((p) => known.add(p.id)); });
        const people = S.people.filter((p) => !known.has(p.id));
        if (S.search.trim() && people.length) {
            list.appendChild(el('div', 'chat-list-label', 'People'));
            people.forEach((p) => list.appendChild(personItem(p)));
        }
        if (!list.children.length) {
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
        const others = (c.members || []).filter((p) => p.id !== String(S.me));
        const av = el('div', 'chat-item-avatar');
        if (c.kind === 'group') {
            const g = el('span', 'chat-group-avatar');
            g.appendChild(icon('users', 'icon-sm'));
            av.appendChild(g);
        } else if (others[0]) av.appendChild(avatar(others[0]));
        const text = el('div', 'chat-item-text');
        const line1 = el('div', 'chat-item-line');
        line1.appendChild(el('span', 'chat-item-title', c.title || 'Conversation'));
        line1.appendChild(el('span', 'chat-item-time', listTime(c.last_message ? c.last_message.created_at : c.created_at)));
        const line2 = el('div', 'chat-item-line');
        line2.appendChild(el('span', 'chat-item-preview', preview(c)));
        if (c.muted) {
            const m = el('span', 'chat-item-muted', 'Muted');
            line2.appendChild(m);
        } else if (c.unread) {
            line2.appendChild(el('span', 'chat-item-count', c.unread > 99 ? '99+' : String(c.unread)));
        }
        text.append(line1, line2);
        item.append(av, text);
        const go = () => openConversation(c.id);
        item.addEventListener('click', go);
        item.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
        return item;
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
        av.appendChild(avatar(p));
        const text = el('div', 'chat-item-text');
        const l1 = el('div', 'chat-item-line');
        l1.appendChild(el('span', 'chat-item-title', p.username));
        const l2 = el('div', 'chat-item-line');
        l2.appendChild(el('span', 'chat-item-preview', p.contact ? 'Contact · start a conversation' : 'Start a conversation'));
        text.append(l1, l2);
        item.append(av, text);
        const go = () => startDirect(p.id);
        item.addEventListener('click', go);
        item.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
        return item;
    }

    let peopleTimer = null;
    function findPeople() {
        clearTimeout(peopleTimer);
        const q = S.search.trim();
        if (!q) { S.people = []; renderList(); return; }
        peopleTimer = setTimeout(async () => {
            const seq = ++S.searchSeq;
            try {
                const out = await api('/chat/people?q=' + encodeURIComponent(q));
                if (seq !== S.searchSeq) return;
                S.people = out.people || [];
            } catch (_) {
                if (seq !== S.searchSeq) return;
                S.people = [];
            }
            renderList();
        }, 250);
    }

    async function startDirect(userId) {
        try {
            const out = await api('/chat/conversations', { method: 'POST', body: JSON.stringify({ people: [userId] }) });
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
                method: 'POST', body: JSON.stringify({ title: chosen.name, people: chosen.people.map((p) => p.id) }),
            });
            putConversation(out.conversation);
            openConversation(out.conversation.id);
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
            };
            let seq = 0;
            let timer = null;
            q.addEventListener('input', () => {
                clearTimeout(timer);
                timer = setTimeout(async () => {
                    const mine = ++seq;
                    let found = [];
                    try { found = (await api('/chat/people?q=' + encodeURIComponent(q.value.trim()))).people || []; } catch (_) { found = []; }
                    if (mine !== seq) return;
                    results.replaceChildren();
                    found.filter((p) => !exclude.has(p.id)).forEach((p) => {
                        const r = button('chat-people-row');
                        r.appendChild(avatar(p, true));
                        r.appendChild(el('span', null, p.username));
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
                    if (!results.children.length && q.value.trim()) results.appendChild(el('p', 'text-secondary text-sm', 'Nobody found.'));
                }, 250);
            });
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
            modal.addEventListener('click', (e) => { if (e.target === modal) done(null); });
            refresh();
            modal.classList.add('active');
            (nameInput || q).focus();
        });
    }

    function openConversation(id) {
        S.activeId = id ? String(id) : null;
        try { sessionStorage.setItem('dockvault.chat.active', S.activeId || ''); } catch (_) {}
        renderList();
        if (pageView) pageView.show(S.activeId);
        renderDetail();
        setTimeout(() => { if (pageView && pageView.input && S.activeId) pageView.input.focus(); }, 0);
    }

    function renderHead() {
        const head = document.getElementById('chat-main-head');
        if (!head) return;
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
        if (c.kind === 'group') {
            const g = el('span', 'chat-group-avatar');
            g.appendChild(icon('users', 'icon-sm'));
            av.appendChild(g);
        } else if (others[0]) av.appendChild(avatar(others[0]));
        const text = el('div', 'chat-head-text');
        text.appendChild(el('div', 'chat-head-title', c.title || 'Conversation'));
        const sub = c.kind === 'group' ? `${(c.members || []).length} people` : (others[0] && !others[0].active ? 'Account no longer active' : 'Direct message');
        text.appendChild(el('div', 'chat-head-sub', sub));
        const tools = el('div', 'chat-head-tools');
        callButtons(c).forEach((b) => tools.appendChild(b));
        const detach = button('chat-tool', null, 'copy', 'Open in a floating window');
        detach.addEventListener('click', () => openFloat(c.id));
        const info = button('chat-tool' + (detailOpen() ? ' is-on' : ''), null, 'info', 'Details');
        info.addEventListener('click', () => { toggleDetail(); renderHead(); });
        tools.append(detach, info);
        head.append(av, text, tools);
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

    function callLine(m) {
        const s = m.system || {};
        const call = s.call || {};
        const mine = String(s.actor) === String(S.me);
        const video = call.kind === 'video';
        const len = call.seconds || 0;
        // Whole minutes past the first, so an hour never reads "1 h 60 min".
        const mins = Math.round(len / 60);
        const human = len < 60 ? `${len} s` : (mins < 60 ? `${mins} min` : `${Math.floor(mins / 60)} h ${mins % 60} min`);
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

    function detailOpen() {
        const shell = document.querySelector('#chats-section .chat-shell');
        return !!(shell && !shell.classList.contains('detail-closed'));
    }

    function toggleDetail(force) {
        const shell = document.querySelector('#chats-section .chat-shell');
        if (!shell) return;
        const open = force !== undefined ? force : shell.classList.contains('detail-closed');
        shell.classList.toggle('detail-closed', !open);
        try { localStorage.setItem('dockvault.chat.detail', open ? 'open' : 'closed'); } catch (_) {}
    }

    function renderDetail() {
        if (!detail) return;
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
            rename.addEventListener('click', async () => {
                const v = await showPrompt('The new name, seen by everyone in the group.', 'Rename group', { defaultValue: c.title || '' });
                if (!v || !v.trim() || v.trim() === c.title) return;
                try {
                    const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}`, { method: 'PATCH', body: JSON.stringify({ title: v.trim() }) });
                    putConversation(out.conversation);
                    renderDetail();
                } catch (e) { showToast(e.message || 'The group was not renamed', 'error'); }
            });
            row.appendChild(rename);
            name.appendChild(row);
            detail.appendChild(name);
        }

        const people = el('section', 'chat-detail-section');
        const ph = el('div', 'chat-detail-row');
        ph.appendChild(el('h4', null, `People · ${(c.members || []).length}`));
        if (c.kind === 'group' && c.role === 'owner') {
            const add = button('btn btn-ghost btn-sm', 'Add', 'plus');
            add.addEventListener('click', async () => {
                const ids = (c.members || []).map((p) => p.id);
                const chosen = await choosePeople({ title: 'Add people', action: 'Add', exclude: ids, present: ids.length - 1 });
                if (!chosen) return;
                try {
                    const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}/members`, {
                        method: 'POST', body: JSON.stringify({ people: chosen.people.map((p) => p.id) }),
                    });
                    putConversation(out.conversation);
                    renderDetail();
                } catch (e) { showToast(e.message || 'Nobody was added', 'error'); }
            });
            ph.appendChild(add);
        }
        people.appendChild(ph);
        const ul = el('ul', 'chat-members');
        (c.members || []).slice().sort((a, b) => (a.role === 'owner' ? -1 : 0) - (b.role === 'owner' ? -1 : 0) ||
            String(a.username).localeCompare(String(b.username))).forEach((p) => {
            const li = el('li', 'chat-member');
            li.appendChild(People.chip({ id: p.id, username: p.username }, { small: true }));
            const tags = el('span', 'chat-member-tags');
            if (p.id === String(S.me)) tags.appendChild(el('span', 'chat-tag', 'You'));
            if (c.kind === 'group' && p.role === 'owner') tags.appendChild(el('span', 'chat-tag', 'Owner'));
            if (!p.active) tags.appendChild(el('span', 'chat-tag is-muted', 'Inactive'));
            li.appendChild(tags);
            if (c.kind === 'group' && c.role === 'owner' && p.id !== String(S.me)) {
                const rm = button('chat-tool', null, 'x', `Remove ${p.username}`);
                rm.addEventListener('click', async () => {
                    const ok = await showConfirm(`${p.username} stops seeing this group and its new messages.`, 'Remove from group?', null, 'Remove');
                    if (!ok) return;
                    try {
                        await api(`/chat/conversations/${encodeURIComponent(c.id)}/members/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
                        const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}`);
                        putConversation(out.conversation);
                        renderDetail();
                    } catch (e) { showToast(e.message || 'They were not removed', 'error'); }
                });
                li.appendChild(rm);
            }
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
        mute.addEventListener('click', async () => {
            try {
                const out = await api(`/chat/conversations/${encodeURIComponent(c.id)}`, { method: 'PATCH', body: JSON.stringify({ muted: !c.muted }) });
                putConversation(out.conversation);
                updateBadge();
                renderDetail();
            } catch (e) { showToast(e.message || 'Not changed', 'error'); }
        });
        const clear = button('btn btn-outline btn-sm', 'Delete chat for me', 'trash');
        clear.addEventListener('click', async () => {
            const ok = await showConfirm('Everything said so far is removed from your view. The others keep the chat as it is, and it comes back to your list when someone writes in it again.', 'Delete chat for you?', null, 'Delete for me');
            if (!ok) return;
            try {
                await api(`/chat/conversations/${encodeURIComponent(c.id)}/clear`, { method: 'POST' });
                S.threads.delete(c.id);
                forget(c.id);
                renderDetail();
            } catch (e) { showToast(e.message || 'Not deleted', 'error'); }
        });
        acts.append(mute, clear);
        if (c.kind === 'group') {
            const leave = button('btn btn-outline btn-sm chat-danger', 'Leave group', 'logout');
            leave.addEventListener('click', async () => {
                const ok = await showConfirm('You stop seeing this group and its messages. Someone in it can add you again.', 'Leave group?', null, 'Leave');
                if (!ok) return;
                try {
                    await api(`/chat/conversations/${encodeURIComponent(c.id)}/leave`, { method: 'POST' });
                    forget(c.id);
                    renderDetail();
                } catch (e) { showToast(e.message || 'You did not leave', 'error'); }
            });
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
        if (!min) { S.floatView.scrollToEnd(); markRead(S.float.id); }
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
            const nav = document.getElementById('nav-chats');
            try {
                S.config = await api('/chat/config');
            } catch (_) {
                S.config = null;
            }
            const ok = !!(S.config && S.config.available);
            if (nav) nav.style.display = ok ? 'flex' : 'none';
            if (typeof reconcileNavGroupLabels === 'function') { try { reconcileNavGroupLabels(); } catch (_) {} }
            // The item is decided: a page restored to the chat opens now, or the dashboard when it is not this account's.
            if (typeof navDecided === 'function') { try { navDecided('chats'); } catch (_) {} }
            if (!ok) { S.loading = null; return null; }
            S.me = String(S.config.me);
            S.ready = true;
            buildPage();
            const pref = (() => { try { return localStorage.getItem('dockvault.chat.detail'); } catch (_) { return null; } })();
            toggleDetail(pref !== 'closed' && window.innerWidth > 1180);
            await loadConversations();
            restoreFloat();
            S.loading = null;
            return null;
        })();
        return S.loading;
    }

    async function openPage() {
        await start();
        if (!S.ready) return;
        buildPage();
        await loadConversations();
        let wanted = S.activeId;
        if (!wanted) { try { wanted = sessionStorage.getItem('dockvault.chat.active') || null; } catch (_) { wanted = null; } }
        if (wanted && conv(wanted)) openConversation(wanted);
        else { renderList(); renderDetail(); }
    }

    function reset() {
        S.ready = false;
        S.loading = null;
        S.config = null;
        S.me = null;
        S.conversations = [];
        S.byId = new Map();
        S.threads = new Map();
        S.typing.forEach((m) => m.forEach((t) => clearTimeout(t)));
        S.typing = new Map();
        S.activeId = null;
        S.search = '';
        S.people = [];
        previewPasswords.clear();
        typingSentAt.clear();
        // Nothing of the person who signed out stays on the page for the next one: their search, their chat's head.
        document.querySelectorAll('.chat-search').forEach((input) => { input.value = ''; });
        const head = document.getElementById('chat-main-head');
        if (head) head.replaceChildren();
        clearTimeout(S.listTimer);
        try { sessionStorage.removeItem(FLOAT_KEY); sessionStorage.removeItem('dockvault.chat.active'); } catch (_) {}
        const f = floatEl();
        if (f) { if (S.floatView) S.floatView.destroy(); f.remove(); }
        S.float = null;
        S.floatView = null;
        if (pageView) { pageView.show(null); }
        const list = document.getElementById('chat-list');
        if (list) list.replaceChildren();
        if (detail) detail.replaceChildren();
        const nav = document.getElementById('nav-chats');
        if (nav) nav.style.display = 'none';
        updateBadge();
    }

    window.addEventListener('dockvault:chat', (e) => { onNudge(e.detail).catch(() => {}); });
    window.addEventListener('dockvault:catch-up', () => {
        if (!S.ready) return;
        loadConversations();
        S.threads.forEach((t, id) => { if (t.loaded) loadThread(id, { after: lastSeq(id) }).catch(() => {}); });
    });
    document.addEventListener('visibilitychange', () => {
        if (document.hidden || !S.ready) return;
        const id = (S.float && !S.float.minimized) ? S.float.id : S.activeId;
        if (id && visibleIn(id)) markRead(id);
    });

    // Signed in (app.js showScreen): the side menu's item and its count, and a floating window left open in this tab.
    window.addEventListener('dockvault:signed-in', () => { start(); });

    window.Chat = { start, openPage, reset, openFloat, openConversation, _state: S };
})();
