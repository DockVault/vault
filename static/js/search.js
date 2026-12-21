/*
 * The search box at the top of the web app (GET /search, app/api/search_router.py): the people one may message, and
 * the channels of one's own secure rooms. It is offered to an account the chat or the secure rooms serve, as the
 * chat's answer says (static/js/chat.js config); the server decides what is found, and refuses anyone else.
 *
 * Keyboard: Ctrl+K (Cmd+K on a Mac) puts the cursor in the box, from a text field too, unless a dialog or a
 * full-screen call is showing. No single key does: a page's own keys, and words spoken to the computer as typed
 * keys, would set it off (WCAG 2.1.4). The arrows move through the results, Enter opens one, Escape closes them and
 * then leaves the box. Closing the list drops a search still waiting. A person opens a small card (their name, whether the
 * chat shows them online, Message, and Call where calls are on); a channel opens its room on it. When the lookup's
 * limits leave people out of an answer, the list says so. On a phone the box is a button that opens a field across
 * the top bar.
 *
 * Built with createElement and textContent only: nothing the server sends is parsed as markup.
 */
(function () {
    'use strict';

    const WAIT_MS = 200;
    const PHONE = '(max-width: 640px)';
    // On a Mac the shortcut is Cmd+K: Ctrl+K there deletes to the end of the line in a text field.
    const MAC = /Mac|iPhone|iPad|iPod/.test(navigator.platform || '')
        || !!(navigator.userAgentData && navigator.userAgentData.platform === 'macOS');

    const T = {
        people: false,       // people are searched (the chat serves this account)
        channels: false,     // the channels of its rooms are searched
        generation: 0,       // a new one at each sign-out: an answer asked for before it is dropped
        seq: 0,
        timer: null,
        items: [],           // the results shown, in order: {kind: 'person' | 'channel', data, node}
        active: -1,
        card: null,          // the person's card open, {modal, back, watch}
    };

    // ------------------------------------------------------------------ small helpers

    function $(id) { return document.getElementById(id); }

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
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

    function button(cls, label, iconName) {
        const b = el('button', cls);
        b.type = 'button';
        if (iconName) b.appendChild(icon(iconName));
        if (label) b.appendChild(el('span', null, label));
        return b;
    }

    function toast(text, kind) {
        if (typeof showToast === 'function') showToast(text, kind || 'error');
    }

    function root() { return $('topsearch'); }
    function input() { return $('topsearch-input'); }
    function list() { return $('topsearch-results'); }

    function phone() { return !!(window.matchMedia && window.matchMedia(PHONE).matches); }

    // A temporary credential's session, which the server refuses too: the box is never offered to it.
    function temporary() {
        try {
            /* global isScopedTemp, sessionAccess */
            if (typeof isScopedTemp !== 'undefined' && isScopedTemp) return true;
            if (typeof sessionAccess !== 'undefined' && sessionAccess && sessionAccess.is_temp_session) return true;
        } catch (_) { /* not signed in yet */ }
        return false;
    }

    // A dialog is open (one of the app's, or a person's card), or a call fills the window (a group call's stage is
    // not marked modal): their keys are their own.
    function dialogOpen() {
        return Array.from(document.querySelectorAll('.modal.active, [aria-modal="true"], .call-stage:not(.is-mini)'))
            .some((d) => !d.hidden && d.getClientRects().length > 0);
    }

    function shortcut(e) {
        if (e.shiftKey || !(e.key === 'k' || e.key === 'K')) return false;
        return MAC ? (e.metaKey && !e.ctrlKey) : (e.ctrlKey && !e.metaKey);
    }

    // ------------------------------------------------------------------ who is offered the box

    async function start() {
        const generation = T.generation;
        if (!window.Chat || typeof window.Chat.start !== 'function') return;
        try { await window.Chat.start(); } catch (_) { /* the chat's answer decides, below */ }
        if (generation !== T.generation) return;
        const cfg = typeof window.Chat.config === 'function' ? window.Chat.config() : null;
        T.people = !!(cfg && cfg.available);
        T.channels = !!(cfg && cfg.channels);
        show(!temporary() && (T.people || T.channels));
    }

    function show(on) {
        const box = root();
        if (!box) return;
        box.hidden = !on;
        if (!on) { closeResults(); closeCard(false); openPhone(false); return; }
        const words = T.people && T.channels ? 'Search people and channels'
            : (T.people ? 'Search people' : 'Search channels');
        input().placeholder = words;
        input().setAttribute('aria-label', words);
        $('topsearch-open').setAttribute('aria-label', words);
        $('topsearch-open').title = words;
    }

    function reset() {
        T.generation += 1;
        T.seq += 1;
        clearTimeout(T.timer);
        T.people = false;
        T.channels = false;
        if (input()) input().value = '';
        show(false);
    }

    // ------------------------------------------------------------------ the box

    function focusBox() {
        if (!root() || root().hidden) return;
        if (phone()) openPhone(true);
        input().focus();
        input().select();
    }

    // On a phone: the button opens the field across the top bar, and Close (or Escape) folds it back.
    function openPhone(on) {
        const box = root();
        if (!box) return;
        box.classList.toggle('is-open', !!on);
        $('topsearch-open').setAttribute('aria-expanded', on ? 'true' : 'false');
        if (!on && phone()) closeResults();
    }

    // A search still waiting is dropped: its answer would open the list again after the person left it.
    function cancel() {
        clearTimeout(T.timer);
        T.timer = null;
        T.seq += 1;
    }

    function leaveBox() {
        closeResults();
        openPhone(false);
        input().blur();
        if (phone()) $('topsearch-open').focus();
    }

    function onInput() {
        clearTimeout(T.timer);
        const q = input().value.trim();
        if (!q) { T.seq += 1; closeResults(); return; }
        T.timer = setTimeout(() => ask(q), WAIT_MS);
    }

    async function ask(q) {
        const seq = ++T.seq;
        const generation = T.generation;
        let out;
        try {
            out = await apiRequest('/search?q=' + encodeURIComponent(q), { silent: true });
        } catch (e) {
            if (!current(seq, generation, q)) return;
            render(null, (e && e.message) || 'The search could not be done.');
            return;
        }
        if (!current(seq, generation, q)) return;
        render(out || {}, null);
    }

    // An answer is shown only while it is still the one asked for, for the text in the box, and the person has not
    // left the box (a person's card open keeps it).
    function current(seq, generation, q) {
        if (seq !== T.seq || generation !== T.generation) return false;
        if (input().value.trim() !== q) return false;
        return document.activeElement === input() || !!T.card;
    }

    // ------------------------------------------------------------------ the results

    function render(out, error) {
        const box = list();
        box.replaceChildren();
        T.items = [];
        T.active = -1;
        if (error) {
            box.appendChild(el('div', 'topsearch-empty', error));
        } else {
            const people = (T.people && out.people) || [];
            const channels = (T.channels && out.channels) || [];
            const limited = T.people && out.people_limited === true;
            if (people.length) group(box, 'People', people.map((p) => ({ kind: 'person', data: p })));
            if (channels.length) group(box, 'Channels', channels.map((c) => ({ kind: 'channel', data: c })));
            if (!T.items.length && (!limited || T.channels)) {
                box.appendChild(el('div', 'topsearch-empty', limited ? 'No channel found.' : nothingFound()));
            }
            if (limited) {
                box.appendChild(el('div', 'topsearch-empty topsearch-limited',
                    'Too many searches for people just now: try again in a minute.'));
            }
            if (T.channels && out.channels_limited === true) {
                // One search opens so many channel names at most: more of the name finds the others.
                box.appendChild(el('div', 'topsearch-empty topsearch-cut',
                    'Only your newest channels were searched: type more of the name to find others.'));
            }
        }
        box.hidden = false;
        input().setAttribute('aria-expanded', 'true');
        if (T.items.length) move(0);
        else input().removeAttribute('aria-activedescendant');
    }

    function nothingFound() {
        if (T.people && T.channels) return 'Nobody and no channel found.';
        return T.people ? 'Nobody found.' : 'No channel found.';
    }

    function group(box, title, entries) {
        const g = el('div', 'topsearch-group');
        g.setAttribute('role', 'group');
        const head = el('div', 'topsearch-group-title', title);
        head.id = 'topsearch-group-' + title.toLowerCase();
        head.setAttribute('role', 'presentation');
        g.setAttribute('aria-labelledby', head.id);
        g.appendChild(head);
        entries.forEach((entry) => {
            const node = entry.kind === 'person' ? personRow(entry.data) : channelRow(entry.data);
            const index = T.items.length;
            node.id = 'topsearch-option-' + index;
            node.setAttribute('role', 'option');
            node.setAttribute('aria-selected', 'false');
            node.dataset.kind = entry.kind;
            node.addEventListener('click', () => { move(index); choose(index); });
            node.addEventListener('mousemove', () => { if (T.active !== index) move(index); });
            entry.node = node;
            T.items.push(entry);
            g.appendChild(node);
        });
        box.appendChild(g);
    }

    function personRow(p) {
        const row = el('div', 'topsearch-item');
        const av = el('span', 'topsearch-item-avatar');
        if (window.People) av.appendChild(People.chip({ id: p.id, username: p.username, photo: p.photo }, { nameless: true, small: true }));
        const text = el('span', 'topsearch-item-text');
        text.appendChild(el('span', 'topsearch-item-title', p.username));
        const sub = presenceWords(p) || (p.contact ? 'Contact' : '');
        if (sub) text.appendChild(el('span', 'topsearch-item-sub', sub));
        row.append(av, text);
        return row;
    }

    function channelRow(c) {
        const row = el('div', 'topsearch-item');
        const av = el('span', 'topsearch-item-avatar topsearch-hash');
        av.appendChild(icon('hash'));
        const text = el('span', 'topsearch-item-text');
        text.appendChild(el('span', 'topsearch-item-title', c.title || 'Channel'));
        const bits = [c.room || 'Room'];
        if (c.internal_only) bits.push('Internal');
        if (c.closed) bits.push('Closed');
        text.appendChild(el('span', 'topsearch-item-sub', bits.join(' · ')));
        row.append(av, text);
        return row;
    }

    function presenceWords(p) {
        const state = window.Chat && typeof window.Chat.presenceOf === 'function' ? window.Chat.presenceOf(p.id) : null;
        return state === 'online' ? 'Online' : '';
    }

    function move(index) {
        if (!T.items.length) return;
        const i = Math.max(0, Math.min(T.items.length - 1, index));
        T.items.forEach((entry, j) => {
            entry.node.classList.toggle('is-active', j === i);
            entry.node.setAttribute('aria-selected', j === i ? 'true' : 'false');
        });
        T.active = i;
        input().setAttribute('aria-activedescendant', T.items[i].node.id);
        T.items[i].node.scrollIntoView({ block: 'nearest' });
    }

    function closeResults() {
        cancel();
        const box = list();
        if (!box) return;
        box.hidden = true;
        box.replaceChildren();
        T.items = [];
        T.active = -1;
        if (input()) {
            input().setAttribute('aria-expanded', 'false');
            input().removeAttribute('aria-activedescendant');
        }
    }

    function choose(index) {
        const entry = T.items[index];
        if (!entry) return;
        if (entry.kind === 'person') { openCard(entry.data); return; }
        openChannel(entry.data);
    }

    function openChannel(c) {
        closeResults();
        input().value = '';
        leaveBox();
        if (!window.Rooms || typeof window.Rooms.want !== 'function') { toast('Secure rooms are not available.'); return; }
        window.Rooms.want(c.room_id, c.id);
        if (typeof navigateToSection === 'function') navigateToSection('rooms');
    }

    function onKey(e) {
        if (e.isComposing || e.keyCode === 229) return;                       // an input method's own keys
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            // The list closed with Escape opens again with the text still in the box.
            if (list().hidden) { if (input().value.trim()) onInput(); return; }
            if (T.items.length) move(T.active + (e.key === 'ArrowDown' ? 1 : -1));
        } else if (e.key === 'Enter') {
            if (!T.items.length || list().hidden) return;
            e.preventDefault();
            choose(T.active < 0 ? 0 : T.active);
        } else if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            if (!list().hidden) { closeResults(); return; }
            leaveBox();
        }
    }

    // ------------------------------------------------------------------ a person's card

    // Only what the search answered, and whether the chat shows them online: nothing more is asked for.
    function openCard(p) {
        closeCard(false);
        const modal = el('div', 'modal topsearch-card-modal');
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        const box = el('div', 'modal-content topsearch-card');
        const close = button('topsearch-card-close', null, 'x');
        close.setAttribute('aria-label', 'Close');
        close.title = 'Close';
        const head = el('div', 'topsearch-card-head');
        if (window.People) head.appendChild(People.chip({ id: p.id, username: p.username, photo: p.photo }, { nameless: true }));
        const who = el('div', 'topsearch-card-who');
        const name = el('h3', 'topsearch-card-name', p.username);
        name.id = 'topsearch-card-name';
        modal.setAttribute('aria-labelledby', name.id);
        who.appendChild(name);
        const facts = [];
        const presence = presenceWords(p);
        if (presence) facts.push(presence);
        if (p.contact) facts.push('Contact');
        if (facts.length) who.appendChild(el('div', 'topsearch-card-sub', facts.join(' · ')));
        head.appendChild(who);
        const acts = el('div', 'topsearch-card-actions');
        const message = button('btn btn-primary btn-sm', 'Message', 'message');
        message.dataset.action = 'message';
        message.addEventListener('click', () => act(p, 'message'));
        acts.appendChild(message);
        const calls = window.Chat && typeof window.Chat.callsOffered === 'function' && window.Chat.callsOffered();
        if (calls) {
            const call = button('btn btn-secondary btn-sm', 'Call', 'phone');
            call.dataset.action = 'call';
            call.addEventListener('click', () => act(p, 'call'));
            acts.appendChild(call);
        }
        box.append(close, head, acts);
        modal.appendChild(box);
        document.body.appendChild(modal);
        const back = document.activeElement;
        // The page's own dialog handling may close it too (Escape pressed outside its buttons, or another dialog
        // opening): it is closed then as by its own Close.
        const watch = new MutationObserver(() => {
            if (T.card && T.card.modal === modal && !modal.classList.contains('active')) closeCard(true);
        });
        T.card = { modal, back, watch };
        close.addEventListener('click', () => closeCard(true));
        modal.addEventListener('click', (e) => { if (e.target === modal) closeCard(true); });
        modal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeCard(true); return; }
            if (e.key !== 'Tab') return;
            const parts = Array.from(box.querySelectorAll('button:not([disabled])'));
            if (!parts.length) return;
            const first = parts[0];
            const last = parts[parts.length - 1];
            if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        });
        modal.classList.add('active');
        watch.observe(modal, { attributes: true, attributeFilter: ['class'] });
        message.focus();
    }

    // The card closes; with ``refocus`` the cursor goes back to where it was (the box, with its list), and the list
    // closes when it cannot.
    function closeCard(refocus) {
        const card = T.card;
        if (!card) return;
        T.card = null;
        card.watch.disconnect();
        card.modal.classList.remove('active');
        card.modal.remove();
        if (!refocus) return;
        if (card.back && document.contains(card.back)) card.back.focus();
        if (document.activeElement !== input()) closeResults();
    }

    async function act(p, what) {
        const generation = T.generation;
        closeCard(false);
        closeResults();
        input().value = '';
        leaveBox();
        try {
            if (what === 'call') await window.Chat.callPerson(p.id, p.username);
            else await window.Chat.messagePerson(p.id, p.username);
        } catch (e) {
            if (generation === T.generation) toast((e && e.message) || 'The conversation could not be opened.');
        }
    }

    // ------------------------------------------------------------------ wiring

    function wire() {
        const box = root();
        if (!box || box.dataset.wired) return;
        box.dataset.wired = '1';
        input().addEventListener('input', onInput);
        input().addEventListener('keydown', onKey);
        input().addEventListener('focus', () => { if (input().value.trim() && list().hidden) onInput(); });
        // Leaving the box closes its list (a press on a result keeps the focus, so it is chosen first), but for a
        // person's card, which gives the focus back to the box and its list when it closes.
        input().addEventListener('blur', () => {
            setTimeout(() => { if (document.activeElement !== input() && !T.card) closeResults(); }, 0);
        });
        // A press anywhere in the list (a result, a heading, the empty line) never takes the focus from the box.
        list().addEventListener('mousedown', (e) => e.preventDefault());
        if (MAC) box.querySelector('.topsearch-key').textContent = '\u2318K';
        $('topsearch-open').addEventListener('click', focusBox);
        $('topsearch-close').addEventListener('click', leaveBox);
        document.addEventListener('keydown', (e) => {
            const box2 = root();
            if (!box2 || box2.hidden || e.defaultPrevented || e.altKey) return;
            if (!shortcut(e) || dialogOpen()) return;
            e.preventDefault();
            focusBox();
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();

    window.addEventListener('dockvault:signed-in', () => { start(); });

    window.TopSearch = { start, reset, focus: focusBox };
})();
