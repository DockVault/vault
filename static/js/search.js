/*
 * The search box at the top of the web app (GET /search, app/api/search_router.py): the people one may message, and
 * the channels of one's own secure rooms. It is offered to an account the chat or the secure rooms serve, as the
 * chat's answer says (static/js/chat.js config); the server decides what is found, and refuses anyone else.
 *
 * Keyboard: Ctrl+K (Cmd+K on a Mac) puts the cursor in the box, from a text field too, unless a dialog or a
 * full-screen call is showing. No single key does: a page's own keys, and words spoken to the computer as typed
 * keys, would set it off (WCAG 2.1.4). The arrows move through the results, Enter opens one, Escape closes them and
 * then leaves the box. Closing the list drops a search still waiting. A person opens their card, the one every name in
 * the app opens (static/js/person-card.js), and a channel opens its room on it. When the lookup's limits leave people
 * out of an answer, the list says so. On a phone the box is a button that opens a field across the top bar.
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
        card: false,         // a person's card opened from the list is open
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

    // A dialog is open, or a person's card that holds the focus, or a call fills the window (a group call's stage is
    // not marked modal): their keys are their own.
    function dialogOpen() {
        return Array.from(document.querySelectorAll('.modal.active, [aria-modal="true"], .person-card.is-pinned, '
            + '.call-stage:not(.is-mini)'))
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
        if (!on) { closeResults(); if (T.card) window.PersonCard.close(false); openPhone(false); return; }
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
        if (window.People) av.appendChild(People.face(p, { small: true }));
        const text = el('span', 'topsearch-item-text');
        text.appendChild(el('span', 'topsearch-item-title', p.username));
        const full = p.full_name && p.full_name !== p.username ? p.full_name : '';
        const said = presenceWords(p) || (p.contact ? 'Contact' : '');
        if (full || said) {
            const sub = el('span', 'topsearch-item-sub topsearch-item-who');
            // In its own direction: a name written from right to left leaves the words after it where they are.
            if (full) sub.append(el('bdi', null, full));
            // The vault's own word is a label, as on the card: a full name that ends in "Contact" does not look like one.
            if (said) sub.append(el('span', 'person-card-tag', said));
            text.appendChild(sub);
        }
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
        if (entry.kind === 'person') { openCard(entry); return; }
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

    // The card every name opens (static/js/person-card.js), beside the result. The search found them, so a message, and
    // a call where calls are on, are offered. Closed, it gives the focus back to the box and its list; the list closes
    // when it cannot.
    function openCard(entry) {
        if (!window.PersonCard) return;
        const p = entry.data;
        T.card = window.PersonCard.open(
            { id: p.id, username: p.username, photo: p.photo, contact: !!p.contact },
            {
                anchor: entry.node, back: input(), keyboard: true, can: ['message', 'call'],
                onClose: () => {
                    T.card = false;
                    if (document.activeElement !== input()) closeResults();
                },
                onStart: () => {
                    closeResults();
                    input().value = '';
                    leaveBox();
                },
            });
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
