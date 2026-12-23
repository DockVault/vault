/*
 * A person's card (GET /people/{id}/card, app/api/person_card_router.py): their photo, full name, username, email
 * address, phone number, and what one may start with them, wherever a list names somebody. The server decides what is
 * on it; a field it leaves out is not mentioned here.
 *
 *   PersonCard.open(person, options) -> opens the card of ``person`` ({id, username, photo?, deleted?, contact?}).
 *                                       options: {anchor: the element it opens beside, back: what gets the focus when
 *                                       it closes (the anchor), can: what the page offers with them whatever the
 *                                       server answers, keyboard: it was opened from the keyboard, onClose, onStart:
 *                                       called before a chat or a call opens}.
 *   PersonCard.close(refocus)        -> closes it; with ``refocus`` the focus goes back.
 *   PersonCard.ready(node)           -> makes the names under ``node`` open it (static/js/people.js calls it for every
 *                                       element the page adds).
 *   PersonCard.forget(id)            -> the person was changed (their details, address or photo): their next card asks
 *                                       the server again. Without an id, everybody's: one's contacts changed.
 *   PersonCard.reset()               -> at a sign-out: the card and every answer kept here go.
 *
 * A name is an element People.chip or People.card marked (data-card-name, with data-card-id for an account). It opens
 * after a short rest of the pointer, with a press or a tap, and from the keyboard with Enter on the name. Where the
 * name is part of a button, a tick box's words or a row that opens, the press stays theirs, and Alt+Enter on them opens
 * the card. In a list to pick from the card stands beside the list, so that it covers nobody else's name; where there
 * is no room beside it, only Alt+Enter opens it. In a chat, whose messages are one stop for Tab, Alt+Enter on a message
 * that names its sender opens theirs.
 *
 * The card is no modal dialog: Tab leaves it at either end, back to the name and on from there, and Escape, a press
 * elsewhere, or (for one the pointer opened) moving away closes it. One is open at a time. The server is asked when a
 * card opens and never for a list of names, and its answer, a refusal too, is kept for a minute. After it said that too
 * much was asked, or that it cannot answer now, nothing is asked for some seconds.
 *
 * Built with createElement and textContent only: nothing the server sends is parsed as markup.
 */
(function () {
    'use strict';

    const REST_MS = 350;                  // the pointer rests on a name this long before its card opens
    const MOVED_PX = 6;                   // a pointer that moved further than this has not rested
    const LEAVE_MS = 250;                 // and may leave the name and the card this long, to cross between them
    const PATIENCE_MS = 250;              // the card waits this long for its answer, then opens with what the page has
    const KEPT_MS = 60 * 1000;            // an answer is good for this long
    const KEPT = 200;                     // answers held; the oldest go first
    const TOO_MANY_MS = 10 * 1000;        // nothing is asked for this long after a 429 or a 503
    const MARGIN = 8;                     // px between the card and the name, and the edges of the window
    const WIDTH = 320;                    // px, the card's width on a window with room beside a list (people.css)
    const NAME = '[data-card-name]';
    // A name inside one of these is part of it: its press is the control's.
    const CONTROL = 'button, a[href], label, summary, select, option, input, textarea, [role="button"], '
        + '[role="option"], [role="menuitem"], [role="tab"], [role="link"], [role="checkbox"], [role="radio"]';
    // A row that names somebody, and the control in it that opens it; a row without one takes the focus itself.
    const ROW = '.exp-row, .act-row, .note-card, .chat-row';
    const ROW_CONTROL = '.exp-toggle, .note-open-title';
    const ROLES = { admin: 'Administrator', user: 'User', external: 'From outside', guest: 'Guest' };

    let turn = 0;                         // counts sign-outs: an answer asked for before one is dropped
    let shown = null;                     // the card open: {node, person, anchor, back, pinned, options}
    let coming = null;                    // the one about to open, not yet on the page
    let resting = null;                   // the pointer on a name: {name, x, y, timer}
    let pointer = null;                   // where the pointer last moved to: {x, y}
    let under = null;                     // the name a list drew, or a scroll brought, under a pointer lying still
    let leaving = null;                   // the timer that closes a card the pointer left
    let quiet = null;                     // the name whose card Escape closed, until the pointer has left it
    const answers = new Map();            // account id -> {at, answer} (answer null: refused)
    const asking = new Map();             // account id -> the promise of its answer
    let tooMany = null;                   // {until, err}: the server asked for some peace

    // ------------------------------------------------------------------ small helpers

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function icon(name) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon icon-sm');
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

    // A temporary credential's session, which is shown nobody's card: the server refuses it, and nothing is offered.
    function temporary() {
        try {
            /* global isScopedTemp, sessionAccess */
            if (typeof isScopedTemp !== 'undefined' && isScopedTemp) return true;
            if (typeof sessionAccess !== 'undefined' && sessionAccess && sessionAccess.is_temp_session) return true;
        } catch (_) { /* not signed in yet */ }
        return false;
    }

    async function copy(text) {
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(text);
                return true;
            }
        } catch (_) { /* the older way, below */ }
        const field = el('textarea', 'person-card-copying');
        field.value = text;
        field.setAttribute('readonly', '');
        (shown ? shown.node : document.body).appendChild(field);
        field.select();
        let done = false;
        try { done = document.execCommand('copy'); } catch (_) { done = false; }
        field.remove();
        return done;
    }

    // ------------------------------------------------------------------ the answer

    // The card of ``id`` as the server gives it, null where it gives none. Rejects when it could not be asked.
    function ask(id) {
        const kept = answers.get(id);
        if (kept && Date.now() - kept.at < KEPT_MS) return Promise.resolve(kept.answer);
        if (asking.has(id)) return asking.get(id);
        if (tooMany && Date.now() < tooMany.until) return Promise.reject(tooMany.err);
        const mine = turn;
        const keep = (answer) => {
            if (mine !== turn) return null;
            if (asking.get(id) !== asked) return ask(id);       // from before a change (forget): the card asks again
            answers.delete(id);
            answers.set(id, { at: Date.now(), answer });
            while (answers.size > KEPT) answers.delete(answers.keys().next().value);
            return answer;
        };
        const asked = apiRequest(`/people/${encodeURIComponent(id)}/card`, { silent: true })
            .then(keep, (err) => {
                const status = err && err.status;
                if (status === 404) return keep(null);
                if (mine === turn && (status === 429 || status === 503)) {
                    tooMany = { until: Date.now() + TOO_MANY_MS, err };
                }
                throw err;
            })
            .finally(() => { if (asking.get(id) === asked) asking.delete(id); });
        asking.set(id, asked);
        return asked;
    }

    function forget(id) {
        [answers, asking].forEach((all) => { if (id) all.delete(String(id)); else all.clear(); });
    }

    // ------------------------------------------------------------------ the card

    function tag(text) { return el('span', 'person-card-tag', text); }

    function line(kind, label, value, copied) {
        const row = el('div', 'person-card-line');
        row.dataset.field = kind;
        const said = el('span', 'person-card-value', value);
        said.id = 'person-card-' + kind;
        row.append(el('span', 'person-card-label', label), said);
        const b = button('person-card-copy', null, 'copy');
        b.setAttribute('aria-label', 'Copy ' + label.toLowerCase());
        b.title = b.getAttribute('aria-label');
        b.addEventListener('click', async () => {
            if (await copy(value)) toast(copied, 'success');
            else toast('This browser did not copy it. Select the text and copy it instead.');
            if (document.contains(b)) b.focus({ preventScroll: true });
        });
        row.appendChild(b);
        return row;
    }

    // Draw ``person`` with ``answer``: undefined while it is waited for, null where there is nothing more to show.
    function draw(card, answer, failed) {
        const { node, person, options } = card;
        const more = answer || {};
        const username = more.username || person.username;
        const parts = [];

        const head = el('div', 'person-card-head');
        if (window.People) {
            head.appendChild(People.chip({ id: person.id, username, deleted: person.deleted,
                photo: answer ? more.photo : person.photo }, { nameless: true }));
        }
        const who = el('div', 'person-card-who');
        const name = el('div', 'person-card-name', more.full_name || username);
        name.id = 'person-card-name';
        who.appendChild(name);
        if (more.full_name && more.full_name !== username) who.appendChild(el('div', 'person-card-username', username));
        const tags = el('div', 'person-card-tags');
        if (more.own) tags.appendChild(tag('You'));
        if (person.id && !more.own && window.Chat && typeof window.Chat.presenceOf === 'function'
            && window.Chat.presenceOf(person.id) === 'online') tags.appendChild(tag('Online'));
        if (person.contact) tags.appendChild(tag('Contact'));
        if (more.role) tags.appendChild(tag(ROLES[more.role] || more.role));
        else if (more.outside) tags.appendChild(tag(ROLES.external));
        if (tags.childNodes.length) who.appendChild(tags);
        head.appendChild(who);
        const shut = button('person-card-close', null, 'x');
        shut.setAttribute('aria-label', 'Close');
        shut.title = 'Close';
        shut.addEventListener('click', () => close(true));
        parts.push(head);

        if (more.email || more.phone) {
            const lines = el('div', 'person-card-lines');
            if (more.email) lines.appendChild(line('email', 'Email address', more.email, 'Email address copied'));
            if (more.phone) lines.appendChild(line('phone', 'Phone number', more.phone, 'Phone number copied'));
            parts.push(lines);
        }
        let words = '';
        if (person.deleted) words = 'This account was deleted.';
        else if (!person.id) words = 'This entry does not say which account it was.';
        else if (failed) words = 'The details could not be loaded. Try again in a minute.';
        else if (answer === undefined) words = 'Loading…';
        else if (answer === null) words = 'There is nothing more to show.';
        if (words) parts.push(el('p', 'person-card-note', words));

        const can = person.deleted || !person.id ? [] : (more.can || []).concat(options.can || []);
        const starts = el('div', 'person-card-actions');
        if (can.includes('message') && startable(card)) {
            starts.appendChild(starter(card, 'message', 'Message', 'message'));
        }
        if (can.includes('call') && startable(card) && window.Chat.callsOffered && window.Chat.callsOffered()) {
            starts.appendChild(starter(card, 'call', 'Call', 'phone'));
        }
        if (starts.childNodes.length) parts.push(starts);
        parts.push(shut);                 // last in the card: the first Tab goes to what the card is for

        const held = document.activeElement && node.contains(document.activeElement) && document.activeElement !== node
            ? document.activeElement.dataset.action || 'some' : null;
        node.replaceChildren(...parts);
        node.setAttribute('aria-busy', answer === undefined ? 'true' : 'false');
        // A screen reader says the address and the number with the name, before the control the focus is on.
        const said = Array.from(node.querySelectorAll('.person-card-value, .person-card-note'));
        if (words) said[said.length - 1].id = 'person-card-said';
        if (said.length) node.setAttribute('aria-describedby', said.map((n) => n.id).join(' '));
        else node.removeAttribute('aria-describedby');
        if (held) (node.querySelector(`[data-action="${held}"]`) || node).focus({ preventScroll: true });
    }

    // A chat opens on its own page, under any dialog open here: one that holds something typed is left alone.
    function startable(card) {
        if (!window.Chat || typeof window.Chat.messagePerson !== 'function') return false;
        return !window.Dialogs
            || !Array.from(document.querySelectorAll('.modal.active')).some((d) => window.Dialogs.hasEdits(d));
    }

    function starter(card, what, label, iconName) {
        const b = button('btn btn-sm ' + (what === 'message' ? 'btn-primary' : 'btn-secondary'), label, iconName);
        b.dataset.action = what;
        b.addEventListener('click', async () => {
            const mine = turn;
            const { person, options } = card;
            close(false);
            if (options.onStart) options.onStart();
            // The dialogs open here close: the chat's page would open under them.
            for (let n = 0; n < 5 && window.Dialogs && window.Dialogs.top(); n += 1) window.Dialogs.closeTop();
            try {
                if (what === 'call') await window.Chat.callPerson(person.id, person.username);
                else await window.Chat.messagePerson(person.id, person.username);
            } catch (e) {
                if (mine === turn) toast((e && e.message) || 'The conversation could not be opened.');
            }
        });
        return b;
    }

    // Says whether a card opens; ``onClose`` is called once for one that does.
    function open(person, given) {
        const options = given || {};
        const who = person || {};
        if (temporary() || !(who.username || '').trim()) return false;
        close(false);
        // Where the name stands is noted now: its list may be drawn anew before the answer arrives.
        const anchor = options.anchor || null;
        const card = {
            person: who, options, anchor, back: options.back || anchor, pinned: !options.hover, node: null,
            was: anchor && anchor.getBoundingClientRect(),
            dialog: anchor && anchor.closest('.modal.active'),
            page: anchor && (anchor.closest('[class*="tab-content"], .content-section, .modal') || document.body),
            from: document.activeElement,
        };
        coming = card;
        const mine = turn;
        const wanted = () => mine === turn && (coming === card || shown === card);
        const show = (answer, failed) => {
            if (!wanted()) return;
            if (shown !== card && !card.pinned && !stands(anchor)) { coming = null; return; }
            if (shown !== card) put(card);
            draw(card, answer, failed);
            place(card);
        };
        if (!who.id || who.deleted || options.plain) { show(null); settle(card); return true; }
        const slow = setTimeout(() => { show(undefined); settle(card); }, PATIENCE_MS);
        ask(String(who.id)).then((answer) => { clearTimeout(slow); show(answer); settle(card); },
            () => { clearTimeout(slow); show(null, true); settle(card); });
        return true;
    }

    function put(card) {
        const node = el('div', 'person-card');
        node.setAttribute('role', 'dialog');
        node.setAttribute('aria-labelledby', 'person-card-name');
        node.tabIndex = -1;
        card.node = node;
        coming = null;
        shown = card;
        node.classList.toggle('is-pinned', card.pinned);
        watchPage(card);
        // Inside an open dialog it is part of the dialog, for its Tab and for a screen reader.
        (card.dialog || document.body).appendChild(node);
        if (card.anchor) {
            if (card.anchor.hasAttribute('aria-haspopup')) card.anchor.setAttribute('aria-expanded', 'true');
            // The name's own tooltip would cover the card.
            card.title = card.anchor.getAttribute('title');
            if (card.title !== null) card.anchor.removeAttribute('title');
        }
    }

    // A card opened by a press or a key takes the focus itself, so that the key pressed again does nothing with the
    // person. Where the page offers what may be started with them (the search does), the keyboard goes there. Whoever
    // went on meanwhile, to another name or into a field, keeps the focus there.
    function settle(card) {
        if (shown !== card || !card.pinned) return;
        const at = document.activeElement;
        if (at && ![document.body, card.node, card.anchor, card.back, card.from].includes(at)) return;
        const first = card.options.keyboard && card.options.can ? card.node.querySelector('[data-action]') : null;
        (first || card.node).focus({ preventScroll: true });
    }

    // The row a name is part of, or is, where the row is what one picks (a button, a tick box's words, an option), or
    // null.
    function pickOf(name) {
        if (!name || !name.parentElement) return null;
        return name.matches('[role="option"]') ? name : name.parentElement.closest(CONTROL);
    }

    // Where a card ``width`` wide stands beside the list ``pick`` is a row of: its left edge, or null without room.
    function besideList(pick, width) {
        const list = (pick.closest('[role="listbox"]') || pick.parentElement || pick).getBoundingClientRect();
        if (list.right + MARGIN + width <= document.documentElement.clientWidth - MARGIN) return list.right + MARGIN;
        const left = list.left - MARGIN - width;
        return left >= MARGIN ? left : null;
    }

    // Under the name, or above it where there is more room, and always whole inside the window; in a list to pick from,
    // beside the list. A name that has gone from the page (a list drawn anew) leaves the card where it is, or puts it
    // where the name was when it was pressed.
    function place(card) {
        const { node, anchor } = card;
        if (anchor && !anchor.isConnected && node.style.left) return;
        const pick = pickOf(anchor);
        node.style.left = '0px';
        node.style.top = '0px';
        const box = node.getBoundingClientRect();
        const at = anchor && anchor.isConnected ? anchor.getBoundingClientRect()
            : card.was || { left: (window.innerWidth - box.width) / 2,
                            top: window.innerHeight / 3, bottom: window.innerHeight / 3 };
        const right = document.documentElement.clientWidth - MARGIN - box.width;
        const beside = pick && pick.isConnected ? besideList(pick, box.width) : null;
        if (pick && beside === null && !card.pinned) { close(false); return; }      // the window became too narrow
        const left = beside !== null ? beside : Math.max(MARGIN, Math.min(at.left, right));
        let top = beside !== null ? at.top : at.bottom + MARGIN;
        if (beside === null && top + box.height > window.innerHeight - MARGIN && at.top - MARGIN - box.height >= MARGIN) {
            top = at.top - MARGIN - box.height;
        }
        top = Math.max(MARGIN, Math.min(top, window.innerHeight - MARGIN - box.height));
        node.style.left = (left - box.left) + 'px';
        node.style.top = (top - box.top) + 'px';
        card.at = { left: at.left, top: at.top };
    }

    function close(refocus) {
        const dropped = coming;
        coming = null;
        if (dropped && dropped.options.onClose) dropped.options.onClose(false);
        clearTimeout(leaving);
        leaving = null;
        const card = shown;
        if (!card) return;
        shown = null;
        if (card.watch) card.watch.disconnect();
        if (card.anchor) {
            if (card.anchor.hasAttribute('aria-expanded') && card.anchor.hasAttribute('aria-haspopup')) {
                card.anchor.setAttribute('aria-expanded', 'false');
            }
            if (card.title !== null && card.title !== undefined) card.anchor.setAttribute('title', card.title);
        }
        const held = card.node.contains(document.activeElement);
        card.node.remove();
        if (refocus && held) focusBack(card);
        if (card.options.onClose) card.options.onClose(!!refocus);
    }

    // The focus goes back to the name. Where the list was drawn anew meanwhile, to the same person's name that stands
    // nearest to where it was: the page may name them in several places, and in some that are not shown.
    function focusBack(card) {
        let to = card.back;
        if (to && !to.isConnected && card.person.id) {
            const was = card.at || { left: 0, top: 0 };
            const from = (name) => {
                const now = name.getBoundingClientRect();
                return Math.abs(now.left - was.left) + Math.abs(now.top - was.top);
            };
            to = Array.from(document.querySelectorAll(NAME)).filter((name) => name.hasAttribute('tabindex')
                && name.dataset.cardId === String(card.person.id) && name.getClientRects().length)
                .sort((a, b) => from(a) - from(b))[0] || null;
        }
        if (to && to.isConnected) to.focus({ preventScroll: true });
    }

    // ------------------------------------------------------------------ the names

    function personOf(name) {
        const d = name.dataset;
        return { id: d.cardId || null, username: d.cardName || '', photo: d.cardPhoto || null,
                 deleted: d.cardGone === '1' };
    }

    function openFrom(name, how) {
        const pick = how.hover ? pickOf(name) : null;
        if (pick && besideList(pick, WIDTH) === null) return;
        open(personOf(name), Object.assign({ anchor: name, plain: name.dataset.cardPlain === '1' }, how));
    }

    function ready(root) {
        if (!root || !root.querySelectorAll || temporary()) return;
        const fresh = NAME + ':not([data-card-ready])';
        const names = Array.from(root.querySelectorAll(fresh));
        if (root.matches && root.matches(fresh)) names.push(root);
        names.forEach((name) => {
            name.dataset.cardReady = '1';
            const around = pickOf(name);
            const row = name.closest(ROW);
            const inChat = !!(row && row.matches('.chat-row'));
            if (around || name.dataset.cardRow || inChat) {
                const control = around ? around.control || around : row && (row.querySelector(ROW_CONTROL) || row);
                if (control && !control.hasAttribute('aria-keyshortcuts')) {
                    control.setAttribute('aria-keyshortcuts', 'Alt+Enter');
                }
                if (around || name.dataset.cardRow) return;
            }
            // A press opens it in a chat too, but Tab does not stop there: the arrow keys move between its messages.
            name.tabIndex = inChat ? -1 : 0;
            name.setAttribute('role', 'button');
            name.setAttribute('aria-haspopup', 'dialog');
            name.setAttribute('aria-expanded', 'false');
        });
    }

    // A copy of ``root`` without what is put on its names (above, and while a card is open), to tell whether two rows
    // are the same: one that stands on the page has it, one just drawn has not.
    function bare(root) {
        const copy = root.cloneNode(true);
        const within = (node, selector) => (node.matches(selector) ? [node] : [])
            .concat(Array.from(node.querySelectorAll(selector)));
        const names = within(root, NAME);
        within(copy, NAME).forEach((name, i) => {
            if (shown && shown.anchor === names[i] && shown.title) name.setAttribute('title', shown.title);
            ['data-card-ready', 'tabindex', 'role', 'aria-haspopup', 'aria-expanded'].forEach((mark) => {
                name.removeAttribute(mark);
            });
        });
        within(copy, '[aria-keyshortcuts="Alt+Enter"]').forEach((control) => {
            control.removeAttribute('aria-keyshortcuts');
        });
        return copy;
    }

    const nameAt = (target) => (target && target.closest ? target.closest(NAME + '[data-card-ready]') : null);
    const inCard = (target) => !!(shown && target && shown.node.contains(target));

    // ------------------------------------------------------------------ the pointer

    // A name still on the page and drawn: a list drawn anew has another in its place, and one that is hidden has none.
    const stands = (name) => name.isConnected && name.getClientRects().length > 0;

    function unrest() {
        if (resting) clearTimeout(resting.timer);
        resting = null;
    }

    function rest(name, x, y) {
        unrest();
        const timer = setTimeout(() => { resting = null; if (stands(name)) openFrom(name, { hover: true }); }, REST_MS);
        resting = { name, x, y, timer };
    }

    document.addEventListener('pointerover', (e) => {
        if (e.pointerType !== 'mouse') return;
        const name = nameAt(e.target);
        const still = !!pointer && pointer.x === e.clientX && pointer.y === e.clientY;
        under = null;
        // The rest of a row to pick leads to the card beside the list.
        const picked = shown && pickOf(shown.anchor);
        const mine = (shown && (inCard(e.target) || (name && name === shown.anchor)))
            || (picked && picked.contains(e.target)) || (coming && name && name === coming.anchor);
        if (mine) { clearTimeout(leaving); leaving = null; unrest(); return; }
        if (!name) unrest();
        if (name !== quiet) quiet = null;
        if (coming && !coming.pinned) coming = null;
        if (shown && !shown.pinned && !leaving) leaving = setTimeout(() => close(false), LEAVE_MS);
        // Nothing is opened over a card that was asked for by a press, nor while something is dragged.
        if (name && name !== quiet && !(shown && shown.pinned) && !(coming && coming.pinned) && !e.buttons
            && !(resting && resting.name === name)) {
            // A name that came under a pointer nobody moved was not pointed at: it waits for the next move.
            if (still) under = name;
            else rest(name, e.clientX, e.clientY);
        }
    });
    document.addEventListener('pointermove', (e) => {
        if (e.pointerType !== 'mouse') return;
        const moved = !pointer || pointer.x !== e.clientX || pointer.y !== e.clientY;
        pointer = { x: e.clientX, y: e.clientY };
        if (under && moved) {
            const name = under;
            under = null;
            if (name.isConnected) rest(name, e.clientX, e.clientY);
        } else if (resting && Math.hypot(e.clientX - resting.x, e.clientY - resting.y) > MOVED_PX) {
            rest(resting.name, e.clientX, e.clientY);
        }
    }, { passive: true });
    document.documentElement.addEventListener('pointerleave', () => {
        unrest();
        under = null;
        if (coming && !coming.pinned) coming = null;            // its answer is still on the way
        if (shown && !shown.pinned && !leaving) leaving = setTimeout(() => close(false), LEAVE_MS);
    });

    // A press elsewhere closes the card, and drops one the pointer asked for that is still on its way. One on its own
    // name is the click's, below.
    document.addEventListener('pointerdown', (e) => {
        unrest();
        under = null;
        if (coming && !coming.pinned) coming = null;
        if (!shown || inCard(e.target)) return;
        const name = nameAt(e.target);
        if (name && name === shown.anchor && name.hasAttribute('tabindex')) return;
        close(false);
    }, true);
    document.addEventListener('click', (e) => {
        if (telling) return;
        const name = nameAt(e.target);
        if (!name || !name.hasAttribute('tabindex') || inCard(e.target)) return;
        // The name's own press, and nothing else's: not the row's it stands in.
        e.preventDefault();
        e.stopPropagation();
        press(name, false);
    }, true);

    // The page closes an open menu when the document hears a press outside it, and a name's own press stops before that,
    // for the row's sake. So the document alone is told of it, as a press on the name.
    let telling = false;
    function tellPage(name) {
        const heard = new MouseEvent('click', { cancelable: true });
        Object.defineProperty(heard, 'target', { value: name });
        telling = true;
        try { document.dispatchEvent(heard); } finally { telling = false; }
    }

    function press(name, keyboard) {
        unrest();
        tellPage(name);
        if (!shown || shown.anchor !== name) { openFrom(name, { keyboard }); return; }
        if (shown.pinned) { close(true); return; }
        // The pointer had opened it: it stays now.
        shown.pinned = true;
        shown.options.keyboard = keyboard;
        shown.node.classList.add('is-pinned');
        clearTimeout(leaving);
        leaving = null;
        settle(shown);
    }

    // ------------------------------------------------------------------ the keyboard

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (!shown) { close(false); unrest(); return; }
            e.preventDefault();
            e.stopImmediatePropagation();
            quiet = shown.anchor;
            close(true);
            return;
        }
        if (e.key === 'Tab' && shown && shown.node.contains(document.activeElement)) { leaveAtTheEnds(e); return; }
        if (e.isComposing || (e.key !== 'Enter' && e.key !== ' ') || e.ctrlKey || e.metaKey || e.shiftKey) return;
        const at = document.activeElement;
        if (!at) return;
        if (inCard(at)) {
            if (e.repeat) e.preventDefault();       // the key that opened the card, still held: no press of its control
            return;
        }
        let name = null;
        if (!e.altKey) name = at.matches(NAME + '[data-card-ready][tabindex]') ? at : null;
        else if (e.key === 'Enter') {
            const part = at.closest('label, ' + ROW) || at;         // a tick box's own words, a row's own button
            name = nameAt(at) || (at.matches(CONTROL + ', [tabindex="0"], ' + ROW)
                ? part.querySelector(NAME + '[data-card-ready]') : null);
        }
        if (!name) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        if (e.repeat) return;
        if (e.altKey) openFrom(name, { keyboard: true, back: at });
        else press(name, true);
    }, true);

    // Tab past the last control, or Shift+Tab before the first, leaves the card as if it stood right after the name.
    function leaveAtTheEnds(e) {
        const stops = Array.from(shown.node.querySelectorAll('button:not([disabled])'));
        const at = document.activeElement;
        const leaves = e.shiftKey ? (at === shown.node || at === stops[0]) : at === stops[stops.length - 1];
        if (!leaves) return;
        close(true);
        if (e.shiftKey) {                               // on the name again: that is the step back
            e.preventDefault();
            e.stopImmediatePropagation();
        }
    }

    // ------------------------------------------------------------------ what moves under it

    function follow() {
        if (!shown) return;
        const { anchor, pinned, at } = shown;
        if (anchor && anchor.isConnected) {
            const now = anchor.getBoundingClientRect();
            if (at && Math.abs(now.left - at.left) < 1 && Math.abs(now.top - at.top) < 1) return;   // it did not move
            if (!pinned || now.bottom < 0 || now.top > window.innerHeight) { close(pinned); return; }
        }
        place(shown);
    }
    document.addEventListener('scroll', (e) => { if (!inCard(e.target)) follow(); }, { capture: true, passive: true });
    window.addEventListener('resize', () => { if (shown) { shown.at = null; follow(); } });

    // The list or the page the name is on is hidden, or its dialog closes, without a press: the card goes with it. A
    // name that has gone because its list was drawn anew leaves the card, as long as the page stands.
    function watchPage(card) {
        const { anchor, page } = card;
        if (!anchor || !window.ResizeObserver) return;
        card.watch = new ResizeObserver(() => {
            const seen = anchor.isConnected ? anchor : page;
            if (shown === card && !seen.getClientRects().length) close(false);
        });
        [anchor, anchor.parentElement, page].forEach((node) => { if (node) card.watch.observe(node); });
    }
    window.addEventListener('popstate', () => close(false));

    function reset() {
        turn += 1;
        unrest();
        close(false);
        answers.clear();
        asking.clear();
        tooMany = null;
    }
    window.addEventListener('dockvault:signed-in', reset);

    window.PersonCard = { open, close, ready, bare, forget, reset, isOpen: () => !!shown };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => ready(document));
    else ready(document);
})();
