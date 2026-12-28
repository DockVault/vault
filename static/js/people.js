// People you can tell apart, and moments you can read: one chip for a person and one element for a
// time, used by every list that names people.
//
//   People.chip(person, options)   -> a <span class="person-chip"> with an initials avatar and the name.
//                                     person: {id, username, display_name?, deleted?, photo?}. options:
//                                     {nameless, small}. photo: the version the server gave beside the name, drawn
//                                     over the initials (static/js/profile-photo.js); without it, the initials.
//   People.face(person, options)   -> the photo or the initials alone, beside a name the row writes itself: a screen
//                                     reader hears the name once.
//   People.card(node, person, options) -> marks ``node``, which shows a person's name, as one that opens their card
//                                     (static/js/person-card.js). chip marks itself, unless it is nameless or given
//                                     options {card: false}. options {plain: true}: the card shows what the row
//                                     shows, and the server is not asked. {row: true}: a press stays the row's, and
//                                     the card opens on a rest of the pointer, or with Alt+Enter from the row's own
//                                     control.
//   People.name(username, id)      -> a name inside a sentence, which opens the card of account ``id``; plain text
//                                     where no account is known.
//   People.cardMarks(person, options) -> the same marks as attributes, for a list drawn from a template string.
//   People.time(iso, options)      -> a <time class="when" datetime="..."> whose text is relative within a
//                                     week either way ("3 h ago", "in 2 days") and a date beyond; the exact
//                                     local time and the UTC time are its tooltip. options: {fallback}.
//   People.placeholder(person, options), People.whenPlaceholder(iso, options)
//                                  -> the same two as HTML placeholders, for a list drawn from a template
//                                     string; People.hydrate(root) then turns every placeholder under root
//                                     into the real element. Attribute values are escaped here; the real
//                                     elements are built with createElement and textContent only.
//   People.initials(name), People.colourIndex(id)
//
// Wherever somebody is looked for or chosen, the same row, the same keys and the same words:
//   People.row(person, options)    -> one person in a list to choose from: the photo or the initials, the name, and
//                                     below it what tells people apart: their full name where the answer has it
//                                     (person.full_name), then ``say``. options: {box: 'checkbox' or 'radio' (the row
//                                     is a label with that box), say, end: a node at the row's end}.
//   People.search(input, list, options) -> makes ``input`` a search for people with its answers in ``list``. Up and
//                                     Down move through them, Enter chooses, Escape puts the list away, Alt+Enter
//                                     opens the card. options: {ask(text) -> the people, pick(person), chosen(id):
//                                     given, several may be chosen and the list stays, skip(person), say(person),
//                                     whyNot(person): why this one cannot be chosen, said in place of say ('': they
//                                     can), least: letters before it asks (2), open: it asks with nothing typed too
//                                     (for the contacts), hint: said until then, none: said when nobody is found,
//                                     skipped: said when all of them were left out, most: how many are drawn,
//                                     more: said when there are more of them, enter(text): Enter with no row
//                                     chosen}. Gives {clear, look, marks}: clear puts the list away, look asks at
//                                     once, marks draws anew who is chosen.
//   People.choice(id, options)     -> several people chosen in a dialog that a script builds: the chips of those
//                                     chosen, the search and its list. ``id`` is the field's. options: those of search,
//                                     {label, placeholder, room: how many at most (1: another one takes the place),
//                                     full(): one more was pressed, closes: the list is put away after each one,
//                                     changed(count)}. Gives {box, input, look, people() -> those chosen}.
//   People.ticks(input, list)      -> for a list of rows with boxes under a search: Down goes from the search into
//                                     the list, Up and Down through it, Enter ticks, Escape goes back to the search.
//                                     Without a search (null), the keys inside the list alone.
//   People.picked(person, remove)  -> somebody chosen: a chip with the photo, the name and a button that removes them.
//   People.lost(error)             -> what a search for people says when it had no answer.
//
// The colour comes from a hash of the account's stable id, never the name, so a renamed account keeps its
// colour and two people with similar names differ. Without an id (a name the server could not link to an
// account) the chip is grey, like a deleted account's. The initials are drawn from a data attribute, so a
// chip's text content is the person's name alone.
(function () {
    'use strict';

    const COLOURS = 12;
    const WEEK = 7 * 24 * 3600 * 1000;

    // FNV-1a over the id's UTF-16 units: fast, stable, well spread over twelve buckets.
    function colourIndex(id) {
        const s = String(id == null ? '' : id);
        if (!s) return 0;
        let h = 0x811c9dc5;
        for (let i = 0; i < s.length; i++) {
            h ^= s.charCodeAt(i);
            h = Math.imul(h, 0x01000193) >>> 0;
        }
        return (h % COLOURS) + 1;
    }

    function graphemes(text) {
        if (typeof Intl !== 'undefined' && Intl.Segmenter) {
            const seg = new Intl.Segmenter(undefined, { granularity: 'grapheme' });
            return Array.from(seg.segment(text), (s) => s.segment);
        }
        return Array.from(text);
    }

    // The first grapheme of the first two words ("Ada Lovelace" -> "AL"), or the first two graphemes of
    // a single word ("ada.l" -> "AD"); upper-cased where the script has a case.
    function initials(name) {
        const words = String(name || '').trim().split(/[\s._-]+/).filter(Boolean);
        if (!words.length) return '?';
        let out;
        if (words.length >= 2) out = graphemes(words[0])[0] + graphemes(words[1])[0];
        else out = graphemes(words[0]).slice(0, 2).join('');
        return out.toLocaleUpperCase();
    }

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function chip(person, options) {
        const p = person || {};
        const o = options || {};
        const username = p.username || '';
        const display = p.display_name || '';
        const shown = display || username || 'Unknown';
        const gone = !!p.deleted || (!p.id && !o.unlinked_ok && !username);
        const wrap = el('span', 'person-chip' + (gone || (!p.id && !username) ? ' person-deleted' : ''));
        const avatar = el('span', 'person-avatar' + (o.small ? ' person-sm' : '') + (p.id ? ' person-c' + colourIndex(p.id) : ''));
        avatar.setAttribute('data-initials', initials(shown));
        avatar.setAttribute('aria-hidden', 'true');
        if (p.photo && !p.deleted && window.ProfilePhoto) window.ProfilePhoto.onto(avatar, p);
        wrap.appendChild(avatar);
        if (!o.nameless) wrap.appendChild(el('span', 'person-name', shown));
        const parts = [];
        if (display && username && display !== username) parts.push(display + ' (' + username + ')');
        else parts.push(shown);
        if (p.deleted) parts.push('account deleted');
        else if (!p.id) parts.push('account not recorded');
        wrap.title = parts.join(' · ');
        if (o.nameless) { wrap.setAttribute('role', 'img'); wrap.setAttribute('aria-label', wrap.title); }
        else if (o.card !== false) card(wrap, p, o);
        return wrap;
    }

    // A name that opens the person's card. One without a username (the server withheld it) opens nothing.
    function marks(person, options) {
        const p = person || {};
        const o = options || {};
        if (!p.username) return [];
        return [['data-card-name', p.username], ['data-card-id', p.id], ['data-card-photo', p.photo],
                ['data-card-gone', p.deleted ? '1' : ''], ['data-card-plain', o.plain ? '1' : ''],
                ['data-card-row', o.row ? '1' : '']].filter((mark) => mark[1]);
    }

    function card(node, person, options) {
        marks(person, options).forEach(([name, value]) => node.setAttribute(name, value));
        return node;
    }

    function name(username, id) {
        const node = el('span', null, username);
        return id ? card(node, { id, username }) : node;
    }

    function cardMarks(person, options) {
        return marks(person, options).map(([name, value]) => ` ${name}="${attr(value)}"`).join('');
    }

    function parse(value) {
        if (value == null || value === '') return null;
        if (typeof parseServerTime === 'function') return parseServerTime(value);
        const d = new Date(value);
        return isNaN(d.getTime()) ? null : d;
    }

    // "3 h ago" for a past moment, "in 3 h" for one to come.
    function relative(date, now) {
        const ahead = date > now;
        const seconds = Math.floor(Math.abs(now - date) / 1000);
        if (seconds < 45) return ahead ? 'in a moment' : 'just now';
        let span;
        if (seconds < 3600) span = Math.max(1, Math.floor(seconds / 60)) + ' min';
        else if (seconds < 86400) span = Math.floor(seconds / 3600) + ' h';
        else { const days = Math.floor(seconds / 86400); span = ahead ? days + (days === 1 ? ' day' : ' days') : days + ' d'; }
        return ahead ? 'in ' + span : span + ' ago';
    }

    function time(iso, options) {
        const o = options || {};
        const date = parse(iso);
        if (!date) return el('span', 'when-none text-tertiary', o.fallback === undefined ? '—' : o.fallback);
        const now = new Date();
        const node = el('time', 'when');
        node.setAttribute('datetime', date.toISOString());
        const age = now - date;
        node.textContent = Math.abs(age) < WEEK ? relative(date, now) : date.toLocaleDateString();
        node.title = date.toLocaleString() + ' · ' + date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
        return node;
    }

    function attr(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function placeholder(person, options) {
        const p = person || {};
        const o = options || {};
        return '<span data-person="1"'
            + (p.id ? ' data-person-id="' + attr(p.id) + '"' : '')
            + ' data-person-name="' + attr(p.username || '') + '"'
            + (p.display_name ? ' data-person-display="' + attr(p.display_name) + '"' : '')
            + (p.deleted ? ' data-person-deleted="1"' : '')
            + (p.photo ? ' data-person-photo="' + attr(p.photo) + '"' : '')
            + (o.nameless ? ' data-person-nameless="1"' : '')
            + (o.small ? ' data-person-small="1"' : '')
            + (o.card === false ? ' data-person-no-card="1"' : '')
            + (o.row ? ' data-person-row="1"' : '')
            + (o.className ? ' class="' + attr(o.className) + '"' : '')
            + '></span>';
    }

    function whenPlaceholder(iso, options) {
        const o = options || {};
        return '<span data-when="' + attr(iso || '') + '"'
            + (o.fallback !== undefined ? ' data-when-fallback="' + attr(o.fallback) + '"' : '')
            + (o.className ? ' class="' + attr(o.className) + '"' : '') + '></span>';
    }

    // Every placeholder under root becomes its element; a class on the placeholder is kept on the element.
    function hydrate(root) {
        const scope = root || document;
        scope.querySelectorAll('span[data-person]').forEach((ph) => {
            const node = chip({
                id: ph.getAttribute('data-person-id') || null,
                username: ph.getAttribute('data-person-name') || '',
                display_name: ph.getAttribute('data-person-display') || '',
                deleted: ph.hasAttribute('data-person-deleted'),
                photo: ph.getAttribute('data-person-photo') || null,
            }, { nameless: ph.hasAttribute('data-person-nameless'), small: ph.hasAttribute('data-person-small'),
                 card: !ph.hasAttribute('data-person-no-card'), row: ph.hasAttribute('data-person-row') });
            if (ph.className) ph.classList.forEach((c) => node.classList.add(c));
            ph.replaceWith(node);
        });
        scope.querySelectorAll('span[data-when]').forEach((ph) => {
            const fb = ph.hasAttribute('data-when-fallback') ? ph.getAttribute('data-when-fallback') : undefined;
            const node = time(ph.getAttribute('data-when'), { fallback: fb });
            if (ph.className) ph.classList.forEach((c) => node.classList.add(c));
            ph.replaceWith(node);
        });
    }

    // Placeholders become elements as soon as a list draws them: the page is watched for additions, so a
    // list drawn from a template string needs no call of its own.
    function start() {
        hydrate(document);
        new MutationObserver((records) => {
            records.forEach((r) => r.addedNodes.forEach((n) => {
                if (n.nodeType !== 1) return;
                if (n.matches && (n.matches('span[data-person]') || n.matches('span[data-when]'))) hydrate(n.parentNode || document);
                else hydrate(n);
                if (window.PersonCard) window.PersonCard.ready(n);
            }));
        }).observe(document.body, { childList: true, subtree: true });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();

    // ------------------------------------------------------------------ looking for people, and choosing them

    const LOST = 'The people could not be loaded.';
    const LIMITED = 'Too many searches for people just now: try again in a minute.';

    function lost(error) {
        const status = error && error.status;
        if (status === 429) return LIMITED;
        return (status === 403 && error.message) || LOST;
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

    function face(person, options) {
        const node = chip(person, Object.assign({}, options, { nameless: true }));
        ['role', 'aria-label', 'title'].forEach((name) => node.removeAttribute(name));
        node.setAttribute('aria-hidden', 'true');
        return node;
    }

    function row(person, options) {
        const p = person || {};
        const o = options || {};
        const node = el(o.box ? 'label' : 'div', o.box ? 'person-row flex' : 'person-row');
        if (p.id) node.dataset.id = p.id;
        if (o.box) {
            const box = el('input');
            box.type = o.box;
            box.value = p.id || '';
            node.appendChild(box);
        }
        const text = el('span', 'person-row-text');
        text.appendChild(card(el('span', 'person-row-name', p.username || 'Unknown'), p));
        const full = p.full_name && p.full_name !== p.username ? p.full_name : '';
        const sub = [full, o.say].filter(Boolean);
        if (sub.length) {
            const line = el('span', 'person-row-sub');
            sub.forEach((words, nth) => {
                if (nth) line.append(' · ');
                // Each in its own direction: a name written from right to left leaves the address beside it as it is.
                const part = el('bdi');
                // An address too long for the line goes on after its @, not inside a word.
                words.split('@').forEach((piece, n, all) => {
                    if (n) part.appendChild(el('wbr'));
                    part.append(n < all.length - 1 ? piece + '@' : piece);
                });
                line.appendChild(part);
            });
            text.appendChild(line);
        }
        node.append(face(p), text);
        if (o.end) node.appendChild(o.end);
        return node;
    }

    function picked(person, remove) {
        const p = person || {};
        const node = el('span', 'chip person-picked');
        node.appendChild(chip(p, { small: true }));
        const x = el('button', 'chip-remove');
        x.type = 'button';
        x.setAttribute('aria-label', 'Remove ' + (p.username || 'this person'));
        x.title = x.getAttribute('aria-label');
        x.appendChild(icon('x'));
        x.addEventListener('click', () => {
            const all = node.parentElement;
            const n = all ? Array.from(all.children).indexOf(node) : -1;
            remove(p);                                                // it draws the chips anew
            const next = all ? all.querySelectorAll('.person-picked > .chip-remove') : [];
            if (next.length && !all.contains(document.activeElement)) next[Math.min(n, next.length - 1)].focus();
        });
        node.appendChild(x);
        return node;
    }

    function search(input, list, options) {
        const o = Object.assign({ least: 2, wait: 250, most: 50, none: 'Nobody found.',
                                  skipped: 'Everybody found is chosen already.' }, options);
        const several = typeof o.chosen === 'function';
        let found = [];                       // [{person, node, not}] in the list now
        let at = -1;                          // the row the keys are on
        let turn = 0, timer = null;

        input.setAttribute('role', 'combobox');
        input.setAttribute('aria-autocomplete', 'list');
        input.setAttribute('aria-expanded', 'false');
        input.setAttribute('aria-controls', list.id);
        input.setAttribute('autocomplete', 'off');
        list.setAttribute('role', 'listbox');
        list.classList.add('person-list', 'person-found');
        list.hidden = true;
        if (!list.hasAttribute('aria-label')) list.setAttribute('aria-label', 'People found');
        if (several) list.setAttribute('aria-multiselectable', 'true');
        // Always on the page: a screen reader hears the words arrive in an element it already knows.
        const said = el('div', 'person-said');
        said.setAttribute('role', 'status');
        list.after(said);

        const text = () => input.value.trim();
        const enough = () => (text() ? text().length >= o.least : !!o.open);

        function say(words, again) {
            said.replaceChildren();
            if (!words) return;
            said.appendChild(el('span', null, words));
            if (!again) return;
            const b = el('button', 'btn btn-outline btn-sm', 'Try again');
            b.type = 'button';
            b.addEventListener('click', () => { input.focus(); look(); });
            said.appendChild(b);
        }

        function marks() {
            found.forEach((one, n) => {
                const chosen = several && !!o.chosen(one.person.id);
                one.node.classList.toggle('is-active', n === at);
                one.node.classList.toggle('is-chosen', chosen);
                one.node.setAttribute('aria-selected', String(several ? chosen : n === at));
            });
            if (at >= 0) input.setAttribute('aria-activedescendant', found[at].node.id);
            else input.removeAttribute('aria-activedescendant');
        }

        function draw(people) {
            found = people.map((person, n) => {
                const mark = several ? el('span', 'person-row-mark') : null;
                if (mark) mark.appendChild(icon('check'));
                const not = o.whyNot ? o.whyNot(person) : '';
                const node = row(person, { say: not || (o.say && o.say(person)), end: mark });
                node.id = list.id + '-' + n;
                node.setAttribute('role', 'option');
                if (not) node.setAttribute('aria-disabled', 'true');  // the keys still reach it, so the reason is heard
                node.addEventListener('click', () => choose(n));
                return { person, node, not };
            });
            at = -1;
            list.replaceChildren(...found.map((one) => one.node));
            list.scrollTop = 0;
            list.hidden = !found.length;
            input.setAttribute('aria-expanded', String(found.length > 0));
            marks();
        }

        function clear() {
            clearTimeout(timer);
            turn += 1;
            draw([]);
            say('');
        }

        async function look() {
            clearTimeout(timer);
            const mine = ++turn;
            let people;
            try {
                people = await o.ask(text());
            } catch (error) {
                if (mine !== turn) return;
                draw([]);
                say(lost(error), !(error && (error.status === 429 || error.status === 403)));
                return;
            }
            if (mine !== turn) return;                                // more was typed, or the list was put away
            people = Array.isArray(people) ? people : [];
            const left = people.filter((p) => !(o.skip && o.skip(p)));
            draw(left.slice(0, o.most));
            if (left.length > o.most) say(o.more);
            else say(left.length || !text() ? '' : (people.length ? o.skipped : o.none));
        }

        function typed() {
            clearTimeout(timer);
            turn += 1;                                                // an answer to what stood here before is late
            if (enough()) {
                at = -1;                                              // Enter is for who is found by what stands here now
                marks();
                timer = setTimeout(look, o.wait);
                return;
            }
            draw([]);
            say(o.hint || (text() ? `Type at least ${o.least} letters.` : ''));
        }

        function choose(n) {
            const { person, not } = found[n];
            if (not) return;
            if (!several) {
                input.value = '';
                clear();
                o.pick(person);
                return;
            }
            at = n;
            o.pick(person);
            marks();
            // The next name typed takes the place of this one. On a phone the text stays as it is.
            if (document.activeElement === input && !window.matchMedia('(pointer: coarse)').matches) input.select();
        }

        function move(n) {
            at = Math.max(0, Math.min(found.length - 1, n));
            marks();
            found[at].node.scrollIntoView({ block: 'nearest' });
        }

        function opensCard() {
            if (!window.PersonCard) return;
            const { person, node } = found[at];
            const anchor = node.querySelector('.person-row-name');
            window.PersonCard.open(person, { anchor, back: input, keyboard: true });
        }

        input.addEventListener('input', typed);
        input.addEventListener('keydown', (e) => {
            if (e.isComposing || e.keyCode === 229) return;           // an input method's own keys
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                if (!found.length) { if (enough()) look(); return; }  // put away with Escape, it opens again
                move(at < 0 ? (e.key === 'ArrowDown' ? 0 : found.length - 1) : at + (e.key === 'ArrowDown' ? 1 : -1));
            } else if (e.key === 'Enter') {
                e.preventDefault();                                   // never the form's: nobody was chosen yet
                if (at >= 0 && e.altKey) opensCard();
                else if (at >= 0) choose(at);
                else if (o.enter) o.enter(text());
            } else if (e.key === 'Escape' && (found.length || said.childNodes.length)) {
                e.preventDefault();                                   // the dialog's Escape is the next one
                e.stopPropagation();
                clear();
            }
        });
        // A press on a row, or on "Try again", leaves the focus in the field.
        [list, said].forEach((node) => node.addEventListener('mousedown', (e) => e.preventDefault()));
        return { clear, look, marks };
    }

    function choice(id, options) {
        const o = options || {};
        const chosen = new Map();
        const box = el('div', 'person-choice');
        const chips = el('div', 'person-chosen');
        const input = el('input', 'form-control');
        input.type = 'search';
        input.autocomplete = 'off';
        input.id = id;
        input.placeholder = o.placeholder || 'Search by username';
        if (o.label) input.setAttribute('aria-label', o.label);
        const list = el('div');
        list.id = id + '-found';
        box.append(chips, input, list);
        const draw = () => {
            chips.replaceChildren(...Array.from(chosen.values(), (p) => picked(p, () => {
                chosen.delete(p.id);
                draw();
                if (!chosen.size) input.focus();
            })));
            found.marks();
            if (o.changed) o.changed(chosen.size);
        };
        const found = search(input, list, Object.assign({}, o, {
            chosen: o.closes ? undefined : (id) => chosen.has(id),
            skip: (p) => (o.closes && chosen.has(p.id)) || !!(o.skip && o.skip(p)),
            pick: (p) => {
                if (o.room === 1) chosen.clear();
                if (chosen.has(p.id)) chosen.delete(p.id);
                else if (o.room !== undefined && chosen.size >= o.room) { o.full(); return; }
                else chosen.set(p.id, p);
                draw();
            },
        }));
        return { box, input, look: found.look, people: () => Array.from(chosen.values()) };
    }

    function ticks(input, list) {
        const boxes = () => Array.from(list.querySelectorAll('.person-row > input:not(:disabled)'));
        if (input) input.addEventListener('keydown', (e) => {
            if (e.key !== 'ArrowDown' || e.isComposing) return;
            const first = boxes()[0];
            if (first) { e.preventDefault(); first.focus(); }
        });
        list.addEventListener('keydown', (e) => {
            const all = boxes();
            const n = all.indexOf(e.target);
            if (n < 0) return;
            if (e.key === 'Escape' && input) {
                e.preventDefault();
                e.stopPropagation();
                input.focus();
            } else if (e.key === 'Enter' && !e.altKey) {
                e.preventDefault();
                e.target.click();
            } else if (e.target.type === 'checkbox' && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
                e.preventDefault();                                   // between radio buttons the browser moves itself
                const next = n + (e.key === 'ArrowDown' ? 1 : -1);
                (next < 0 && input ? input : all[Math.max(0, Math.min(next, all.length - 1))]).focus();
            }
        });
    }

    window.People = { chip, face, card, name, cardMarks, time, placeholder, whenPlaceholder, hydrate, initials,
        colourIndex, row, picked, search, choice, ticks, lost };
})();
