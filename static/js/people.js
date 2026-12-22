// People you can tell apart, and moments you can read: one chip for a person and one element for a
// time, used by every list that names people.
//
//   People.chip(person, options)   -> a <span class="person-chip"> with an initials avatar and the name.
//                                     person: {id, username, display_name?, deleted?, photo?}. options:
//                                     {nameless, small}. photo: the version the server gave beside the name, drawn
//                                     over the initials (static/js/profile-photo.js); without it, the initials.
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

    window.People = { chip, card, name, cardMarks, time, placeholder, whenPlaceholder, hydrate, initials, colourIndex };
})();
