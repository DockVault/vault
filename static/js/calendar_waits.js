/*
 * What waits for the person in their calendar, on a line above its days: invitations they have not answered, and
 * other times that somebody suggests for an event of theirs. Nothing is there when nothing waits.
 *
 * CalendarWaits.mount(node, options) -> { set(waits, sheetOf, reading) }
 *
 * Options: zone() (the person's), me (their id), now(), open(id, start) opens the event.
 * `waits` is the server's answer to GET /calendar/waiting, or null while it is not known; sheetOf(id) is the event as
 * this page opened it, or null; `reading` says that some of them are on their way. Whose title cannot be read here is
 * named by who it comes from.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const NAMES = ['answers', 'suggestions'];
    const words = () => window.CalendarViews.words;
    function el(tag, cls, ...inside) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        node.append(...inside.filter((one) => one || one === 0));
        return node;
    }
    const listed = (names) => (names.length < 2 ? names.join('')
        : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);

    function mount(node, O) {
        let open = null;                                // which list is open, by its name
        let drawn = '';
        const parts = new Map();                        // by their names

        const nameOf = (event, id) => {
            const its = event.people.find((one) => one.id === id);
            return !its ? 'a deleted account' : its.name || words().unnamed(id);
        };
        // The time that comes next, as [start, end], of what takes place.
        const nextOf = ({ event, words: w }) => (w && w.times.length ? w.times : event.times)
            .find((time) => !time[2] && time[1] * 1000 > O.now()) || null;
        function whenText({ event }, time) {
            if (!time) return '';
            const at = T.local(time[0] * 1000, event.all_day ? 'UTC' : O.zone());
            const day = words().dayText(at.day, { weekday: 'short', day: 'numeric', month: 'short' });
            return event.all_day ? day : `${day}, ${words().clockText(at.clock)}`;
        }
        const suggesting = ({ event }) => event.people.filter((person) => (person.answers || [])
            .some((one) => one.suggestion === 'made' && one.revision >= event.asked_revision))
            .map((person) => nameOf(event, person.id)).sort((a, b) => a.localeCompare(b));

        // One entry of a list: { id, start, title, from, when }.
        function entry(name, sheet) {
            const { event } = sheet;
            const time = nextOf(sheet);
            const title = (sheet.words && sheet.words.title) || '';
            const by = name === 'answers' ? nameOf(event, event.organiser) : listed(suggesting(sheet));
            const it = { id: event.id, start: time && time[0], when: whenText(sheet, time) };
            if (name === 'answers') {
                return { ...it, title: title || `An invitation from ${by}`, from: title && `from ${by}` };
            }
            const from = `${by || 'Somebody'} suggest${suggesting(sheet).length > 1 ? '' : 's'} another time`;
            return { ...it, title: title || 'An event of yours', from, all: `${from} for ${title || 'an event of yours'}` };
        }
        function lineOf(name, count, entries) {
            if (name === 'answers') {
                return count === 1 ? '1 invitation waits for your answer' : `${count} invitations wait for your answer`;
            }
            if (count > 1) return `Another time is suggested for ${count} of your events`;
            return entries.length ? entries[0].all : 'Another time is suggested for an event of yours';
        }

        // One line and its list. It stays the same button while it says something else, so a press that has begun is
        // not lost; and one that comes while the events are still being read is kept until they are there.
        function part(name) {
            let is = { count: 0, entries: [] };
            let wanted = false;                         // pressed, and not there yet
            const says = el('span');
            const button = el('button', 'cal-wait', words().icon(name === 'answers' ? 'calendar' : 'clock'), says);
            const arrow = words().icon('chevron-down');
            const list = el('ul', 'cal-wait-list');
            const more = el('li', 'cal-wait-more');
            const rows = new Map();                     // by the event's id
            button.type = 'button';
            button.dataset.key = name;

            const single = () => is.count === 1;        // it opens the event itself
            function turn() {
                if (single()) { button.removeAttribute('aria-expanded'); return; }
                button.setAttribute('aria-expanded', String(open === name));
                list.hidden = open !== name || !is.entries.length;
            }
            function openIt() {
                wanted = false;
                O.open(is.entries[0].id, is.entries[0].start);
            }
            button.addEventListener('click', () => {
                button.focus({ preventScroll: true });          // some browsers do not, and `set` asks where they are
                if (single()) {
                    if (is.entries.length) openIt(); else wanted = true;
                    return;
                }
                open = open === name ? null : name;
                parts.forEach((each) => each.turn());
            });
            function rowOf(one) {
                const row = rows.get(one.id) || { title: el('b'), about: el('small') };
                if (!row.li) {
                    const press = el('button', null, row.title, row.about);
                    press.type = 'button';
                    press.dataset.key = `${name} ${one.id}`;
                    press.addEventListener('click', () => O.open(row.one.id, row.one.start));
                    row.li = el('li', null, press);
                    rows.set(one.id, row);
                }
                row.one = one;
                write(row.title, one.title);
                write(row.about, [one.when, one.from].filter(Boolean).join(' \u00b7 '));
                return row.li;
            }
            function draw(next) {
                is = next;
                write(says, is.text);
                list.setAttribute('aria-label', is.text);
                const over = is.count - is.entries.length;
                write(more, `and ${over} more after these`);
                for (const id of rows.keys()) if (!is.entries.some((one) => one.id === id)) rows.delete(id);
                place(list, [...is.entries.map(rowOf), ...over && is.entries.length ? [more] : []]);
                if (single()) arrow.remove(); else if (!arrow.isConnected) button.append(arrow);
                button.disabled = !is.entries.length && !is.reading;    // they could not be read just now
                turn();
            }
            // What was pressed before it was read opens now, while they are still at that button.
            function late() {
                if (wanted && single() && is.entries.length && document.activeElement === button) openIt();
                if (!is.reading) wanted = false;
            }
            return { draw, turn, late, nodes: () => (single() ? [button] : [button, list]) };
        }
        const write = (one, text) => { if (one.textContent !== text) one.textContent = text; };
        // The same nodes in the same order are left alone: taken out and put back, they lose the focus and a press.
        function place(into, nodes) {
            if (nodes.length !== into.children.length || nodes.some((one, i) => into.children[i] !== one)) {
                into.replaceChildren(...nodes);
            }
        }

        // `reading`: some of the events are on their way. The person's place in it stays where it was, as far as that
        // is still there.
        function set(waits, sheetOf, reading = false) {
            const now = !waits ? [] : NAMES.filter((name) => waits[name].count).map((name) => {
                const { count, events } = waits[name];
                const entries = events.map(({ id }) => sheetOf(id)).filter(Boolean).map((sheet) => entry(name, sheet));
                return { name, count, entries, reading, text: lineOf(name, count, entries) };
            });
            const is = JSON.stringify(now);
            if (is === drawn) return;
            drawn = is;
            const held = node.contains(document.activeElement) ? document.activeElement.dataset.key : null;
            for (const one of now) {
                if (!parts.has(one.name)) parts.set(one.name, part(one.name));
                parts.get(one.name).draw(one);
            }
            for (const name of parts.keys()) if (!now.some((one) => one.name === name)) parts.delete(name);
            if (open && !parts.has(open)) open = null;
            place(node, now.flatMap(({ name }) => parts.get(name).nodes()));
            node.hidden = !now.length;
            if (held && !node.contains(document.activeElement)) {
                const again = [...node.querySelectorAll('button')]
                    .find((one) => one.dataset.key === held && one.offsetParent) || node.querySelector('button');
                if (again) again.focus({ preventScroll: true });
            }
            parts.forEach((each) => each.late());
        }
        node.hidden = true;
        return { set };
    }

    window.CalendarWaits = Object.freeze({ mount });
}());
