/*
 * What waits for the person in their calendar, on a line above its days: invitations they have not answered, and
 * other times that somebody suggests for an event of theirs. Nothing is there when nothing waits.
 *
 * CalendarWaits.mount(node, options) -> { set(waits, sheetOf) }
 *
 * Options: zone() (the person's), me (their id), now(), open(id, start) opens the event.
 * `waits` is the server's answer to GET /calendar/waiting, or null while it is not known; sheetOf(id) is the event as
 * this page opened it, or null. Whose title cannot be read here is named by who it comes from.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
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
        let turns = [];                                 // each opens or closes its list, as `open` says

        const nameOf = (event, id) => (event.people.find((one) => one.id === id) || {}).name || 'Somebody';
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
            .map((person) => person.name || 'Somebody').sort((a, b) => a.localeCompare(b));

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

        function part({ name, text, count, entries }) {
            const says = el('span', null, text);
            const only = count === 1 && entries.length === 1 ? entries[0] : null;
            const button = el('button', 'cal-wait', words().icon(name === 'answers' ? 'calendar' : 'clock'), says);
            button.type = 'button';
            button.dataset.key = name;
            if (only) {
                button.addEventListener('click', () => O.open(only.id, only.start));
                return [button];
            }
            const list = el('ul', 'cal-wait-list', ...entries.map((one) => {
                const row = el('button', null, el('b', null, one.title),
                    el('small', null, [one.when, one.from].filter(Boolean).join(' · ')));
                row.type = 'button';
                row.dataset.key = `${name} ${one.id}`;
                row.addEventListener('click', () => O.open(one.id, one.start));
                return el('li', null, row);
            }), count > entries.length && entries.length
                ? el('li', 'cal-wait-more', `and ${count - entries.length} more after these`) : null);
            list.setAttribute('aria-label', text);
            button.append(words().icon('chevron-down'));
            button.disabled = !entries.length;          // they could not be read just now
            const turn = () => {
                button.setAttribute('aria-expanded', String(open === name));
                list.hidden = open !== name;
            };
            button.addEventListener('click', () => {
                open = open === name ? null : name;
                turns.forEach((each) => each());
            });
            turns.push(turn);
            turn();
            return [button, list];
        }

        // The person's place in it stays where it was, as far as that is still there.
        function set(waits, sheetOf) {
            const parts = !waits ? [] : ['answers', 'suggestions'].filter((name) => waits[name].count).map((name) => {
                const { count, events } = waits[name];
                const entries = events.map(({ id }) => sheetOf(id)).filter(Boolean).map((sheet) => entry(name, sheet));
                return { name, count, entries, text: lineOf(name, count, entries) };
            });
            const is = JSON.stringify(parts);
            if (is === drawn) return;
            drawn = is;
            const held = node.contains(document.activeElement) ? document.activeElement.dataset.key : null;
            turns = [];
            node.replaceChildren(...parts.flatMap(part));
            node.hidden = !parts.length;
            if (!held) return;
            const again = [...node.querySelectorAll('button')].find((one) => one.dataset.key === held && one.offsetParent)
                || node.querySelector('button');
            if (again) again.focus({ preventScroll: true });
        }
        node.hidden = true;
        return { set };
    }

    window.CalendarWaits = Object.freeze({ mount });
}());
