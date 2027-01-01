/*
 * The calendar's views: day, working week, week, month and agenda, with a small month beside them. Drawn from what it
 * is given and nothing else: it asks no server, opens no key, and keeps nothing. Every text is put in with textContent.
 *
 *     const views = CalendarViews.mount(root, { zone, view, day, ... });     what a person set, see DEFAULTS
 *     views.set(items);          what takes place in the days shown; gives those that have no place on any day
 *
 * An item is one time of one event:
 *
 *     { id, from, to }            moments, or { id, allDay: true, first, last } as days ('2027-01-20')
 *     title                       null while the key is locked: the views then say "Busy", its times and whether it
 *                                 is cancelled, and nothing more whatever else the item holds
 *     icon                        the organiser's (static/js/calendar_icons.js), or ''
 *     kind, called                its colour, one of KINDS, and what the person calls this kind of event
 *     place, room, call, join     what is written under the title; `join`: the call can be joined now
 *     answer                      'ask' (not answered yet), 'maybe', 'no', or nothing
 *     gone, own, private          cancelled; may be moved by this person; nobody else can read it
 *     repeats, yes                one time of a series; this person said yes to it
 *     pause                       minutes kept free after it
 *
 * What a person does is told to the page, which decides: open(item, node), create(when), move(item, when), join(item),
 * answer(item, node), settings(), seen({ view, day }), range({ first, last }). `when` is { day, clock, minutes } in the
 * person's zone, or { day } for whole days. Moving is only a wish: the views draw again from the items once move()'s
 * promise is done, so a move that was not allowed or not meant puts itself back.
 *
 * With the keyboard: one event at a time takes the focus, and the arrows go from one to the next. Enter opens it. M
 * picks up an event of one's own: the arrows then move it, with Shift they change how long it lasts, Enter puts it down
 * and Escape puts it back. The same is said to who hears the page read out.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const VIEWS = [['day', 'Day'], ['work', 'Work week'], ['week', 'Week'], ['month', 'Month'], ['agenda', 'Agenda']];
    const ON_A_PHONE = [['agenda', 'Agenda'], ['day', 'Day'], ['month', 'Month']];
    const KINDS = ['teal', 'blue', 'plum', 'amber', 'rose', 'grey'];
    const DEFAULTS = {
        zone: 'UTC', second: null,                  // the second zone beside the hours of the day view, or none
        view: 'work', day: null,
        weekStart: 1, workdays: [1, 2, 3, 4, 5], from: 540, to: 1020,      // working hours, as minutes of the day
        side: null,                                 // a node of the page's own under the small month
        now: () => Date.now(),
    };
    const DAY = 1440;
    const STEP = 15;                                // moving goes by a quarter of an hour
    const LEAST = 20;                               // an event is drawn at least this many minutes tall
    const AGENDA_DAYS = 21;                         // with the small month's weeks never over 62 days
    const HOUR_PX = 52;

    // ---- small helpers ----

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }
    function button(cls, text, onClick, label) {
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
        use.setAttribute('href', `#i-${name}`);
        svg.appendChild(use);
        return svg;
    }
    const clamp = (n, least, most) => Math.min(Math.max(n, least), most);
    const minuteOf = (clock) => +clock.slice(0, 2) * 60 + +clock.slice(3);
    const clockOf = (m) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;

    // ---- words: days and times as this browser writes them ----

    const formats = new Map();
    function format(options) {
        const key = JSON.stringify(options);
        if (!formats.has(key)) formats.set(key, new Intl.DateTimeFormat(undefined, { timeZone: 'UTC', ...options }));
        return formats.get(key);
    }
    const noon = (day) => Date.parse(`${day}T12:00:00Z`);
    const dayText = (day, options) => format(options).format(noon(day));
    const longDay = (day) => dayText(day, { weekday: 'long', day: 'numeric', month: 'long' });
    // 09:00 where the day has 24 hours, 9:00 AM where it has twice twelve.
    const HOURS12 = format({ hour: 'numeric' }).resolvedOptions().hour12;
    const CLOCK = { hour: HOURS12 ? 'numeric' : '2-digit', minute: '2-digit' };
    const clockText = (minute) => format(CLOCK).format((minute % DAY) * 60000);
    // From one minute to another, from the longest way to write it to the shortest: whole; without minutes that are
    // nought; without AM and PM as well; when it begins, alone. A tile takes the first that fits (fitTimes).
    function timeForms(a, b) {
        if (a === b) return startForms(a);
        const one = (minute, source) => format(CLOCK).formatToParts((minute % DAY) * 60000)
            .map((p) => ({ ...p, source }));
        const from = (a % DAY) * 60000;
        const to = from + (b - a) * 60000;
        // Past midnight a range would name the dates as well.
        const whole = to < DAY * 60000 ? format(CLOCK).formatRangeToParts(from, to)
            : [...one(a, 'startRange'), { type: 'literal', value: ' – ' }, ...one(b, 'endRange')];
        const write = (parts, half) => {
            const nought = (p) => p && p.type === 'minute' && (p.source === 'endRange' ? b : a) % 60 === 0;
            const ofHalf = (p) => p && p.type === 'dayPeriod';
            return parts.filter((p, i) => {
                if (nought(p) || (p.type === 'literal' && nought(parts[i + 1]))) return false;
                return half || !(ofHalf(p) || (!p.value.trim() && (ofHalf(parts[i - 1]) || ofHalf(parts[i + 1]))));
            }).map((p) => p.value).join('').trim();
        };
        return [...new Set([whole.map((p) => p.value).join(''), write(whole, true), write(whole, false),
            ...startForms(a)])];
    }
    // When it begins: 9:00 AM, else 9 AM. A lone 9 would not be read as a time.
    function startForms(a) {
        const bare = HOURS12 && a % 60 === 0 && format({ hour: 'numeric' }).format((a % DAY) * 60000);
        return [clockText(a), bare].filter(Boolean);
    }
    const some = (n, one, many) => `${n} ${n === 1 ? one : many}`;
    const countText = (n) => (n ? some(n, 'event', 'events') : 'nothing planned');

    // ---- where an item stands ----

    // An item with its days, and its minutes on the wall of `zone`: { item, band, first, last, a, b, length }. What
    // lasts a day or longer is a band above the hours.
    function placed(item, zone) {
        if (item.allDay) return { item, band: true, first: item.first, last: item.last };
        const start = T.local(item.from, zone);
        const lasts = Math.max(0, item.to - item.from);
        if (lasts >= DAY * 60000) return { item, band: true, first: start.day, last: T.local(item.to - 1, zone).day };
        const end = T.local(item.to, zone);
        const a = minuteOf(start.clock);
        let b = minuteOf(end.clock);
        let last = end.day;
        if (b === 0 && last > start.day) { last = T.addDays(last, -1); b = DAY; }      // it ends at midnight, not after
        // The clocks were turned back while it lasted: it is drawn as long as it is.
        if (last === start.day && b <= a) b = Math.min(DAY, a + Math.round(lasts / 60000));
        const length = T.daysBetween(start.day, last) * DAY + b - a;
        return { item, band: false, first: start.day, last, a, b, length };
    }
    // Things that overlap stand beside each other. Gives each { a, b } its column and how many share the width: `at`
    // the first of them, `of` how many there are, `wide` how many it may take because nothing stands there.
    function columns(parts) {
        const sorted = [...parts].sort((x, y) => x.a - y.a || y.b - x.b);
        let group = [];
        let ends = 0;
        const close = () => {
            const of = Math.max(0, ...group.map((p) => p.at + 1));
            for (const p of group) {
                const free = group.filter((q) => q.at > p.at && q.a < p.b && p.a < q.b).map((q) => q.at);
                p.of = of;
                p.wide = Math.min(of, ...free) - p.at;
            }
            group = [];
        };
        for (const p of sorted) {
            if (group.length && p.a >= ends) close();
            const taken = new Set(group.filter((q) => q.b > p.a).map((q) => q.at));
            p.at = 0;
            while (taken.has(p.at)) p.at += 1;
            ends = group.length ? Math.max(ends, p.b) : p.b;
            group.push(p);
        }
        close();
        return sorted;
    }

    // ---- the views ----

    const FAR = 48;                             // how far a finger goes, in pixels, for another day
    function mount(root, given) {
        const O = { ...DEFAULTS, ...given };
        const today = () => T.local(O.now(), O.zone).day;
        const S = {
            view: O.view,
            day: O.day || today(),
            mini: null,              // the month the small one shows, by any of its days; null: that of `day`
            things: [],              // the items with where they stand, in order
            on: null,                // the id of the item whose window is open
            focus: null,             // the id of the event the arrows are on
            held: null,              // what is being moved, made longer or drawn (see hold)
            scroll: null,            // how far the hours are scrolled
            lines: 3,                // how many lines a day of the month view has room for
            asked: '',               // the days last asked for (range)
            drawnOn: '',             // the day it was when it was drawn
            swallow: false,          // the click that ends a drag opens nothing
        };
        const thing = new WeakMap(); // a node on the page -> the thing it shows
        const NARROW = window.matchMedia('(max-width: 640px)');
        const status = el('p', 'sr-only');
        status.setAttribute('role', 'status');
        const help = el('p', 'sr-only', 'Arrow keys go from one event to the next. Enter opens it. '
            + 'M picks up an event of your own to move it. Control or Command with Z takes the last move back, while '
            + 'the message about it is there.');
        help.id = 'cal-help';
        const bar = el('div', 'cal-bar');
        const side = el('div', 'cal-side');
        const mini = el('div', 'cal-mini');
        const main = el('div', 'cal-main');
        const body = el('div', 'cal-body');
        side.append(mini);
        if (O.side) side.append(O.side);
        body.append(side, main);
        root.classList.add('cal');
        root.classList.toggle('has-side', Boolean(O.side));
        root.replaceChildren(bar, ...[O.above].filter(Boolean), body, status, help);

        const view = () => (NARROW.matches && (S.view === 'work' || S.view === 'week') ? 'day' : S.view);
        const say = (text) => { status.textContent = text; };
        const call = (name, ...args) => (O[name] ? O[name](...args) : undefined);

        // The days the view shows, in order.
        function days() {
            const v = view();
            if (v === 'day') return [S.day];
            if (v === 'month') return T.month(S.day, O.weekStart).flat();
            if (v === 'agenda') return Array.from({ length: AGENDA_DAYS }, (_, i) => T.addDays(S.day, i));
            const week = T.week(S.day, O.weekStart);
            return v === 'week' ? week : week.filter(isWork);
        }
        const isWork = (day) => !O.workdays.length || O.workdays.includes(T.weekday(day));
        const on = (day) => S.things.filter((t) => t.first <= day && day <= t.last);
        const countOn = (day) => on(day).filter((t) => !t.item.gone).length;
        // The part of a timed thing that falls on a day.
        const partOn = (t, day) => ({
            t, begins: day === t.first, ends: day === t.last,
            a: day === t.first ? t.a : 0, b: day === t.last ? t.b : DAY,
        });

        // ---- going somewhere ----

        function go(day, v) {
            const was = [view(), S.day].join();
            const read = title();
            S.day = day;
            S.mini = null;
            if (v) S.view = v;
            draw();
            if (title() !== read) say(title());
            if ([view(), S.day].join() !== was) call('seen', { view: S.view, day: S.day });
        }
        function step(by) {
            const v = view();
            if (v === 'month') {
                go(sameDayOfMonth(S.day, by));
            } else {
                go(T.addDays(S.day, by * (v === 'day' ? 1 : 7)));
            }
        }
        function sameDayOfMonth(day, by) {
            const first = T.addDays(day, 1 - Number(day.slice(8)));
            const there = T.addDays(first, by > 0 ? 31 : -1).slice(0, 8);
            for (const d of [day.slice(8), '30', '29', '28']) if (T.isDay(there + d)) return there + d;
            return day;
        }
        function title(short = false) {
            const v = view();
            const month = short ? 'short' : 'long';
            if (v === 'month' || v === 'agenda') return dayText(S.day, { month: 'long', year: 'numeric' });
            if (v === 'day') {
                return dayText(S.day, NARROW.matches ? { weekday: 'short', day: 'numeric', month: 'long' }
                    : { weekday: month, day: 'numeric', month, year: 'numeric' });
            }
            const d = days();
            const dates = format({ day: 'numeric', month, year: 'numeric' });
            return dates.formatRange(noon(d[0]), noon(d[d.length - 1]));
        }

        // ---- the bar ----

        function drawBar() {
            const v = view();
            const heading = el('h2');
            heading.tabIndex = -1;
            heading.append(el('span', '', title()));
            if (v === 'work' || v === 'week') heading.append(' ', el('small', '', `Week ${T.weekNumber(S.day)}`));
            const what = { day: 'day', month: 'month' }[v] || 'week';
            const steps = el('span', 'cal-step');
            const back = button('btn btn-secondary', '', () => step(-1), `Earlier ${what}`);
            const on_ = button('btn btn-secondary', '', () => step(1), `Later ${what}`);
            back.append(icon('chevron-left'));
            on_.append(icon('chevron-right'));
            steps.append(back, on_);
            const now = button('btn btn-secondary', 'Today', () => { S.scroll = null; go(today()); });
            const choice = el('div', 'seg-filter');
            choice.setAttribute('role', 'group');
            choice.setAttribute('aria-label', 'View');
            for (const [key, name] of NARROW.matches ? ON_A_PHONE : VIEWS) {
                const b = button(`seg-btn${key === v ? ' active' : ''}`, name, () => go(S.day, key));
                b.setAttribute('aria-pressed', String(key === v));
                b.dataset.key = `view ${key}`;
                choice.append(b);
            }
            bar.replaceChildren(heading, steps, now, choice);
            [back, on_, now].forEach((b, i) => { b.dataset.key = ['back', 'on', 'today'][i]; });
            if (O.settings) {
                const s = button('btn btn-secondary cal-set', '', () => call('settings'), 'Calendar settings');
                s.title = 'Calendar settings';
                s.dataset.key = 'settings';
                s.append(icon('sliders'));
                bar.append(s);
            }
            if (O.create) {
                const n = button('btn btn-primary cal-new', '', () => call('create', { day: S.day }), 'New event');
                n.dataset.key = 'new';
                n.append(icon('plus'), el('span', '', NARROW.matches ? 'New' : 'New event'));
                bar.append(n);
            }
        }
        // One row, as long as its words can be shorter: the names of the months first, then without the week's number.
        // A window that is too narrow for that has two rows, and room for all of it. (A phone has rows of its own.)
        function fitBar() {
            const heading = bar.querySelector('h2');
            const [said, week] = heading.children;
            const isOne = () => [...bar.children].every((n) =>
                n.getBoundingClientRect().top < heading.getBoundingClientRect().bottom);
            const say = (short, bare) => {
                said.textContent = title(short);
                if (week) week.hidden = bare;
            };
            bar.classList.remove('is-two');
            say(false, false);
            if (!bar.clientWidth || NARROW.matches || isOne()) return;
            say(true, false);
            if (isOne()) return;
            say(true, true);
            if (isOne()) return;
            say(false, false);
            bar.classList.add('is-two');
        }

        // ---- days in a table: the small month, and the month ----

        // The days as a table one walks through with the arrows; `make` makes each. Gives the node.
        function dayTable(weeks, cls, short, what, make) {
            const table = el('div', cls);
            table.setAttribute('role', 'grid');
            table.setAttribute('aria-label', what + dayText(weeks[1][0], { month: 'long', year: 'numeric' }));
            const heads = el('div', 'cal-row');
            heads.setAttribute('role', 'row');
            for (const d of weeks[0]) {
                const h = el('b', '', dayText(d, { weekday: short }));
                h.setAttribute('role', 'columnheader');
                h.setAttribute('aria-label', dayText(d, { weekday: 'long' }));
                heads.append(h);
            }
            table.append(heads);
            for (const week of weeks) {
                const row = el('div', 'cal-row');
                row.setAttribute('role', 'row');
                row.append(...week.map(make));
                table.append(row);
            }
            return table;
        }
        function daySquare(tag, day, month, stop) {
            const c = el(tag, '');
            const n = countOn(day);
            c.dataset.day = day;
            c.setAttribute('role', 'gridcell');
            c.setAttribute('aria-label', `${longDay(day)}, ${countText(n)}`);
            c.tabIndex = day === stop ? 0 : -1;
            if (day === today()) { c.classList.add('is-today'); c.setAttribute('aria-current', 'date'); }
            if (day.slice(0, 7) !== month) c.classList.add('is-out');
            if (n) c.classList.add('has');
            return c;
        }
        function drawMini() {
            const at = S.mini || S.day;
            const month = at.slice(0, 7);
            const v = view();
            const shown = new Set(v === 'month' || v === 'agenda' ? [S.day] : days());
            const head = el('div', 'cal-mini-head');
            const turn = (by) => {
                S.mini = sameDayOfMonth(at, by);
                drawMini();
                askFor();
                mini.querySelectorAll('button')[by > 0 ? 1 : 0].focus();
                say(dayText(S.mini, { month: 'long', year: 'numeric' }));
            };
            const back = button('btn-icon', '', () => turn(-1), 'Month before');
            const next = button('btn-icon', '', () => turn(1), 'Next month');
            back.append(icon('chevron-left'));
            next.append(icon('chevron-right'));
            [back.dataset.key, next.dataset.key] = ['month before', 'next month'];
            head.append(el('span', '', dayText(at, { month: 'long', year: 'numeric' })), back, next);
            const table = dayTable(T.month(at, O.weekStart), 'cal-mini-days', 'narrow', 'Go to a day of ', (day) => {
                const c = daySquare('button', day, month, at);
                c.type = 'button';
                c.dataset.key = `mini ${day}`;
                c.append(String(Number(day.slice(8))));
                if (shown.has(day)) { c.classList.add('is-in'); c.setAttribute('aria-selected', 'true'); }
                return c;
            });
            table.addEventListener('click', (e) => {
                const c = e.target.closest('[data-day]');
                if (c) go(c.dataset.day);
            });
            table.addEventListener('keydown', (e) => walk(e, (day) => { S.mini = day; drawMini(); askFor(); }));
            mini.replaceChildren(head, table);
        }
        // The arrows in a table of days: to the day beside or below, also of the next month (`turn` draws that one).
        function walk(e, turn) {
            const c = e.target.closest('[data-day]');
            const by = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 }[e.key];
            if (!c || e.altKey || e.ctrlKey || e.metaKey) return;
            const day = c.dataset.day;
            const week = T.week(day, O.weekStart);
            const to = by ? T.addDays(day, by)
                : { Home: week[0], End: week[6],
                    PageUp: sameDayOfMonth(day, -1), PageDown: sameDayOfMonth(day, 1) }[e.key];
            if (!to) return;
            e.preventDefault();
            const table = c.closest('[role="grid"]');
            const here = table.querySelector(`[data-day="${to}"]:not(.is-out)`);
            if (here) {
                c.tabIndex = -1;
                here.tabIndex = 0;
                here.focus();
                return;
            }
            const which = table.className;
            turn(to);
            const drawn = root.getElementsByClassName(which)[0];
            const there = drawn && drawn.querySelector(`[data-day="${to}"]`);
            if (there) there.focus();
        }

        // ---- one event ----

        const known = (t) => typeof t.item.title === 'string';
        const nameOf = (t) => (known(t) ? t.item.title : 'Busy');
        // The organiser's icon stands before the title; where there is no room for both, the title stays (calendar.css).
        const titled = (t) => [known(t) && window.CalendarIcons.draw(t.item.icon),
            nameOf(t)].filter(Boolean);
        // Small signs beside the title: it is one time of a series, and nobody else can read it.
        const signs = ({ item }) => [item.repeats && 'repeat', item.private && 'lock'].filter(Boolean).map(icon);
        const kindOf = (t) => (known(t) ? `cal-k-${KINDS.includes(t.item.kind) ? t.item.kind : 'grey'}` : 'cal-shut');
        function stateOf(t) {
            const answer = known(t) && { ask: 'is-ask', maybe: 'is-maybe', no: 'is-no' }[t.item.answer];
            return [t.item.gone ? 'is-gone' : answer, t.item.id === S.on && 'is-on'].filter(Boolean).join(' ');
        }
        const movable = (t) => Boolean(O.move && t.item.own && !t.item.gone && known(t));
        function whenText(t) {
            const d = t.first === t.last ? longDay(t.first) : `${longDay(t.first)} to ${longDay(t.last)}`;
            return t.band ? `${d}, all day` : `${longDay(t.first)}, ${clockText(t.a)} to ${clockText(t.b)}`;
        }
        // All that the picture says, in words.
        function label(t) {
            const i = t.item;
            const more = known(t) ? [window.CalendarIcons.nameOf(i.icon), i.called, i.place,
                i.room && `room ${i.room}`, i.call && 'call', i.private && 'only you',
                i.repeats && 'repeats',
                !i.gone && (i.yes ? 'you said yes'
                    : { ask: 'not answered yet', maybe: 'maybe', no: 'you said no' }[i.answer])] : [];
            return [nameOf(t), whenText(t), ...more, i.gone && 'cancelled'].filter(Boolean).join(', ');
        }
        // The button that an event is, in every view but the agenda.
        function eventButton(t, cls) {
            const b = button(`${cls} ${kindOf(t)} ${stateOf(t)}`.trim(), '', () => open(t, b), label(t));
            b.dataset.key = `event ${t.item.id}`;
            b.title = b.getAttribute('aria-label');         // what a narrow one has no room for
            thing.set(b, t);
            return b;
        }
        function open(t, node) {
            S.focus = t.item.id;
            call('open', t.item, node);
        }
        // The line below the title: from when to when, as far as there is room for it.
        const formsOf = new WeakMap();
        function timeLine(forms) {
            const line = el('small', 'cal-when');
            formsOf.set(line, forms);
            return line;
        }
        // Gives each line the longest of its forms that it shows whole, or none: a time that is cut is read wrong. All
        // are measured together, then written together, so the page is laid out once for a form and not for an event.
        function fitTimes(lines) {
            let left = [...lines].filter((n) => n.clientWidth);
            for (let k = 0; left.length; k += 1) {
                for (const n of left) n.textContent = formsOf.get(n)[k] || '';
                left = left.filter((n) => n.scrollWidth > n.clientWidth);
            }
        }
        const fitAllTimes = () => fitTimes(main.querySelectorAll('.cal-when'));
        // The line below the title and the time: where it is.
        function whereOf(i) {
            const w = el('small', 'cal-where');
            if (i.room) w.append(icon('shield'), el('span', '', `Room ${i.room}`));
            else if (i.place) w.append(el('span', '', i.place));
            else if (i.call) w.append(icon('video'), el('span', '', 'Call'));
            return w.childNodes.length ? w : null;
        }
        function joinButton(t) {
            const j = button('cal-join', 'Join', () => call('join', t.item), `Join ${nameOf(t)}`);
            j.dataset.key = `join ${t.item.id}`;
            return j;
        }

        // ---- days beside each other ----

        function drawGrid(list) {
            const now = T.local(O.now(), O.zone);
            const card = el('div', 'cal-card cal-times');
            const two = view() === 'day' && O.second && O.second !== O.zone && !NARROW.matches;
            card.style.setProperty('--cal-days', list.length);
            card.classList.toggle('has-two', Boolean(two));
            card.classList.toggle('is-12', Boolean(format(CLOCK).resolvedOptions().hour12));
            const scroller = el('div', 'cal-scroll cal-fit');
            const top = el('div', 'cal-top');
            const heads = el('div', 'cal-heads');
            const corner = el('div', 'cal-corner', two ? '' : `W ${T.weekNumber(list[0])}`);
            if (two) corner.append(el('span', '', zoneName(O.second)), el('span', '', zoneName(O.zone)));
            else corner.setAttribute('aria-hidden', 'true');            // the heading says which week it is
            heads.append(corner);
            for (const day of list) {
                const h = button('cal-head', '', () => go(day, 'day'), longDay(day));
                h.classList.toggle('is-today', day === now.day);
                h.append(el('b', '', Number(day.slice(8))), el('span', '', dayText(day, { weekday: 'short' })));
                h.dataset.key = `head ${day}`;
                if (list.length === 1) h.disabled = true;
                heads.append(h);
            }
            top.append(heads, bands(list));

            const grid = el('div', 'cal-grid');
            const hours = el('div', 'cal-hours');
            hours.setAttribute('aria-hidden', 'true');
            for (let h = 0; h < 24; h += 1) {
                const mark = el('span', '');
                mark.style.top = `calc(var(--cal-hour) * ${h})`;
                if (two) {
                    const there = T.local(T.moment(list[0], clockOf(h * 60), O.zone), O.second);
                    mark.append(el('em', '', clockText(minuteOf(there.clock))));
                }
                mark.append(el('b', '', clockText(h * 60)));
                hours.append(mark);
            }
            grid.append(hours);
            for (const day of list) grid.append(dayColumn(day, now));
            scroller.append(top, grid);
            card.append(scroller);
            scroller.addEventListener('scroll', () => { S.scroll = scroller.scrollTop; }, { passive: true });
            card.addEventListener('keydown', gridKeys);
            card.addEventListener('pointerdown', gridPointer);
            if (list.length === 1) scroller.addEventListener('pointerdown', (e) => swipe(e, 1));
            grid.addEventListener('click', (e) => {
                if (!O.create || !e.target.matches('.cal-day, .cal-off')) return;
                const at = pointAt(e.clientX, e.clientY);
                if (at) call('create', { day: at.day, clock: clockOf(Math.floor(at.minute / 30) * 30) });
            });
            return card;
        }
        const zoneName = (zone) => zone.split('/').pop().replace(/_/g, ' ');

        // What lasts whole days, as bands over the days it takes.
        function bands(list) {
            const row = el('div', 'cal-bands');
            row.setAttribute('role', 'group');
            row.setAttribute('aria-label', 'All day');
            row.append(el('span', '', 'All day'));
            // A press where nothing stands begins an event of that whole day; on the row's name, of the day in hand.
            row.addEventListener('click', (e) => {
                if (!O.create || (e.target !== row && e.target !== row.firstChild)) return;
                call('create', { day: e.target === row ? pointAt(e.clientX, e.clientY).day : S.day, allDay: true });
            });
            const shown = S.things.filter((t) => t.band).map((t) => ({ t, ...over(list, t.first, t.last) }))
                .filter((p) => p.a >= 0);
            for (const p of columns(shown)) {
                const b = eventButton(p.t, 'cal-band');
                b.style.gridColumn = `${p.a + 2} / ${p.b + 2}`;
                b.style.gridRow = p.at + 1;
                b.classList.toggle('from-before', p.t.first < list[p.a]);
                b.classList.toggle('goes-on', p.t.last > list[p.b - 1]);
                const name = el('span', '');
                name.append(...titled(p.t));
                b.append(name);
                b.dataset.at = list[p.a];
                row.append(b);
            }
            return row;
        }
        // The columns a span of days takes: from `a` up to and not with `b`; `a` is -1 when it is none of these days.
        function over(list, first, last) {
            const inside = (d) => first <= d && d <= last;
            return { a: list.findIndex(inside), b: list.length - [...list].reverse().findIndex(inside) };
        }
        const px = (minutes) => `calc(var(--cal-hour) * ${(minutes / 60).toFixed(4)})`;
        function dayColumn(day, now) {
            const col = el('div', 'cal-day');
            const works = O.workdays.includes(T.weekday(day));
            const parts = columns(on(day).filter((t) => !t.band).map((t) => partOn(t, day))
                .map((p) => ({ ...p, b: Math.max(p.b, Math.min(DAY, p.a + LEAST)), end: p.b })));
            col.dataset.day = day;
            col.setAttribute('role', 'group');
            col.setAttribute('aria-label', `${longDay(day)}, ${countText(countOn(day))}`);
            const off = (a, b) => {
                const o = el('div', 'cal-off');
                o.style.top = px(a);
                o.style.height = px(b - a);
                col.append(o);
            };
            if (!works) off(0, DAY); else { off(0, O.from); off(O.to, DAY); }
            for (const p of parts) col.append(...slot(p, day));
            if (day === now.day) {
                const line = el('div', 'cal-now');
                line.style.top = px(minuteOf(now.clock));
                col.append(line);
            }
            return col;
        }
        function slot(p, day) {
            const { t } = p;
            const i = t.item;
            const tall = (p.b - p.a) / 60 * HOUR_PX;
            const out = [];
            if (i.pause && p.ends && !i.gone && !['ask', 'no'].includes(i.answer) && p.end < DAY) {
                const rest = el('div', 'cal-pause');
                rest.title = `A pause of ${some(i.pause, 'minute', 'minutes')}`;
                rest.style.top = px(p.end);
                rest.style.height = px(Math.min(i.pause, DAY - p.end));
                out.push(rest);
            }
            const box = el('div', 'cal-slot');
            box.style.top = px(p.a);
            box.style.height = px(p.b - p.a);
            box.style.left = `${(p.at / p.of * 100).toFixed(3)}%`;
            box.style.width = `${(p.wide / p.of * 100).toFixed(3)}%`;
            const b = eventButton(t, 'cal-ev');
            b.dataset.at = day;
            b.classList.toggle('is-short', tall < 34);
            b.classList.toggle('one-line', tall < 62 || p.wide < p.of);
            const name = el('b', '');
            name.append(...signs(t), ...titled(t));
            b.append(name);
            const joins = i.join && known(t) && !i.gone;
            // Beside "Join" there is room for the start alone.
            const forms = joins && view() !== 'day' ? startForms(t.a) : timeForms(t.a, t.a + t.length);
            if (tall >= 34) b.append(timeLine(forms));
            const where = tall > 46 && !joins && known(t) ? whereOf(i) : null;
            if (where) b.append(where);
            if (movable(t)) b.classList.add('is-own');
            box.append(b);
            if (joins && p.begins) box.append(joinButton(t));
            if (movable(t) && p.ends) box.append(el('div', 'cal-grip'));
            out.push(box);
            return out;
        }

        // ---- the month ----

        function drawMonth() {
            const weeks = T.month(S.day, O.weekStart);
            const month = S.day.slice(0, 7);
            const bandsOf = (week) => columns(S.things.filter((t) => t.band)
                .map((t) => ({ t, ...over(week, t.first, t.last) })).filter((p) => p.a >= 0));
            const lanes = new Map(weeks.map((week) => [week[0], bandsOf(week)]));
            const phone = NARROW.matches;
            const timedOn = (day) => on(day).filter((t) => !t.band && t.first === day);
            // How many lines of a day are shown: all of them, or one less than fit where "3 more" takes the last.
            const shownOn = (start, i) => {
                const bands = lanes.get(start).filter((p) => p.a <= i && i < p.b).map((p) => p.at + 1);
                const lines = Math.max(0, ...bands) + timedOn(T.addDays(start, i)).length;
                return lines > S.lines ? S.lines - 1 : S.lines;
            };
            const table = dayTable(weeks, 'cal-month', 'short', '', (day) => {
                const c = daySquare('div', day, month, S.day);
                const start = T.week(day, O.weekStart)[0];
                const i = T.daysBetween(start, day);
                c.dataset.key = `month ${day}`;
                c.append(el('span', 'cal-date', Number(day.slice(8))));
                if (phone) {            // no room for names, and none for a finger: dots, the day itself is pressed
                    if (day === S.day) { c.classList.add('is-in'); c.setAttribute('aria-selected', 'true'); }
                    const dots = el('div', 'cal-dots');
                    dots.append(...on(day).slice(0, 4).map((t) => el('i', `${kindOf(t)} ${stateOf(t)}`.trim())));
                    c.append(dots);
                    return c;
                }
                const here = lanes.get(start).filter((p) => p.a <= i && i < p.b);
                const lines = [];
                for (const p of here) {
                    let days = 1;           // its name runs on over the next days, as far as its bar is drawn there
                    while (i + days < p.b && p.at < shownOn(start, i + days)) days += 1;
                    lines[p.at] = monthBand(p, i, start, days);
                }
                for (let k = 0; k < lines.length; k += 1) lines[k] = lines[k] || el('div', 'cal-line is-gap');
                for (const t of timedOn(day)) lines.push(monthLine(t));
                const most = shownOn(start, i);
                c.append(...lines.slice(0, most));
                if (lines.length > most) {
                    const more = `${lines.slice(most).filter((l) => !l.matches('.is-gap')).length} more`;
                    const m = button('cal-more', more, () => go(day, 'day'), `${more} on ${longDay(day)}`);
                    m.tabIndex = -1;
                    c.append(m);
                }
                return c;
            });
            table.addEventListener('keydown', (e) => {
                if (S.held) return;
                const c = e.target.closest('[data-day]');
                if (c && (e.key === 'Enter' || e.key === ' ') && e.target === c) {
                    e.preventDefault();
                    go(c.dataset.day, phone ? undefined : 'day');
                    return;
                }
                walk(e, (day) => go(day));
            });
            table.addEventListener('click', (e) => {
                const c = e.target.closest('[data-day]');
                if (!c || e.target.closest('button')) return;
                if (phone || e.target.closest('.cal-date')) go(c.dataset.day, phone ? undefined : 'day');
                else call('create', { day: c.dataset.day });
            });
            table.addEventListener('pointerdown', monthPointer);
            const card = el('div', 'cal-card');
            card.append(table);
            if (!phone) { card.classList.add('cal-fit'); return [card]; }
            const under = el('div', 'cal-card cal-agenda');
            under.append(...agendaDay(S.day));
            if (!on(S.day).length) under.append(el('p', 'cal-nothing', 'Nothing on this day.'));
            return [card, under];
        }
        function monthBand(p, i, begins, days) {
            const b = eventButton(p.t, 'cal-line is-band');
            const first = i === p.a;
            b.tabIndex = -1;
            b.classList.toggle('from-before', !first || p.t.first < begins);
            b.classList.toggle('goes-on', i < p.b - 1 || p.t.last > T.addDays(begins, 6));
            const name = el('span', '');
            name.append(...(first ? titled(p.t) : [' ']));
            if (first && days > 1) { b.classList.add('is-long'); b.style.setProperty('--days', days); }
            b.append(name);
            if (!first) b.setAttribute('aria-hidden', 'true');
            return b;
        }
        function monthLine(t) {
            const b = eventButton(t, 'cal-line');
            b.tabIndex = -1;
            const name = el('span', '');
            name.append(...titled(t));
            b.append(el('i', ''), name, el('time', '', clockText(t.a)));
            return b;
        }

        // ---- the agenda ----

        function agendaDay(day) {
            const is = day === today() ? 'Today, ' : day === T.addDays(today(), 1) ? 'Tomorrow, ' : '';
            const name = longDay(day);
            const head = el('h3', is.startsWith('Today') ? 'is-today' : '', is + name);
            const things = on(day);
            if (!things.length) return [head];
            const list = el('ul', 'cal-rows');
            for (const t of things) list.append(agendaRow(t, day));
            return [head, list];
        }
        function agendaRow(t, day) {
            const i = t.item;
            const row = el('li', `cal-agenda-row ${kindOf(t)} ${stateOf(t)}`.trim());
            const time = el('time', '', t.band ? 'All day' : day === t.first ? clockText(t.a) : 'until');
            if (!t.band) time.append(el('span', '', clockText(t.b)));
            const b = button('cal-open', '', () => open(t, b), label(t));
            b.dataset.key = `event ${i.id} ${day}`;
            thing.set(b, t);
            const name = el('b', '');
            name.append(...titled(t));
            b.append(name);
            const said = i.gone ? 'Cancelled'
                : known(t) && { ask: 'Not answered yet', maybe: 'Maybe', no: 'You said no' }[i.answer];
            const sub = el('small', '');
            const where = known(t) ? whereOf(i) : null;
            if (said) sub.append(el('span', '', said));
            if (where) sub.append(...where.childNodes);
            if (known(t)) {
                if (i.repeats) sub.append(icon('repeat'));
                if (i.private) sub.append(icon('lock'), ...!said && !where ? [el('span', '', 'Only you')] : []);
            }
            if (sub.childNodes.length) b.append(sub);
            row.append(time, el('i', ''), b);
            if (i.join && known(t) && !i.gone) row.append(joinButton(t));
            else if (known(t) && i.answer === 'ask' && !i.gone && O.answer) {
                const says = () => call('answer', i, a);
                const a = button('btn btn-secondary btn-sm', 'Answer', says, `Answer ${nameOf(t)}`);
                a.dataset.key = `answer ${i.id}`;
                row.append(a);
            }
            return row;
        }
        function drawAgenda(list) {
            const card = el('div', 'cal-card cal-agenda');
            const until = dayText(list[list.length - 1], { day: 'numeric', month: 'long' });
            // Today is always there, also when it is empty; of the other days those with something. The days between
            // are one line, which says until when nothing is planned, and at the end up to which day it looked.
            let free = false;
            const gap = (to) => {
                const says = to ? `Nothing planned until ${to}` : `Nothing more planned up to ${until}.`;
                if (free) card.append(el('p', 'cal-nothing', says));
                free = false;
            };
            for (const [n, day] of list.entries()) {
                const has = on(day).length > 0;
                if (has && free) {
                    gap(n < 7 ? dayText(day, { weekday: 'long' }) : dayText(day, { day: 'numeric', month: 'long' }));
                }
                if (has || day === today()) card.append(...agendaDay(day));
                free = !has;
            }
            gap();
            const later = button('cal-later btn btn-secondary btn-sm', `Show more, after ${until}`, () => {
                go(T.addDays(S.day, AGENDA_DAYS));
            });
            later.dataset.key = 'later';
            card.append(later);
            return card;
        }
        // On a phone the week as seven buttons above the agenda and the day.
        function strip() {
            const row = el('div', 'cal-strip');
            row.setAttribute('role', 'group');
            row.setAttribute('aria-label', 'Days of this week');
            row.addEventListener('pointerdown', (e) => swipe(e, 7));
            for (const day of T.week(S.day, O.weekStart)) {
                const b = button('', dayText(day, { weekday: 'short' }), () => go(day), longDay(day));
                b.append(el('b', '', Number(day.slice(8))));
                b.dataset.key = `strip ${day}`;
                b.classList.toggle('has', on(day).length > 0);
                b.classList.toggle('is-in', day === S.day);
                b.classList.toggle('is-today', day === today());
                b.setAttribute('aria-pressed', String(day === S.day));
                row.append(b);
            }
            return row;
        }

        // ---- drawing ----

        function draw() {
            const at = root.contains(document.activeElement) ? document.activeElement : null;
            const key = at && at.closest('[data-key]') ? at.closest('[data-key]').dataset.key : null;
            const v = view();
            const list = days();
            S.drawnOn = today();
            root.dataset.view = v;
            drawBar();
            drawMini();
            const parts = v === 'month' ? drawMonth() : [v === 'agenda' ? drawAgenda(list) : drawGrid(list)];
            if (NARROW.matches && v !== 'month') parts.unshift(strip());
            main.replaceChildren(...parts);
            stops();
            fitBar();
            fit();
            fitAllTimes();
            drawHeld();
            // Whoever had something of it in hand has it again, or the heading: never nothing.
            if (at && !root.contains(document.activeElement)) {
                const again = [...root.querySelectorAll('[data-key]')]
                    .find((n) => n.dataset.key === key && !n.disabled && n.checkVisibility());
                (again || bar.querySelector('h2')).focus({ preventScroll: true });
            }
            askFor();
        }
        // Tells the page which days are on the screen, once for the same ones.
        function askFor() {
            const list = days();
            const month = T.month(S.mini || S.day, O.weekStart);
            const far = S.mini && S.mini.slice(0, 7) !== S.day.slice(0, 7);
            const first = far ? list[0] : [list[0], month[0][0]].sort()[0];
            const last = far ? list[list.length - 1] : [list[list.length - 1], month[month.length - 1][6]].sort()[1];
            if (S.asked === first + last) return;
            S.asked = first + last;
            call('range', { first, last });
        }
        // One event at a time can be reached with Tab: the one the arrows were on, else the next to come.
        function eventsShown() {
            return [...main.querySelectorAll('.cal-ev, .cal-band')]
                .map((node) => ({ node, t: thing.get(node), day: node.dataset.at }));
        }
        function stops() {
            const all = eventsShown();
            if (!all.length) {
                const s = main.querySelector('.cal-scroll');
                if (!s) return;
                s.tabIndex = 0;             // nothing in it takes the focus: it does, to be scrolled with the keys
                s.setAttribute('role', 'region');
                s.setAttribute('aria-label', 'Hours of the day');
                return;
            }
            const now = O.now();
            const next = all.find((x) => x.t.item.id === S.focus)
                || all.find((x) => !x.t.band && x.t.item.to > now) || all[0];
            for (const x of all) {
                x.node.tabIndex = x === next ? 0 : -1;
                if (movable(x.t)) x.node.setAttribute('aria-keyshortcuts', 'M');
            }
            next.node.setAttribute('aria-describedby', 'cal-help');     // said on the way in, and not at every step
        }
        // The hours and the month take the height the window has below them.
        function fit() {
            const box = main.querySelector('.cal-fit');
            if (!box || !box.offsetParent) return;
            const page = root.closest('.main-content');
            const win = document.scrollingElement || document.documentElement;
            const scrolled = win.scrollTop + (page ? page.scrollTop : 0);
            const top = box.getBoundingClientRect().top + scrolled;
            const below = page ? parseFloat(getComputedStyle(page).paddingBottom) || 0 : 0;
            const room = Math.max(NARROW.matches ? 320 : 420, Math.floor(window.innerHeight - top - below - 2));
            root.style.setProperty('--cal-room', `${room}px`);
            if (view() === 'month') {
                const lines = clamp(Math.floor(((room - 32) / T.month(S.day, O.weekStart).length - 28) / 20), 3, 12);
                if (lines !== S.lines) { S.lines = lines; draw(); }
                return;
            }
            const hours = box.clientHeight - box.querySelector('.cal-top').offsetHeight;
            if (S.scroll === null) S.scroll = firstScroll(hours);
            box.scrollTop = S.scroll;
        }
        // The hours open a little before the working day, or around now when that would be out of sight.
        function firstScroll(tall) {
            const now = T.local(O.now(), O.zone);
            const minute = minuteOf(now.clock);
            const top = Math.max(0, O.from - 30);
            const seen = top + tall / HOUR_PX * 60;
            const from = days().includes(now.day) && (minute < top || minute > seen - 30) ? minute - 90 : top;
            return Math.max(0, from) / 60 * HOUR_PX;
        }

        // ---- walking through the events ----

        function gridKeys(e) {
            if (S.held) return;
            const t = thing.get(e.target);
            if (!t || e.altKey || e.ctrlKey || e.metaKey) return;
            const all = eventsShown();
            const list = days();
            const here = all.find((x) => x.node === e.target);
            const start = (x) => (x.t.band ? -1 : x.t.first === x.day ? x.t.a : 0);
            const of = (day) => all.filter((x) => x.day === day).sort((x, y) => start(x) - start(y));
            const beside = (by) => {
                for (let i = list.indexOf(here.day) + by; i >= 0 && i < list.length; i += by) {
                    const there = of(list[i]);
                    if (there.length) {
                        const far = (x) => Math.abs(start(x) - start(here));
                        return there.reduce((x, y) => (far(y) < far(x) ? y : x));
                    }
                }
                return null;
            };
            const mine = of(here.day);
            const i = mine.indexOf(here);
            let to = null;
            if (e.key === 'ArrowDown') to = mine[i + 1];
            else if (e.key === 'ArrowUp') to = mine[i - 1];
            else if (e.key === 'ArrowRight') to = beside(1);
            else if (e.key === 'ArrowLeft') to = beside(-1);
            else if (e.key === 'Home') to = list.map(of).find((x) => x.length)[0];
            else if (e.key === 'End') to = list.map(of).filter((x) => x.length).pop().pop();
            else if (e.key === 'PageDown' || e.key === 'PageUp') {
                e.preventDefault();
                S.focus = null;
                step(e.key === 'PageDown' ? 1 : -1);
                const next = main.querySelector('.cal-ev[tabindex="0"], .cal-band[tabindex="0"]');
                if (next) next.focus();
                return;
            } else if ((e.key === 'm' || e.key === 'M') && movable(t)) {
                e.preventDefault();
                pick(t);
                return;
            } else return;
            e.preventDefault();
            if (!to) return;
            here.node.tabIndex = -1;
            to.node.tabIndex = 0;
            S.focus = to.t.item.id;
            to.node.focus();
        }

        // ---- moving, by keys and by pointer ----

        // What is held: { t, mode: 'move' | 'size' | 'new', day, a, length, was }. A band has its day only.
        function hold(t, mode, day, a, length) {
            S.held = { t, mode, day, a, length, was: [day, a, length].join() };
        }
        const heldText = (h) => (h.t && h.t.band ? longDay(h.day)
            : `${longDay(h.day)}, ${clockText(h.a)} to ${clockText(h.a + h.length)}`);
        function pick(t) {
            hold(t, 'move', t.first, t.a, t.length);
            S.held.keys = true;
            drawHeld();
            const longer = t.band ? '' : 'with Shift they change how long it lasts, ';
            say(`${nameOf(t)} is picked up. The arrow keys move it, ${longer}Enter puts it down, Escape puts it back.`);
        }
        function heldKeys(e) {
            const h = S.held;
            if (!h) return;
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); letGo(false); return; }
            if (!h.keys) return;
            const across = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
            const along = { ArrowUp: -STEP, ArrowDown: STEP }[e.key];
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); letGo(true); return; }
            if (e.key === 'Tab') { letGo(false); return; }
            if (!across && !along) return;
            e.preventDefault();
            e.stopPropagation();
            if (across) h.day = T.addDays(h.day, across);
            else if (h.t.band) h.day = T.addDays(h.day, along > 0 ? 7 : -7);
            else if (e.shiftKey) h.length = clamp(h.length + along, STEP, DAY - STEP);
            else {
                h.a += along;
                if (h.a < 0) { h.a += DAY; h.day = T.addDays(h.day, -1); }
                if (h.a >= DAY) { h.a -= DAY; h.day = T.addDays(h.day, 1); }
            }
            // The working week shows no other days: there it goes over them.
            const way = across || Math.sign(along);
            if (view() === 'work') while (!isWork(h.day)) h.day = T.addDays(h.day, way);
            if (!days().includes(h.day)) go(h.day);
            drawHeld();
            say(heldText(h));
        }
        // Puts down what is held (`done`), or puts it back.
        async function letGo(done) {
            const h = S.held;
            if (!h) return;
            S.held = null;
            const same = h.was === [h.day, h.a, h.length].join();
            if (!done || (same && h.mode !== 'new')) {
                if (h.keys) S.focus = h.t.item.id;
                // Back to where it stands, when the keys had gone on to another week with it.
                if (h.keys && !days().includes(h.t.first)) go(h.t.first); else draw();
                if (h.keys) focusEvent(h.t.item.id);
                if (h.keys) say('Put back.');
                return;
            }
            const when = h.t && h.t.band ? { day: h.day } : { day: h.day, clock: clockOf(h.a), minutes: h.length };
            if (h.mode === 'new') {
                draw();
                call('create', when);
                return;
            }
            S.focus = h.t.item.id;
            // While it is asked about and saved, it stands where it would go, whatever is drawn meanwhile.
            S.waits = h;
            drawHeld();
            try {
                await call('move', h.t.item, when);
            } finally {
                S.waits = null;
                // Not away from where somebody has gone meanwhile, to "Undo" say. A draw puts it on the heading.
                const { activeElement: at, body } = document;
                const stays = !at || at === body || at === bar.querySelector('h2') || main.contains(at);
                draw();
                if (h.keys && stays) focusEvent(h.t.item.id);
            }
        }
        function focusEvent(id) {
            // In the month and the agenda too, which draw it their own way.
            const x = [...main.querySelectorAll('[data-key^="event "]:not(.cal-held)')]
                .find((node) => thing.has(node) && thing.get(node).item.id === id && node.checkVisibility());
            (x || bar.querySelector('h2')).focus({ preventScroll: !x });
        }
        // Where the held thing would be. The keys go to it while it is moved with them.
        function drawHeld() {
            main.querySelectorAll('.cal-held').forEach((n) => n.remove());
            main.querySelectorAll('.is-target').forEach((n) => n.classList.remove('is-target'));
            const h = S.held || S.waits;
            root.classList.toggle('is-holding', Boolean(S.held));
            if (!h) return;
            let first = null;
            const square = main.querySelector(`.cal-month [data-day="${h.day}"]`);
            if (square) { square.classList.add('is-target'); return; }
            const list = days();
            const box = (parent, cls) => {
                const b = button(`cal-held ${cls} ${h.t ? kindOf(h.t) : 'cal-k-teal'}`, '', null, heldText(h));
                b.classList.toggle('is-waiting', !S.held);
                b.append(el('b', '', h.t ? nameOf(h.t) : 'New event'));
                if (!(h.t && h.t.band)) b.append(timeLine(timeForms(h.a, h.a + h.length)));
                parent.append(b);
                first = first || b;
                return b;
            };
            if (h.t && h.t.band) {
                const { a, b: end } = over(list, h.day, T.addDays(h.day, T.daysBetween(h.t.first, h.t.last)));
                if (a >= 0) {
                    const b = box(main.querySelector('.cal-bands'), 'cal-band');
                    b.style.gridColumn = `${a + 2} / ${end + 2}`;
                }
            } else {
                for (let a = h.a, left = h.length, day = h.day; left > 0; day = T.addDays(day, 1)) {
                    const col = main.querySelector(`.cal-day[data-day="${day}"]`);
                    const here = Math.min(left, DAY - a);
                    if (col) {
                        const b = box(col, 'cal-ev');
                        b.style.top = px(a);
                        b.style.height = px(Math.max(here, LEAST));
                    }
                    left -= here;
                    a = 0;
                }
            }
            fitTimes(main.querySelectorAll('.cal-held .cal-when'));
            if (S.held && h.keys && first) {
                first.focus({ preventScroll: true });
                if (!h.t.band) first.scrollIntoView({ block: 'nearest' });
            }
        }

        // The day and the minute under a point of the hours.
        function pointAt(x, y) {
            const cols = [...main.querySelectorAll('.cal-day')];
            if (!cols.length) return null;
            const col = cols.find((c) => x < c.getBoundingClientRect().right) || cols[cols.length - 1];
            const box = col.getBoundingClientRect();
            return { day: col.dataset.day, minute: clamp((y - box.top) / box.height * DAY, 0, DAY - 1) };
        }
        // Follows the pointer from a press: `start` once it has gone a few pixels, then `move` at each step.
        function follow(e, start, move) {
            const from = [e.clientX, e.clientY];
            let at = from;
            let going = false;
            let frame = 0;
            const scroller = main.querySelector('.cal-scroll');
            const roll = () => {                    // held near the edge of the hours, they go on under it
                const box = scroller.getBoundingClientRect();
                const top = box.top + scroller.querySelector('.cal-top').offsetHeight;
                const by = at[1] < top + 24 ? -8 : at[1] > box.bottom - 24 ? 8 : 0;
                if (by && S.held) { scroller.scrollTop += by; move(...at); }
                frame = requestAnimationFrame(roll);
            };
            const onMove = (m) => {
                at = [m.clientX, m.clientY];
                if (!going) {
                    if (Math.hypot(at[0] - from[0], at[1] - from[1]) < 4) return;
                    going = true;
                    start();
                    if (scroller) frame = requestAnimationFrame(roll);
                }
                m.preventDefault();
                if (S.held) move(...at);
            };
            const stop = (m) => {
                cancelAnimationFrame(frame);
                window.removeEventListener('pointermove', onMove);
                window.removeEventListener('pointerup', stop);
                window.removeEventListener('pointercancel', stop);
                if (!going) return;
                S.swallow = true;                   // the click that follows is the end of this
                setTimeout(() => { S.swallow = false; }, 0);      // or the next press, whichever comes first
                if (S.held) letGo(m.type === 'pointerup');
            };
            window.addEventListener('pointermove', onMove, { passive: false });
            window.addEventListener('pointerup', stop);
            window.addEventListener('pointercancel', stop);
        }
        const snap = (minute) => Math.round(minute / STEP) * STEP;
        // A finger scrolls the hours; a mouse or a pen moves an event, pulls its lower edge, or draws a new one.
        function gridPointer(e) {
            if (e.button || e.pointerType === 'touch' || S.held) return;
            const from = pointAt(e.clientX, e.clientY);
            const slotOf = e.target.closest('.cal-slot');
            const grip = e.target.matches('.cal-grip');
            const node = grip ? slotOf.querySelector('.cal-ev') : e.target.closest('.cal-ev, .cal-band');
            if (node) {
                const t = thing.get(node);
                if (!t || !movable(t)) return;
                if (t.band) {
                    const into = T.daysBetween(t.first, from.day);
                    follow(e, () => hold(t, 'move', t.first), (x, y) => {
                        S.held.day = T.addDays(pointAt(x, y).day, -into);
                        drawHeld();
                    });
                } else if (grip) {
                    e.preventDefault();
                    follow(e, () => hold(t, 'size', t.first, t.a, t.length), (x, y) => {
                        const p = pointAt(x, y);
                        const end = T.daysBetween(t.first, node.dataset.at) * DAY + snap(p.minute);
                        S.held.length = clamp(end - t.a, STEP, DAY - STEP);
                        drawHeld();
                    });
                } else {
                    const into = T.daysBetween(t.first, from.day) * DAY + from.minute - t.a;
                    follow(e, () => hold(t, 'move', t.first, t.a, t.length), (x, y) => {
                        const p = pointAt(x, y);
                        const start = snap(p.minute - into);
                        const before = Math.floor(start / DAY);
                        S.held.day = T.addDays(p.day, before);
                        S.held.a = start - before * DAY;
                        drawHeld();
                    });
                }
            } else if (O.create && e.target.matches('.cal-day, .cal-off')) {
                e.preventDefault();
                const a = Math.floor(from.minute / STEP) * STEP;
                follow(e, () => hold(null, 'new', from.day, a, STEP), (x, y) => {
                    const to = snap(pointAt(x, y).minute);
                    S.held.a = Math.min(a, to);
                    S.held.length = Math.max(STEP, Math.abs(to - a));
                    drawHeld();
                });
            }
        }
        // On a phone a finger goes across the days: over the hours of one to the next, over the row of days to the next
        // week. Up and down it scrolls, which is the browser's (calendar.css, touch-action).
        function swipe(e, by) {
            if (e.pointerType !== 'touch' || !e.isPrimary || !NARROW.matches) return;
            const end = (m) => {
                window.removeEventListener('pointerup', end);
                window.removeEventListener('pointercancel', end);
                const [x, y] = [m.clientX - e.clientX, m.clientY - e.clientY];
                if (m.type !== 'pointerup' || Math.abs(x) < FAR || Math.abs(x) < 2 * Math.abs(y)) return;
                S.swallow = true;                   // the finger is lifted over something: that is no press on it
                setTimeout(() => { S.swallow = false; }, 0);
                go(T.addDays(S.day, x < 0 ? by : -by));
            };
            window.addEventListener('pointerup', end);
            window.addEventListener('pointercancel', end);
        }
        // In the month an event goes to another day and keeps its time.
        function monthPointer(e) {
            const node = e.target.closest('.cal-line');
            const t = node && thing.get(node);
            if (!t || e.button || e.pointerType === 'touch' || S.held || !movable(t)) return;
            const into = T.daysBetween(t.first, node.closest('[data-day]').dataset.day);
            follow(e, () => hold(t, 'move', t.first, t.a, t.length), (x, y) => {
                const hit = document.elementFromPoint(x, y);
                const square = hit && hit.closest('.cal-month [data-day]');
                if (!square) return;
                S.held.day = T.addDays(square.dataset.day, -into);
                drawHeld();
            });
        }

        // ---- the clock, and the window's size ----

        function tick() {
            if (!root.isConnected) { stopAll(); return; }
            if (S.held || !main.offsetParent) return;
            if (S.drawnOn !== today()) { draw(); return; }
            const line = main.querySelector('.cal-now');
            if (line) line.style.top = px(minuteOf(T.local(O.now(), O.zone).clock));
        }
        let refitting = 0;
        const refit = () => {
            cancelAnimationFrame(refitting);
            refitting = requestAnimationFrame(() => { if (!S.held) fit(); });
        };
        // The menu beside it opens and closes, the page is shown after it was drawn, or its letters arrive late.
        const fitWords = () => {
            const was = bar.offsetHeight;
            fitBar();
            if (bar.offsetHeight !== was) refit();
            fitAllTimes();
        };
        const wide = new ResizeObserver(fitWords);
        wide.observe(main);
        document.fonts.addEventListener('loadingdone', fitWords);
        const crossed = () => draw();
        const swallow = (e) => { if (S.swallow) { e.stopPropagation(); e.preventDefault(); } };
        const pressed = () => { S.swallow = false; };
        const timer = setInterval(tick, 30000);
        function stopAll() {
            clearInterval(timer);
            wide.disconnect();
            document.fonts.removeEventListener('loadingdone', fitWords);
            window.removeEventListener('resize', refit);
            NARROW.removeEventListener('change', crossed);
            root.removeEventListener('click', swallow, true);
            root.removeEventListener('pointerdown', pressed, true);
            window.removeEventListener('keydown', heldKeys, true);
        }
        window.addEventListener('resize', refit);
        NARROW.addEventListener('change', crossed);
        root.addEventListener('click', swallow, true);
        root.addEventListener('pointerdown', pressed, true);
        window.addEventListener('keydown', heldKeys, true);

        draw();
        return {
            // What takes place in the days asked for. While something is moved it waits: the views draw again after.
            set(items) {
                const not = [];
                S.things = items.flatMap((i) => {
                    try {
                        return [placed(i, O.zone)];
                    } catch (_) {
                        not.push(i);
                        return [];
                    }
                }).sort((x, y) => T.daysBetween(y.first, x.first) || y.band - x.band || (x.a || 0) - (y.a || 0));
                if (!S.held) draw();
                return not;
            },
            // Something a person changed in their settings.
            change(more) { Object.assign(O, more); draw(); },
            show(v, day) { go(day || S.day, v); },
            // To a day, where it is not on the screen already. One that is not a working day shows the whole week.
            reach(day) {
                if (!days().includes(day)) go(day);
                if (!days().includes(day)) go(day, 'week');
            },
            shows: (day) => days().includes(day),
            // The event whose window is open is marked; null for none.
            select(id) { S.on = id; if (!S.held) draw(); },
            focus: focusEvent,
            // Said to who hears the page, and seen as a faint movement: the days shown are being asked for.
            wait(is) { main.setAttribute('aria-busy', String(Boolean(is))); },
            say,
            state: () => ({ view: S.view, day: S.day }),
            fit: refit,
            stop: stopAll,
        };
    }

    // For the calendar's other windows, so that a day and a time are written alike in all of them.
    // Whoever the vault does not name, in a sentence as the lists of the app have them (unnamedPerson in
    // static/js/app.js): the start of their account's id tells which one it is. Their account is there.
    const unnamed = (id) => `Name not shown (${String(id).slice(0, 8)})`;

    /*
     * Somebody, wherever the calendar writes a name that is theirs: their photo or letters, and the name, which open
     * their card as in the chats (static/js/people.js). `photo` is the version the server gave beside the name. Whoever
     * the vault does not name has a sign without letters, and nothing opens: why is said where it is pointed at.
     * `called`: what stands there instead of the name ("You").
     */
    function person({ id, name, photo, called }, options) {
        if (name) {
            const node = window.People.chip({ id, username: name, display_name: called, photo }, options);
            const text = node.querySelector('.person-name');
            // Where there is no room for all of it, it goes on below after a dot: "mara." and "lindqvist".
            if (text) {
                text.replaceChildren(...(text.textContent.match(/[^.@_]*[.@_]+|[^.@_]+/g) || [])
                    .flatMap((part) => [part, el('wbr')]).slice(0, -1));
            }
            return node;
        }
        const node = window.People.chip({ id, display_name: unnamed(id) }, options);
        node.querySelector('.person-avatar').dataset.initials = '?';
        if (window.notNamedTitle) node.title = window.notNamedTitle(id);
        return node;
    }

    const words = Object.freeze({
        dayText, icon, unnamed, person,
        clockText: (clock) => clockText(minuteOf(clock)),
        hourText: (clock) => (HOURS12 ? format({ hour: 'numeric' }).format(minuteOf(clock) * 60000) : clock),
    });

    window.CalendarViews = Object.freeze({ mount, columns, placed, KINDS, words });
}());
