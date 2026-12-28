/*
 * Finding a time for several people, from when each is busy (POST /calendar/busy: times, never what). It asks no server
 * itself: the page hands it a function that does.
 *
 *     CalendarFind.times(people, want)       the times that suit: [{ at, busy, unsure }], `busy` and `unsure` as ids;
 *                                            with want.more also those near them that are as good, in their order
 *     CalendarFind.mount(root, options)      the search with its picture of a day; { people(list), close() }
 *
 * `people` are the server's answers; `want` is { from, to, minutes, zone, working, now, me }: two moments, how long,
 * the zone of who asks, and whether only everybody's working hours will do. Whoever has said no zone is taken to be in
 * the zone of who asks. Somebody whose times cannot be seen is never counted as free or busy. A time in somebody's
 * night is never offered, unless they work then; it can still be chosen by hand.
 *
 * Options of mount: people [{ id, name, photo }], me, zone, day, minutes, lengths (LENGTHS where none are given;
 * `minutes` is always among those offered), from and to (working hours as minutes of the day), working, now,
 * ask({ people, from, to }) with seconds, take({ at, minutes }), and vote([at, ...], minutes) where a vote can be asked
 * for instead; foot, an element of the caller's for the two buttons.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const STEP = 900000;
    const HOUR = 3600000;
    const DAYS = 14;                            // of one question
    const MOST = 50;                            // people in one question
    const APART = 8;                            // two times offered on one day are two hours apart
    const NEAR = 4;                             // and one hour where somebody asks for more
    const MANY = 10;                            // what is offered then, as many as a vote has room for
    const LENGTHS = [15, 30, 45, 60, 90, 120, 180];
    const [FREE, UNSURE, BUSY] = [0, 1, 2];
    const NIGHT = [1320, 420];                  // from ten in the evening to seven in the morning

    const two = (n) => String(n).padStart(2, '0');
    const clockOf = (minutes) => `${two(Math.floor(minutes / 60))}:${two(minutes % 60)}`;
    const dayOf = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 10);
    // The moment the wall of `zone` shows `minutes` after midnight; 24:00 is the next day's midnight.
    const onDay = (day, minutes, zone) => T.moment(day, clockOf(minutes), zone);

    // ---- one person's time ----

    // Of each step from `from` to `to`: free, perhaps busy or busy; and whether it is outside their working hours.
    function lane(person, { from, to, zone }) {
        const steps = Math.ceil((to - from) / STEP);
        const state = new Uint8Array(steps);
        const off = new Uint8Array(steps).fill(1);
        const night = new Uint8Array(steps);
        const fill = (list, a, b, value) => {
            const end = Math.min(steps, Math.ceil((b - from) / STEP));
            for (let i = Math.max(0, Math.floor((a - from) / STEP)); i < end; i++) list[i] = value(list[i]);
        };
        const theirs = person.zone && T.zoneKnown(person.zone) ? person.zone : zone;
        const take = (what) => (now) => Math.max(now, what);
        for (const [a, b] of person.maybe) fill(state, a * 1000, b * 1000, take(UNSURE));
        for (const [a, b] of person.busy) fill(state, a * 1000, b * 1000, take(BUSY));
        for (const [list, what] of [[person.maybe_days, UNSURE], [person.busy_days, BUSY]]) {
            for (const [a, b] of list) {
                fill(state, onDay(dayOf(a), 0, theirs), onDay(dayOf(b), 0, theirs), take(what));
            }
        }
        const last = T.local(to, theirs).day;
        for (let day = T.local(from, theirs).day; day <= last; day = T.addDays(day, 1)) {
            fill(night, onDay(day, 0, theirs), onDay(day, NIGHT[1], theirs), () => 1);
            fill(night, onDay(day, NIGHT[0], theirs), onDay(day, 1440, theirs), () => 1);
            if (person.working_days >> (T.weekday(day) - 1) & 1) {
                fill(off, onDay(day, person.work_from, theirs), onDay(day, person.work_to, theirs), () => 0);
            }
        }
        for (let i = 0; i < steps; i++) if (!off[i]) night[i] = 0;
        return { state, off, night };
    }

    // How a stretch of time stands for the people whose lanes these are.
    function standing(lanes, begin, length) {
        const busy = [], unsure = [], off = [];
        let night = false;
        for (const [id, one] of lanes) {
            let worst = FREE;
            let out = false;
            for (let i = begin; i < begin + length; i++) {
                if (one.state[i] > worst) worst = one.state[i];
                if (one.off[i]) out = true;
                if (one.night[i]) night = true;
            }
            if (worst === BUSY) busy.push(id);
            else if (worst === UNSURE) unsure.push(id);
            if (out) off.push(id);
        }
        return { busy, unsure, off, night };
    }

    // ---- the search ----

    const lanesOf = (people, want) => people.filter((p) => p.shown).map((p) => [p.id, lane(p, want)]);

    // Up to three times at which nobody is busy, the soonest first and those where nobody is even perhaps busy before
    // the others; and one at which a single other person is, where it is sooner or there is none for all.
    function times(people, want, lanes = lanesOf(people, want)) {
        const length = Math.ceil(want.minutes * 60000 / STEP);
        const all = [];
        const steps = Math.ceil((want.to - want.from) / STEP);
        for (let i = Math.max(0, Math.ceil((want.now - want.from) / STEP)); i + length <= steps; i++) {
            const s = standing(lanes, i, length);
            if (s.busy.length < 2 && !s.night && !(want.working && s.off.length)) {
                all.push({ i, at: want.from + i * STEP, busy: s.busy, unsure: s.unsure });
            }
        }
        const found = [];
        const dayAt = (one) => T.local(one.at, want.zone).day;
        const add = (fits, most, apart = Math.max(APART, length), aDay = 2) => {
            for (const one of all) {
                if (found.length >= most) return;
                if (!fits(one) || found.some((f) => Math.abs(f.i - one.i) < apart)) continue;
                if (found.filter((f) => dayAt(f) === dayAt(one)).length < aDay) found.push(one);
            }
        };
        add((one) => !one.busy.length && !one.unsure.length, 3);
        add((one) => !one.busy.length, 3);
        const soonest = Math.min(...found.map((one) => one.i));
        if (lanes.length > 2) {
            add((one) => one.busy.length && one.busy[0] !== want.me && one.i < soonest, found.length + 1);
        }
        if (want.more) {
            add((one) => !one.busy.length && !one.unsure.length, MANY, NEAR, MANY);
            add((one) => !one.busy.length, MANY, NEAR, MANY);
            found.sort((a, b) => a.i - b.i);
        }
        return found.map(({ at, busy, unsure }) => ({ at, busy, unsure }));
    }

    // ---- the page ----

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = text;
        return node;
    }
    function button(cls, text, onClick) {
        const b = el('button', cls, text);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }
    const words = () => window.CalendarViews.words;
    const long = (minutes) => (minutes % 60 ? `${minutes} minutes`
        : minutes === 60 ? '1 hour' : `${minutes / 60} hours`);
    const listed = (names) => (names.length < 3 ? names.join(' and ') : `${names.slice(0, 2).join(', ')} and ${
        names.length - 2} more`);

    // Where a person is, for who looks from another zone: 'Lisbon, 2 h earlier'.
    function whereabouts(zone, mine, at) {
        if (!zone || !T.zoneKnown(zone)) return '';
        const minutes = (z) => {
            const { day, clock } = T.local(at, z);
            return T.daysBetween('2000-01-01', day) * 1440 + +clock.slice(0, 2) * 60 + +clock.slice(3);
        };
        const apart = minutes(zone) - minutes(mine);
        const [h, m] = [Math.floor(Math.abs(apart) / 60), Math.abs(apart) % 60];
        const city = zone.split('/').pop().replace(/_/g, ' ');
        return apart ? `${city}, ${[h && `${h} h`, m && `${m} min`].filter(Boolean).join(' ')} ${
            apart < 0 ? 'earlier' : 'later'}` : city;
    }

    function mount(root, options) {
        const o = {
            minutes: 60, lengths: LENGTHS, from: 540, to: 1020, working: true,
            now: () => Date.now(), ...options,
        };
        const today = () => T.local(o.now(), o.zone).day;
        const s = { people: o.people, day: o.day > today() ? o.day : today(), minutes: o.minutes, working: o.working,
            at: null, chosen: false, window: null, answers: null, lanes: [], found: [], more: [], all: false,
            failed: null };
        let asked = 0;

        const day = el('input', 'form-control');
        day.type = 'date';
        const length = el('select', 'form-control');
        for (const minutes of [...new Set([...o.lengths, o.minutes])].sort((a, b) => a - b)) {
            const one = el('option', '', long(minutes));
            one.value = minutes;
            length.append(one);
        }
        const working = el('input');
        working.type = 'checkbox';
        const field = (text, node, cls = '') => {
            const label = el('label', cls);
            label.append(...(cls ? [node, el('span', '', text)] : [el('span', 'sr-only', text), node]));
            return label;
        };
        const controls = el('div', 'cal-find-controls');
        controls.append(field('Day', day), field('How long', length),
            field('Only working hours', working, 'cal-find-check'));
        const offered = el('div', 'cal-find-offered');
        offered.setAttribute('role', 'group');
        offered.setAttribute('aria-label', 'Times that suit');
        const grid = el('div', 'cal-find-grid');
        const verdict = el('p', 'cal-find-verdict');
        verdict.setAttribute('role', 'status');
        const foot = o.foot || el('div', 'cal-find-foot');
        const vote = button('btn btn-secondary', 'Ask for votes instead', () => o.vote(s.found.map((one) => one.at),
            s.minutes));
        const take = button('btn btn-primary', '', () => o.take({ at: s.at, minutes: s.minutes }));
        if (o.vote) foot.append(vote);
        foot.append(take);
        const box = el('div', 'cal cal-find');
        box.append(controls, offered, grid, verdict,
            el('p', 'cal-find-note', 'You see when somebody is busy, never with what.'));
        if (!o.foot) box.append(foot);
        root.replaceChildren(box);

        const nameOf = (who) => (s.people.find((p) => p.id === who) || {}).name || words().unnamed(who);
        const clockText = (at) => words().clockText(T.local(at, o.zone).clock);
        const timeText = (at) => `${words().dayText(T.local(at, o.zone).day, { weekday: 'short' })} ${clockText(at)}`;

        // ---- asking ----

        async function ask() {
            const mine = ++asked;
            const window_ = { first: s.day, last: T.addDays(s.day, DAYS) };
            s.window = window_;
            s.answers = null;
            s.failed = null;
            s.all = false;
            if (!s.chosen) s.at = null;
            draw();
            const from = T.moment(window_.first, '00:00', o.zone);
            const to = T.moment(window_.last, '00:00', o.zone);
            try {
                const people = s.people.slice(0, MOST).map((p) => p.id);
                const got = await o.ask({ people, from: from / 1000, to: to / 1000 });
                if (mine !== asked) return;
                s.answers = got;
                s.from = from;
                s.to = to;
            } catch (error) {
                if (mine !== asked) return;
                s.failed = error && error.message || 'When they are busy could not be read.';
            }
            search();
        }
        function search() {
            if (s.answers) {
                const want = {
                    from: s.from, to: s.to, minutes: s.minutes, zone: o.zone, working: s.working,
                    now: o.now(), me: o.me,
                };
                s.lanes = lanesOf(s.answers, want);
                s.found = times(s.answers, want, s.lanes);
                if (!s.chosen && s.found.length) choose(s.found[0].at, false);
                s.more = times(s.answers, { ...want, more: true }, s.lanes);
                if (s.all) s.found = s.more;
            }
            draw();
        }
        // `by hand`: from then on another length or other people do not move it.
        function choose(at, byHand) {
            s.at = at;
            s.chosen = byHand;
            s.day = T.local(at, o.zone).day;
        }

        // ---- drawing ----

        // The hours shown of the day: the working ones and one more on each side, or all of them.
        function bounds() {
            const [first, last] = s.working ? [Math.max(0, Math.floor(o.from / 60) * 60 - 60),
                Math.min(1440, Math.ceil(o.to / 60) * 60 + 60)] : [0, 1440];
            return { first, last, from: onDay(s.day, first, o.zone), to: onDay(s.day, last, o.zone) };
        }

        function draw() {
            day.min = today();
            day.value = s.day;
            length.value = s.minutes;
            working.checked = s.working;
            box.setAttribute('aria-busy', String(!s.answers && !s.failed));
            drawOffers();
            drawGrid();
            drawVerdict();
        }

        function drawOffers() {
            const had = offered.contains(document.activeElement);
            offered.replaceChildren();
            if (s.failed) {
                const again = button('btn btn-secondary btn-sm', 'Try again', ask);
                offered.append(el('p', 'cal-find-failed', s.failed), again);
                return;
            }
            if (!s.answers) {
                offered.append(el('p', '', 'Looking for times...'));
                return;
            }
            for (const one of s.found) {
                const b = button('cal-find-offer', timeText(one.at) + (one.busy.length ? ', all but one' : ''), () => {
                    choose(one.at, true);
                    draw();
                });
                b.setAttribute('aria-pressed', String(one.at === s.at));
                offered.append(b);
            }
            if (s.more.length > s.found.length) {
                offered.append(button('btn btn-secondary btn-sm', 'More times', () => {
                    const had_ = s.found;
                    s.all = true;
                    s.found = s.more;
                    drawOffers();
                    const first = s.found.findIndex((one) => had_.every((its) => its.at !== one.at));
                    offered.querySelectorAll('.cal-find-offer')[first].focus();
                }));
            }
            if (!s.found.length) {
                const on = (which) => words().dayText(which, { day: 'numeric', month: 'long' });
                offered.append(el('p', '', `No time suits everybody from ${on(s.window.first)} to ${
                    on(T.addDays(s.window.last, -1))}.`));
            }
            if (had) (offered.querySelector('[aria-pressed="true"]') || offered.querySelector('button') || day).focus();
        }

        function drawGrid() {
            const slider = grid.querySelector('[role="slider"]');
            const had = slider && slider === document.activeElement;
            const b = bounds();
            const place = (node, from, to) => {
                const [a, z] = [Math.max(from, b.from), Math.min(to, b.to)];
                node.style.left = `${(a - b.from) / (b.to - b.from) * 100}%`;
                node.style.width = `${(z - a) / (b.to - b.from) * 100}%`;
                return z > a;
            };
            grid.replaceChildren(el('div', 'cal-find-corner'));
            const hours = el('div', 'cal-find-hours');
            hours.setAttribute('aria-hidden', 'true');
            const lines = el('div', 'cal-find-lines');
            for (let m = b.first + 60; m < b.last; m += 60) {
                const at = onDay(s.day, m, o.zone);
                // Of a whole day not every hour has room for its name, and on a phone every third at most.
                const whole = b.last - b.first > 720;
                const rare = whole && m % 180 ? 'cal-find-few' : m % (whole ? 360 : 180) ? 'cal-find-some' : '';
                const label = el('span', rare, words().hourText(clockOf(m)));
                place(label, at, at);
                label.style.width = '';
                hours.append(label);
                const line = el('i');
                place(line, at, at);
                lines.append(line);
            }
            grid.append(hours);
            const lanes = new Map(s.lanes);
            s.people.forEach((person, n) => {
                const got = (s.answers || []).find((one) => one.id === person.id);
                const who = el('div', 'cal-find-who');
                const about = person.id === o.me ? 'You' : got && !got.shown ? 'Cannot be seen'
                    : got ? whereabouts(got.zone, o.zone, b.from) : '';
                const name = el('b');
                name.append(words().person(person, { small: true }));
                who.append(name, el('small', '', about));
                const row = el('div', 'cal-find-lane');
                row.setAttribute('role', 'img');
                row.setAttribute('aria-label',
                    `${nameOf(person.id)}: ${drawLane(row, lanes.get(person.id), place, b)}`);
                // Said, not left to the grid: what lies over all rows would push them aside.
                who.style.gridArea = `${n + 2} / 1`;
                row.style.gridArea = `${n + 2} / 2`;
                grid.append(who, row);
            });
            const over = el('div', 'cal-find-over');
            over.style.gridRow = `2 / span ${s.people.length}`;
            over.append(lines);
            const knob = el('div', 'cal-find-knob');
            knob.setAttribute('role', 'slider');
            knob.setAttribute('aria-label', 'Time');
            knob.tabIndex = 0;
            const at = s.at === null ? b.from : s.at;
            knob.hidden = !s.answers || !place(knob, at, at + s.minutes * 60000);
            const steps = Math.floor((b.to - b.from - s.minutes * 60000) / STEP);
            knob.setAttribute('aria-valuemin', '0');
            knob.setAttribute('aria-valuemax', String(steps));
            knob.setAttribute('aria-valuenow', String(Math.round((at - b.from) / STEP)));
            knob.setAttribute('aria-valuetext', `${timeText(at)} to ${clockText(at + s.minutes * 60000)}`);
            const go = (step) => {
                choose(b.from + Math.max(0, Math.min(steps, step)) * STEP, true);
                draw();
            };
            knob.addEventListener('keydown', (e) => {
                const now = Math.round((at - b.from) / STEP);
                const to = {
                    ArrowRight: now + 1, ArrowUp: now + 1, ArrowLeft: now - 1, ArrowDown: now - 1,
                    PageUp: now + 4, PageDown: now - 4, Home: 0, End: steps,
                }[e.key];
                if (to === undefined) return;
                e.preventDefault();
                go(to);
            });
            over.addEventListener('click', (e) => {
                if (!s.answers) return;
                const r = over.getBoundingClientRect();
                go(Math.floor((e.clientX - r.left) / r.width * (b.to - b.from) / STEP));
                grid.querySelector('[role="slider"]').focus();
            });
            over.append(knob);
            grid.append(over);
            if (had && !knob.hidden) knob.focus();
        }

        // One person's day as blocks, and the same in words.
        function drawLane(row, one, place, b) {
            if (!one) return s.answers ? 'when they are busy cannot be seen' : '';
            const said = [];
            const runs = (list, value, cls, word) => {
                for (let i = 0; i < list.length; i++) {
                    if (list[i] !== value || (i && list[i - 1] === value)) continue;
                    let end = i;
                    while (end < list.length && list[end] === value) end++;
                    const block = el('i', cls);
                    const [from, to] = [s.from + i * STEP, s.from + end * STEP];
                    if (!place(block, from, to)) continue;
                    row.append(block);
                    const begins = Math.max(from, b.from);
                    said.push([begins, `${word} ${clockText(begins)} to ${clockText(Math.min(to, b.to))}`]);
                }
            };
            runs(one.off, 1, 'cal-find-off', 'outside working hours');
            runs(one.state, UNSURE, 'cal-find-unsure', 'maybe busy');
            runs(one.state, BUSY, 'cal-find-busy', 'busy');
            return said.sort((x, y) => x[0] - y[0]).map((x) => x[1]).join(', ') || 'free';
        }

        function drawVerdict() {
            const at = s.at;
            const known = Boolean(s.answers) && at !== null;
            take.disabled = !known || at < o.now();
            const says = known ? `Take ${timeText(at)}` : 'Take this time';
            if (take.textContent !== says) take.textContent = says;     // a press that is going on would be lost
            vote.disabled = !s.answers;
            if (!known) {
                verdict.textContent = '';
                return;
            }
            const { busy, unsure, off } = standing(
                s.lanes, Math.round((at - s.from) / STEP), Math.ceil(s.minutes * 60000 / STEP));
            const names = (ids) => listed(ids.map((who) => (who === o.me ? 'You' : nameOf(who))));
            const unseen = s.people.length - s.lanes.length;
            const parts = [];
            if (busy.length) parts.push(`Busy: ${names(busy)}.`);
            if (unsure.length) parts.push(`Maybe busy: ${names(unsure)}.`);
            if (!parts.length) parts.push(unseen ? 'Everybody whose times can be seen is free.' : 'Everybody is free.');
            if (off.length) parts.push(`Outside working hours: ${names(off)}.`);
            if (at < o.now()) parts.push('This time has passed.');
            verdict.textContent = parts.join(' ');
        }

        day.addEventListener('change', () => {
            if (!T.isDay(day.value) || day.value < today()) {
                day.value = s.day;
                return;
            }
            const clock = s.at === null ? clockOf(o.from) : T.local(s.at, o.zone).clock;
            s.day = day.value;
            const inside = s.window && s.day >= s.window.first && s.day < s.window.last && s.answers;
            choose(T.moment(s.day, clock, o.zone), true);
            if (inside) draw();
            else ask();
        });
        length.addEventListener('change', () => {
            s.minutes = +length.value;
            search();
        });
        working.addEventListener('change', () => {
            s.working = working.checked;
            search();
        });
        ask();

        return {
            people(list) {
                s.people = list;
                ask();
            },
            close() {
                asked++;
                root.replaceChildren();
            },
        };
    }

    window.CalendarFind = Object.freeze({ times, mount, LENGTHS });
}());
