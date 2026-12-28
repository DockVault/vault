/*
 * The form of a calendar event: what it is, when, where, who is invited, and who can open it. It draws and reads the
 * form and nothing else; saving is the window's (static/js/calendar_window.js).
 *
 *     const form = CalendarForm.mount(root, options);
 *     form.draft()       { draft, mine } as CalendarDesk.save takes the one and keepMine() the other, or { says }: a
 *                        sentence about what is missing, with the field focused
 *     form.setTime({ at, minutes }), form.setVote([at, ...], minutes), form.people(), form.span(), form.focus()
 *
 * Options: start (what the form begins with: a draft, of which any part may be missing), me { id, name, photo }, zone,
 * habits { minutes, pause }, readers { choices, proposed }, mine { shows_as, reminder_minutes }, strange (this page
 * cannot work with when it is: that part is shown and not changed), names (id -> name), photos (id -> the version of
 * their photo), search(text) -> people { id, name, photo },
 * busy({ people, from, to }) -> answers, find() (the button "Find a time"), edited() (something was changed),
 * again({ when, months, people }) -> what the others hear and are asked when it is saved so, as text; '' for nothing.
 *
 * It shows what everybody fills in: the title, when, where, who comes, and who can read it. The rest is behind "More
 * options", which are open from the beginning where the event has something set there.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const DAY = 1440;
    const words = () => window.CalendarViews.words;
    let count = 0;

    function el(tag, cls, ...inside) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        node.append(...inside.filter((one) => one !== null && one !== undefined));
        return node;
    }
    function button(cls, onClick, ...inside) {
        const b = el('button', cls, ...inside);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }
    // Fills `list` with what `make` gives, where `what` is something else than the last time. Leaving a field draws the
    // window again while the press that left it is still going on: a button that is replaced then loses that press.
    const drawn = new WeakMap();
    function redraw(list, what, make) {
        const key = JSON.stringify(what);
        if (drawn.get(list) === key) return;
        drawn.set(list, key);
        list.replaceChildren(...make());
    }
    function input(type, value, label) {
        const node = el('input');
        node.type = type;
        node.value = value;
        node.autocomplete = 'off';           // what an event says is not the browser's to keep
        if (label) node.setAttribute('aria-label', label);
        return node;
    }
    function select(options, value, label) {
        const node = el('select');
        for (const [key, text] of options) node.add(new Option(text, key, false, key === String(value)));
        if (label) node.setAttribute('aria-label', label);
        return node;
    }
    // A field with its name above it, and what is said of it below.
    function field(name, node, ...below) {
        node.id = node.id || `cal-field-${count += 1}`;
        const label = el('label', null, name);
        label.htmlFor = node.id;
        return el('div', 'cal-f', label, node, ...below);
    }
    function group(name, ...inside) {
        const box = el('div', 'cal-f', el('span', null, name), ...inside);
        box.setAttribute('role', 'group');
        box.setAttribute('aria-label', name);
        return box;
    }

    const minuteOf = (clock) => +clock.slice(0, 2) * 60 + +clock.slice(3);
    const clockOf = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;

    // ---- ending early ----

    // Whether an event that ends at `end` (minutes of the day) looks like one that ends `pause` minutes early: 9:55 is
    // one of five minutes, 10:00 is none.
    function endsEarly(end, pause) {
        const grid = pause % 15 ? 15 : 30;
        return Boolean(pause) && (end + pause) % grid === 0 && end % grid !== 0;
    }
    // How long an event of `minutes` is for somebody whose events end early.
    const shorter = (minutes, pause) => (minutes > pause ? minutes - pause : minutes);

    // ---- how it repeats, in words ----

    const NTH = { 1: 'first', 2: 'second', 3: 'third', 4: 'fourth', '-1': 'last' };
    const MONDAY = '2024-01-01';
    const weekdayName = (n) => words().dayText(T.addDays(MONDAY, n - 1), { weekday: 'long' });
    const monthName = (n) => words().dayText(`2024-${String(n).padStart(2, '0')}-01`, { month: 'long' });
    const LONG = { weekday: 'long', day: 'numeric', month: 'long' };
    const longDay = (day) => words().dayText(day, { day: 'numeric', month: 'long', year: 'numeric' });
    function listed(names) {
        return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
    }
    const ordinal = (n) => `${n}${(n % 100 > 10 && n % 100 < 14) ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] || 'th'}`;
    function ruleText(rule) {
        const { every, step } = rule;
        const which = rule.nth ? `the ${NTH[rule.nth]} ${weekdayName(rule.weekday)}` : null;
        if (every === 'day') return step === 1 ? 'Every day' : `Every ${step} days`;
        if (every === 'week') {
            const days = [...new Set(rule.days)].sort();
            const names = days.join() === '1,2,3,4,5' ? 'working day' : listed(days.map(weekdayName));
            if (step === 1) return `Every ${names}`;
            return `Every ${step} weeks on ${names === 'working day' ? 'working days' : names}`;
        }
        if (every === 'month') return `Every ${step === 1 ? 'month' : `${step} months`} on ${which
            || `the ${ordinal(rule.on)}`}`;
        return `Every ${step === 1 ? 'year' : `${step} years`} on ${which ? `${which} of ${monthName(rule.month)}`
            : `${rule.on} ${monthName(rule.month)}`}`;
    }
    const endText = (rule) => (rule.until ? `until ${longDay(rule.until)}` : `${rule.count} times`);
    const repeatText = (rule) => (rule.goesOn ? `${ruleText(rule)}, goes on`
        : `${ruleText(rule)}${rule.until ? '' : ','} ${endText(rule)}`);

    // The rules offered for an event on `day`, each without its end.
    function offered(day) {
        return [
            ['day', { every: 'day', step: 1 }],
            ['work', { every: 'week', step: 1, days: [1, 2, 3, 4, 5], weekStart: 1 }],
            ['week', T.ruleLike('week', day, { step: 1 })],
            ['weeks', T.ruleLike('week', day, { step: 2 })],
            ['month', T.ruleLike('month', day, { step: 1 })],
            ['month-weekday', T.ruleLike('month', day, { step: 1, byWeekday: true })],
            ['year', T.ruleLike('year', day, { step: 1 })],
        ];
    }
    const withoutEnd = (rule) => {
        const { until, count: times, goesOn, ...rest } = rule;
        return JSON.stringify(rest);
    };

    // ---- whether somebody is free ----

    // 'busy', 'maybe' or 'free' from `from` to `to` (moments), or 'unknown' where their times cannot be seen.
    function stateOf(answer, { from, to, zone }) {
        if (!answer || !answer.shown) return 'unknown';
        const days = [Date.parse(`${T.local(from, zone).day}T00:00Z`),
            Date.parse(`${T.local(to - 1, zone).day}T00:00Z`) + 1];
        const over = (list, [a, b]) => (list || []).some(([x, y]) => x * 1000 < b && a < y * 1000);
        if (over(answer.busy, [from, to]) || over(answer.busy_days, days)) return 'busy';
        return over(answer.maybe, [from, to]) || over(answer.maybe_days, days) ? 'maybe' : 'free';
    }
    const STATE = { busy: 'Busy', maybe: 'Perhaps busy', free: 'Free', unknown: 'Not shown' };

    const REMIND = [['', 'As in my settings'], ['-1', 'Not at all'], ['0', 'When it begins'], ['5', '5 minutes before'],
        ['10', '10 minutes before'], ['15', '15 minutes before'], ['30', '30 minutes before'], ['60', '1 hour before'],
        ['1440', '1 day before'], ['10080', '1 week before']];
    const reminds = (value) => (REMIND.find(([key]) => key === String(value)) || [0, `${value} minutes before`])[1];
    // `usual`: what the person's own setting says, in minutes.
    function remindOptions(value, usual) {
        const has = value === null || value === undefined || REMIND.some(([key]) => key === String(value));
        return [usual === undefined ? REMIND[0] : ['', `${reminds(usual)} (my setting)`], ...REMIND.slice(1),
            ...(has ? [] : [[String(value), reminds(value)]])];
    }
    // The same of whole days. A whole day has no minute it begins with: it is counted from when this person begins to
    // work (`from`, app/core/calendar_reminders.py), and only what makes sense of a day is offered.
    function dayReminds(value, from) {
        const minutes = Number(value);
        if (minutes < 0) return reminds(value);
        const at = from - minutes % DAY;
        const days = Math.floor(minutes / DAY) + (at < 0 ? 1 : 0);
        const which = { 0: 'On the day', 1: 'The day before', 7: 'A week before' }[days] || `${days} days before`;
        return `${which} at ${words().clockText(clockOf((at + DAY) % DAY))}`;
    }
    function dayOptions(value, usual, from) {
        const list = ['-1', '0', '1440', '10080'].map((key) => [key, dayReminds(key, from)]);
        const has = value === '' || list.some(([key]) => key === value);
        return [['', usual === undefined ? REMIND[0][1] : `${dayReminds(usual, from)} (my setting)`], ...list,
            ...(has ? [] : [[value, dayReminds(value, from)]])];
    }
    /*
     * The two things that are for this person alone. `told`: the server knows this person's time zone, without which it
     * cannot say when a whole day begins for them: then `useZone()` tells it `zone`, in place, and no reminder is
     * offered before. `from`: when they begin to work. `months`: whether it knows only the months of this event;
     * `tell` is told when the organiser lets it know the times.
     */
    function mineFields(mine, told = true, { months = false, tell = null, usual, from = 540, zone, useZone } = {}) {
        const now = mine || { shows_as: 'busy', reminder_minutes: null };
        let knows = told;
        let isWhole = false;
        const remind = select(remindOptions(now.reminder_minutes, usual), now.reminder_minutes ?? '');
        const shows = select([['busy', 'Busy'], ['free', 'Free']], now.shows_as);
        const why_ = el('small', null, 'To be reminded of whole days, tell the vault your time zone. Whoever looks '
            + 'for a time with you sees it too.');
        why_.setAttribute('aria-live', 'polite');
        const use = useZone ? button('btn btn-secondary btn-sm', async () => {
            use.disabled = true;
            try {
                await useZone();
                knows = true;
                wholeDay(isWhole);
                remind.focus();
            } catch (error) {
                why_.textContent = error.message;
            }
            use.disabled = false;
        }, `Use ${String(zone).replace(/_/g, ' ')}`) : null;
        const noDay = el('div', 'cal-no-reminder', why_, use);
        noDay.hidden = true;
        const nodes = [field('Remind me', remind, noDay), field('Others see me as', shows)];
        let silent = months;
        if (silent) {
            remind.disabled = true;
            const why = el('div', 'cal-below', el('small', null,
                'Nobody is reminded of this event: the vault knows only its months, not its times.'));
            if (tell) {
                why.append(button('btn btn-secondary btn-sm', () => {
                    silent = remind.disabled = false;
                    why.firstChild.textContent = 'When you save, the vault learns the times, and everybody in the '
                        + 'event can be reminded.';
                    why.lastChild.remove();
                    remind.focus();
                    tell();
                }, 'Let the vault know the times'));
            }
            nodes.splice(1, 0, why);
        }
        // What is chosen stays chosen, and says what it is for this kind of event.
        function wholeDay(whole) {
            if (whole !== isWhole) {                    // else a press on it that is going on would be lost
                const { value } = remind;
                isWhole = whole;
                remind.replaceChildren(...(whole ? dayOptions(value, usual, from)
                    : remindOptions(value === '' ? null : value, usual)).map(([key, text]) => new Option(text, key)));
                remind.value = value;
            }
            noDay.hidden = knows || silent || !whole;
            remind.hidden = !noDay.hidden;
        }
        return {
            nodes, remind, shows, wholeDay,
            isSet: () => remind.value !== '' || shows.value !== 'busy',
            // Whether nobody reminds this person of it until they have told their time zone.
            isQuiet: () => !noDay.hidden,
            value: () => ({ shows_as: shows.value,
                reminder_minutes: remind.value === '' ? null : Number(remind.value) }),
        };
    }

    // What nobody else sees, under a heading of its own.
    function onlyMine(...inside) {
        const box = el('div', 'cal-own', el('h4', null, 'Only for you'), el('div', 'cal-mine', ...inside));
        box.setAttribute('role', 'group');
        box.setAttribute('aria-label', 'Only for you');
        return box;
    }

    /*
     * Who can open it, as one line, and behind a button what that means and, where there is one, the choice. `alone()`:
     * nobody else is invited. The line is said anew by `say()`; `open()` shows the choice and gives what has the focus.
     */
    function opensPart({ choices, value, alone }) {
        const now = choices.find((one) => one.readers === value) || choices[0];
        const who = choices.length > 1
            ? select(choices.map((one) => [one.readers, one.line]), now.readers, 'Who can open this?') : null;
        const chosen = () => (who ? choices.find((one) => one.readers === who.value) : now);
        const sign = el('span');
        const says = el('span');
        says.setAttribute('aria-live', 'polite');
        const more = el('small');
        const inside = el('div', 'cal-opens-more', who, more);
        inside.id = `cal-field-${count += 1}`;
        inside.hidden = true;
        const show = (open) => {
            inside.hidden = !open;
            opener.setAttribute('aria-expanded', String(open));
        };
        const opener = button('cal-quiet', () => {
            show(inside.hidden);
            if (who && !inside.hidden) who.focus();
        }, who ? 'Change' : 'More');
        opener.setAttribute('aria-expanded', 'false');
        opener.setAttribute('aria-controls', inside.id);
        opener.setAttribute('aria-label', who ? 'Change who can open this' : 'More about who can open this');
        function say() {
            const { readers, line, more: text } = chosen();
            const its = `${readers === 'nobody' && alone() ? 'Only you can read it' : line}.`;
            if (says.textContent !== its) says.textContent = its;
            more.textContent = readers !== 'nobody' ? text
                : `${alone() ? 'Only you' : 'Only you and the people you invite'} can read this. If you lose your `
                    + 'passphrase and your recovery file, nobody can bring your events back.';
            // An open eye where administrators can read it, a closed lock where they cannot.
            sign.replaceChildren(words().icon(readers === 'nobody' ? 'lock' : 'eye'));
            const nobody = who && [...who.options].find((one) => one.value === 'nobody');
            if (nobody) {
                nobody.text = alone() ? 'Only I can read it' : choices.find((one) => one.readers === 'nobody').line;
            }
        }
        if (who) who.addEventListener('change', say);
        say();
        return { node: el('div', 'cal-opens', el('p', null, sign, says, opener), inside), who, say,
            value: () => chosen().readers, open: () => { show(true); return who || opener; } };
    }

    /*
     * What most events need nothing of, behind a button that says what is there (`about`). `open`: something in it is
     * set, so nothing an event has is hidden.
     */
    function moreOptions(about, inside, open) {
        const rest = el('div', 'cal-options', ...inside);
        rest.id = `cal-field-${count += 1}`;
        const says = el('small', null, about);
        const turn = button('btn btn-secondary btn-block', () => show(rest.hidden));
        turn.setAttribute('aria-controls', rest.id);
        function show(on) {
            rest.hidden = !on;
            says.hidden = on;
            turn.textContent = on ? 'Fewer options' : 'More options';
            turn.setAttribute('aria-expanded', String(on));
        }
        show(open);
        return { node: el('div', 'cal-rest', turn, says, rest),
            say: (text) => { if (says.textContent !== text) says.textContent = text; } };
    }

    // Those whose answers a new time takes away.
    // What another time does to the others, in the same words wherever it is saved: `told` of them hear of it, and
    // `again` of them have answered and are asked again.
    function toldText(told, again) {
        const some = (n, one, more) => `${n} ${n === 1 ? one : more}`;
        if (!told) {
            return again ? `${some(again, 'person has answered and is', 'people have answered and are')} asked again.`
                : '';
        }
        const says = some(told, 'person is told', 'people are told');
        if (!again) return `${says}.`;
        return again >= told ? `${says} and asked again.`
            : `${says}. ${some(again, 'of them has answered and is', 'of them have answered and are')} asked again.`;
    }

    const MOST_FOUND = 8;                                   // names offered for what was typed
    const AT_FIRST = 5;                                     // how many of the people are shown before "and 12 more"

    /*
     * Somebody in a list of people: who they are, with what is said beside the name (`beside`), at the right their
     * `state`, and `below` the name what else there is to say. `more` stands at the end of the first line.
     */
    function row(who, { beside = [], state = null, below = [], more = null } = {}) {
        return el('li', 'cal-person', el('div', 'cal-who', words().person(who), ...beside), state, more,
            below.length ? el('div', 'cal-about', ...below) : null);
    }

    // The icon of the event: a button, and the grid of all of them it opens, where the arrow keys go from one to the
    // next. One this page does not know stays the event's until another is chosen.
    function iconPart(given, chosen) {
        const I = window.CalendarIcons;
        let value = given;
        const grid = el('div', 'cal-icons');
        grid.id = `cal-field-${count += 1}`;
        grid.hidden = true;
        grid.setAttribute('role', 'listbox');
        grid.setAttribute('aria-label', 'Icon');
        const opener = button('btn btn-secondary cal-icon', () => (grid.hidden ? open() : shut()));
        opener.setAttribute('aria-haspopup', 'listbox');
        opener.setAttribute('aria-controls', grid.id);
        const all = [{ id: '', name: 'None' }, ...I.ALL].map(({ id, name }) => {
            const b = button('cal-icon', () => {
                if (value !== id) { value = id; chosen(); }
                shut();
                opener.focus();
            }, I.draw(id) || words().icon('ban'));
            b.setAttribute('role', 'option');
            b.setAttribute('aria-label', name);
            b.title = name;
            b.dataset.icon = id;
            return b;
        });
        grid.append(...all);
        function draw() {
            const name = I.nameOf(value) || 'one this page does not know';
            opener.replaceChildren(I.draw(value) || words().icon('plus'));
            opener.classList.toggle('is-none', !I.nameOf(value));
            opener.title = value ? `Icon: ${name}` : 'Icon';
            opener.setAttribute('aria-label', opener.title);
            opener.setAttribute('aria-expanded', String(!grid.hidden));
            for (const b of all) b.setAttribute('aria-selected', String(b.dataset.icon === value));
            stand(all.find((b) => b.dataset.icon === value) || all[0]);
        }
        function stand(on) { for (const b of all) b.tabIndex = b === on ? 0 : -1; }
        function open() {
            grid.hidden = false;
            draw();
            all.find((b) => b.tabIndex === 0).focus();
        }
        function shut() {
            grid.hidden = true;
            draw();
        }
        grid.addEventListener('keydown', (event) => {
            const at = all.indexOf(event.target);
            const across = all.filter((b) => b.offsetTop === all[0].offsetTop).length;
            const to = { ArrowRight: at + 1, ArrowLeft: at - 1, ArrowDown: at + across, ArrowUp: at - across,
                Home: 0, End: all.length - 1 }[event.key];
            if (event.key === 'Escape') {               // the grid alone, not the window it is in
                event.preventDefault();
                shut();
                opener.focus();
            } else if (event.key === 'Tab') shut();
            else if (to !== undefined) {
                event.preventDefault();
                if (!all[to]) return;
                stand(all[to]);
                all[to].focus();
            }
        });
        draw();
        // After a press elsewhere in the form, and not at its beginning: what is below moves up, away from the press.
        const pressed = (event) => {
            const on = event.composedPath();            // the picture that was pressed may have been drawn anew
            if (!grid.hidden && !on.includes(grid) && !on.includes(opener)) shut();
        };
        return { button: opener, grid, pressed, value: () => value };
    }

    // ---- the form ----

    function mount(root, O) {
        const S = O.start || {};
        const names = new Map(O.names || []);
        const photos = new Map(O.photos || []);
        const me = { ...O.me, photo: O.me.photo || photos.get(O.me.id) };
        const first = (S.when && S.when[0]) || {};
        const today = T.local(Date.now(), O.zone).day;
        const zone = first.zone || O.zone;
        const { pause } = O.habits;
        const usual = shorter(O.habits.minutes, pause);
        const lasts = first.allDay ? usual : (first.minutes ?? usual);
        let voted = lasts;                                  // how long each time of a vote is
        const begins = first.clock || '09:00';
        const invited = (S.people || []).filter((id) => id !== O.me.id)
            .map((id) => ({ id, name: names.get(id) || null, photo: photos.get(id) }))
            .sort((a, b) => (a.name || '').localeCompare(b.name || ''));
        let votes = S.state === 'vote' ? S.when.map((one) => T.times(one)[0].from) : null;
        let free = new Map();

        const opens = opensPart({ choices: O.readers.choices, value: S.readers || O.readers.proposed,
            alone: () => !invited.length });

        const title = input('text', S.title || '');
        title.maxLength = 300;
        title.autocomplete = 'off';
        const titleField = field('Title', title);
        titleField.classList.add('is-big');
        const icon = iconPart(S.icon || '', () => { if (O.edited) O.edited(); });
        const titled = el('div', 'cal-f-titled');
        title.replaceWith(titled);
        titled.append(icon.button, title);
        titleField.append(icon.grid);

        // ---- when ----
        const day = input('date', first.day || today, 'Day');
        const from = input('time', begins, 'From');
        // What is typed is how long it is planned. Where the person wants a break after it, it ends that much earlier,
        // and the line below says both.
        let isEarly = lasts < DAY && endsEarly(minuteOf(begins) + lasts, pause) ? null : false;
        const to = input('time', clockOf(minuteOf(begins) + lasts + (isEarly === null ? pause : 0)), 'To');
        const longer = !first.allDay && lasts >= DAY;
        const last = input('date', T.addDays(day.value, first.allDay ? first.days - 1
            : Math.floor((minuteOf(begins) + lasts) / DAY)), 'Last day');
        const whole = input('checkbox', '');
        whole.checked = Boolean(first.allDay);
        const note = el('small');
        note.setAttribute('aria-live', 'polite');
        const placeOf = `${zone.split('/').pop().replace(/_/g, ' ')} time`;
        const clocks = el('div', 'cal-f-row', from, el('em', null, 'to'), to, el('em', 'cal-zone', placeOf));
        const until = el('div', 'cal-f-row', el('em', null, 'until'), last);
        // Beside a date the day it is.
        const weekdays = [day, last].map((one_) => {
            const says = el('em', 'cal-weekday');
            says.id = `cal-field-${count += 1}`;
            one_.setAttribute('aria-describedby', says.id);
            return [one_, says];
        });
        until.append(weekdays[1][1]);
        const wholeLabel = el('label', 'checkbox-label', whole, el('span', null, 'Whole days'));
        const early = input('checkbox', '');
        const earlySays = el('span');
        const earlyLabel = el('label', 'checkbox-label', early, earlySays);
        const rep = select([['', 'Does not repeat']], '', 'Repeat');
        const endRow = el('div', 'cal-f-row cal-ends-row');
        const one = el('div', null, el('div', 'cal-f-row', day, weekdays[0][1]), clocks, until, earlyLabel,
            el('div', 'cal-f-row cal-f-how', wholeLabel, rep), endRow);
        const several = el('ul', 'cal-votes');
        const ends = input('datetime-local', '', 'The vote ends');
        const atLocal = (seconds) => { const l = T.local(seconds * 1000, O.zone); return `${l.day}T${l.clock}`; };
        if (S.vote_ends) ends.value = atLocal(S.vote_ends);
        const voteEnds = field('The vote ends', ends,
            el('small', null, 'Whoever has not voted is reminded. You take the time.'));
        const again = el('p', 'cal-again');
        again.setAttribute('aria-live', 'polite');
        const when = group('When', one, several, note, again);

        const span = () => {
            if (votes) return null;
            if (!T.isDay(day.value) || (whole.checked && !T.isDay(last.value))) return null;
            if (whole.checked) return { day: day.value, days: T.daysBetween(day.value, last.value) + 1, allDay: true };
            if (!T.isClock(from.value) || !T.isClock(to.value)) return null;
            const [a, b] = [minuteOf(from.value), minuteOf(to.value)];
            const days = longer ? T.daysBetween(day.value, last.value) : (b < a ? 1 : 0);
            const typed = days * DAY + b - a;
            return { day: day.value, clock: from.value, minutes: early.checked ? typed - pause : typed, zone };
        };
        // Whether the event ends early: as the person said, else where its end is one that meetings have.
        function seesEarly() {
            early.checked = false;
            const its = span();
            const can = Boolean(pause && its && !its.allDay && its.minutes > pause);
            early.checked = can && (isEarly === null ? endsEarly(minuteOf(to.value) + DAY - pause, pause) : isEarly);
            earlyLabel.hidden = !can;
            const [a, b] = [from, to].map((one_) => (can ? words().clockText(one_.value) : ''));
            earlySays.textContent = early.checked ? `${a} to ${b}, ends ${pause} minutes early`
                : `End ${pause} minutes early`;
        }

        // ---- how it repeats ----
        const had = first.rule || null;
        // One that goes on does so until its organiser chooses an end; nobody can begin one here.
        const goesOn = Boolean(had && had.goesOn);
        const endKind = select([...goesOn ? [['on', `Goes on, planned until ${longDay(had.until)}`]] : [],
            ['until', 'Until a day'], ['count', 'A number of times']],
        goesOn ? 'on' : had && had.count ? 'count' : 'until', 'It ends');
        const endDay = input('date', (had && had.until) || '', 'Last day of the series');
        const endCount = input('number', String((had && had.count) || 10), 'How many times');
        endCount.min = '1';
        endCount.max = String(T.MOST_TIMES);
        // A series always has an end. One is proposed and said, and is the person's to change: a year from its day on,
        // of what comes once a year ten of them.
        let proposed = !(had && had.until);
        endDay.addEventListener('change', () => { proposed = false; });
        function yearsFrom(from_, years) {
            const its = `${Number(from_.slice(0, 4)) + years}${from_.slice(4)}`;
            return T.addDays(T.isDay(its) ? its : `${its.slice(0, 4)}-03-01`, -1);
        }
        const endText_ = el('span');
        const endOpen = button('cal-quiet', () => { chooseEnd(); endKind.focus(); }, 'Change');
        endOpen.setAttribute('aria-label', 'Change when the series ends');
        const endSays = el('p', 'cal-ends', endText_, endOpen);
        endSays.setAttribute('aria-live', 'polite');
        let choosing = false;
        function chooseEnd() {
            choosing = true;
            drawRepeat();
        }
        endRow.append(endSays, endKind, endDay, endCount);
        let wanted = had ? 'had' : '';
        function drawRepeat() {
            if (!T.isDay(day.value)) return;
            const offers = offered(day.value);
            const as = had && offers.find(([, rule]) => withoutEnd(rule) === withoutEnd(had));
            if (wanted === 'had' && as) wanted = as[0];
            const list = offers.map(([key, rule]) => [key, ruleText(rule)]);
            if (had && !as) list.push(['had', ruleText(had)]);
            redraw(rep, [list, wanted], () => [['', 'Does not repeat'], ...list]
                .map(([key, text]) => new Option(text, key, false, key === wanted)));
            if (proposed && rep.value && rep.value !== 'had') {
                endDay.value = yearsFrom(day.value, rep.value === 'year' ? 10 : 1);
            }
            endRow.hidden = O.single || !rep.value;
            endSays.hidden = choosing;
            endKind.hidden = !choosing;
            endDay.hidden = !choosing || endKind.value !== 'until';
            endCount.hidden = !choosing || endKind.value !== 'count';
            const says = rep.value && !votes ? repeatText(ruleNow()) : '';
            if (endText_.textContent !== says) endText_.textContent = says;
        }
        function ruleNow() {
            if (!rep.value || votes) return null;
            const base = rep.value === 'had' ? JSON.parse(withoutEnd(had))
                : offered(day.value).find(([key]) => key === rep.value)[1];
            if (endKind.value === 'on') return { ...base, until: had.until, goesOn: true };
            return endKind.value === 'until' ? { ...base, until: endDay.value }
                : { ...base, count: Number(endCount.value) };
        }
        function entered() {
            const its = span();
            if (!its) return null;
            const rule = ruleNow();
            if (!rule) return its;
            const out = { ...its, rule };
            if (first.without && !T.problem(out)) {
                const days = new Set(T.ruleDays(rule, its.day));
                const without = first.without.filter((one_) => days.has(one_));
                if (without.length) out.without = without;
            }
            return out;
        }

        // ---- the rest ----
        const place = input('text', S.place || '');
        place.maxLength = 500;
        place.autocomplete = 'off';
        place.placeholder = 'A room or an address';
        const text = el('textarea');
        text.rows = 3;
        text.value = S.text || '';
        if (window.DockVaultTab) DockVaultTab.notKept(text);
        let { months = null } = S;
        const mine = mineFields(O.mine, O.habits.told, {
            months: Boolean(months), tell() { months = null; changed(); }, usual: O.habits.remind,
            from: O.habits.from, zone: O.zone, useZone: O.useZone && (async () => {
                await O.useZone();
                sayRest(false);
            }),
        });
        const visible = input('checkbox', '');
        visible.checked = S.people_visible !== false;
        const propose = input('checkbox', '');
        propose.checked = S.may_propose !== false;
        const tick = (box, says) => el('label', 'checkbox-label', box, el('span', null, says));
        const hidden = el('small', 'cal-below', 'The others see neither names nor how many. Somebody who looks for a '
            + 'time with one of them can still guess it from when that person is busy.');
        // What the invited may see and do says something once somebody is invited.
        const theirs = el('div', 'cal-theirs', tick(visible, 'Show everybody who is invited'), hidden,
            tick(propose, 'People may suggest another time'));
        const find = button('cal-quiet cal-find-open', () => O.find(), 'Find a time when everybody can');
        const sayTheirs = () => {
            hidden.hidden = visible.checked;
            theirs.hidden = find.hidden = !invited.length;
        };
        const kinds = O.kind && O.kind.node;
        const rest = `Description, reminder${kinds ? ', category' : ''} and more`;
        const sayRest = (quiet) => options.say(quiet ? `You are not reminded of this yet. ${rest}` : rest);
        const options = moreOptions(rest,
            [field('Description', text), theirs, onlyMine(...mine.nodes, kinds)],
            Boolean(text.value || !visible.checked || !propose.checked || months || mine.isSet()
                || (kinds && O.kind.value())));

        // ---- who is invited ----
        const search = input('text', '');
        search.placeholder = 'A name';
        search.autocomplete = 'off';
        const found = el('div', 'cal-found');
        const rows = el('ul', 'cal-people');
        rows.setAttribute('aria-label', 'Invited');
        const said = el('small');
        said.setAttribute('aria-live', 'polite');
        const invite = field('People', search, found, said);
        search.before(rows);                                // who is in it stands above, where it is seen
        let all = false;                                    // everybody in a long list is shown
        const others = button('cal-quiet cal-others', () => {
            all = true;
            drawPeople();
            rows.children[AT_FIRST].querySelector('button').focus();
        });
        search.before(others);
        let asked = 0;
        let waits = null;
        function drawPeople() {
            const its = span();
            const state = (id) => (its && !its.allDay && free.has(id) ? STATE[free.get(id)] : '');
            const rowOf = (one_) => {
                const { id, name } = one_;
                const who = name || words().unnamed(id);
                const li = row(one_, { state: el('small', 'cal-state', id === O.me.id ? 'You' : null) });
                if (id !== O.me.id) {
                    const out = button('btn-icon', () => {
                        invited.splice(invited.findIndex((p) => p.id === id), 1);
                        said.textContent = `${who} is not invited any more.`;
                        changed();
                        search.focus();
                    }, words().icon('x'));
                    out.setAttribute('aria-label', `Take ${who} out`);
                    li.append(out);
                }
                return li;
            };
            opens.say();
            sayTheirs();
            const people = invited.length ? [me, ...invited] : [];        // one's own event needs no list of one
            redraw(rows, people.map(({ id, name, photo }) => [id, name, photo]), () => people.map(rowOf));
            for (const [i, { id }] of invited.entries()) {
                rows.children[i + 1].querySelector('.cal-state').textContent = state(id);
            }
            // A list with one person too many is as long as the line that would say so.
            const few = !all && people.length > AT_FIRST + 1;
            for (const [i, li] of [...rows.children].entries()) li.hidden = few && i >= AT_FIRST;
            others.hidden = !few;
            if (few) {
                const busy = people.slice(AT_FIRST).filter(({ id }) => state(id) === STATE.busy).length;
                const says = `and ${people.length - AT_FIRST} more${busy ? `, ${busy} of them busy` : ''}`;
                if (others.textContent !== says) others.textContent = says;
            }
        }
        async function look() {
            const text_ = search.value.trim();
            const turn = asked += 1;
            if (text_.length < 2) {
                found.replaceChildren();
                said.textContent = text_ ? 'One more letter.' : '';
                return;
            }
            let people;
            try {
                people = await O.search(text_);
            } catch (error) {
                if (turn === asked) said.textContent = error.message;
                return;
            }
            if (turn !== asked) return;
            const others_ = people.filter((p) => p.id !== O.me.id && !invited.some((i) => i.id === p.id));
            const more_ = others_.slice(0, MOST_FOUND);
            said.textContent = !more_.length ? 'Nobody else is found by this name.'
                : others_.length > MOST_FOUND ? 'There are more. Write more of the name.' : '';
            found.replaceChildren(...more_.map((person) => {
                const one_ = button('cal-found-one', () => {
                    invited.push({ id: person.id, name: person.name, photo: person.photo });
                    search.value = '';
                    asked += 1;
                    found.replaceChildren();
                    said.textContent = `${person.name} is added and not told yet.`;
                    changed();
                    search.focus();
                }, words().person(person));
                one_.setAttribute('aria-label', `Invite ${person.name}`);
                return one_;
            }));
            found.scrollTop = 0;
            found.scrollIntoView({ block: 'nearest' });
        }
        search.addEventListener('input', (event) => {
            event.stopPropagation();                        // a name looked for is no change of the event
            clearTimeout(waits);
            waits = setTimeout(look, 200);
        });
        search.addEventListener('keydown', (event) => {
            const one_ = found.querySelector('button');
            if (event.key === 'Enter') { event.preventDefault(); if (one_) one_.click(); }
            if (event.key === 'ArrowDown' && one_) { event.preventDefault(); one_.focus(); }
        });
        found.addEventListener('keydown', (event) => {
            const step = { ArrowDown: 'nextElementSibling', ArrowUp: 'previousElementSibling' }[event.key];
            if (!step) return;
            event.preventDefault();
            (document.activeElement[step] || search).focus();
        });

        // ---- whether they are free ----
        let turn = 0;
        let later = null;
        function askFree() {
            clearTimeout(later);
            const its = span();
            const people = invited.slice(0, 50).map((p) => p.id);
            const now = turn += 1;
            if (!O.busy || !people.length || !its || its.allDay || T.problem(its)) { free = new Map(); return; }
            const [{ from: a, to: b }] = T.times(its);
            later = setTimeout(async () => {
                let got;
                try {
                    got = await O.busy({ people, from: Math.floor(a / 1000), to: Math.ceil(b / 1000) });
                } catch (_) {
                    got = [];                               // it is only shown beside the names
                }
                if (now !== turn) return;
                free = new Map(got.map((one_) => [one_.id, stateOf(one_, { from: a, to: b, zone: O.zone })]));
                drawPeople();
            }, 250);
        }

        // ---- drawing again ----
        function drawWhen() {
            one.hidden = Boolean(votes);
            several.hidden = !votes;
            voteEnds.hidden = !votes;
            rep.hidden = Boolean(O.single);
            clocks.hidden = whole.checked;
            until.hidden = !whole.checked && !longer;
            for (const [date, says] of weekdays) {
                const its = T.isDay(date.value) ? words().dayText(date.value, { weekday: 'long' }) : '';
                if (says.textContent !== its) says.textContent = its;
            }
            mine.wholeDay(whole.checked && !votes);
            sayRest(mine.isQuiet());
            if (votes) {
                redraw(several, votes, () => votes.map((at) => {
                    const l = T.local(at, O.zone);
                    const says = `${words().dayText(l.day, LONG)}, ${words().clockText(l.clock)}`;
                    const out = button('btn-icon', () => {
                        votes = votes.length > 1 ? votes.filter((v) => v !== at) : votes;
                        changed();
                    }, words().icon('x'));
                    out.setAttribute('aria-label', `Take ${says} out of the vote`);
                    return el('li', null, el('span', null, says), votes.length > 1 ? out : null);
                }));
            }
            const its = span();
            const parts = [];
            if (its && !its.allDay && !longer && minuteOf(to.value) < minuteOf(from.value)) {
                parts.push(`It ends on ${words().dayText(T.addDays(its.day, 1), LONG)}.`);
            }
            if (votes) parts.push(`${placeOf}.`);
            note.textContent = O.strange ? 'This page cannot work with when this is, so it cannot be changed here.'
                : parts.join(' ');
        }
        // Whose answers another time takes away is said before it is saved.
        function drawAgain() {
            const list = O.again ? whenNow().list : null;
            const says = list ? O.again({ when: list, months, state: votes ? 'vote' : 'planned',
                people: invited.map((p) => p.id) }) : '';
            if (again.textContent !== says) again.textContent = says;
        }
        function changed() {
            drawWhen();
            drawRepeat();
            drawAgain();
            drawPeople();
            askFree();
            if (O.edited) O.edited();
        }
        seesEarly();
        let lasted = span();
        when.addEventListener('change', (event) => {
            if (event.target === early) isEarly = early.checked;
            // The end goes with the beginning, as long as the event was.
            if (event.target === from && T.isClock(from.value) && lasted && lasted.minutes < DAY) {
                to.value = clockOf(minuteOf(from.value) + lasted.minutes + (early.checked ? pause : 0));
            }
            if (event.target === day && T.isDay(day.value) && lasted) {
                last.value = T.addDays(day.value, Math.max(0, T.daysBetween(lasted.day, last.value)));
            }
            seesEarly();
            lasted = span() || lasted;
        });
        rep.addEventListener('change', () => { wanted = rep.value; });
        const box = el('div', 'cal-form cal-one', titleField, when, voteEnds, field('Place', place), invite, find,
            opens.node, options.node);
        box.addEventListener('input', (event) => { if (event.target.type !== 'date' && O.edited) O.edited(); });
        box.addEventListener('change', (event) => { if (event.target !== search) changed(); });
        box.addEventListener('click', icon.pressed);
        if (O.strange) {
            for (const node of [...when.querySelectorAll('input'), rep, endKind, endDay, endCount])
                node.disabled = true;
        }
        root.replaceChildren(box);
        drawWhen();
        drawRepeat();
        drawPeople();
        askFree();

        // ---- what was entered ----

        const wrong = (node, says) => {
            if (node === endDay || node === endCount) chooseEnd();
            node.focus();
            return { says };
        };
        const TOO_LONG = 'An event lasts 31 days at most.';
        const PROBLEMS = {
            day: 'Choose a day.', clock: 'Choose when it begins and ends.', length: TOO_LONG,
            many: `A series has 1 to ${T.MOST_TIMES} times.`, far: 'A series lasts 10 years at most.',
            end: 'The series ends before it begins.', none: 'This series has no times.',
        };
        // When it is, as { list }, or what is wrong with it: { node, says }.
        function whenNow() {
            if (O.strange) return { list: S.when };
            if (votes) {
                return { list: votes.map((at) => {
                    const l = T.local(at, zone);
                    return { day: l.day, clock: l.clock, minutes: voted, zone };
                }) };
            }
            const its = entered();
            if (!its) {
                return { node: T.isDay(day.value) ? from : day, says: PROBLEMS[T.isDay(day.value) ? 'clock' : 'day'] };
            }
            if ((its.days ?? 1) < 1 || (its.minutes ?? 0) < 0) return { node: last, says: 'It ends before it begins.' };
            const why = T.problem(its);
            const inRule = its.rule && T.problem({ ...its, rule: null }) === null;
            if (!why) return { list: [its] };
            return { node: !inRule ? day : endKind.value === 'count' ? endCount : endDay,
                says: PROBLEMS[why] || 'This page cannot work with these times.' };
        }
        function draft() {
            if (!title.value.trim()) return wrong(title, 'Write a title.');
            const { list, node, says } = whenNow();
            if (!list) return wrong(node, says);
            let voteEnd = null;
            if (votes && ends.value) {
                const [d, c] = ends.value.split('T');
                voteEnd = Math.floor(T.moment(d, c.slice(0, 5), O.zone) / 1000);
                if (voteEnd * 1000 > Math.min(...votes))
                    return wrong(ends, 'The vote ends before the first of its times.');
            }
            return {
                draft: {
                    title: title.value.trim(), text: text.value, place: place.value.trim(), icon: icon.value(),
                    when: list,
                    state: votes ? 'vote' : 'planned', vote_ends: voteEnd, people_visible: visible.checked,
                    may_propose: propose.checked, people: invited.map((p) => p.id), readers: opens.value(), months,
                },
                mine: mine.value(),
            };
        }

        drawAgain();
        return {
            draft, span, again: drawAgain, readers: opens.open, people: () => [me, ...invited].map((p) => ({ ...p })),
            focus: () => (title.value ? day : title).focus(),
            setTime({ at, minutes }) {
                const l = T.local(at, zone);
                votes = null;
                whole.checked = false;
                isEarly = endsEarly(minuteOf(l.clock) + minutes, pause) ? null : false;
                [day.value, from.value, to.value] = [l.day, l.clock,
                    clockOf(minuteOf(l.clock) + minutes + (isEarly === null ? pause : 0))];
                last.value = T.addDays(l.day, Math.floor((minuteOf(l.clock) + minutes) / DAY));
                seesEarly();
                lasted = span();
                changed();
            },
            // People who came into the event while it was written here: they stay in it unless they are taken out by hand.
            join(people) {
                invited.push(...people.filter(({ id }) => id !== O.me.id && !invited.some((one) => one.id === id)));
                changed();
            },
            setVote(times, minutes) { votes = [...times].sort((a, b) => a - b); voted = minutes; changed(); },
            minutes: () => { const its = span(); return votes ? voted : its && its.minutes ? its.minutes : lasts; },
        };
    }

    window.CalendarForm = Object.freeze({
        mount, ruleText, repeatText, mineFields, onlyMine, opensPart, reminds, toldText, stateOf, row,
        endsEarly, shorter,
        parts: Object.freeze({ el, button, input, select, field, group, minuteOf, clockOf, REMIND }),
    });
}());
