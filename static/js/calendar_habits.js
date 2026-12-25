/*
 * A person's own calendar settings, as a form: when they work and where, whether their events end early, how they are
 * reminded, whether others see when they are busy, and the events they left. It draws and reads the form; loading and
 * saving is the window's (static/js/calendar_window.js).
 *
 *     const form = CalendarHabits.mount(root, { habits, zone, left, comeBack, edited, keptDays });
 *     form.value()       the habits as PUT /calendar/habits takes them, or { says }: a sentence about what is wrong,
 *                        with the field focused
 *
 * `habits`: that part of GET /calendar/book; `zone`: this device's; `left`: the answer of GET /calendar/left, and
 * `moreLeft(after)`: a promise of the one for what comes after it;
 * `comeBack(event)`: a promise of what to say beside it: that the person is in it again, or cannot be; nothing: it can
 *                    be tried again;
 * `kinds`: a node for their own kinds of events; `files`: one for calendar files;
 * `keptDays`: past events are deleted after so many days (0: never).
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const { el, button, input, select, field, group, minuteOf, clockOf, REMIND } = window.CalendarForm.parts;
    const words = () => window.CalendarViews.words;
    const MONDAY = '2024-01-01';
    const NAMES = ['working_days', 'work_from', 'work_to', 'zone', 'pause_minutes', 'reminder_minutes', 'busy_shown'];
    const EARLY = [['0', 'No'], ['5', '5 minutes'], ['10', '10 minutes'], ['15', '15 minutes']];
    const spoken = (zone) => zone.replace(/_/g, ' ');

    function withValue(options, value, text) {
        return options.some(([key]) => key === String(value)) ? options : [...options, [String(value), text]];
    }
    function zones(has) {
        const all = Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : ['UTC'];
        return [...new Set([...all, 'UTC', ...(has ? [has] : [])])].sort();
    }
    // When an event began, as far as the server knew it when the person left: its first time, or its first month.
    function whenText({ starts_at: at, month: its }, zone) {
        if (at !== null) {
            return words().dayText(T.local(at * 1000, zone).day, { day: 'numeric', month: 'long', year: 'numeric' });
        }
        const month = String(its);
        return words().dayText(`${month.slice(0, 4)}-${month.slice(4)}-01`, { month: 'long', year: 'numeric' });
    }

    function mount(root, O) {
        const H = O.habits;
        const days = [0, 1, 2, 3, 4, 5, 6].map((n) => {
            const tick = input('checkbox', '');
            tick.checked = Boolean(H.working_days & (1 << n));
            const name = (weekday) => words().dayText(T.addDays(MONDAY, n), { weekday });
            tick.setAttribute('aria-label', name('long'));
            return { tick, node: el('label', 'cal-day-tick', tick, el('span', null, name('short'))) };
        });
        const from = input('time', clockOf(H.work_from), 'From');
        const to = input('time', clockOf(H.work_to), 'To');
        const zone = select([['', `As on this device (${spoken(O.zone)})`],
            ...zones(H.zone).map((one) => [one, spoken(one)])], H.zone || '');
        const early = select(withValue(EARLY, H.pause_minutes, `${H.pause_minutes} minutes`), H.pause_minutes);
        const remind = select(withValue(REMIND.slice(1), H.reminder_minutes, `${H.reminder_minutes} minutes before`),
            H.reminder_minutes);
        // Without a zone the server cannot tell when a whole day begins for them, and it is not told one unasked.
        const dayNote = el('small', 'cal-below');
        const useIt = button('btn btn-secondary btn-sm cal-use', () => {
            zone.value = O.zone;
            zone.focus();
            changed();
        }, `Use ${spoken(O.zone)}`);
        function sayDays() {
            dayNote.replaceChildren(zone.value ? 'Whole days are counted from when you begin to work.'
                : 'You are not reminded of whole days, because the vault does not know your time zone. Whoever looks '
                    + 'for a time with you sees it too.');
            useIt.hidden = Boolean(zone.value);
        }
        const shown = input('checkbox', '');
        shown.checked = H.busy_shown;

        const gone = el('ul', 'cal-people');
        const leftRow = (event) => {
            const said = el('small', null, `Left on ${words().dayText(T.local(Date.parse(event.left_at), O.zone).day,
                { day: 'numeric', month: 'long', year: 'numeric' })}`);
            const which = `${event.organiser ? `Event of ${event.organiser}` : 'An event'}, ${whenText(event, O.zone)}`;
            const li = el('li', 'cal-person is-left', el('span', null, which, said));
            const again = button('btn btn-secondary btn-sm', async () => {
                const what = await O.comeBack(event);
                if (!what) return;
                again.remove();
                said.textContent = what;
                li.tabIndex = -1;
                li.focus();
            }, 'Come back');
            again.setAttribute('aria-label', `Come back to ${which}`);
            li.append(again);
            return li;
        };
        const older = button('btn btn-secondary btn-sm', async () => {
            const got = await O.moreLeft(older.after);
            if (got) showLeft(got).focus();
        }, 'Show more');
        function showLeft({ events, more }) {
            const rows = events.map(leftRow);
            gone.append(...rows);
            [older.after, older.hidden] = [more, !more];
            if (rows.length) rows[0].tabIndex = -1;
            return rows[0] || gone;
        }
        showLeft(O.left);
        const box = el('div', 'cal-form cal-two',
            el('div', null,
                group('You work on', el('div', 'cal-day-ticks', ...days.map((one) => one.node))),
                group('Working hours', el('div', 'cal-f-row', from, el('em', null, 'to'), to)),
                field('Time zone', zone, el('small', null,
                    'Whoever looks for a time with you sees your working hours and your time zone.')),
                group('What others see', el('label', 'checkbox-label', shown, el('span', null,
                    'Others see when I am busy')), el('small', null, 'They see the times and never what they are for. '
                    + 'Turned off, they see that your times are not shown.'))),
            el('div', null,
                field('My events end early', early, el('small', null,
                    'So there is a break before the next one. You can turn it off for each event.')),
                field('Remind me', remind, el('small', null, 'Each event can have its own. Of an invitation you have '
                    + 'not answered you are reminded only once.')), dayNote, useIt,
                O.kinds ? group('Your kinds of events', O.kinds, el('small', null,
                    'Only you see them, and they are encrypted.')) : null,
                O.files ? group('Calendar files', O.files) : null,
                O.left.events.length ? group('Events you left', gone, older, el('small', null,
                    'As they were when you left. What they are about stands only in the event itself.')) : null,
                O.keptDays ? el('small', 'cal-below',
                    `On this vault, events are deleted for everybody ${O.keptDays} days after they are over.`) : null));
        const changed = () => {
            sayDays();
            if (O.edited) O.edited();
        };
        sayDays();
        box.addEventListener('input', changed);
        box.addEventListener('change', changed);
        root.replaceChildren(box);

        return {
            value() {
                const [a, b] = [from, to].map((one) => (T.isClock(one.value) ? minuteOf(one.value) : null));
                const end = b === 0 ? 1440 : b;             // midnight is the end of the day here
                if (a === null || b === null || end <= a) {
                    (a === null ? from : to).focus();
                    return { says: 'Working hours end after they begin.' };
                }
                return {
                    working_days: days.reduce((sum, one, n) => sum + (one.tick.checked ? 1 << n : 0), 0),
                    work_from: a, work_to: end, zone: zone.value || null, pause_minutes: Number(early.value),
                    reminder_minutes: Number(remind.value), busy_shown: shown.checked,
                };
            },
        };
    }

    const habitsOf = (book) => Object.fromEntries(NAMES.map((name) => [name, book[name]]));
    window.CalendarHabits = Object.freeze({ mount, habitsOf });
}());
