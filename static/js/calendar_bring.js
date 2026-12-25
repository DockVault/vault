/*
 * Calendar files in the person's calendar settings, as steps of the one window: a file is read here, what stands in it
 * is shown, and nothing is saved before the person says so; and one's own events are written into a file.
 *
 *     CalendarBring.part({ W, desk, zone, readers, now, unlock, saved, words: { whenText, failure } })
 *
 * gives the node for the settings. `W` is the window (static/js/calendar_window.js), whose steps these are; the rest is
 * what that window was made with. `saveOne(sheet, others, about)` writes one event into a file.
 * static/js/calendar_files.js reads and writes the files, static/js/calendar_desk.js saves what is brought in.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const X = window.CalendarFiles;
    const D = window.CalendarDesk;
    const F = window.CalendarForm;
    const { el, button, input, select, field, group } = F.parts;
    const words = () => window.CalendarViews.words;
    const SHOWN = 100;                              // events of a long list that are drawn at first
    const READABLE = 'Whoever has the file can read it, also events that nobody else can open here.';

    const line = (text, cls) => el('p', cls || null, text);
    const some = (n, one, many) => `${n.toLocaleString('en')} ${n === 1 ? one : many}`;
    const DATE = { day: 'numeric', month: 'long', year: 'numeric' };
    const dayText = (day) => words().dayText(day, DATE);

    // The text of a file: UTF-8, or what older programs in the west wrote.
    async function textOf(file) {
        const bytes = await file.arrayBuffer();
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch (_) {
            return new TextDecoder('windows-1252').decode(bytes);
        }
    }
    // Hands the browser a file to keep.
    function hand(text, name) {
        const url = URL.createObjectURL(new Blob([text], { type: 'text/calendar;charset=utf-8' }));
        const a = el('a');
        a.href = url;
        a.download = name;
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
    }

    // The rows of a list, the first hundred at once and all of them when they are asked for.
    function list(rows) {
        const ul = el('ul', 'cal-file-list', ...rows.slice(0, SHOWN).map((make) => make()));
        if (rows.length <= SHOWN) return ul;
        const all = button('btn btn-secondary btn-sm', () => {
            const more = rows.slice(SHOWN).map((make) => make());
            ul.append(...more);
            more[0].tabIndex = -1;
            more[0].focus();
            all.remove();
        }, `Show all ${rows.length.toLocaleString('en')}`);
        return el('div', null, ul, all);
    }
    function folded(title, rows) {
        const box = el('details', 'cal-file-more', el('summary', null, title));
        // Drawn when somebody looks: a file can leave out as many as it has.
        box.addEventListener('toggle', () => { if (box.open && box.children.length === 1) box.append(list(rows)); });
        return box;
    }

    // One piece of work that takes a while: how far it is, and a button that ends it.
    function waiting(title, what) {
        const bar = el('progress');
        bar.setAttribute('aria-label', what);
        const says = line(what);
        says.setAttribute('role', 'status');
        const its = { stopped: false };
        const end = () => {
            its.stopped = true;
            stop.disabled = true;
            says.textContent = 'Stopping …';
        };
        const stop = button('btn btn-secondary cal-stop', end, 'Stop');
        return Object.assign(its, {
            step: { title, box: el('div', 'cal-ask', says, bar), foot: [stop], stop: end },
            told(n, of) {
                if (its.stopped) return;
                bar.max = of;
                bar.value = n;
                says.textContent = `${n.toLocaleString('en')} of ${some(of, 'event', 'events')}`;
            },
        });
    }

    function part(O) {
        const { W, desk, zone, readers } = O;
        const now = O.now || (() => Date.now());
        const { whenText, failure } = O.words;

        // Runs `work(w)` behind a step that says how far it is, which goes when it is done.
        // With `keeps` the window stays when the key is locked meanwhile, to say what became of it.
        async function behind(title, what, work, keeps = false) {
            const w = waiting(title, what);
            w.step.edited = keeps;
            W.go(w.step);
            try {
                return await work({ told: w.told, stopped: () => w.stopped || W.isClosed() });
            } catch (error) {
                if (error.why !== 'stopped') throw error;
                return null;
            } finally {
                if (!W.isClosed() && W.step() === w.step) W.back();
            }
        }

        // ---- in ----

        const intro = () => {
            const file = input('file', '', 'Calendar file');
            file.accept = '.ics,text/calendar';
            file.hidden = true;
            const choose = button('btn btn-primary', () => file.click(), 'Choose a file');
            file.addEventListener('change', () => {
                const [one] = file.files;
                file.value = '';
                if (one) W.run(() => look(one));
            });
            return {
                title: 'Bring in a calendar file', focus: choose,
                box: el('div', 'cal-ask', line('Other calendars can save their events as a file that ends in .ics.'),
                    line('The file is read here in your browser. You see what is in it before anything is saved, and '
                        + 'nobody is invited.'), file),
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), choose],
            };
        };

        async function look(file) {
            if (file.size > X.MOST_BYTES) throw new Error('This file is larger than 1 MB.');
            const text = await textOf(file);
            const read = (past) => behind('Bring in a calendar file', 'Reading the file …', async (w) => {
                const found = await X.read(text, { zone, now: now(), past, stopped: w.stopped });
                const has = found.events.length ? await desk.there(found.events, { stopped: w.stopped }) : [];
                return { ...found, events: found.events.filter((_, i) => !has[i]), had: has.filter(Boolean).length };
            });
            if (!await O.unlock()) return;
            const found = await read(false);
            if (found && !W.isClosed()) W.go(foundStep(found, false, read));
        }

        function timeOf(event) {
            const [time] = D.timesOf(event.when);
            return whenText(time, Boolean(event.when[0].allDay), zone);
        }
        const withYear = (event) => `${timeOf(event)} ${event.when[0].day.slice(0, 4)}`;
        function row(event) {
            const [{ rule }] = event.when;
            return el('li', null, el('b', null, event.title), el('small', null, [withYear(event),
                rule && F.repeatText(rule), event.cut && 'its text is too long and is shortened'].filter(Boolean)
                .join(', ')));
        }
        const left = ({ title, day, why }) => el('li', null, el('b', null, title),
            el('small', null, `${day ? `${dayText(day)}, ` : ''}${X.WHY[why]}`));

        function foundStep(found, past, read) {
            const events = [...found.events];
            const series = events.map((event, i) => ({ event, i })).filter(({ event }) => event.last);
            const endless = series.filter(({ event }) => event.endless).length;
            const count = [some(events.length, 'event', 'events'),
                found.out.length && `${found.out.length.toLocaleString('en')} left out`,
                endless && `${endless.toLocaleString('en')} series without an end`].filter(Boolean).join(', ');
            const bring = button('btn btn-primary', () => W.run(() => save(events, found, opens.value())),
                events.length === 1 ? 'Bring in this event' : `Bring in ${some(events.length, 'event', 'events')}`);
            bring.disabled = !events.length;
            const opens = whoOpens();

            const over = input('checkbox', '');
            over.checked = past;
            over.addEventListener('change', () => W.run(async () => {
                over.checked = past;                    // until it was read so
                const again = await read(!past);
                if (!again || W.isClosed()) return;
                W.back();
                W.go(foundStep(again, !past, read));
            }));

            const box = el('div', 'cal-ask cal-file', line(count, 'cal-file-count'),
                events.length ? opens.node : null,
                found.over || past ? el('label', 'checkbox-label', over, el('span', null, past ? 'With what is over'
                    : `Also bring in ${some(found.over, 'event that is', 'events that are')} over`)) : null,
                found.had ? line(`${some(found.had, 'event is', 'events are')} in your calendar already and stay`
                    + `${found.had === 1 ? 's' : ''} as ${found.had === 1 ? 'it is' : 'they are'}.`) : null,
                found.people ? line('Other people are named in this file. None of them is invited or told.') : null,
                found.cancelled ? line(`${some(found.cancelled, 'cancelled event is', 'cancelled events are')} not `
                    + 'brought in.') : null,
                series.length ? group('Until when these go on', list(series.map((one) => () => lastDay(one, events))))
                    : null,
                found.out.length ? folded(`Left out: ${some(found.out.length, 'event', 'events')}`,
                    found.out.map((one) => () => left(one))) : null,
                events.length ? group('What comes in', list(events.map((_, i) => () => row(events[i])))) : null);
            return { title: 'What is in the file', wide: true, box, focus: opens.focus,
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), bring] };
        }

        // A series the page gave an end: which day, and another one if the person wants it.
        function lastDay({ event, i }, events) {
            const day = input('date', event.last, `Last day of ${event.title}`);
            const why = () => (event.endless ? 'The file gives it no end. ' : 'It is longer than a series can be. ')
                + `The last time is on ${dayText(events[i].last)}.`;
            const says = el('small', null, why());
            says.setAttribute('role', 'status');
            day.min = event.when[0].day;
            day.max = event.ahead;
            day.addEventListener('change', () => {
                const got = X.endOn(event, day.value);
                says.classList.toggle('is-warning', Boolean(got.says));
                if (got.says) {
                    says.textContent = got.says;
                    day.value = events[i].last;
                    return;
                }
                events[i] = got;
                says.textContent = why();
            });
            return el('li', null, el('b', null, event.title), day, says);
        }

        // "Who can open this?", asked before the first word is saved, as for every event.
        function whoOpens() {
            const { choices, proposed } = readers;
            const lone = choices.find((one) => one.readers === proposed) || choices[0];
            const who = choices.length > 1 ? select(choices.map((one) => [one.readers, one.line]), lone.readers) : null;
            const chosen = () => (who ? choices.find((one) => one.readers === who.value) : lone);
            const more = el('small', null, chosen().more);
            if (who) who.addEventListener('change', () => { more.textContent = chosen().more; });
            const node = who ? field('Who can open this?', who, more)
                : el('div', 'cal-f', el('span', null, 'Who can open this?'),
                    el('div', 'cal-who-line', words().icon('lock'), lone.line), more);
            node.classList.add('cal-opens');
            return { node, focus: who, value: () => chosen().readers };
        }

        async function save(events, found, who) {
            const got = await behind('Bringing in your events', 'Your events are encrypted and saved …', (w) => {
                w.told(0, events.length);
                return desk.bringIn(events, { readers: who, told: w.told, stopped: w.stopped });
            }, true);
            if (!got) return;
            O.saved(null);
            if (!W.isClosed()) W.show(endStep(got, events, found), 1);
        }
        function endStep(got, events, found) {
            const rest = events.length - got.in - got.out.length;
            const refused = got.out.map(({ event, says }) => () => el('li', null, el('b', null, event.title),
                el('small', null, says)));
            const out = [...refused, ...found.out.map((one) => () => left(one))];
            const box = el('div', 'cal-ask cal-file',
                line(`${some(got.in, 'event', 'events')} came in.`, 'cal-file-count'),
                got.error ? line(failure(got.error), 'is-warning') : null,
                rest ? line(`${some(rest, 'event is', 'events are')} not saved. Choose the same file again to go on: `
                    + 'what is in your calendar already does not come twice.') : null,
                found.had ? line(`${some(found.had, 'event was', 'events were')} in your calendar already.`) : null,
                out.length ? folded(`Left out: ${some(out.length, 'event', 'events')}`, out) : null);
            box.setAttribute('role', 'status');
            const done = button('btn btn-primary', () => W.back(), 'Done');
            return { title: got.stopped ? 'Stopped' : rest ? 'Not all of them came in' : 'Your events are here', box,
                foot: [done], focus: done };
        }

        // ---- out ----

        const all = () => W.run(async () => {
            if (!await O.unlock()) return;
            const got = await behind('Save your events as a file', 'Reading your events …', async (w) => {
                const sheets = await desk.mineAll(w);
                const can = sheets.filter(({ words: has }) => has && has.times.length);
                const planned = can.filter(({ event, words: has }) => event.state === 'planned'
                    && has.state === 'planned');
                return { closed: sheets.length - can.length, other: can.length - planned.length, planned };
            });
            if (!got || W.isClosed()) return;
            if (got.planned.length) {
                hand(X.write(got.planned.map(asWritten), { now: now() }),
                    `calendar-${T.local(now(), zone).day}.ics`);
            }
            said.textContent = [got.planned.length
                ? `${some(got.planned.length, 'event is', 'events are')} in the file.`
                : 'There is no event of yours to save.',
            got.other && `Votes and cancelled events are left out: ${got.other.toLocaleString('en')}.`,
            got.closed && `${some(got.closed, 'event', 'events')} cannot be opened here and ${got.closed === 1 ? 'is'
                : 'are'} left out.`].filter(Boolean).join(' ');
        });
        const said = el('small');
        said.setAttribute('role', 'status');

        return el('div', null,
            el('div', 'cal-f-row', button('btn btn-secondary btn-sm', () => W.go(intro()), 'Bring in a file'),
                button('btn btn-secondary btn-sm', all, 'Save my events as a file')),
            el('small', null, `The file has the events you made. ${READABLE}`), said);
    }

    const asWritten = ({ event, words: has }) => ({
        id: event.id, words: has, free: Boolean(event.mine) && event.mine.shows_as === 'free',
        series: event.series, replaces: event.replaces,
    });
    // One event as a file, `sheet` first and beside it the events of times that were changed.
    function saveOne(sheets, now) {
        const name = sheets[0].words.title.replace(/[^\p{L}\p{N} _-]/gu, '').trim().slice(0, 60) || 'event';
        hand(X.write(sheets.map(asWritten), { now }), `${name}.ics`);
    }

    window.CalendarBring = Object.freeze({ part, saveOne, READABLE });
}());
