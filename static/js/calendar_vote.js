/*
 * A vote on several times (an event whose state is 'vote'): who can when. The invited say yes, maybe or no to each
 * time; the organiser takes one. It asks no server itself.
 *
 *     CalendarVote.counts(event)             for each time { start, from, to, yes, maybe, no, open }, people as ids
 *     CalendarVote.mount(root, options)      the window's inside; { set(event), close() }
 *
 * `event` is one of POST /calendar/read. Options: event, me, zone, now, vote(start, answer), take(start); the last two
 * give a promise, and what it fails with is shown as a sentence. The page calls set() with the event as it is then. A
 * time goes by the moment it begins, `start`, in seconds, as in the event and in every answer.
 *
 * The organiser proposed the times and counts as able to come to each. An answer to one time goes before the answer to
 * all of them, and one from before the times were changed does not count. The end of the vote (`vote_ends`) is shown,
 * and nothing happens at it: the organiser takes a time, before or after. The votes are the server's word here; what
 * people wrote themselves is looked at when a time is taken (CalendarDesk's onlySaid).
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const ALL = -1;
    const COLUMNS = 8;                          // more people than this are named below each time only
    const ANSWERS = [['yes', 'Yes'], ['maybe', 'Maybe'], ['no', 'No']];

    // What a person says to one time: yes, maybe, no, or null.
    function answerOf(event, person, start) {
        if (person.id === event.organiser) return 'yes';
        const valid = (person.answers || []).filter((a) => a.revision >= event.asked_revision);
        const one = valid.find((a) => a.time === start) || valid.find((a) => a.time === ALL);
        return one ? one.answer : null;
    }
    function counts(event) {
        return event.times.map(([start, end]) => {
            const said = { yes: [], maybe: [], no: [], open: [] };
            for (const person of event.people) said[answerOf(event, person, start) || 'open'].push(person.id);
            return { start, from: start * 1000, to: end * 1000, ...said };
        });
    }
    // The time most can come to, then the one most perhaps can; the first of those alike. None where nobody voted yes.
    function best(list) {
        const top = [...list].sort((a, b) => b.yes.length - a.yes.length || b.maybe.length - a.maybe.length
            || a.from - b.from)[0];
        return top && top.yes.length > 1 ? top.start : null;
    }

    // ---- the page ----

    const words = () => window.CalendarViews.words;
    function el(tag, cls, ...inside) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        node.append(...inside);
        return node;
    }
    function button(cls, text, onClick) {
        const b = el('button', cls, text);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    // 'Tue 2 February, 09:00 to 12:30', or the days of an event for whole days: in the one or two parts that are not
    // broken where the line is too long for its place.
    function whenParts({ from, to }, allDay, zone) {
        const day = (which) => words().dayText(which, { weekday: 'short', day: 'numeric', month: 'long' });
        if (allDay) {
            const [first, last] = [T.local(from, 'UTC').day, T.local(to - 1, 'UTC').day];
            return first === last ? [day(first)] : [`${day(first)} to`, day(last)];
        }
        const [a, b] = [T.local(from, zone), T.local(to, zone)];
        const [begins, ends] = [a, b].map((one) => words().clockText(one.clock));
        return a.day === b.day ? [`${day(a.day)},`, `${begins} to ${ends}`]
            : [`${day(a.day)}, ${begins} to`, `${day(b.day)}, ${ends}`];
    }
    const momentText = (ms, zone) => {
        const at = T.local(ms, zone);
        const day = words().dayText(at.day, { weekday: 'short', day: 'numeric', month: 'long' });
        return `${day}, ${words().clockText(at.clock)}`;
    };
    function mount(root, options) {
        const o = { now: () => Date.now(), ...options };
        const s = { event: o.event, saving: null, failed: null };
        const box = el('div', 'cal cal-vote');
        const about = el('p', 'cal-vote-about');
        const until = el('p', 'cal-vote-until');
        const list = el('div', 'cal-vote-times');
        const failed = el('p', 'cal-vote-failed');
        failed.setAttribute('role', 'alert');
        box.append(about, until, list, failed);
        root.replaceChildren(box);

        const personOf = (id) => {
            const person = s.event.people.find((p) => p.id === id) || { id };
            return words().person({ ...person, called: id === o.me ? 'You' : null }, { small: true });
        };

        // While one thing is saved nothing else can be pressed: the next would be an answer to what is not there yet.
        async function save(work, start, answer) {
            if (s.saving) return;
            s.saving = { start, answer };
            s.failed = null;
            draw();
            try {
                await work();
            } catch (error) {
                s.failed = (error && error.message) || 'This could not be saved.';
            }
            s.saving = null;
            draw();
        }

        function draw() {
            const e = s.event;
            const own = e.own;
            const isOpen = e.state === 'vote' && !e.organiser_deleted;
            const all = counts(e);
            const others = e.people.filter((p) => p.id !== e.organiser);
            const everybody = own || e.people_visible;
            const voted = others.filter((p) => all.some((time) => answerOf(e, p, time.start)));
            const ended = e.organiser_deleted ? 'The organiser\'s account was deleted.' : 'This vote has ended.';
            const so = `${voted.length} of ${others.length} ${others.length === 1 ? 'has' : 'have'} voted.`;
            about.textContent = !isOpen ? ended : everybody ? so : 'The others cannot see who voted.';
            const ends = isOpen && e.vote_ends !== null ? e.vote_ends * 1000 : null;
            until.hidden = ends === null;
            if (ends !== null) {
                const when = momentText(ends, o.zone);
                const then = own ? 'Take a time now.' : 'You can still vote until a time is taken.';
                until.textContent = ends > o.now() ? `${own ? 'They are asked to' : 'Please'} vote by ${when}.`
                    : `Votes were asked for by ${when}. ${then}`;
            }
            failed.textContent = s.failed || '';
            const held = document.activeElement && list.contains(document.activeElement)
                ? document.activeElement.dataset.key : null;
            const unfolded = new Set([...list.querySelectorAll('details[open]')].map((d) => d.dataset.start));
            const columns = everybody && e.people.length <= COLUMNS ? e.people : [];
            // More columns want a wider window, and stand below the time where it cannot be wide (calendar.css).
            list.classList.toggle('is-some', columns.length > 0 && columns.length < 6);
            list.classList.toggle('is-many', columns.length > 5);
            list.replaceChildren();
            if (columns.length) {
                const heads = el('div', 'cal-vote-heads');
                heads.setAttribute('aria-hidden', 'true');
                for (const person of columns) heads.append(headOf(person));
                list.append(el('div', 'cal-vote-top', heads));
            }
            const top = best(all);
            for (const time of all) {
                list.append(row(time, { own, isOpen, everybody, columns, best: time.start === top, unfolded }));
            }
            if (held) {
                const again = [...list.querySelectorAll('button')].find((b) => b.dataset.key === held);
                if (again) again.focus();
            }
        }

        // Over a column the photo or the letters alone. The pointer opens the card there, and every other way at the
        // names below each time: this line is not said to who hears the page.
        function headOf(person) {
            const photo = words().person(person, { small: true, nameless: true });
            return el('span', '', person.name
                ? window.People.card(photo, { ...person, username: person.name }, { row: true }) : photo);
        }

        function row(time, { own, isOpen, everybody, columns, best: isBest, unfolded }) {
            const e = s.event;
            const passed = time.from < o.now();
            const parts = whenParts(time, e.all_day, o.zone);
            const text = parts.join(' ');
            const node = el('div', `cal-vote-time${isBest ? ' is-best' : ''}`);
            node.setAttribute('role', 'group');
            node.setAttribute('aria-label', text);
            const what = el('div', 'cal-vote-what');
            what.append(el('b', '', ...parts.flatMap((one, i) => [i ? ' ' : '', el('span', '', one)])));
            if (everybody) what.append(tally(time, unfolded));
            node.append(what);
            if (columns.length) {
                const marks = el('div', 'cal-vote-marks');
                marks.setAttribute('aria-hidden', 'true');                  // the names are said below the time
                for (const person of columns) {
                    const answer = answerOf(e, person, time.start);
                    const mark = el('span', `is-${answer || 'open'}`, { yes: '', no: '', maybe: '~' }[answer] ?? '?');
                    if (answer === 'yes') mark.append(words().icon('check'));
                    if (answer === 'no') mark.append(words().icon('x'));
                    marks.append(mark);
                }
                node.append(marks);
            }
            if (passed && isOpen) {
                node.append(el('span', 'cal-vote-passed', 'Has passed'));
            } else if (isOpen && own) {
                const [cls, word] = isBest ? ['btn-primary', 'Take this one'] : ['btn-secondary', 'Take'];
                const take = button(`btn btn-sm ${cls}`, word, () => save(() => o.take(time.start), time.start));
                take.setAttribute('aria-label', `Take ${text}`);
                take.dataset.key = `take-${time.start}`;
                take.disabled = Boolean(s.saving);
                node.append(take);
            } else if (isOpen) {
                const me = e.people.find((p) => p.id === o.me);
                const mine = me ? answerOf(e, me, time.start) : null;
                const now = s.saving && s.saving.start === time.start ? s.saving.answer : mine;
                const answers = el('div', 'cal-vote-answers');
                for (const [answer, name] of ANSWERS) {
                    const b = button('seg-btn', name, () => {
                        if (answer !== mine) save(() => o.vote(time.start, answer), time.start, answer);
                    });
                    b.setAttribute('aria-pressed', String(answer === now));
                    b.classList.toggle('active', answer === now);
                    b.dataset.key = `${time.start}-${answer}`;
                    // Not `disabled`: that would take the focus away from who votes with the keyboard.
                    b.setAttribute('aria-disabled', String(Boolean(s.saving)));
                    answers.append(b);
                }
                node.append(answers);
            }
            return node;
        }

        // '4 can, 1 maybe', and behind it who.
        function tally(time, unfolded) {
            const parts = [[time.yes, 'can', 'Can'], [time.maybe, 'maybe', 'Maybe'], [time.no, 'cannot', 'Cannot'],
                [time.open, 'not voted', 'Not voted']];
            const more = el('details');
            more.dataset.start = String(time.start);
            more.open = unfolded.has(more.dataset.start);
            more.append(el('summary', '', parts.filter(([who], i) => who.length || !i)
                .map(([who, word]) => `${who.length} ${word}`).join(', ')));
            for (const [who, , word] of parts) {
                if (!who.length) continue;
                more.append(el('p', '', `${word}: `, ...who.flatMap((id, i) => [i ? ', ' : '', personOf(id)])));
            }
            return more;
        }

        draw();
        return {
            set(event) {
                s.event = event;
                draw();
            },
            close: () => root.replaceChildren(),
        };
    }

    window.CalendarVote = Object.freeze({ counts, best, mount });
}());
