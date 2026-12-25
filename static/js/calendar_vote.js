/*
 * A vote on several times (an event whose state is 'vote'): who can when. The invited say yes, maybe or no to each
 * time; the organiser takes one. It asks no server itself.
 *
 *     CalendarVote.counts(event)             for each time { number, from, to, yes, maybe, no, open }, people as ids
 *     CalendarVote.mount(root, options)      the window's inside; { set(event), close() }
 *
 * `event` is one of POST /calendar/read. Options: event, me, zone, now, vote(number, answer), take(number); the last
 * two give a promise, and what it fails with is shown as a sentence. The page calls set() with the event as it is then.
 *
 * The organiser proposed the times and counts as able to come to each. An answer to one time goes before the answer to
 * all of them, and one from before the times were changed does not count.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const ALL = -1;
    const COLUMNS = 8;                          // more people than this are named below each time only
    const ANSWERS = [['yes', 'Yes'], ['maybe', 'Maybe'], ['no', 'No']];

    // What a person says to one time: yes, maybe, no, or null.
    function answerOf(event, person, number) {
        if (person.id === event.organiser) return 'yes';
        const valid = (person.answers || []).filter((a) => a.revision >= event.asked_revision);
        const one = valid.find((a) => a.time === number) || valid.find((a) => a.time === ALL);
        return one ? one.answer : null;
    }
    function counts(event) {
        const times = event.times.map(([from, to, out], number) => ({ number, from: from * 1000, to: to * 1000, out }))
            .filter((time) => !time.out);
        return times.map(({ number, from, to }) => {
            const said = { yes: [], maybe: [], no: [], open: [] };
            for (const person of event.people) said[answerOf(event, person, number) || 'open'].push(person.id);
            return { number, from, to, ...said };
        });
    }
    // The time most can come to, then the one most perhaps can; the first of those alike. None where nobody voted yes.
    function best(list) {
        const top = [...list].sort((a, b) => b.yes.length - a.yes.length || b.maybe.length - a.maybe.length
            || a.from - b.from)[0];
        return top && top.yes.length > 1 ? top.number : null;
    }

    // ---- the page ----

    const words = () => window.CalendarViews.words;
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

    // 'Tue 2 February, 09:00 to 12:30', or the days of an event for whole days.
    function whenText({ from, to }, allDay, zone) {
        const day = (which) => words().dayText(which, { weekday: 'short', day: 'numeric', month: 'long' });
        if (allDay) {
            const [first, last] = [T.local(from, 'UTC').day, T.local(to - 1, 'UTC').day];
            return first === last ? day(first) : `${day(first)} to ${day(last)}`;
        }
        const [a, b] = [T.local(from, zone), T.local(to, zone)];
        const end = words().clockText(b.clock);
        return `${day(a.day)}, ${words().clockText(a.clock)} to ${a.day === b.day ? end : `${day(b.day)}, ${end}`}`;
    }
    const initials = (name) => name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => [...w][0]).join('')
        .toUpperCase();

    function mount(root, options) {
        const o = { now: () => Date.now(), ...options };
        const s = { event: o.event, saving: null, failed: null };
        const box = el('div', 'cal cal-vote');
        const about = el('p', 'cal-vote-about');
        const list = el('div', 'cal-vote-times');
        const failed = el('p', 'cal-vote-failed');
        failed.setAttribute('role', 'alert');
        box.append(about, list, failed, el('p', 'cal-vote-note',
            'Until a time is taken, each counts as "maybe" for whoever voted yes to it.'));
        root.replaceChildren(box);

        const nameOf = (id) => {
            const person = s.event.people.find((p) => p.id === id);
            return id === o.me ? 'You' : (person && person.name) || 'Somebody';
        };

        // While one thing is saved nothing else can be pressed: the next would be an answer to what is not there yet.
        async function save(work, number, answer) {
            if (s.saving) return;
            s.saving = { number, answer };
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
            const voted = others.filter((p) => all.some((time) => answerOf(e, p, time.number)));
            const ended = e.organiser_deleted ? 'The organiser\'s account was deleted.' : 'This vote has ended.';
            const so = `${voted.length} of ${others.length} ${others.length === 1 ? 'has' : 'have'} voted.`;
            about.textContent = !isOpen ? ended : everybody ? so : 'Only the organiser sees who voted.';
            failed.textContent = s.failed || '';
            const held = document.activeElement && list.contains(document.activeElement)
                ? document.activeElement.dataset.key : null;
            const unfolded = new Set([...list.querySelectorAll('details[open]')].map((d) => d.dataset.number));
            const columns = everybody && e.people.length <= COLUMNS ? e.people : [];
            list.replaceChildren();
            if (columns.length) {
                const heads = el('div', 'cal-vote-heads');
                heads.setAttribute('aria-hidden', 'true');
                for (const person of columns) heads.append(el('span', '', initials(person.name || '?')));
                list.append(heads);
            }
            const top = best(all);
            for (const time of all) {
                list.append(row(time, { own, isOpen, everybody, columns, best: time.number === top, unfolded }));
            }
            if (held) {
                const again = [...list.querySelectorAll('button')].find((b) => b.dataset.key === held);
                if (again) again.focus();
            }
        }

        function row(time, { own, isOpen, everybody, columns, best: isBest, unfolded }) {
            const e = s.event;
            const passed = time.from < o.now();
            const text = whenText(time, e.all_day, o.zone);
            const node = el('div', `cal-vote-time${isBest ? ' is-best' : ''}`);
            node.setAttribute('role', 'group');
            node.setAttribute('aria-label', text);
            const what = el('div', 'cal-vote-what');
            what.append(el('b', '', text));
            if (everybody) what.append(tally(time, unfolded));
            node.append(what);
            if (columns.length) {
                const marks = el('div', 'cal-vote-marks');
                marks.setAttribute('aria-hidden', 'true');                  // the names are said below the time
                for (const person of columns) {
                    const answer = answerOf(e, person, time.number);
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
                const take = button(`btn btn-sm ${cls}`, word, () => save(() => o.take(time.number), time.number));
                take.setAttribute('aria-label', `Take ${text}`);
                take.dataset.key = `take-${time.number}`;
                take.disabled = Boolean(s.saving);
                node.append(take);
            } else if (isOpen) {
                const me = e.people.find((p) => p.id === o.me);
                const mine = me ? answerOf(e, me, time.number) : null;
                const now = s.saving && s.saving.number === time.number ? s.saving.answer : mine;
                const answers = el('div', 'cal-vote-answers');
                for (const [answer, name] of ANSWERS) {
                    const b = button('seg-btn', name, () => {
                        if (answer !== mine) save(() => o.vote(time.number, answer), time.number, answer);
                    });
                    b.setAttribute('aria-pressed', String(answer === now));
                    b.classList.toggle('active', answer === now);
                    b.dataset.key = `${time.number}-${answer}`;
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
            more.dataset.number = String(time.number);
            more.open = unfolded.has(more.dataset.number);
            more.append(el('summary', '', parts.filter(([who], i) => who.length || !i)
                .map(([who, word]) => `${who.length} ${word}`).join(', ')));
            for (const [who, , word] of parts) {
                if (who.length) more.append(el('p', '', `${word}: ${who.map(nameOf).join(', ')}`));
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
