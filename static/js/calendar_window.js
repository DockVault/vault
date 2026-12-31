/*
 * The event window of the calendar: looking at an event, answering it, writing and changing one, and every question
 * that has to be asked before something is saved. It is one dialog. What comes up on the way is a step inside it, never
 * a second window: Escape goes one step back, the X closes it. The work is static/js/calendar_desk.js's.
 *
 *     const events = CalendarWindow.make({ desk, me, zone, habits, readers, search, unlock, now, saved });
 *     events.look(id, start)              an event; `start` (seconds) is the time of a series that was pressed
 *     events.create({ day, clock, minutes, allDay })
 *     events.settings()                   the person's own calendar settings
 *
 * `me`: { id, name, photo }; `habits`: { minutes, pause, from, to, working, told, keptDays }, where `told` says that
 * the server knows the person's time zone; `moved(when, undo, id)` is told of an event moved at once; `readers`: that
 * part of GET /calendar/config; `search(text)` gives people, each { id, name, full_name, photo };
 * `unlock(then, back)` asks for the key and answers whether it is open: where there is none it is not, and `then()` is
 * called once one was set up, by the button that says `back`;
 * `sheetOf(id)` gives an event the page has read already, or null;
 * `saved(id, when)` is told of what was saved, and when it is where that was written anew; `says(text)` puts a word in
 * the corner of the page; `kept(habits)` is told of other settings. `kinds`: { now(), kept(sheet) }, the person's own
 * kinds of events as the page has them (a sheet of desk.kinds(), or null), and what is told of others.
 * Each call gives the dialog.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const D = window.CalendarDesk;
    const F = window.CalendarForm;
    const K = window.CalendarKinds;
    const ALL = -1;
    const words = () => window.CalendarViews.words;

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
    const line = (text, cls) => el('p', cls || null, text);
    const newId = () => `cal-id-${Math.random().toString(36).slice(2)}`;
    const YOU = () => el('span', 'cal-soft', ' (you)');
    const TAG = (text) => el('small', 'cal-tag', ` ${text}`);
    const withIcon = (icon, ...inside) => el('div', 'cal-with', words().icon(icon), el('div', null, ...inside));
    const says = (icon, ...inside) => el('div', 'cal-says', words().icon(icon), el('div', null, ...inside));
    const some = (n, one, many) => `${n} ${n === 1 ? one : many}`;
    const listed = (names) => (names.length < 2 ? names.join('')
        : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);
    // Where a line has to stay a line: beside a button, and in the corner.
    const few = (names) => listed(names.length < 5 ? names : [...names.slice(0, 3), `${names.length - 3} others`]);

    // ---- in words ----

    const LONG = { weekday: 'long', day: 'numeric', month: 'long' };
    const DATE = { day: 'numeric', month: 'long', year: 'numeric' };
    function whenText([start, end], allDay, zone, look = LONG) {
        const day = (which) => words().dayText(which, look);
        if (allDay) {
            const [first, last] = [T.local(start * 1000, 'UTC').day, T.local(end * 1000 - 1, 'UTC').day];
            return first === last ? day(first) : `${day(first)} to ${day(last)}`;
        }
        const [a, b] = [T.local(start * 1000, zone), T.local(end * 1000, zone)];
        const until = words().clockText(b.clock);
        return `${day(a.day)}, ${words().clockText(a.clock)} to ${a.day === b.day ? until : `${day(b.day)}, ${until}`}`;
    }
    // What tells a button, a field, a person's name or their row from the others in its window: what it is, the list it
    // is in, and its name.
    const signOf = (node) => {
        const its = (node.matches('li') && node.querySelector('.person-chip')) || node;
        return [node.tagName, (node.closest('ul') || {}).className, its.getAttribute('aria-label')
            || (its.labels && its.labels[0] ? its.labels[0].textContent : its.textContent)].join(' ');
    };
    const placeOf = (zone) => zone.split('/').pop().replace(/_/g, ' ');
    const READ = 1000;                          // the least time anybody needs for a sentence, in ms
    const FAILED = {
        locked: 'This needs your passphrase. Try again, and you are asked for it.',
        readers: 'What the vault says about who can open this is not what the event itself says. Nothing was saved.',
        unopened: 'This event cannot be opened here, so this cannot be done.',
        strange: 'This page cannot work with when this event is. Nothing was saved.',
        left_out: 'This time was taken out of its series, or has an event of its own already. Nothing was saved.',
        unknown: 'No answer came. Try again: nothing is saved twice.',
        answer: 'The answer of the vault makes no sense, so nothing of it is shown.',
        kinds: 'Your categories cannot be opened here, so nothing was changed. See Calendar settings.',
        gone: 'This event is gone, or you are no longer in it.',
        no_note: 'The organiser cannot read notes yet, so only yes, maybe or no can be sent.',
    };
    const failure = (error) => FAILED[error.why] || error.message || 'This could not be done.';
    const CLOSED = {
        locked: 'This is locked. Your passphrase opens it.',
        no_key: 'You cannot read this yet. The organiser can let you.',
        later: 'This was written by a newer version of this page. Reload the page.',
        damaged: 'This cannot be opened: it is not what was saved, or not for this event.',
        vault: 'The vault cannot open this for you.',
    };
    const UNSET = 'You cannot read this yet. Choose your passphrase first, then the organiser can let you.';
    // What it means for whoever reads it. The code is below, for those who want to compare.
    const GONE = 'a deleted account';
    const notSure = (who, has = true) => (who === GONE
        ? 'The account of whoever made this event is gone, so nothing here can show that it is from them.'
        : `It is not certain that this event comes from ${who}. `
            + (has ? 'This happens when somebody has set up their passphrase anew. ' : '')
            + 'Ask them whether it is theirs before you rely on it.');
    const OWN_KEY = ['This cannot be opened here: it was saved before you set up your passphrase anew.',
        'Look on your other devices first. Where it still opens, copy what it says. If it opens nowhere, write it '
        + 'anew: what was in it is lost then.'];
    const ANSWERS = [['yes', 'Yes'], ['maybe', 'Maybe'], ['no', 'No']];
    const SAID = { yes: 'Yes', maybe: 'Maybe', no: 'No' };

    /*
     * What the two do not agree on, in words. The event's own text counts, and the server's word is named as its word:
     * here, where it is another one than the event's, and nowhere else.
     */
    function doubtText({ what, people = [] }, nameOf, own) {
        const named = people.filter((id) => nameOf(id, null)).map((id) => nameOf(id));
        const nameless = people.length - named.length;
        const gone = [...named, ...nameless ? [some(nameless, 'person', 'people')] : []];
        const who = listed(people.map((id) => nameOf(id)));
        return {
            readers:
                'The vault names other people who can open this than the event does. Do not write anything in it.',
            state: 'The vault says something else about how far this event is than the event does.',
            times: 'The vault has other times for this event than the ones written in it. These are the event\'s.',
            seen: 'The vault says something else about who sees the invited than the event does.',
            series: 'The vault says something else about the series this belongs to than the event does.',
            asked: `Some of these answers may be to an earlier time.${own ? ' Ask again if it matters.' : ''}`,
            more: 'There is more in this event than this page can show. Reload the page.',
            older: 'You have seen a newer state of this event on this device. This one is older.',
            sender: own ? 'The vault says this event is yours, but it was not saved by you.'
                : notSure(who),
            wider: 'Administrators could not read this event until now. Now they can.',
            list: 'Your own list of who can open this does not fit this event.',
            list_later: 'Your own list of who can open this was written by a newer version of this page. Reload the '
                + 'page before you change anything here.',
            later: `Added after the event was last saved, says the vault: ${who}.`,
            gone: `${listed(gone)} ${people.length === 1 ? 'is' : 'are'} not in this event any more.`,
            unlisted: `Not on your own list, says the vault: ${who}. You have not let them read it.`,
        }[what];
    }

    // What one person says to the time that is looked at.
    function answerOf(event, person, start) {
        const valid = (person.answers || []).filter((one) => one.revision >= event.asked_revision);
        return valid.find((one) => one.time === start) || valid.find((one) => one.time === ALL) || null;
    }
    // Whether they have said anything yet: to a vote, whether they have voted.
    const hasAnswered = (event, person) => (person.answers || []).some((one) => one.revision >= event.asked_revision);
    const AT_ONCE = 8;                                      // how many of many people are shown at first

    function make(O) {
        const { desk, me } = O;
        const now = O.now || (() => Date.now());
        const saved = O.saved || (() => {});
        const corner = O.says || (() => {});
        // Whom the vault has told of a save, in the corner: { invited, changed, taken, cancelled } as counts, and the
        // names of those who were left `without` what is written. `at`: when the event is now, where it is at another
        // time than it was, and `was` where a vote is over.
        function told(counts, at = null, was = '') {
            const { invited = 0, changed = 0, taken = 0, cancelled = 0, suggested = 0, without = [] } = counts || {};
            const others = changed + taken + cancelled;
            if (!invited && !others && !suggested && !without.length) return;
            const people = `${some(others, 'person is', 'people are')} told.`;
            const first = at === null ? 'Saved.' : `${was || 'Moved to'} ${at}.`;
            corner([others ? `${cancelled ? 'Cancelled.' : first} ${people}` : '',
                invited ? `Invitations sent to ${some(invited, 'person', 'people')}.` : '',
                suggested ? 'Sent to the organiser.' : '',
                without.length && !others && !invited && !suggested ? 'Saved.' : '',
                without.length ? seesOnlyWhen(without) : ''].filter(Boolean).join(' '));
        }
        const localOf = (start, allDay) => T.local(start * 1000, allDay ? 'UTC' : O.zone);
        const dayText_ = ([start], allDay) => words().dayText(localOf(start, allDay).day, SHORT);
        const OFTEN = { day: 'daily', week: 'weekly', month: 'monthly', year: 'yearly' };
        // An event that stands for one time of a series: of which, where the calendar has that one, and when it was.
        function ofSeries(event, time) {
            const whole = O.sheetOf && O.sheetOf(event.series);
            const its = whole && whole.words;
            const rule = its && its.when[0].rule;
            const often = rule && rule.step === 1 ? `${OFTEN[rule.every]} ` : '';
            const first = `One ${event.all_day ? 'event' : 'meeting'} of ${its ? `the ${often}series ${its.title}`
                : 'a series'}.`;
            const [was, is] = [[event.replaces], time].map((one) => (one ? shortText(one, event.all_day) : ''));
            if (!time || was === is) return first;
            const [day, now_] = [[event.replaces], time].map((one) => dayText_(one, event.all_day));
            const clock = words().clockText(localOf(event.replaces, event.all_day).clock);
            return `${first} It was ${day === now_ ? `at ${clock}` : `on ${day}`}.`;
        }
        // What is new for whoever answered before it was so.
        function whatChanged({ event, words: w }) {
            const rule = w && w.when[0].rule;
            const times = event.times.filter((one) => one[2] === D.TAKES_PLACE);
            const same = event.was !== undefined && times.length > 0 && times[0][0] === event.was;
            if (same && times.length > 1 && rule) {
                const text = F.ruleText(rule);
                return `It repeats ${text[0].toLowerCase()}${text.slice(1)} now.`;
            }
            return `The time has changed.${event.was === undefined || same ? ''
                : ` It was ${shortText([event.was], event.all_day)}.`}`;
        }
        // The one time of a draft in short words, where it has one.
        const SHORT = { weekday: 'short', day: 'numeric', month: 'short' };
        function onlyTime({ when, state }) {
            const times = state === 'planned' && D.workable({ when }) ? D.timesOf(when) : [];
            return times.length === 1 ? times[0].slice(0, 2) : null;
        }
        const shortText = ([start], allDay) => {
            const l = T.local(start * 1000, allDay ? 'UTC' : O.zone);
            return `${words().dayText(l.day, SHORT)}${allDay ? '' : `, ${words().clockText(l.clock)}`}`;
        };
        // `told` for a draft that was saved in the place of `before` ([start, end], or null).
        function toldOf(counts, draft, before, vote = false) {
            const time = onlyTime(draft);
            const other = time && (vote || !before || time[0] !== before[0]);
            told(counts, other ? shortText(time, draft.when[0].allDay) : null, vote ? 'The time is' : '');
        }

        // ---- the window and its steps ----

        function open() {
            const status = el('p', 'cal-said');
            status.setAttribute('role', 'alert');
            // What happened to the event while the window stands open.
            const news = el('p', 'cal-news');
            news.setAttribute('role', 'status');
            const place = el('div', 'cal cal-inside');
            const made = window.Dialogs.build({ title: '', body: [place, status], cls: 'cal-window' });
            const paper = made.modal.querySelector('.modal-content');
            paper.addEventListener('scroll', () => paper.classList.toggle('is-scrolled', paper.scrollTop > 0),
                { passive: true });
            const heading = made.modal.querySelector('.modal-header h3');
            heading.id = heading.id || newId();
            made.modal.querySelector('.modal-header').append(news);
            const shut = made.close;
            const steps = [];
            const names = new Map([[me.id, me.name]]);
            const photos = new Map([[me.id, me.photo]]);
            const unfolded = new Set();                 // the events all of whose people are to be seen
            let busy = false;
            let wish = null;                            // a way out that was asked for while it worked
            let closed = false;
            let opened = false;
            made.result.then(() => { closed = true; });

            const top = () => steps[steps.length - 1];
            function draw(step) {
                heading.replaceChildren(...[window.CalendarIcons.draw(step.icon), step.title].filter(Boolean));
                for (const kind of ['wide', 'form', 'sheet']) paper.classList.toggle(`is-${kind}`, Boolean(step[kind]));
                place.replaceChildren(step.box);
                made.foot.replaceChildren(...(step.foot || []));
                made.foot.hidden = !(step.foot || []).length;
                status.textContent = news.textContent = '';
                rested();
                paper.scrollTop = 0;
            }
            function focus(step) {
                const first = step.held && step.held.isConnected ? step.held : step.focus
                    || step.box.querySelector('input:not([hidden]), select, textarea, button') || (step.foot || [])[0];
                if (first && opened) tell(first, step);
                opened = true;
                if (!first) return;
                first.focus({ preventScroll: true });
            }
            // The window stays and says something else now. Whoever hears the page is told so with what takes the focus:
            // the title, and what the step says (`about`; the sentences of a question). Once, and not each time the
            // same button is come back to. The window says its first title itself.
            function tell(node, step) {
                const says = step.about || (step.box.matches('.cal-ask')
                    ? [...step.box.querySelectorAll('p'), ...made.foot.querySelectorAll('.cal-without p')] : []);
                for (const one of says) one.id = one.id || newId();
                node.setAttribute('aria-describedby', [heading, ...says].map((one) => one.id).join(' '));
                node.addEventListener('blur', () => node.removeAttribute('aria-describedby'), { once: true });
            }
            // One more step. Its `back` is told when it is left without an answer, and its `stop` when somebody wants
            // to leave while it works.
            function go(step) {
                if (top()) top().held = document.activeElement;
                steps.push(step);
                draw(step);
                focus(step);
                window.Dialogs.unsaved(made.modal, steps.some((one) => one.edited));
            }
            // In the place of all steps from `step` on, or of all there are.
            function show(step, from = 0) {
                steps.splice(from);
                go(step);
            }
            function back(to = steps.length - 1) {
                const left = steps.splice(Math.max(to, 1));
                draw(top());
                focus(top());
                for (const one of left.reverse()) if (one.back) one.back();
            }
            function close() {
                busy = false;
                for (const one of steps.splice(0).reverse()) if (one.back) one.back();
                shut(null);
            }
            // Leaves something, and asks first where a step that goes with it was written in.
            function leave(edited, away) {
                if (busy) {
                    if (top().stop) top().stop();
                    else if (!top().form) {
                        wish = { again: made.close, at: steps.length, title: heading.textContent, told: news.textContent };
                    }
                    return;
                }
                if (!edited) { away(); return; }
                if (top().leaves) { back(); return; }
                go({
                    title: 'Leave without saving?', box: el('div', 'cal-ask', line('What you wrote is lost.')),
                    leaves: true, foot: [button('btn btn-secondary', () => back(), 'Go back'),
                        button('btn btn-danger', away, 'Leave')],
                });
            }
            const wrote = (one) => one.edited || Boolean(one.typed && one.typed());
            const leaveAll = () => {
                leave(steps.some(wrote), close);
                if (wish) wish.again = leaveAll;
            };
            // For the page, when the person signs out or their key is locked: at once, with all its steps.
            made.end = close;
            // Escape goes back a step; from the first one it leaves.
            made.close = () => {
                const at = steps.length - 1;
                if (at) leave(top().edited, () => back(at)); else leaveAll();
            };
            // A press beside the window is one on its x: it closes, and asks first where something was written.
            made.beside = leaveAll;
            made.modal.querySelector('.modal-close').addEventListener('click', (event) => {
                event.stopImmediatePropagation();
                leaveAll();
            }, true);

            // Said below the step and brought into sight: at the edge the buttons would stand over it.
            function say(text) {
                status.textContent = text;
                if (text) status.scrollIntoView({ block: 'center' });
            }
            // What the next press does is another thing than what the last one did, and it was said this moment.
            // Whoever pressed twice, or again because it took a while, has not read it: for a second no press is taken.
            const DOES = '.modal-footer .btn-primary, .cal-answers .btn, .cal-both button';
            let resting = null;
            function rest() {
                clearTimeout(resting);
                resting = setTimeout(() => { resting = null; rested(); }, READ);
                rested();
            }
            function rested() {
                for (const one of made.modal.querySelectorAll(DOES)) {
                    if (resting) one.setAttribute('aria-disabled', 'true'); else one.removeAttribute('aria-disabled');
                }
            }
            made.modal.addEventListener('click', (event) => {
                if (resting && event.target.closest(DOES)) event.stopImmediatePropagation();
            }, true);

            // One piece of work at a time. What it fails with is said below the step it was begun from.
            function working(on) {
                busy = on;
                if (!on && heard) follow();
                if (on) made.modal.setAttribute('aria-busy', 'true'); else made.modal.removeAttribute('aria-busy');
            }
            // Whose passphrase locked meanwhile is asked for it, and what they pressed is done then. Not a second time
            // where it was: whatever needs the passphrase stops before a word of it is sent.
            async function unlocked(work) {
                try {
                    return await work();
                } catch (error) {
                    if (error.why !== 'locked' || error.refused || closed) throw error;
                    if (await O.unlock() && !closed) return work();
                    error.refused = true;
                    throw error;
                }
            }
            async function run(work, failed) {
                if (busy) return undefined;
                working(true);
                wish = null;
                status.textContent = '';
                const step = top();
                try {
                    return await unlocked(work);
                } catch (error) {
                    if (closed) return undefined;
                    if (steps.includes(step) && step !== top()) back(steps.indexOf(step) + 1);
                    try {
                        if (failed && await failed(error)) return undefined;
                    } catch (another) {                                  // what is there now could not be read either
                        if (closed) return undefined;
                        say(failure(another));
                        return undefined;
                    }
                    say(failure(error));
                    return undefined;
                } finally {
                    working(false);
                    setTimeout(goNow, 0);               // after what is drawn now
                }
            }
            // Whoever pressed Escape while an answer was on its way goes once it is there: the same place still stands,
            // and nothing is said or asked that they have not seen.
            function goNow() {
                if (busy || closed || !wish) return;
                const { again, at, title, told } = wish;
                wish = null;
                if (at === steps.length && title === heading.textContent && !status.textContent
                    && ['', told].includes(news.textContent)) again();
            }

            // Whom a tick was taken from here, each with the code: a save that failed asks again.
            const noes = {};
            // Does `work(said)` until it asks nothing more. null: something was not said yes to. Who cannot read it as
            // the person answered goes with what the vault says of it: no save is only a success to them (told).
            async function ask(work, about = {}) {
                const said = {};
                about = { ...about, no: noes };
                for (;;) {
                    const got = await unlocked(() => work(said));
                    if (!got) return got;
                    if (!got.asks) {
                        const { without = [], out = [] } = said;
                        const names_ = [...new Set([...without, ...(got.without || [])])]
                            .filter((id) => !out.includes(id)).map((id) => nameOf(id));
                        return names_.length ? { ...got, told: { ...got.told, without: names_ } } : got;
                    }
                    for (const one of got.asks) if (!await question(one, said, about)) return null;
                }
            }
            // One question as a step: true when it was answered, and the answer is in `said`.
            function question(one, said, about) {
                const at = steps.length;
                const { title, box, under, yes, danger, take } = QUESTIONS[one.what](one, nameOf, about);
                return new Promise((resolve) => {
                    const was = busy;
                    working(false);                     // it waits for a person now
                    wish = null;
                    const answered = (answer) => {
                        working(was);
                        resolve(answer);
                    };
                    const step = {
                        title, box: el('div', 'cal-ask', ...box), back: () => answered(false),
                        foot: [button('btn btn-secondary', () => back(), 'Go back'),
                            button(`btn ${danger ? 'btn-danger' : 'btn-primary'}`, () => {
                                step.back = null;
                                take(said);
                                back(at);
                                answered(true);
                            }, yes)],
                    };
                    // Nothing that is lost or handed out has the first press.
                    [step.focus] = step.foot;
                    // Beside the button it is about, also where the list above it is a long one.
                    if (under) step.foot.unshift(under);
                    go(step);
                });
            }
            // Whoever the vault lists without a name has an account: it only does not show their name to this person.
            const hidden = new Set();
            const nameOf = (id, other = hidden.has(id) ? words().unnamed(id) : GONE) =>
                names.get(id) || other;
            const personOf = (id) => ({ id, name: names.get(id) || null, photo: photos.get(id) });  // of one it lists
            const meet = ({ id, name, photo }) => {
                names.set(id, name);
                photos.set(id, photo);
            };
            // Everywhere in the same order: the organiser, this person, and the others by their names.
            const learn = (sheet) => {
                current = sheet;
                const { event } = sheet;
                for (const person of [...event.people, ...(event.left || [])]) {
                    if (person.name) meet(person);
                    else hidden.add(person.id);
                }
                const rank = ({ id }) => (id === event.organiser ? 0 : id === me.id ? 1 : 2);
                event.people.sort((a, b) => rank(a) - rank(b) || nameOf(a.id).localeCompare(nameOf(b.id)));
            };

            // ---- what happens to it meanwhile ----

            let current = null;                         // the event of this window, as it was read last
            let heard = false;                          // it may be another one now
            let reading = false;
            let wasBeside = false;                      // the notes did not go with its answers, and it was read again
            // Reads the event again and shows what became of it: on the sheet at once, and in a line where something
            // is being written or asked, which stays as it is. While the window works it waits for the end of that.
            async function follow() {
                heard = true;
                if (busy || reading || closed) return;
                reading = true;
                while (heard && current && !busy && !closed) {
                    heard = false;
                    const was = current;
                    const next = await desk.readOne(was.event.id).catch((error) => (error.why === 'gone' ? null : was));
                    if (busy) heard = true;
                    if (busy || closed || was !== current) continue;       // what is done here reads it itself
                    if (!next) { away(); break; }
                    if (next.event.tag === was.event.tag) continue;
                    learn(next);
                    const says = changes(was, next, nameOf, Boolean(top().form)).join(' ');
                    for (const step of [...steps]) if (step.follow) step.follow(next);
                    if (says) news.textContent = says;
                }
                reading = false;
            }
            function again() {
                if (wasBeside) return;
                wasBeside = true;
                follow();
            }
            // It is no event of this person's any more. What they write in its form stays, for them to copy.
            function away() {
                const text = 'This event is not in your calendar any more.';
                if (top().form) { news.textContent = text; return; }
                current = null;
                show({ title: 'Event', box: el('div', 'cal-ask', line(text)),
                    foot: [button('btn btn-primary', close, 'Close')] });
            }
            // For the page: the id of the event, and that it may be another one now. Its `tag`, where the page has it.
            made.about = () => current && current.event.id;
            made.heard = (tag = null) => { if (current && !(tag && tag === current.event.tag)) follow(); };
            // `work` draws something anew. What had the focus has it again, by its name, and a field its cursor.
            function holding(work, other = null) {
                const node = made.modal.contains(document.activeElement) ? document.activeElement : null;
                const held = node && [signOf(node), node.selectionStart, node.selectionEnd];
                work();
                if (!held || node.isConnected) return;
                if (window.PersonCard) window.PersonCard.ready(place);          // a new name takes no focus before that
                const again = [...made.modal.querySelectorAll('button, input, select, li, [data-card-name][tabindex]')]
                    .find((one) => signOf(one) === held[0]);
                const to = again || (other && other());
                if (!to) return;
                if (to.matches('li')) to.tabIndex = -1;
                to.focus({ preventScroll: true });
                if (again && again.type === 'text') again.setSelectionRange(held[1], held[2]);
            }
            // `next` stands where `step` stood.
            function swap(step, next) {
                const shown = step === top();
                steps[steps.indexOf(step)] = next;
                if (!shown) return;
                holding(() => {
                    const [{ scrollTop }, ...said] = [paper, status.textContent, news.textContent];
                    draw(next);
                    paper.scrollTop = scrollTop;
                    [status.textContent, news.textContent] = said;
                }, () => next.focus || next.foot[0]);
            }
            return { made, go, show, back, close, run, ask, nameOf, personOf, learn, meet, names, photos, swap, holding,
                away, again, sheet: () => current, left: () => { current = null; }, say, rest, rested, unfolded,
                news: (text) => { news.textContent = text; },
                edited: () => { top().edited = true; window.Dialogs.unsaved(made.modal, true); },
                step: top, isClosed: () => closed };
        }

        // ---- an event ----

        const isGone = ({ event, words: w }) => event.state === 'cancelled' || Boolean(w && w.state === 'cancelled');
        const timesOf = ({ event, words: w }) => (w && w.times.length ? w.times : event.times);
        /*
         * What became of an event from one sheet of it to the next, in sentences. While somebody writes in its form
         * (`writing`) only who has answered is said, and not what.
         */
        function changes(was, is, nameOf, writing) {
            const { event: e, words: w } = is;
            const [e0, w0] = [was.event, was.words];
            const who = e.own ? 'You' : nameOf(e.organiser);
            if (isGone(is)) {
                const itSays = (one) => Boolean(one) && one.state === 'cancelled';
                if (itSays(w)) return itSays(w0) ? [] : [`${who} cancelled this.`];
                return isGone(was) ? [] : ['This is cancelled.'];
            }
            const out = [];
            const [old, times] = [timesOf(was), timesOf(is)];
            const [rule0, rule] = [w0, w].map((one) => (one && one.when[0].rule) || null);
            const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
            if (e0.state === 'vote' && e.state === 'planned' && times.length) {
                out.push(`The time is ${shortText(times[0], e.all_day)}.`);
            } else if (w && w0 && rule && !rule0) out.push(`It repeats now: ${F.repeatText(rule)}.`);
            else if (w && w0 && rule0 && !rule) out.push('It does not repeat any more.');
            else if (!same(old, times)) {
                const single = old.length === 1 && times.length === 1;
                const starts = (list) => list.map((time) => time.slice(0, 2));
                if (single && old[0][0] === times[0][0] && !e.all_day) {
                    out.push(`It ends at ${words().clockText(T.local(times[0][1] * 1000, O.zone).clock)} now.`);
                } else if (single) out.push(`${who} moved it to ${shortText(times[0], e.all_day)}.`);
                else if (same(starts(old), starts(times))) out.push(`${who} changed single times of it.`);
                else out.push(`${who} changed when it is.`);
            }
            const keeps = ({ event: one }) => !one.own && one.people.some((its) => its.id === me.id
                && its.answers.some((answer) => answer.suggestion === 'kept'));
            if (keeps(is) && !keeps(was)) out.push(`${who} keeps the time.`);
            const other = !w || !w0 ? [] : [['title', 'the title'], ['place', 'the place'], ['icon', 'the icon'],
                ['text', 'what is said about it']].filter(([name]) => w[name] !== w0[name]).map(([, text]) => text);
            if (e.readers !== e0.readers) other.push('who can read it');
            if (other.length) out.push(`${who} changed ${listed(other)}.`);
            // Who is in it, where this person sees that, and what they say.
            const before = new Map(e0.people.map((one) => [one.id, one]));
            const there = new Set(e.people.map((one) => one.id));
            const names = (list) => listed(list.map((one) => nameOf(one.id)));
            const tell = (list, one, more) => {
                if (list.length) out.push(`${names(list)} ${list.length === 1 ? one : more}.`);
            };
            if (e.people_visible === e0.people_visible) {
                const left = new Set((e.left || []).map((one) => one.id));
                const gone = e0.people.filter((one) => !there.has(one.id));
                tell(e.people.filter((one) => !before.has(one.id)), 'is invited now', 'are invited now');
                tell(gone.filter((one) => left.has(one.id)), 'left', 'left');
                tell(gone.filter((one) => !left.has(one.id)), 'is not in it any more', 'are not in it any more');
            }
            const said = e.people.filter((one) => one.id !== me.id && one.id !== e.organiser && before.has(one.id)
                && one.answers.length && !same(one.answers, before.get(one.id).answers));
            // Where a new time was made of what somebody suggested, their answer goes with it.
            const answered = said.filter((one) => one.answers.some((its) => its.suggestion !== 'taken'));
            if (writing) tell(answered, 'has answered meanwhile', 'have answered meanwhile');
            else if (answered.length === 1) {
                const [one] = answered;
                const news = one.answers.find((its) => !before.get(one.id).answers.some((had) => same(had, its)));
                const suggests = news && news.suggestion === 'made' ? ' and suggests another time' : '';
                out.push(`${nameOf(one.id)} says ${SAID[(news || one.answers[0]).answer]}${suggests}.`);
            } else tell(answered, '', 'have answered');
            return out;
        }
        /*
         * What a window does where the vault refuses because the event is another one by now: it shows the event as it
         * is, with what was `typed`, and says what became of it. For `run`: true, it is said.
         */
        const anew = (W, at, typed = null) => async (error) => {
            const over = error.status === 404 || error.why === 'gone';
            if (!over && !['changed', 'cancelled', 'no_organiser'].includes(error.reason)) return false;
            const was = W.sheet();
            const next = over ? null : await desk.readOne(was.event.id).catch((e) => (e.why === 'gone' ? null : was));
            if (W.isClosed()) return true;
            if (!next) { W.away(); return true; }
            if (next === was) return false;
            W.learn(next);
            W.show(sheetStep(W, next, at, typed || {}));
            W.news(['It was changed just now.', ...changes(was, next, W.nameOf, false),
                isGone(next) ? '' : typed ? 'Please answer again.' : 'Nothing was done.'].filter(Boolean).join(' '));
            W.rest();
            return true;
        };

        // `says`: what went wrong before, said below it.
        async function look(id, start = null, says = '') {
            const W = open();
            const wait = { title: 'Event', box: el('div', 'cal-ask', line('One moment …')), foot: [] };
            W.go(wait);
            await W.run(() => reload(W, id, start));
            if (W.step() === wait) wait.box.replaceChildren(line('This event could not be read.'));
            else if (says) W.say(says);
            return W.made;
        }
        async function reload(W, id, start) {
            const sheet = await desk.readOne(id);
            if (W.isClosed()) return;
            W.learn(sheet);
            W.show(sheetStep(W, sheet, start));
        }

        /*
         * An event as somebody reads it, always in this order: when and where it is; what stands in the way of reading
         * it; what waits for this person, in a box of its own; what is written in it; who is in it; what is for this
         * person alone; and who can read it. What can be done with it stands in the foot, always in sight.
         * `typed`: what stood in the fields of the answer before, { text, which, open }.
         */
        function sheetStep(W, sheet, start, typed = {}) {
            const { event, words: w } = sheet;
            const times = (w && w.times.length ? w.times : event.times).filter((t) => t[2] !== D.LEFT_OUT);
            const time = times.find((t) => t[0] === start) || times.find((t) => t[1] * 1000 > now()) || times[0];
            const at = time ? time[0] : null;
            const isSeries = times.length > 1 && event.state !== 'vote';
            const foot = [];
            const others = event.people.filter((one) => one.id !== me.id);
            const entered = w && w.when[0];
            const cancelled = isGone(sheet);
            const isVote = event.state === 'vote' && !cancelled;
            const box = el('div', 'cal-sheet');
            let answered = null;
            const step = { typed: () => Boolean(answered && answered.typed().text.trim()) };
            const part = (...inside) => el('div', 'cal-part', ...inside);
            const again = () => reload(W, event.id, at);
            // Nobody is sent to choose one where nobody can let them read it any more.
            const unset = sheet.unset && !cancelled && !event.organiser_deleted;
            const chosen = () => (W.isClosed() ? null : W.run(again));
            const act = async (work, tell = told) => {
                const got = await W.ask(work);
                if (!got) return;
                saved(event.id);
                tell(got.told);
                await again();
            };
            const does = (work, tell, kept) => W.run(() => act(work, tell), anew(W, at, kept));

            // When and where it is, directly under its title.
            const top = el('div', 'cal-sheet-top');
            // Who did it is said where the event itself says so.
            if (cancelled) top.append(el('p', 'cal-gone', w && w.state === 'cancelled' ?
                `Cancelled by ${event.own ? 'you' : W.nameOf(event.organiser)}` : 'Cancelled'));
            if (isVote) top.append(line('The time is not decided yet.', 'cal-when'));
            else if (time) top.append(line(whenText(time, event.all_day, O.zone), 'cal-when'));
            if (entered && entered.rule && D.workable(w) && !cancelled) {
                const last = entered.rule.goesOn && times.length ? T.local(times[times.length - 1][0] * 1000,
                    event.all_day ? 'UTC' : O.zone).day : null;
                top.append(line(`${F.repeatText(entered.rule)}${last
                    ? `. Planned so far until ${words().dayText(last, DATE)}.` : ''}`, 'cal-soft'));
            }
            if (entered && entered.zone && entered.zone !== O.zone && T.zoneKnown(entered.zone) && time && !isVote) {
                top.append(line(`${whenText(time, false, entered.zone)} in ${placeOf(entered.zone)}`, 'cal-soft'));
            }
            if (event.series) top.append(line(ofSeries(event, time), 'cal-soft'));
            if (w && w.place && !cancelled) {
                top.append(el('p', 'cal-place', words().icon('map-pin'), el('span', null, w.place)));
            }
            box.append(top);

            if (sheet.why) {
                const inside = (event.own && sheet.why === 'no_key' ? OWN_KEY : [sheet.why === 'sender'
                    ? notSure(W.nameOf(event.organiser), sheet.sender.has) : unset ? UNSET : CLOSED[sheet.why]])
                    .map((text) => line(text));
                if (unset) inside.push(chooses('btn btn-primary btn-sm', chosen));
                if (sheet.why === 'locked') {
                    inside.push(button('btn btn-primary btn-sm', () => W.run(async () => {
                        if (await O.unlock()) await again();
                    }), 'Unlock'));
                }
                if (sheet.why === 'sender') {
                    inside.push(cameWith(sheet), button('btn btn-secondary btn-sm', () => W.run(async () => {
                        follow(await desk.believe(sheet));
                        saved(event.id);
                    }), 'Show it all the same'));
                }
                box.append(part(withIcon('lock', ...inside)));
            }
            // That somebody is not in it any more is a warning to the organiser alone, who is told who left. For the
            // others it stands below the people.
            const gone = event.own ? null : sheet.doubts.find((one) => one.what === 'gone');
            const doubts = sheet.doubts.filter((one) => one.what !== 'cancelled' && one !== gone);
            if (doubts.length) {
                const list = says('alert-triangle', ...doubts.map((one) => line(doubtText(one, W.nameOf, event.own))),
                    ...(!event.own && doubts.some((one) => one.what === 'sender') ? [cameWith(sheet)] : []));
                list.classList.add('is-warning');
                box.append(list);
            }

            // What waits for this person: the vote, their answer, or the times that were suggested to them.
            // A time somebody suggested becomes the event's: they have said yes to it. The others are asked again.
            function take([from, until], person, number) {
                const zone = w.when[0].zone || O.zone;
                const l = T.local(from * 1000, zone);
                const draft = desk.draftOf(sheet, { state: 'planned', vote_ends: null, takes: { person, number },
                    when: [{ day: l.day, clock: l.clock, zone, minutes: Math.round((until - from) / 60) }] });
                const save = () => does((said) => desk.save(draft, said), (counts) => toldOf(counts, draft, null));
                const count = desk.askedAgain(sheet, draft).filter((id) => id !== person).length;
                if (!count) { save(); return; }
                W.go({
                    title: `Take ${shortText([from], false)}?`,
                    box: el('div', 'cal-ask', line(`${W.nameOf(person)} suggested it and is not asked again.`),
                        line(F.toldText(desk.toldOf(sheet, draft), count))),
                    foot: [button('btn btn-secondary', () => W.back(), 'Go back'),
                        button('btn btn-primary', save, 'Take this time')],
                });
            }
            // The time stays, and whoever suggested another one is told. Where they have suggested yet another one
            // meanwhile, that one is shown and nothing is done (anew).
            const keep = (person, number) => W.run(async () => {
                await desk.keepTime(event.id, { person, number });
                saved(event.id);
                corner(`The time stays. ${W.nameOf(person)} is told.`);
                await reload(W, event.id, at);
            }, anew(W, at));
            const turn = el('div', 'cal-turn');
            if (isVote && w) {
                const mine = event.people.find((one) => one.id === me.id);
                const waits = !event.own && !event.organiser_deleted && !(mine && hasAnswered(event, mine));
                const inside = el('div');
                box.append(el('div', waits ? 'cal-turn' : 'cal-part',
                    waits ? line('When can you come?', 'cal-question') : null, inside));
                const votes = (work, tell) => act(work, tell).catch((error) => { throw new Error(failure(error)); });
                window.CalendarVote.mount(inside, {
                    event, me: me.id, zone: O.zone, now,
                    vote: (one, word) => votes((said) => desk.answer(sheet, { answer: word, time: one }, said)),
                    take: (one) => {
                        const i = w.times.findIndex((t) => t[0] === one);
                        const draft = desk.draftOf(sheet, { when: [w.when[i]], state: 'planned', vote_ends: null });
                        // The list counts what the vault says. What they wrote themselves is looked at now.
                        return votes(async (said) => {
                            const people = said.votes ? [] : await desk.onlySaid(sheet, one);
                            return people.length ? { asks: [{ what: 'votes', people }] } : desk.save(draft, said);
                        }, (counts) => toldOf(counts, draft, null, true));
                    },
                });
            } else if (!event.own && !cancelled && !event.organiser_deleted) {
                answered = answerPart(W, sheet, { at, isSeries, isOver: Boolean(time) && time[1] * 1000 <= now() },
                    does, typed, chosen);
                box.append(answered.node);
            } else if (event.own && !cancelled) box.append(turn);

            if (w && w.text && !cancelled) box.append(part(el('p', 'cal-text', w.text)));

            // Who is in it, and what they say: one list, the organiser first.
            const people = { list: el('ul', 'cal-people'), counts: el('small', 'cal-counts'), turn, more: el('div') };
            const left = event.left || [];
            if (others.length || !event.own || left.length) {
                const heading = el('h4', null, 'People');
                heading.id = newId();
                people.list.setAttribute('aria-labelledby', heading.id);
                const hidden_ = event.invited === null ? 'The organiser does not show who is invited.'
                    : event.own && !event.people_visible && !cancelled ? 'The others cannot see who is invited.' : null;
                const crowd = part(el('div', 'cal-heading', heading, people.counts), people.list, people.more,
                    hidden_ && el('small', null, hidden_),
                    gone ? el('small', null, doubtText(gone, W.nameOf, false)) : null);
                if (left.length && !cancelled) {
                    const all = listed(left.map((one) => W.nameOf(one.id)));
                    crowd.append(withIcon('info', line(`${all} ${left.length === 1 ? 'has' : 'have'} left this event.`),
                        leftPeople(W, event, left)));
                }
                // What administrators can read the vault opens for them too, so they read it already. While it is a
                // vote they lack nothing, and the save that ends it is sealed for the keys everybody has then.
                const read = event.readers === 'server';
                if (event.own && !cancelled && others.some((one) => one.stale) && !(read && isVote)) {
                    const ids = others.filter((one) => one.stale).map((one) => one.id);
                    crowd.append(withIcon('lock', line(`${listed(ids.map(W.nameOf))} ${read ? 'can read this event, '
                        + `but cannot ${more(sheet, 'their')} yet` : 'cannot read this event yet'}.`),
                    button('btn btn-secondary btn-sm', () => does(async (said) => desk.giveKeys(
                        sheet.why === 'locked' ? await reopened(sheet) : sheet, ids, said),
                    ({ without = [] } = {}) => without.length && corner(seesOnlyWhen(without))),
                    read ? 'Let them' : 'Let them read it')));
                }
                box.append(crowd);
            }
            const open = () => W.run(async () => { if (await O.unlock()) await again(); });
            const draw = (notes) => drawPeople(W, sheet, time, people, notes, { take, keep, open }, cancelled);
            draw(null);
            const follow = (next) => W.swap(step, sheetStep(W, next, at, answered ? answered.typed() : typed));
            if (cancelled) {
                return Object.assign(step, goneSheet(W, sheet, { box, foot, top, others, does }), { follow });
            }

            // For this person alone, on a ground of its own.
            const me_ = event.people.find((one) => one.id === me.id);
            const mine = F.mineFields(event.mine, O.habits.told, { months: !event.times.length, usual: O.habits.remind,
                from: O.habits.from, zone: O.zone, useZone });
            mine.wholeDay(event.all_day);
            const kept = el('small');
            kept.setAttribute('aria-live', 'polite');
            for (const node of [mine.remind, mine.shows]) {
                node.addEventListener('change', () => W.run(async () => {
                    await desk.keepMine(event.id, mine.value());
                    saved(event.id);
                    kept.textContent = 'Saved.';
                }));
            }
            const kind = kindField(W, K.keyOf(event), (id) => W.run(async () => {
                await keepKinds(K.given(K.keyOf(event), id));
                kept.textContent = 'Saved.';
            }));
            // Whoever said no to all of it is not reminded of it, and it takes none of their time.
            const its = me_ && !event.own ? answerOf(event, me_, at) : null;
            const theirs_ = [...its && its.answer === 'no' && (!isSeries || its.time === ALL) ? [] : mine.nodes,
                ...kind ? [kind.node] : []];
            if (theirs_.length) box.append(el('div', 'cal-part cal-ground', F.onlyMine(...theirs_), kept));

            // The file it can be taken along in, and last who can open it.
            const last = part();
            last.classList.add('cal-last');
            if (w && event.state === 'planned') {
                last.append(withIcon('download', button('cal-quiet', () => W.run(async () => {
                    const moved = (event.moved || []).map(([, one]) => one);
                    const all = [sheet, ...moved.length ? await desk.read(moved) : []];
                    const planned = all.filter((one) => one.words && one.words.state === 'planned');
                    window.CalendarBring.saveOne(planned, now());
                }), 'Save as a calendar file'), el('small', null, window.CalendarBring.READABLE)));
            }
            const { choices } = O.readers;
            const who = (choices.find((one) => one.readers === event.readers) || {}).line
                || (event.readers === 'server' ? 'Administrators can read it' : 'Only the people invited can read it');
            const onlyI = event.readers === 'nobody' && event.own && !others.length;
            const change = event.own && w && choices.length > 1 ? button('cal-quiet', () => {
                const form = formStep(W, { sheet, readers: true });
                W.go(form);
                form.focus.scrollIntoView({ block: 'center' });
            }, 'Change') : null;
            if (change) change.setAttribute('aria-label', 'Change who can read it');
            last.append(withIcon(event.readers === 'nobody' ? 'lock' : 'eye',
                el('p', 'cal-readers', `${onlyI ? 'Only you can read it' : who}. `, change)));
            box.append(last);

            // What can be done with it. Where a time is to be chosen first, changing it stands back.
            if (event.own) {
                const quiet = !others.length;
                foot.push(button('btn btn-secondary', () => W.go(goneStep(W, sheet, at, isSeries, quiet, does)),
                    quiet ? 'Delete' : 'Cancel event'));
                if (sheet.why !== 'locked') {
                    const first = isVote
                        || others.some((one) => (answerOf(event, one, at) || {}).suggestion === 'made');
                    foot.push(button(`btn ${first ? 'btn-secondary' : 'btn-primary'}`, () => {
                        if (isSeries && canSplit(w)) W.go(whichStep(W, sheet, at, times));
                        else W.go(formStep(W, { sheet }));
                    }, w ? 'Edit' : 'Write it anew'));
                }
            } else foot.push(button('btn btn-secondary', () => W.go(leaveStep(W, sheet, at)), 'Leave this event'));
            if (others.length) {
                desk.notes(sheet).then((notes) => {
                    W.holding(() => draw(notes));
                    // Somebody answered since the event was read: it is read again, once.
                    if (notes.some((note) => note.why === 'other')) W.again();
                }, () => {
                    people.list.after(el('small', null, 'What was written with the answers could not be read.'));
                });
            }
            // An answer that was just given has the focus again: it is said with its name.
            const answers = box.querySelector('.cal-answers');
            return Object.assign(step, { title: (w && w.title) || 'Event', icon: w && w.icon, box, foot, follow,
                sheet: true, about: [...top.querySelectorAll('p')],
                focus: event.own ? foot[foot.length - 1]
                    : answers && (answers.querySelector('[aria-pressed="true"]') || answers.querySelector('button')) });
        }

        // What is left of a cancelled event: the day, who was in it, and the way out of the calendar.
        function goneSheet(W, sheet, { box, foot, top, others, does }) {
            const { event, words: w } = sheet;
            foot.push(event.own ? button('btn btn-secondary',
                () => W.go(goneStep(W, sheet, null, false, true, does, others.length > 0)),
                others.length ? 'Delete for everybody' : 'Delete')
                : button('btn btn-secondary', () => W.run(async () => {
                    await desk.leave(event.id);
                    saved(event.id);
                    corner('Taken out of your calendar.');
                    W.close();
                }), event.times.length > 1 && !event.series ? 'Take the whole series out of my calendar'
                    : 'Take it out of my calendar'));
            return { title: (w && w.title) || 'Event', icon: w && w.icon, box, foot, sheet: true,
                about: [...top.querySelectorAll('p')], focus: foot[0] };
        }

        // Those who left, and for each whether they can come back. It is changed where it stands.
        function leftPeople(W, event, left) {
            const list = el('ul', 'cal-people');
            list.setAttribute('aria-label', 'Left this event');
            for (const person of left) {
                const state = el('small', 'cal-state');
                state.setAttribute('aria-live', 'polite');
                const turn = button('btn btn-secondary btn-sm', () => W.run(async () => {
                    await desk.wayBack(event.id, { person: person.id, open: person.closed });
                    person.closed = !person.closed;
                    say();
                    saved(event.id);
                }));
                const say = () => {
                    state.textContent = person.closed ? 'Cannot come back' : 'Can come back';
                    turn.textContent = person.closed ? 'Let them back' : 'Do not let them back';
                    turn.setAttribute('aria-label', `${turn.textContent}: ${W.nameOf(person.id)}`);
                };
                say();
                list.append(F.row(W.personOf(person.id), { state, more: turn }));
            }
            return list;
        }

        /*
         * Everybody the sheet lists, and what they say, into `at_`: { list, counts, more, turn }. `notes` are there a
         * moment later: until then nothing is said of whose word an answer is. What was suggested to the organiser and
         * waits for them stands in `turn`, and not in the list. Of an event that is `cancelled` the list says who was
         * in it, and nothing more.
         */
        function drawPeople(W, sheet, time, at_, notes, does, cancelled = false) {
            const { event, words: w } = sheet;
            const isVote = event.state === 'vote';
            const row = ({ id }, its = {}) => F.row(W.personOf(id), { ...its,
                beside: [id === me.id ? YOU() : null, id === event.organiser ? TAG('Organiser') : null] });
            const organiser = event.organiser_deleted ? el('li', null, 'The organiser\'s account was deleted.')
                : row({ id: event.organiser });
            const invited = event.people.filter((person) => person.id !== event.organiser);
            if (cancelled) {
                at_.list.replaceChildren(organiser, ...invited.map((person) => row(person)), ...(event.left || [])
                    .map((one) => row(one, { state: el('small', 'cal-state', 'Left') })));
                return;
            }
            const count = { yes: 0, maybe: 0, no: 0, open: 0 };
            const waiting = [];
            const speaking = new Set();             // the rows with a note, or something to know of that person
            const rows = invited.map((person) => {
                const its = isVote ? null : answerOf(event, person, time ? time[0] : null);
                count[its ? its.answer : 'open'] += 1;
                const note = notes && its && notes.find((one) => one.person === person.id && one.time === its.time);
                const about = [];
                const canSee = event.own || person.id === me.id;
                if (person.missing) {
                    about.push(el('small', null,
                        `Not invited to ${some(person.missing, 'time', 'times')} that you changed.`));
                }
                if (note && note.text) about.push(el('p', 'cal-note', `\u201c${note.text}\u201d`));
                if (note && note.why === 'later' && canSee) {
                    about.push(el('small', null, 'A newer version of this page wrote more with it. Reload the page to '
                        + 'read it.'));
                } else if (note && note.why && note.why !== 'locked' && event.own) {
                    about.push(el('small', null, 'What they wrote with it cannot be opened.'));
                }
                // Whoever has a key writes something with each answer to an event that only its people can open.
                if (notes && its && !note && event.readers === 'nobody' && (sheet.list || {})[person.id]) {
                    about.push(el('small', null, `It is not certain that ${W.nameOf(person.id)} said this. Ask them if `
                        + 'it matters.'));
                }
                about.push(...doubtsOf(sheet, note, W.nameOf(person.id)));
                const suggested = canSee && its ? its.suggestion : null;
                const proposes = note && note.proposes ? whenText(note.proposes, event.all_day, O.zone) : null;
                if (suggested === 'taken') about.push(el('small', null, 'Suggested this time.'));
                else if (event.own && its && (suggested === 'made' || (!suggested && proposes))) {
                    waiting.push(waits(W, sheet, time, { person, its, note, proposes }, does));
                } else if (proposes || suggested) {
                    about.push(el('small', null, `Suggests ${proposes || 'another time'}.`));
                    if (event.own && suggested === 'kept') {
                        about.push(el('small', null, 'You keep the time.'),
                            proposes && canTake(sheet, its, note) ? el('div', 'cal-both', button('cal-quiet',
                                () => does.take(note.proposes, person.id, note.number), 'Take this time')) : '');
                    }
                }
                const speaks = about.some(Boolean);
                if (event.readers === 'nobody' && sheet.list && sheet.list[person.id] === null && !person.stale) {
                    about.unshift(el('small', null, 'Cannot read it until they set up their passphrase.'));
                }
                const state = !isVote ? stateOf(its && its.answer) : canSee || event.people_visible
                    ? el('small', 'cal-state', hasAnswered(event, person) ? 'Voted' : 'Not voted yet') : null;
                const li = row(person, { below: about.filter(Boolean), state });
                if (its) li.classList.add(`is-${its.answer}`);
                if (speaks) speaking.add(li);
                return li;
            });
            const all = [organiser, ...rows];
            // Of many the first ones and whoever wrote something or is to be asked, and the others with one press. Not
            // where that would hide one alone.
            const first = all.filter((li, i) => i < AT_ONCE || speaking.has(li));
            const cut = all.length > first.length + 1 && !W.unfolded.has(event.id);
            at_.list.replaceChildren(...(cut ? first : all));
            at_.more.replaceChildren(...(cut ? [button('cal-quiet', () => {
                W.unfolded.add(event.id);
                at_.list.replaceChildren(...all);
                at_.more.replaceChildren();
                const next = all.find((li) => !first.includes(li));
                next.tabIndex = -1;
                next.focus();
            }, `Show all ${all.length}`)] : []));
            at_.turn.replaceChildren(...(waiting.length ? [el('ul', 'cal-suggested', ...waiting)] : []));
            W.rested();                                 // they may have come within the second
            const text = [[count.yes, 'yes'], [count.maybe, 'maybe'], [count.no, 'no'],
                [count.open, 'not answered yet']].filter(([n]) => n).map(([n, what]) => `${n} ${what}`).join(', ');
            at_.counts.textContent = !isVote && (event.own || event.people_visible) ? text : '';
        }
        // Whether what was written with an answer can be believed.
        const doubtsOf = ({ list }, note, who) => (!note ? [] : [
            note.differs ? el('small', 'is-warning', 'The note with it says something else.') : null,
            note.older ? el('small', 'is-warning', 'You have seen a newer answer of theirs.') : null,
            // They had a key when the organiser saved the event last, and it is another one now.
            note.unproved && list && list[note.person] ? el('small', null, `It is not certain that ${who} wrote this.`)
                : null]);
        // Whether the time that was suggested with an answer can become the event's.
        const canTake = ({ event, words: w }, its, note) => Boolean(event.own && w && !event.all_day
            && w.when.length === 1 && !w.when[0].rule && its.time === ALL && !note.differs && !note.older);
        // One suggested time that waits for the organiser. Which one it is comes with the notes.
        function waits(W, sheet, time, { person, its, note, proposes }, does) {
            const { event } = sheet;
            const both = el('div', 'cal-both');
            const says_ = el('p', null, words().person(W.personOf(person.id), { small: true }),
                ` suggests ${proposes || 'another time'}`);
            says_.id = newId();
            const press = (cls, work, text) => {
                const b = button(`btn ${cls} btn-sm`, work, text);
                b.setAttribute('aria-describedby', says_.id);
                both.append(b);
            };
            if (proposes && canTake(sheet, its, note)) {
                press('btn-primary', () => does.take(note.proposes, person.id, note.number), 'Take this time');
            }
            if (proposes && event.state === 'planned' && its.suggestion === 'made') {
                press('btn-secondary', () => does.keep(person.id, note.number), keepText(event, time));
            }
            if (note && note.why === 'locked') press('btn-primary', does.open, 'Unlock to see it');
            return el('li', null, says_, ...doubtsOf(sheet, note, W.nameOf(person.id)),
                both.childElementCount ? both : null);
        }
        // 'Keep 17:00 to 18:00', or in general where that is not one time of one day.
        function keepText(event, time) {
            const single = time && !event.all_day && event.times.length === 1;
            const [from, to] = single ? [time[0], time[1]].map((one) => T.local(one * 1000, O.zone)) : [];
            return single && from.day === to.day
                ? `Keep ${words().clockText(from.clock)} to ${words().clockText(to.clock)}` : 'Keep the time';
        }
        // What somebody answered: a sign and its word, so that no colour is needed to tell them apart.
        const SIGNS = { yes: 'check', no: 'x' };
        const stateOf = (answer) => (!answer ? el('small', 'cal-state', 'Not answered')
            : el('span', `cal-state is-${answer}`, SIGNS[answer] ? words().icon(SIGNS[answer]) : el('i'),
                SAID[answer]));

        // Whether single times of a series can be changed here. Where the server is told only the months, none has an
        // event of its own.
        const canSplit = (w) => Boolean(w) && !w.months && D.workable(w);

        const NOTE = 'A note for the organiser (optional)';
        // What an answer can carry only where the event is wrapped for the key of whoever gives it.
        const more = ({ event, words: w }, whose) => (!event.all_day && (!w || w.may_propose)
            ? 'suggest another time' : `write a note with ${whose} answer`);
        // Where a passphrase is chosen: the same steps as for a new event, and `then` it goes on here.
        const chooses = (cls, then) => button(cls, async () => {
            if (await O.unlock(then, 'Go on to the event')) then();
        }, 'Choose a passphrase');
        // { node, typed() }. It stands out while it waits, and quietly at the same place once it was given.
        function answerPart(W, sheet, { at, isSeries, isOver }, does, had, then) {
            const { event } = sheet;
            const mine = event.people.find((one) => one.id === me.id);
            const its = mine && answerOf(event, mine, at);
            const which = isSeries ? el('select') : null;
            if (which) {
                which.setAttribute('aria-label', 'Your answer is for');
                which.add(new Option('For all of them', 'all'));
                which.add(new Option('Only for this one', 'one', false, Boolean(its && its.time === at)));
                if (had.which) which.value = had.which;
            }
            const time = () => (which && which.value === 'one' ? at : ALL);
            const words_ = el('input');
            words_.type = 'text';
            words_.autocomplete = 'off';         // a note to the organiser is not the browser's to keep
            words_.maxLength = 1000;
            words_.placeholder = NOTE;
            words_.value = had.text || '';
            words_.hidden = !had.open && !had.text;   // what goes with the answer is always in sight
            const typed = () => ({ text: words_.value, which: which && which.value, open: !words_.hidden });
            // Whoever answers an event that is locked is asked for their passphrase, and has answered with it. Not
            // where it became another one meanwhile: then that one is shown.
            let it = sheet;
            const give = (what) => does(async (said) => {
                if (it.why === 'locked') {
                    if (!await O.unlock()) return null;
                    it = await reopened(sheet);
                }
                return desk.answer(it, { time: time(), ...what }, said);
            }, told, { ...typed(), text: what.text });
            words_.setAttribute('aria-label', NOTE);
            const row = el('div', 'cal-answers', ...ANSWERS.map(([word, text]) => {
                const on = Boolean(its) && its.answer === word;
                const b = button(`btn btn-secondary${on ? ' is-on' : ''}`,
                    () => give({ answer: word, text: words_.value.trim() }),
                    on ? words().icon('check') : null, text);
                b.setAttribute('aria-pressed', String(on));
                return b;
            }));
            row.setAttribute('role', 'group');
            row.setAttribute('aria-label', 'Your answer');
            // An answer to a time the event does not have any more is none, and whoever gave it is told so here.
            const asked = its ? null : mine && mine.answers.some((one) => one.revision < event.asked_revision)
                ? `${whatChanged(sheet)} Please answer again.`
                : event.series && event.times.length && event.times[0][0] !== event.replaces
                    ? 'The time has changed. Please answer.' : null;
            const said = its && { yes: 'You said yes.', maybe: 'You said maybe.', no: 'You said no.' }[its.answer];
            const says_ = asked || (its && its.suggestion === 'taken'
                ? `${W.nameOf(event.organiser)} took the time you suggested.` : its && its.suggestion === 'kept'
                    ? `${W.nameOf(event.organiser)} keeps the time: ${shortText([at], event.all_day)}.`
                    : said || (isOver ? 'You did not answer.' : 'Will you come?'));
            const canWrite = sheet.by === 'key' && Boolean(sheet.words);
            if (canWrite && sheet.words.may_propose && !event.all_day) {
                row.append(button('btn btn-secondary', () => W.go(anotherStep(W, sheet, at, give)),
                    'Another time'));
            }
            const add = button('cal-quiet', () => {
                words_.hidden = false;
                add.hidden = true;
                words_.focus();
            }, 'Add a note');
            add.hidden = !words_.hidden;
            // The vault opened it, so they read it and cannot write in it: why, and what comes next.
            const why = sheet.by !== 'vault' || !sheet.words ? null : el('small', 'cal-cannot',
                sheet.unset ? `To ${more(sheet, 'your')}, choose your passphrase first. `
                    : `You cannot ${more(sheet, 'your')} yet, because you chose your passphrase after you were `
                        + `invited. ${W.nameOf(event.organiser)} is asked to let you when they open this event.`,
                sheet.unset ? chooses('cal-quiet', then) : null);
            const waits_ = !its && (!isOver || Boolean(asked));
            return { typed, node: el('div', waits_ ? 'cal-turn' : 'cal-part', el('div', 'cal-answer',
                line(says_, asked ? 'cal-again' : waits_ ? 'cal-question' : null), which,
                canWrite ? words_ : null, row, canWrite ? add : null, why)) };
        }

        // Another time, suggested to the organiser with the answer.
        function anotherStep(W, sheet, at, give) {
            const [start, end] = sheet.words.times.find((one) => one[0] === at);
            const l = T.local(start * 1000, O.zone);
            const field = (type, value, name) => {
                const node = el('input');
                [node.type, node.value] = [type, value];
                node.autocomplete = 'off';
                node.setAttribute('aria-label', name);
                return node;
            };
            const day = field('date', l.day, 'Day');
            const from = field('time', l.clock, 'From');
            const text = field('text', '', NOTE);
            text.maxLength = 1000;
            text.placeholder = NOTE;
            const answer = el('select');
            answer.setAttribute('aria-label', 'And the time as it is');
            answer.append(new Option('I cannot come at the time as it is', 'no'),
                new Option('Maybe I can come at the time as it is', 'maybe'));
            return {
                title: 'Suggest another time',
                box: el('div', 'cal-ask cal-form', el('div', 'cal-f-row', day, from),
                    line('The organiser decides.', 'cal-soft'),
                answer, text),
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), button('btn btn-primary', () => {
                    if (!T.isDay(day.value) || !T.isClock(from.value)) {
                        W.say('Choose a day and when it begins.');
                        return;
                    }
                    const s = Math.floor(T.moment(day.value, from.value, O.zone) / 1000);
                    if (s === start) {
                        W.say('That is the time it has now.');
                        day.focus();
                        return;
                    }
                    give({ answer: answer.value, text: text.value.trim(), proposes: [s, s + end - start] });
                }, 'Suggest it')],
            };
        }

        // ---- taking it away ----

        function choice(options) {
            const name = newId();
            const box = el('div', 'cal-choice');
            box.setAttribute('role', 'radiogroup');
            box.setAttribute('aria-label', 'Which times');
            options.forEach(([value, text, more], i) => {
                const node = el('input');
                [node.type, node.name, node.value, node.checked] = ['radio', name, value, i === 0];
                box.append(el('label', null, node, el('span', null, text, more ? el('small', null, more) : null)));
            });
            return { box, value: () => box.querySelector('input:checked').value };
        }
        const SCOPE = (time, times, event, zone) => {
            const rest = times.filter((one) => one[0] >= time[0]).length;
            const over = times.filter((one) => one[1] * 1000 <= now()).length;
            return [['one', 'Only this one', whenText(time, event.all_day, zone)],
                ['after', 'This one and all after it', some(rest, 'time', 'times')],
                ['all', 'The whole series', over ? `Also the ${over} that ${over === 1 ? 'is' : 'are'} over` : null]];
        };

        function goneStep(W, sheet, at, isSeries, quiet, does, others = false) {
            const { event, words: w } = sheet;
            const times = (w && w.times.length ? w.times : event.times).filter((t) => t[2] !== D.LEFT_OUT);
            const canCut = isSeries && canSplit(w) && ![w.state, event.state].includes('cancelled');
            const pick = canCut ? choice(SCOPE(times.find((one) => one[0] === at), times, event, O.zone)) : null;
            // What becomes of it follows the choice.
            const says_ = line('');
            says_.setAttribute('aria-live', 'polite');
            const say = () => {
                const which = pick ? pick.value() : 'all';
                const goes = which === 'after' && times[0][0] !== at;
                says_.textContent = quiet
                    ? which === 'all' ? `It goes out of ${others ? 'everybody\'s' : 'the'} calendar for good.`
                        : which === 'one' ? 'Only this one goes out of the calendar.' : 'These go out of the calendar.'
                    : which === 'one' ? 'Everybody invited is told. This one goes out of their calendars.'
                        : goes ? 'Everybody invited is told. These go out of their calendars.'
                            : 'Everybody invited is told. It stays in their calendars, marked as cancelled.';
            };
            if (pick) pick.box.addEventListener('change', say);
            say();
            const act = () => {
                const which = pick ? pick.value() : 'all';
                if (which === 'one') { does((said) => desk.setTime(sheet, at, D.LEFT_OUT, said)); return; }
                if (which === 'after') {
                    const { before } = desk.split(sheet, at);
                    if (before) { does((said) => desk.save(before, said)); return; }
                }
                W.run(async () => {
                    const got = await W.ask((said) => (quiet ? desk.remove(sheet, said) : desk.cancel(sheet, said)));
                    if (!got) return;
                    saved(event.id);
                    if (quiet) W.close(); else await reload(W, event.id, at);
                }, anew(W, at));
            };
            return {
                title: quiet ? 'Delete this event?' : 'Cancel this event?',
                box: el('div', 'cal-ask', pick && pick.box, says_),
                foot: [button('btn btn-secondary', () => W.back(), 'Keep it'),
                    button('btn btn-danger', act, quiet ? others ? 'Delete for everybody' : 'Delete'
                        : `Cancel the ${event.all_day ? 'event' : 'meeting'}`)],
            };
        }

        function leaveStep(W, sheet, at) {
            const { event } = sheet;
            const who = W.nameOf(event.organiser);
            const all = F.parts.input('checkbox', '');
            const about = el('small', null, `You leave every event ${who} made, also past ones. New invitations still `
                + 'come.');
            about.hidden = true;
            all.addEventListener('change', () => { about.hidden = !all.checked; });
            // With the organiser's account the way back is gone: nobody can be let in any more.
            const forGood = event.organiser_deleted;
            const more = event.series ? 'You leave the whole series.'
                : sheet.event.times.length > 1 ? 'You leave all its times.' : null;
            return {
                title: 'Leave this event?',
                box: el('div', 'cal-ask', line(forGood ? 'It goes out of your calendar for good.'
                    : 'It goes out of your calendar, and the organiser sees that you left. You can come back in the '
                        + 'calendar settings.'),
                more && line(more), el('label', 'checkbox-label', all, el('span', null,
                    `Also remove all other events from ${who}`)), about),
                foot: [button('btn btn-secondary', () => W.back(), 'Stay'),
                    button('btn btn-danger', () => W.run(async () => {
                    if (all.checked) {
                        const count = await desk.leaveAll(event.organiser);
                        W.left();                       // it is gone, as this window says itself
                        saved(event.id);
                        W.show({
                            title: 'Removed',
                            box: el('div', 'cal-ask', line(`You left ${some(count, 'event', 'events')}.`)),
                            foot: [button('btn btn-primary', () => W.close(), 'Close')],
                        });
                        return;
                    }
                    await desk.leave(event.id);
                    W.left();
                    let there = false;                  // again: only the reading failed
                    saved(event.id);
                    W.show({
                        title: (sheet.words && sheet.words.title) || 'Event',
                        box: el('div', 'cal-ask', line('You left this event.')),
                        foot: [...(forGood ? [] : [button('btn btn-secondary', () => W.run(async () => {
                            if (!there) await desk.comeBack(event.id);
                            there = true;
                            saved(event.id);
                            await reload(W, event.id, at);
                        }), 'Come back')]), button('btn btn-primary', () => W.close(), 'Close')],
                    });
                }), 'Leave')],
            };
        }

        // The event of a sheet that was read while the passphrase was locked, or that it became another one since.
        async function reopened(sheet) {
            const it = await desk.readOne(sheet.event.id);
            if (it.event.revision !== sheet.event.revision) {
                throw Object.assign(new Error('It was changed just now.'), { reason: 'changed' });
            }
            return it;
        }

        // ---- writing it ----

        // Which times of a series are changed.
        function whichStep(W, sheet, at, times) {
            const time = times.find((one) => one[0] === at);
            const pick = choice(SCOPE(time, times, sheet.event, O.zone));
            return {
                title: 'Edit this event', box: el('div', 'cal-ask', pick.box),
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), button('btn btn-primary', () => {
                    const which = pick.value();
                    W.go(formStep(W, which === 'one' ? { sheet, one: time }
                        : which === 'after' ? { sheet, after: at } : { sheet }));
                }, 'Go on')],
            };
        }

        /*
         * The form as a step. `sheet`: the event it changes; `one`: that time of it gets an event of its own; `after`:
         * the series is cut there, and a new one goes on from it. The new one is saved first, so that no time is ever
         * in neither; where the second save fails, pressing again does only that one. `readers`: it opens where who can
         * read it is chosen.
         */
        function formStep(W, { sheet = null, one = null, after = null, moved = null, start = {}, readers = false }) {
            const base = sheet && sheet.words ? desk.draftOf(sheet) : null;
            const entered = base && base.when[0];
            let cut = after === null ? null : desk.split(sheet, after);
            if (cut && !cut.before) cut = null;                    // from its first time on: that is the whole series
            const fresh = !sheet || Boolean(one) || Boolean(cut);
            const id = fresh ? desk.newId() : sheet.event.id;
            const begins = base ? { ...base } : { ...start, people: sheet ? sheet.event.people.map((p) => p.id) : [],
                ...(sheet ? { readers: sheet.event.readers, people_visible: sheet.event.people_visible } : {}) };
            if (sheet && !base && sheet.event.times.length && !sheet.event.all_day) {
                begins.when = [singleTime(sheet.event.times[0], O.zone)];
            }
            if (one) {
                begins.when = [entered.allDay ? { allDay: true, day: T.local(one[0] * 1000, 'UTC').day,
                    days: entered.days }
                    : singleTime(one, entered.zone)];
            }
            if (cut) begins.when = [cut.after];
            if (moved) begins.when = [moved];
            // What is moved here does not stand in its own way.
            const itself = !sheet ? null : one ? { event: sheet.event.id, from: one[0], until: one[0] + 1 }
                : cut ? { event: sheet.event.id, from: after } : { event: sheet.event.id };
            const busy = (what) => desk.busy({ ...what, without: itself });
            let on = sheet;                                        // the state it is saved over
            let made = false;                                      // the new series is there already
            let counts = null;                                     // whom the vault told of the save
            const was_ = one || (base && !cut ? onlyTime(base) : null);
            const box = el('div');
            const strange = Boolean(base) && !D.workable(sheet.words);
            const had = sheet && K.keyOf(sheet.event);
            const kind = kindField(W, had);
            const about = one ? { one } : cut ? { after } : {};
            let notes = [];                                        // what was suggested to it, once that is read
            const suggested = async () => { notes = on && !fresh ? await desk.suggested(on) : []; };
            const form = F.mount(box, {
                again: (draft) => (on ? othersHear(W, on, draft, about, notes) : ''),
                start: begins, me, zone: O.zone, habits: O.habits, readers: O.readers, names: W.names, photos: W.photos,
                strange, mine: sheet ? sheet.event.mine : null, single: Boolean(one), search: O.search, kind, busy,
                // What was missing before may be there now.
                edited: () => {
                    if (W.step() !== step) return;
                    W.edited();
                    W.say('');
                },
                find: () => findStep(W, form, busy, !one && !(base && base.months)),
                useZone,
            });
            async function save() {
                const got = form.draft();
                if (got.says) { W.say(got.says); return; }
                for (const person of form.people()) if (person.name) W.meet(person);
                await W.run(async () => {
                    if (on && on.why === 'locked') {
                        on = await reopened(on);
                        await suggested();
                    }
                    const draft = { ...got.draft, id, base: fresh ? null : on };
                    if (one) draft.series = { sheet: on, start: one[0] };
                    await reading;
                    if (!fresh) draft.takes = desk.takesOf(on, draft, notes);
                    if (!made) {
                        counts = await W.ask((said) => desk.save(draft, said));
                        if (!counts) return;
                    }
                    if (cut) {
                        made = true;
                        const { before } = desk.split(on, after);
                        if (!await W.ask((said) => desk.save(before, said), { cut: true })) {
                            W.say(HALF);
                            return;
                        }
                    }
                    const { mine } = got;
                    const was = sheet ? sheet.event.mine : { shows_as: 'busy', reminder_minutes: null };
                    if (mine.shows_as !== was.shows_as || mine.reminder_minutes !== was.reminder_minutes) {
                        // The event is saved by now; that this part is not is no reason to say it is not.
                        await desk.keepMine(id, mine).catch(() => {});
                    }
                    // One time of a series goes by the series; the later ones, saved as a new one, by themselves.
                    const on_ = one ? had : id;
                    if (kind && kind.value() !== kind.of(on_)) {
                        await keepKinds(K.given(on_, kind.value())).catch(() => {});
                    }
                    saved(id, draft.when);
                    W.close();
                    toldOf(counts.told, draft, was_, base && base.state === 'vote');
                }, async (error) => {
                    if (made && error.reason !== 'changed') { W.say(`${failure(error)} ${HALF}`); return true; }
                    if (error.reason !== 'changed' || !on) return false;
                    const were = on.event.people.map((person) => person.id);
                    on = await desk.readOne(on.event.id);
                    W.learn(on);
                    await suggested();
                    const came = on.event.people.filter((person) => !were.includes(person.id));
                    if (came.length) {
                        form.join(came.map(({ id: its }) => W.personOf(its)));
                        W.say(`${listed(came.map((person) => W.nameOf(person.id)))} ${came.length === 1 ? 'is' : 'are'} `
                            + 'in this event since you opened it, and in the list here now. Save again to put this '
                            + 'in the place of what is there.');
                        W.rest();
                        return true;
                    }
                    W.say('This event was changed on another page of yours meanwhile. Save again to put this in its '
                        + 'place.');
                    W.rest();
                    return true;
                });
            }
            const reading = suggested().then(() => { if (notes.length) form.again(); });
            const invites = () => form.people().length > 1;
            const send = button('btn btn-primary', save, 'Save');
            const step = {
                title: !sheet ? 'New event' : one ? `Only ${dayText_(one, sheet.event.all_day)}`
                    : cut ? 'Edit from here on' : 'Edit event',
                form: true, box, foot: [button('btn btn-secondary', () => W.made.close(), 'Close'), send],
                // Who has answered meanwhile counts among those who are asked again. A new text is met at the save.
                follow: (next) => { if (on && next.event.text_sha384 === on.event.text_sha384) on = next; },
            };
            // Written only when it is another word: Safari forgets a press on a button whose text is replaced.
            const label = () => {
                const says = !sheet && invites() ? 'Send invitations' : 'Save';
                if (send.textContent !== says) send.textContent = says;
            };
            new MutationObserver(label).observe(box.querySelector('.cal-people'), { childList: true });
            label();
            step.focus = readers ? form.readers() : box.querySelector('.is-big input');
            return step;
        }
        // Tells the vault this person's time zone, without which it cannot remind them of whole days, from where they
        // are. One they gave on another page meanwhile stays.
        async function useZone() {
            const habits = window.CalendarHabits.habitsOf(await desk.book());
            if (!habits.zone) await desk.keepHabits({ ...habits, zone: O.zone });
            O.habits.told = true;
        }
        function singleTime([from, to], zone) {
            const l = T.local(from * 1000, zone);
            return { day: l.day, clock: l.clock, minutes: Math.round((to - from) / 60), zone };
        }

        // `ask`: when somebody is busy; `votes`: a vote can be asked for instead of taking one time.
        function findStep(W, form, ask, votes) {
            const span = form.span();
            const box = el('div', 'cal-find-step');
            const foot = el('div', 'cal-foot');
            let find = null;
            const at = W.go({
                title: 'Find a time', wide: true, box, back: () => { if (find) find.close(); },
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), foot],
            });
            find = window.CalendarFind.mount(box, {
                people: form.people(), me: me.id, zone: O.zone, day: (span && span.day) || T.local(now(), O.zone).day,
                minutes: form.minutes(), from: O.habits.from, to: O.habits.to, working: O.habits.working, now, foot,
                // Whose events end early is offered lengths that do, and nobody else.
                lengths: window.CalendarFind.LENGTHS.map((minutes) => F.shorter(minutes, O.habits.pause)),
                ask,
                take: (what) => { W.back(); form.setTime(what); },
                ...(!votes ? {} : { vote: (times, minutes) => { W.back(); form.setVote(times, minutes); } }),
            });
            return at;
        }

        function create(start = {}) {
            const W = open();
            const { day, clock, minutes, allDay } = start;
            const when = !day ? undefined : [allDay ? { day, days: start.days || 1, allDay: true }
                : { day, clock: clock || '09:00', minutes: F.shorter(minutes || O.habits.minutes, O.habits.pause),
                    zone: O.zone }];
            W.go(formStep(W, { start: { when } }));
            return W.made;
        }

        /*
         * An event, or one time of a series, was moved by hand to `when` ({ day, clock, minutes } in this person's
         * zone, { day } for whole days). Where nobody else is in it, it is saved at once. Else a question says where it
         * goes and what the others are asked before anything is sent, and the form is one press away. Gives the window,
         * or null where none was needed.
         */
        async function move(id, start, when) {
            try {
                const sheet = await desk.readOne(id);
                if (!sheet.words) return await look(id, start);
                const [entered] = sheet.words.when;
                const { time, moved, series } = movedTo(sheet, start, when);
                if (!series && sheet.event.people.length === 1) {
                    const got = await desk.save(desk.draftOf(sheet, { when: [moved] }));
                    if (!got.asks) {
                        saved(id, [moved]);
                        const as = (list) => JSON.stringify(list);
                        O.moved(when, async () => {
                            const now = await desk.readOne(id);
                            if (!now.words) throw new Error('Unlock first, then move the event back.');
                            if (as(now.words.when) !== as([moved])) {
                                throw new Error('This event was changed again meanwhile. It stays as it is.');
                            }
                            await desk.save(desk.draftOf(now, { when: [entered] }));
                            saved(id, [entered]);
                        }, id);
                        return null;
                    }
                }
                const notes = series ? [] : await desk.suggested(sheet);
                const W = open();
                W.learn(sheet);
                W.go(time && sheet.words.state === 'planned' ? moveStep(W, sheet, start, when, notes)
                    : formStep(W, { sheet, one: series ? time : null, moved }));
                return W.made;
            } catch (error) {
                return look(id, start, failure(error));
            }
        }
        // The time of `sheet` that begins at `start`, and what is entered for it when it goes to `when`.
        function movedTo(sheet, start, when) {
            const [{ zone, days }] = sheet.words.when;
            const l = when.clock && T.local(T.moment(when.day, when.clock, O.zone), zone);
            return { time: sheet.words.times.find((one) => one[0] === start), series: sheet.words.times.length > 1,
                moved: !l ? { day: when.day, days, allDay: true }
                    : { day: l.day, clock: l.clock, minutes: when.minutes, zone } };
        }
        // What the others in `sheet` hear, and are asked, when it is saved as `draft`.
        function othersHear(W, sheet, draft, about, notes) {
            if (sheet.event.people.length < 2 || !D.workable(draft)) return '';
            const takes = about.one || 'after' in about ? null : desk.takesOf(sheet, draft, notes);
            const again = desk.askedAgain(sheet, draft, about).filter((id) => !takes || id !== takes.person);
            return [F.toldText(desk.toldOf(sheet, draft, about), again.length),
                takes && `${W.nameOf(takes.person)} suggested it and is not asked again.`].filter(Boolean).join(' ');
        }
        // `notes`: what was suggested to it. Who suggested the very time it goes to is not asked again.
        function moveStep(W, sheet, start, when, notes) {
            const { event, words: w } = sheet;
            const { time, moved, series } = movedTo(sheet, start, when);
            const allDay = Boolean(moved.allDay);
            const draft = { ...desk.draftOf(sheet, { when: [moved] }),
                ...(series ? { id: desk.newId(), base: null, series: { sheet, start } } : {}) };
            const [to] = D.timesOf(draft.when);
            const clock = (at) => words().clockText(T.local(at * 1000, O.zone).clock);
            // Only its end was pulled: then it is the end that is asked about.
            const pulled = !allDay && to[0] === time[0];
            if (!series) draft.takes = desk.takesOf(sheet, draft, notes);
            const says = `${w.title || 'This event'} was ${pulled ? 'until' : 'on'} `
                + `${pulled ? clock(time[1]) : shortText(time, allDay)}.`;
            const asks = othersHear(W, sheet, draft, series ? { one: time } : {}, notes);
            return {
                title: pulled ? `Let it end at ${clock(to[1])}?` : `Move to ${shortText(to, allDay)}?`,
                box: el('div', 'cal-ask', line(says), series ? line('The other times of the series stay.') : null,
                    asks ? line(asks) : null),
                // The first of them has the focus: one press more sends nothing.
                foot: [button('btn btn-secondary', () => W.close(), 'Go back'),
                    button('btn btn-secondary', () => W.go(formStep(W, { sheet, one: series ? time : null, moved })),
                        'More changes'),
                    button('btn btn-primary', () => W.run(async () => {
                        const got = await W.ask((said) => desk.save(draft, said));
                        if (!got) return;
                        saved(draft.id, draft.when);
                        W.close();
                        toldOf(got.told, draft, time);
                    }, async (error) => {
                        if (error.reason !== 'changed') return false;
                        const now_ = await desk.readOne(event.id);
                        W.learn(now_);
                        const there = now_.words && movedTo(now_, start, when).time;
                        const its = there && !series ? await desk.suggested(now_) : [];
                        W.show(there ? moveStep(W, now_, start, when, its) : sheetStep(W, now_, start));
                        W.say('This event was changed on another page of yours meanwhile.');
                        W.rest();
                        return true;
                    }), pulled ? 'Save' : 'Move')],
            };
        }

        // ---- the person's own settings ----

        async function settings() {
            const W = open();
            const wait = { title: 'Calendar settings', box: el('div', 'cal-ask', line('One moment …')), foot: [] };
            W.go(wait);
            await W.run(async () => {
                const [sheet, left] = await Promise.all([desk.kinds(), desk.left()]);
                if (!W.isClosed()) W.show(settingsStep(W, sheet, left));
            });
            if (W.step() === wait) wait.box.replaceChildren(line('Your settings could not be read.'));
            return W.made;
        }
        // What the person's own kinds look like on the page: `sheet` as desk.kinds() gives it.
        const readable = (sheet) => Boolean(sheet && sheet.words && !sheet.doubts.length);
        async function keepKinds(change, over) {
            const sheet = await desk.keepKinds(change, over);
            O.kinds.kept(sheet);
            return sheet;
        }
        // The field for what is called `on` there, null for a new event; or nothing where they cannot be read.
        function kindField(W, on, changed) {
            const first = O.kinds && O.kinds.now();
            if (!readable(first)) return null;
            // As they were here, while the passphrase is locked and until they are read again.
            const words_ = () => (readable(O.kinds.now()) ? O.kinds.now() : first).words;
            const its = K.field({ words: first.words, on, changed, another: () => W.go(kindStep(W, its, words_())) });
            return { ...its, of: (id) => words_().of[id] || '' };
        }
        function kindStep(W, its, now) {
            const one = K.one(now);
            return {
                title: 'New category', box: el('div', 'cal-ask', one.node,
                    line('Only you see your categories. In the calendar settings you change them.')),
                foot: [button('btn btn-secondary', () => W.back(), 'Go back'), button('btn btn-primary', async () => {
                    const got = one.value();
                    if (got.says) { W.say(got.says); return; }
                    const sheet = await W.run(() => keepKinds(got.change));
                    if (!sheet) return;
                    const { kinds } = sheet.words;
                    W.back();
                    its.show(sheet.words, kinds[kinds.length - 1].id);
                    its.select.dispatchEvent(new Event('change', { bubbles: true }));       // as if it were chosen
                }, 'Add')],
            };
        }

        // The person's own kinds in their settings: { node, save() }.
        function kindsPart(W, sheet) {
            if (!sheet) return null;
            const only = (...inside) => ({ node: el('div', 'cal-ask', ...inside), value: () => ({ change: null }) });
            if (sheet.why === 'locked') {
                return only(line('They are locked. Your passphrase opens them.'),
                    button('btn btn-secondary btn-sm', () => W.run(async () => {
                        if (!await O.unlock()) return;
                        const [book, left] = await Promise.all([desk.kinds(), desk.left()]);
                        if (!W.isClosed()) W.show(settingsStep(W, book, left));
                    }), 'Unlock'));
            }
            if (sheet.why === 'later') {
                return only(line('They were written by a newer version of this page. Reload the page.'));
            }
            const edited = () => W.edited();
            if (readable(sheet)) return K.list({ words: sheet.words, edited });
            const place = el('div');
            let its = only(line(sheet.words ? 'The vault shows an older state of them than this browser has seen.'
                : 'They cannot be opened here. If you have another device where they can be, look there first.'),
            button('btn btn-secondary btn-sm', () => {
                its = K.list({ words: sheet.words || K.NONE, edited });
                its.over = true;
                place.replaceChildren(line(sheet.words ? 'These are kept when you save, and what was newer is lost.'
                    : 'When you save, the ones there were are lost.', 'is-warning'), its.node);
                its.node.querySelector('input, button').focus();
                edited();
            }, sheet.words ? 'Go on with this state' : 'Begin anew'));
            place.append(its.node);
            return { node: place, value: () => {
                const got = its.value();
                return its.over && !got.says ? { change: got.change || ((now) => now), over: true } : got;
            } };
        }

        function settingsStep(W, sheet, left) {
            const habits = window.CalendarHabits.habitsOf(sheet.book);
            const box = el('div');
            const kinds = O.kinds ? kindsPart(W, sheet) : null;
            const form = window.CalendarHabits.mount(box, {
                habits, left, zone: O.zone, keptDays: O.habits.keptDays, edited: () => W.edited(),
                kinds: kinds && kinds.node,
                files: window.CalendarBring.part({ W, desk, zone: O.zone, readers: O.readers, now, saved,
                    unlock: O.unlock, words: { whenText, failure } }),
                comeBack: (event) => W.run(async () => {
                    try {
                        await desk.comeBack(event.id);
                    } catch (error) {
                        if (error.status !== 404) throw error;
                        return error.message;
                    }
                    saved(event.id);
                    return 'You are in it again';
                }),
                moreLeft: (after) => W.run(() => desk.left(after)),
            });
            const save = button('btn btn-primary', () => {
                const got = form.value();
                const its = got.says || !kinds ? got : kinds.value();
                if (its.says) { W.say(its.says); return; }
                W.run(async () => {
                    if (kinds && its.change) await keepKinds(its.change, its.over);
                    await desk.keepHabits(got);
                    if (O.kept) O.kept(got);
                    W.close();
                });
            }, 'Save');
            return { title: 'Calendar settings', wide: true, box,
                foot: [button('btn btn-secondary', () => W.made.close(), 'Close'), save] };
        }

        return Object.freeze({ look, create, move, settings });
    }

    // ---- what is asked before something is saved ----

    // Each gives { title, box, yes, danger, take(said) }.
    const plain = (key, title, texts, yes, danger) => (one) => ({
        title, box: texts(one).filter(Boolean).map((text) => line(text)), yes, danger,
        take: (said) => { said[key] = true; },
    });
    const LOST = {
        older: 'You have seen a newer state of this event on this device. What was changed since is lost.',
        no_key: 'You cannot open what is there now. It is lost.',
        later: 'What is there now was written by a newer version of this page. It is lost.',
        'list later': 'Your own list of who can open this was written by a newer version of this page. Go back and '
            + 'reload the page. If you write over it, what the newer page kept there is lost.',
        'list damaged': 'Your own list of who can open this cannot be opened. A new one takes its place.',
    };
    function out(title, texts) {
        return (one, nameOf) => ({
            title, box: [line(texts(listed(one.people.map(nameOf)), one.people.length === 1))],
            yes: 'Take them out and save', take: (said) => { said.out = [...(said.out || []), ...one.people]; },
        });
    }
    function keyText({ fingerprint, set_up: setUp }) {
        const since = setUp ? `, since ${words().dayText(setUp.slice(0, 10), DATE)}` : '';
        return el('p', 'cal-print', 'Security code: ', el('span', null, fingerprint), since);
    }
    const cameWith = ({ sender }) => (!sender.fingerprint ? '' : el('p', 'cal-print cal-soft',
        'To compare, the code it came with: ', el('span', null, sender.fingerprint)));
    const QUESTIONS = {
        votes: ({ people }, nameOf) => ({
            title: 'Ask them first?',
            box: [line(`It is not certain how ${listed(people.map((id) => nameOf(id)))} voted. What they wrote `
                + 'themselves says something else, is missing or cannot be read.')],
            yes: 'Take this time', take: (said) => { said.votes = true; },
        }),
        over: plain('over', 'Write over what is there?', ({ why }) => [
            LOST[why] || 'What is there now cannot be opened here. It is lost.',
            'Nobody can bring it back.'], 'Write over it', true),
        fewer: plain('fewer', 'Leave administrators out?', () => [
            'Administrators could read this until now. What was written before may be kept where your '
                + 'organisation has to keep it, and older backups may still open it.',
            'From now on only the people invited can read what you write.'], 'Leave them out'),
        shown: plain('seen', 'Show who is invited?', () => ['Everybody invited will see who else is invited.'],
            'Show it'),
        hidden: plain('seen', 'Hide who is invited?', () => [
            'The people invited will no longer see who else is invited.'], 'Hide it'),
        times: plain('times', 'The times come out differently', () => [
            'This browser has other rules for summer time than the one this event was saved with. When you save, the '
            + 'times change for everybody.'], 'Save these times'),
        back: (one, nameOf, about) => ({
            title: 'Some times were changed on their own',
            box: [line(`${some(one.count, 'time of this series has', 'times of this series have')} an event of `
                + `${one.count === 1 ? 'its' : 'their'} own.`),
            line(about.cut ? 'They are after this one. What was changed in them is lost, and the '
                + 'new series has them as '
                + 'the others.' : 'With your change they go back into the series, and what was '
                    + 'changed in them is lost.')],
            yes: 'Save the series', danger: true, take: (said) => { said.back = true; },
        }),
        out: out('Somebody cannot be invited', (who, single) => `${who} cannot be invited by you any more. `
            + `${single ? 'They are' : 'They are all'} taken out when you save.`),
        left: out('Somebody has left', (who, single) => `${who} ${single ? 'has' : 'have'} left this event. When you `
            + 'save, they are taken out and cannot come back by themselves, unless you let them.'),
        wider: plain('wider', 'Administrators can read this now', () => [
            'Until now only the people invited could. From now on administrators can read this event, and what is '
            + 'written with the answers.'], 'Go on'),
        organiser: ({ person, key, came }, nameOf) => ({
            title: `Is this still ${nameOf(person)}?`,
            box: [line((came ? `It is not certain that this event comes from ${nameOf(person)}. `
                : `${nameOf(person)} seems to have set up their passphrase anew since they made this event. `)
                + 'If it was not them, somebody else can read what you send.'),
            line(compare('this code')),
            keyText(key),
            key.flagged ? el('p', 'is-warning', FLAGGED) : null].filter(Boolean),
            yes: 'It is them, send it', take: (said) => { said.organiser = key.sha384; },
        }),
        keys: ({ people: them }, nameOf, { no = {} }) => {
            const people = [...them].sort((a, b) => nameOf(a.id).localeCompare(nameOf(b.id)));
            const ticks = new Map();
            const under = el('div', 'cal-without');
            under.setAttribute('role', 'status');
            // What comes of each tick that is off, for as long as it is.
            const follow = () => {
                const off = people.filter(({ id }) => ticks.has(id) && !ticks.get(id).checked);
                if (!off.length) { under.replaceChildren(); return; }
                under.replaceChildren(el('div', 'alert alert-warning', words().icon('alert-triangle'),
                    line(`${few(off.map((one) => nameOf(one.id)))} will see when it is, and not what is written.`)));
            };
            const rows = people.map((one) => {
                const name = nameOf(one.id);
                const unlisted = one.unlisted ? el('p', 'is-warning', `The vault says they are invited. ${
                    one.unlisted === 'list' ? 'They are not on your own list.' : 'Your own list cannot be opened here.'
                } If you did not invite them, go back and take them out.`) : null;
                if (one.is === 'none') {
                    return el('li', 'cal-key', el('b', null, name), unlisted,
                        line('Has not set up a passphrase yet, so they see when it is and not what is written.',
                            'cal-soft'));
                }
                const tick = el('input');
                tick.type = 'checkbox';
                tick.checked = one.is === 'new' && !one.flagged && !one.unlisted && no[one.id] !== one.sha384;
                tick.addEventListener('change', follow);
                ticks.set(one.id, tick);
                return el('li', 'cal-key', el('b', null, name), keyText(one), unlisted,
                    one.is === 'changed' ? el('p', 'is-warning', 'Another code than when you said yes to '
                        + `${name}. This happens when somebody has set up their passphrase anew. Ask them whether it `
                        + 'was them.')
                        : null,
                    one.flagged ? el('p', 'is-warning', FLAGGED) : null,
                    el('label', 'checkbox-label', tick, el('span', null, `${name} can read it`)));
            });
            const [fresh, some_] = [['new'], ['new', 'changed']].map((which) => people
                .filter((one) => which.includes(one.is)).map((one) => nameOf(one.id)));
            const one = some_.length === 1;
            follow();
            return {
                under,
                title: !some_.length ? 'Somebody cannot read it yet' : one ? `Is this ${some_[0]}?`
                    : 'Are these the right people?',
                box: [some_.length ? line([
                    fresh.length && `${listed(fresh)} ${fresh.length === 1 ? 'gets' : 'get'} one of your events `
                        + 'for the first time.',
                    compare(one ? 'this code' : 'these codes'),
                ].filter(Boolean).join(' ')) : null,
                el('ul', 'cal-keys', ...rows)].filter(Boolean),
                yes: some_.length ? 'Save' : 'Save anyway',
                take: (said) => {
                    said.keys = { ...said.keys };
                    for (const { id, sha384 } of people) {
                        said.keys[id] = ticks.has(id) && ticks.get(id).checked ? sha384 : null;
                        no[id] = said.keys[id] ? null : sha384;
                    }
                    said.without = Object.keys(said.keys).filter((id) => said.keys[id] === null);
                },
            };
        },
    };
    const HALF = 'The new series is saved. The old one still has these times too: press again to end it there.';
    const FLAGGED = 'This code was made within 14 days after an administrator changed how this person signs in, or '
        + 'while their password was one an administrator chose. Somebody else may be behind it. Compare the code with '
        + 'them first.';
    const seesOnlyWhen = (names) => `${few(names)} ${names.length === 1 ? 'sees' : 'see'} only when it is.`;
    // The words of the page where a vault is shared, and the place where the person themself finds their code.
    const compare = (what) => `To be sure it is really them, compare ${what} with them by phone. They find theirs `
        + 'under "Encryption key" in their account menu.';

    window.CalendarWindow = Object.freeze({ make, answerOf, failure });
}());
