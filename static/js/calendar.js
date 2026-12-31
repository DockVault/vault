/*
 * The Calendar page: it joins the views (calendar_views.js) and the event window (calendar_window.js) to the server,
 * the person's key and what this browser remembers.
 *
 * The server gives, for the days shown, each event's id and a tag; the page reads the events whose tag is new and opens
 * them here. What was opened stays in this page's memory only, and goes when the key is locked or the person signs out.
 *
 * What this browser remembers, for each account by itself: of each event the last number and the beginning of its hash,
 * so that an older state shown again is noticed, and whether administrators could read it; and whose key this person
 * said yes to or somebody's events came with, as the account's id and the key's hash; and the beginnings of hashes of
 * what people without a key had answered by the time an event was wrapped for one; and of the last reminders shown
 * here what the server calls each, the beginning of a hash too. No name, no word and no time of an event. It stays at a
 * sign-out: what a server could have emptied by ending the session would notice nothing.
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const D = window.CalendarDesk;
    const F = window.CalendarForm;
    const DAY = 86400000;
    const LOOK_AGAIN = 60000;                       // while the page is in front
    const KEEP = 1000;                              // how many opened events are kept beside those shown
    const MOST_DRAWN = 400;                         // times of one event, as many as this page writes into one

    const C = { generation: 0, locks: 0, config: null, loading: null };    // the rest: once the page was opened

    const api = (method, path, body) => apiRequest(path, {
        method, silent: true, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const BETWEEN_LOOKS = 5000;
    const ASK_AGAIN = 30000;                        // whether there is a calendar, where no answer came,
    const ASKED_AT_MOST = 10;                       // and how often in all; after that the person asks
    const SPREAD = 3000;                            // an event of 200 people changes: not all their pages ask at once
    const page = () => document.getElementById('calendar-root');
    const section = () => document.getElementById('calendar-section');
    const inFront = () => Boolean(section() && section().classList.contains('active') && !document.hidden);
    const words = () => window.CalendarViews.words;
    function el(tag, cls, ...inside) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        node.append(...inside);
        return node;
    }

    // ---- what this browser remembers ----

    const SEEN = 'dv-calendar-seen:';
    const MOST_SEEN = 4000;
    // The ones used last stay, and the oldest go first. Other pages of the same person write here too: what is there is
    // read again before each writing, and the higher number of an event counts.
    function memory(account) {
        const place = SEEN + account;
        let fresh = new Map();
        let used = new Set();
        let timer = null;
        function stored() {
            try {
                const rows = JSON.parse(localStorage.getItem(place));
                return new Map(rows.filter((row) => Array.isArray(row) && row.length === 2));
            } catch (_) {
                return new Map();
            }
        }
        let known = stored();
        const newer = (was, is) => !(Array.isArray(was) && Array.isArray(is) && was[0] > is[0]);
        function write() {
            clearTimeout(timer);
            timer = null;
            if (!fresh.size) return;
            const rows = stored();
            for (const name of used) {
                if (!rows.has(name)) continue;
                const value = rows.get(name);
                rows.delete(name);
                rows.set(name, value);
            }
            for (const [name, value] of fresh) {
                const kept = newer(rows.get(name), value) ? value : rows.get(name);
                rows.delete(name);
                rows.set(name, kept);
            }
            known = rows;
            fresh = new Map();
            used = new Set();
            try {
                localStorage.setItem(place, JSON.stringify([...rows].slice(-MOST_SEEN)));
            } catch (_) { /* no storage here: this page alone remembers */ }
        }
        function other(event) {
            if (event.key === place) known = stored();
        }
        window.addEventListener('storage', other);
        window.addEventListener('pagehide', write);
        return {
            get(name) {
                used.add(name);
                return fresh.has(name) ? fresh.get(name) : known.get(name);
            },
            set(name, value) {
                fresh.delete(name);
                fresh.set(name, value);
                if (!timer) timer = setTimeout(write, 300);
            },
            end() {
                write();
                window.removeEventListener('storage', other);
                window.removeEventListener('pagehide', write);
            },
        };
    }

    // ---- whether there is a calendar ----

    // No answer, or that there is no room for one now, does not say that there is none: it is asked again by itself.
    // While the vault is busy the menu keeps a row for it, as for the chats and the rooms (askAgainForSession, app.js).
    async function start() {
        if (C.loading) return C.loading;
        const { generation } = C;
        C.loading = (async () => {
            let config = null;
            let failed = null;
            try {
                config = await api('GET', '/calendar/config');
            } catch (error) {
                if (!error.status || error.status === 429 || error.status >= 500) failed = error;
            }
            if (generation !== C.generation) return;            // signed out meanwhile
            clearTimeout(C.askAgain);
            const again = failed && askAgainForSession('calendar', failed, start);
            C.asked = failed ? (C.asked || 0) + 1 : 0;
            if (failed && !again && C.asked < ASKED_AT_MOST) {
                C.askAgain = setTimeout(start, (failed.retryAfterMs || ASK_AGAIN) + Math.random() * 2 * SPREAD);
            }
            C.config = config;
            C.unanswered = failed;
            if (!again) {
                navShow('calendar', offered());
                navDecided('calendar');
                window.KeyReminder?.calendar(offered());
            }
            if (offered()) askWhatWaits();
            // Whoever came to the page meanwhile stands before the line that it did not answer.
            if (C.said && !failed) openPage();
        })().finally(() => { if (generation === C.generation) C.loading = null; });
        return C.loading;
    }
    // A version that does not save events yet shows no calendar.
    const offered = () => Boolean(C.config && C.config.available && C.config.saving);

    function reset() {
        C.generation += 1;
        if (C.window) C.window.end();
        if (C.memory) C.memory.end();
        if (C.views) C.views.stop();
        clearInterval(C.timer);
        clearTimeout(C.soon);
        clearTimeout(C.askAgain);
        if (page()) page().replaceChildren();
        navShow('calendar', false);
        for (const name of Object.keys(C)) if (name !== 'generation') delete C[name];
        C.config = C.loading = null;
    }

    // ---- the page ----

    const deviceZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    // The habits as the server has them, in the names the views and the window use.
    function habitsOf(book) {
        return {
            zone: book.zone && T.zoneKnown(book.zone) ? book.zone : deviceZone(),
            workdays: [1, 2, 3, 4, 5, 6, 7].filter((n) => book.working_days & (1 << (n - 1))),
            from: book.work_from, to: book.work_to, pause: book.pause_minutes, remind: book.reminder_minutes,
            told: Boolean(book.zone),               // the server knows the zone, and so when their day begins
        };
    }

    async function openPage() {
        if (!C.config) await start();
        const root = page();
        if (!root) return;
        C.said = Boolean(C.unanswered);
        if (C.said) {
            tryAgain(root, C.unanswered, () => start().then(openPage));
            return;
        }
        if (!offered()) {
            root.replaceChildren(el('p', 'text-secondary',
                (C.config && C.config.reason) || 'There is no calendar here.'));
            return;
        }
        if (C.views) { look(); return; }
        // Whoever comes here to open an event waits for the same page as the menu, which was a moment before them.
        if (!C.opening) {
            const { generation } = C;
            C.opening = enter(root).finally(() => { if (generation === C.generation) C.opening = null; });
        }
        await C.opening;
    }

    async function enter(root) {
        const { generation } = C;
        root.replaceChildren(el('p', 'text-secondary', 'One moment …'));
        let book;
        try {
            book = await api('GET', '/calendar/book');
        } catch (error) {
            if (generation !== C.generation) return;
            tryAgain(root, error, openPage);
            return;
        }
        if (generation !== C.generation) return;
        build(root, habitsOf(book));
    }
    function tryAgain(root, error, work) {
        const again = el('button', 'btn btn-secondary', 'Try again');
        again.type = 'button';
        again.addEventListener('click', work);
        root.replaceChildren(el('p', 'text-secondary', error.message || 'Your calendar could not be read.'), again);
    }

    function build(root, habits) {
        C.habits = habits;
        C.sheets = new Map();                       // id -> { tag, sheet }, the last ones used last
        C.shown = [];                               // the ids in the days asked for
        C.range = null;
        C.turn = 0;
        C.open = Boolean(zkState.privateKey);
        sitDown();
        C.side = el('div', 'cal-beside');
        low();
        const above = el('div', 'cal-waits');
        C.line = window.CalendarWaits.mount(above, {
            zone: () => C.habits.zone, now: () => Date.now(), open: (id, start) => goTo(id, start),
        });
        const place = el('div');
        root.replaceChildren(place);
        place.addEventListener('keydown', undoKey);
        C.views = window.CalendarViews.mount(place, {
            ...viewHabits(), above, side: C.side, range: (range) => { C.range = range; load(); },
            open: (item) => show(() => C.events.look(item.event, item.start), item.id),
            answer: (item) => show(() => C.events.look(item.event, item.start), item.id),
            create: (when) => write((events) => events.create(begins(when)), null, 'Go on to your new event'),
            async move(item, when) {
                await write((events) => events.move(item.event, item.start, when), item.id);
                await C.loaded;                 // the views wait: it goes from its old place to its new one at once
            },
            settings: () => show(() => C.events.settings()),
        });
        C.events = windows();
        readKinds();
        load();                                     // the views named their days while they were being made
        askWhatWaits();
        C.timer = setInterval(() => {
            if (!inFront()) return;
            load(true);
            if (waiting()) askWhatWaits();          // what is over waits no more
        }, LOOK_AGAIN);
    }
    // What reads and writes the events: from the first time it is needed until the sign-out.
    function sitDown() {
        if (C.desk) return;
        const { me } = C.config;
        C.memory = memory(me);
        const keys = window.CalendarKeys.make({
            lib: eccLib(), me, privateKey: () => zkState.privateKey, fingerprint: zkKeyFingerprint,
        });
        C.desk = D.make({ api, keys, me, remember: C.memory });
    }
    const viewHabits = () => ({
        zone: C.habits.zone, workdays: C.habits.workdays, from: C.habits.from, to: C.habits.to,
    });

    // ---- the event window ----

    const myPhoto = () => {
        const its = window.ProfilePhoto && window.ProfilePhoto.mine();
        return its && its.enabled ? its.photo : null;
    };
    const windows = () => window.CalendarWindow.make({
        desk: C.desk, zone: C.habits.zone,
        me: { id: C.config.me, name: currentUser.username, get photo() { return myPhoto(); } },
        readers: C.config.readers,
        habits: { minutes: 60, pause: C.habits.pause, remind: C.habits.remind, from: C.habits.from, to: C.habits.to,
            working: C.habits.workdays.length > 0, told: C.habits.told, keptDays: C.config.limits.kept_days },
        search: async (text) => (await api('GET', `/chat/people?q=${encodeURIComponent(text)}`)).people
            .map((one) => ({ id: one.id, name: one.username, full_name: one.full_name, photo: one.photo })),
        unlock, moved,
        saved(id, when) {
            clearTimeout(C.soon);                                   // the server's word of it is there already: one look
            C.soon = null;
            if (when) reach(id, when);
            // Whose code this person has said yes to: what else came with it opens now too.
            for (const [one, { sheet }] of C.sheets) if (sheet.why === 'sender') C.sheets.delete(one);
            C.loaded = load();
            askWhatWaits();
        },
        says: (text) => showToast(text, 'success'),
        sheetOf: (id) => (C.sheets.get(id) || {}).sheet || null,
        kinds: { now: () => C.kinds, kept(sheet) { C.kinds = sheet; draw(); } },
        kept(book) {
            C.habits = habitsOf(book);
            C.events = windows();
            C.views.change(viewHabits());
            draw();
            load();
        },
    });
    // Whoever has set up no key yet is taken to where that is done: they have nothing to unlock. `then` goes on from
    // its last step with what they were at, and `back` is what that button says.
    // No other window of the calendar opens while this is asked: it would come up under the question.
    async function unlock(then = null, back = 'Go on to your calendar') {
        const asked = C.asking = askForKey(then, back);
        try { return await asked; } finally { if (C.asking === asked) C.asking = null; }
    }
    async function askForKey(then, back) {
        try {
            await zkEnsureUnlocked('Enter your passphrase to open your calendar.');
            return Boolean(zkState.privateKey);
        } catch (error) {
            if (error && error.code === 'zk_no_encryption_key') {
                openKeySetUp({ back, then, about: 'It protects what you write in your calendar. It is the same one as '
                    + 'for zero-knowledge vaults.' });
                return false;
            }
            // Whoever closed the question knows that they did.
            if (error && error.message && !error.shown && !/cancelled/i.test(error.message)) showError(error.message);
            return false;
        }
    }
    // One window at a time; the event it is about is marked, and the focus goes back to it.
    async function show(make, id = null) {
        if (C.window || C.making || C.asking) return;
        const { generation, views, locks } = C;
        C.making = true;
        let made;
        try { made = await make(); } finally { C.making = false; }
        if (!made) return;
        if (generation !== C.generation || locks !== C.locks) { made.end(); return; }
        C.window = made;
        C.wrote = null;
        low(false);
        if (id) views.select(id);
        await made.result;
        if (generation !== C.generation) return;
        C.window = null;
        low();
        if (id) views.select(null);
        if (!C.wrote) {
            if (id) views.focus(id);
            return;
        }
        // It is another event now, or a new one: that has the focus once it is there, if nobody went on meanwhile.
        const { event, start } = C.wrote;
        const place_ = () => {                      // the buttons of the page are made anew with each draw
            const { activeElement: node } = document;
            return !node || node === document.body ? '' : node.dataset.key || node;
        };
        const at = place_();
        await C.loaded;
        if (generation === C.generation && !C.window && ['', at].includes(place_())) views.focus(itemOf(event, start));
    }
    // An event was saved for `when`: the calendar goes to the next of its times, where none is in sight.
    function reach(id, when) {
        const now = Date.now() / 1000;
        const times = D.timesOf(when).filter((time) => time[2] === D.TAKES_PLACE);
        if (!times.length) return;
        const dayOf = ([start]) => T.local(start * 1000, when[0].allDay ? 'UTC' : C.habits.zone).day;
        const its = times.find((time) => C.views.shows(dayOf(time))) || times.find(([start]) => start > now)
            || times[0];
        C.wrote = { event: id, start: its[0] };
        C.views.reach(dayOf(its));
    }
    const itemOf = (id, start) => {
        const its = C.sheets.get(id);
        return its && itemsOf(its.sheet).length > 1 ? `${id} ${start}` : id;
    };
    // Nothing can be written while the key is locked, so that is asked first. Whoever has to set one up goes on to
    // what they pressed for once that is done, and does not press again.
    async function write(make, id = null, back = undefined) {
        const { generation } = C;
        const here = () => generation === C.generation;
        if (!await unlock(() => { if (here()) write(make, id, back); }, back) || !here()) return;
        await show(() => make(C.events), id);
    }
    // A new event on `day` without a time of the clock: the next full hour today, else nine o'clock.
    function begins(when) {
        if (when.clock) return when;
        const now = T.local(Date.now(), C.habits.zone);
        const next = Number(now.clock.slice(0, 2)) + 1;
        return { ...when, clock: when.day === now.day && next < 24 ? `${String(next).padStart(2, '0')}:00` : '09:00' };
    }

    // ---- the events of the days shown ----

    // Asks what there is, reads what is new, and draws. An earlier answer that comes after a later one is dropped.
    // `byTheClock`: nobody said that something is another one now.
    async function load(byTheClock = false) {
        const { generation, range, views } = C;
        if (!range || !views) return;
        const turn = C.turn += 1;
        const over = () => generation !== C.generation || turn !== C.turn;
        const from = T.moment(range.first, '00:00', C.habits.zone) - DAY;       // a whole day is one in every zone
        const to = T.moment(T.addDays(range.last, 1), '00:00', C.habits.zone) + DAY;
        const as = (moment) => encodeURIComponent(new Date(moment).toISOString());
        views.wait(true);
        try {
            const { events } = await api('GET', `/calendar?from=${as(from)}&to=${as(to)}`);
            if (over()) return;
            const old = events.filter(({ id, tag }) => (C.sheets.get(id) || {}).tag !== tag).map(({ id }) => id);
            const read = old.length ? await C.desk.read(old) : [];
            if (over()) return;
            for (const sheet of read) keep(sheet);
            // What was asked for and did not come is no event of theirs any more.
            const came = new Set(read.map((sheet) => sheet.event.id));
            for (const id of old) if (!came.has(id)) C.sheets.delete(id);
            C.shown = events.map(({ id }) => id).filter((id) => C.sheets.has(id));
            C.failed = null;
            tidy();
            follow(events, byTheClock);
            draw();
        } catch (error) {
            if (over()) return;
            C.failed = window.CalendarWindow.failure(error);
            draw();
        } finally {
            if (!over()) views.wait(false);
        }
    }
    // The window over the page follows what happens to its event. Of one outside the days shown no tag was asked for:
    // the window looks itself, but not each minute.
    function follow(events, byTheClock) {
        const id = C.window && C.window.about && C.window.about();
        const its = id && events.find((one) => one.id === id);
        if (id && (its || !byTheClock)) C.window.heard(its ? its.tag : null);
    }
    function keep(sheet) {
        C.sheets.delete(sheet.event.id);
        C.sheets.set(sheet.event.id, { tag: sheet.event.tag, sheet });
    }
    function tidy() {
        const shown = new Set(C.shown);
        for (const id of [...C.sheets.keys()].slice(0, -KEEP)) if (!shown.has(id)) C.sheets.delete(id);
    }
    function look() {
        if (document.hidden || !offered()) return;
        askWhatWaits();
        if (C.views && inFront()) {
            load();
            readKinds();
        } else follow([], false);                               // a window over another page looks for itself
    }

    // ---- what waits for the person ----

    const waiting = () => (C.waits ? C.waits.answers.count + C.waits.suggestions.count : 0);
    // On every page, for the number in the menu. What they are is read only where it is shown. Where no answer comes,
    // what was known stays.
    async function askWhatWaits() {
        const { generation } = C;
        const turn = C.asked = (C.asked || 0) + 1;
        const over = () => generation !== C.generation || turn !== C.asked;
        try {
            const waits = await api('GET', '/calendar/waiting');
            if (over()) return;
            C.waits = waits;
            const n = waiting();
            if (window.Live) window.Live.setCount('calendar', n, `${n} ${n === 1 ? 'waits' : 'wait'} for you`);
            if (!C.views) return;
            const old = [...waits.answers.events, ...waits.suggestions.events]
                .filter(({ id, tag }) => (C.sheets.get(id) || {}).tag !== tag).map(({ id }) => id);
            drawWhatWaits(old.length > 0);
            const read = old.length ? await C.desk.read(old) : [];
            if (over()) return;
            read.forEach(keep);
            drawWhatWaits();
        } catch (_) {
            // The line says how many there are, where that is known.
            if (!over() && C.views) drawWhatWaits();
        }
    }
    // `reading`: the events of the line are on their way.
    function drawWhatWaits(reading = false) {
        C.line.set(C.waits, (id) => (C.sheets.has(id) ? C.sheets.get(id).sheet : null), reading);
    }
    // An event of the line: the calendar goes to its day, and it opens over that.
    function goTo(id, start, { event } = C.sheets.get(id).sheet) {
        if (start) C.views.reach(T.local(start * 1000, event.all_day ? 'UTC' : C.habits.zone).day);
        return show(() => C.events.look(id, start), itemOf(id, start));
    }
    // From anywhere in the app: the calendar, at the event's next time (or at `start`), with its window. A line in the
    // bell can be older than what became of its event.
    async function openEvent(id, start = null) {
        navigateToSection('calendar');
        await openPage();
        if (!C.events) return;
        const { generation } = C;
        let sheet;
        try {
            sheet = (C.sheets.get(id) || {}).sheet || await C.desk.readOne(id);
        } catch (error) {
            if (generation === C.generation) showToast(window.CalendarWindow.failure(error), 'info');
            return;
        }
        if (generation !== C.generation) return;
        const times = sheet.event.times.filter((time) => time[2] === D.TAKES_PLACE);
        const next = times.find((time) => time[1] * 1000 > Date.now()) || times[0];
        await C.asking;                                 // what one came for opens once the passphrase is answered
        if (generation !== C.generation) return;
        await goTo(id, start || (next ? next[0] : null), sheet);
    }
    // The person's own kinds. Without them every event has the same colour, and that is all.
    async function readKinds() {
        const { generation } = C;
        const turn = C.kindsTurn = (C.kindsTurn || 0) + 1;
        const sheet = await C.desk.kinds().catch(() => null);
        if (!sheet || generation !== C.generation || turn !== C.kindsTurn) return;
        C.kinds = sheet;
        draw();
    }
    // The server says that an event is another one, or that one begins soon (``says``): which, and nothing of it.
    function onEvent(frame) {
        if (frame && frame.says) {
            remind(frame);
            return;
        }
        // Whoever changes an event many times over does not make every page look as often.
        if (C.soon) return;                                         // one look reads all that changed until then
        C.soon = setTimeout(() => {
            C.soon = null;
            C.looked = Date.now();
            look();
        }, Math.max(300, (C.looked || 0) + BETWEEN_LOOKS - Date.now()) + (inFront() ? 0 : Math.random() * SPREAD));
    }

    // ---- a word in the corner ----

    // With one thing to press, which takes the word away. It stays about ten seconds, and longer under the pointer.
    // The page's messages stand at its lower edge while the calendar is in front: at the upper one they lay over New
    // event and the way to other days. A window has its buttons down there, so with one open they stand as elsewhere.
    function low(is = true) {
        const box = document.getElementById('toast-container');
        if (box) box.classList.toggle('is-low', is);
    }
    function offer(text, type, label, act) {
        const toast = showToast(text, type, 10000);
        if (!toast) return null;
        const b = el('button', 'btn btn-secondary btn-sm toast-action', label);
        b.type = 'button';
        b.addEventListener('click', () => { toast.remove(); act(); });
        toast.querySelector('.toast-content').append(b);
        return b;
    }
    // Something begins soon. This page knows what, where it can open it; a page nobody looks at says nothing: whoever
    // is away from every page gets the notice on their devices, and this browser may be one of them.
    // The same reminder comes again each minute until the server knows that it was told. A page the person is at says
    // so to the server. What they were shown in this browser is not shown there again, also after a page was loaded
    // anew. What stood there while nobody was at the page they have not seen: it is shown again once they are back, and
    // the server hears only then that it was. Until they are, it comes up, and sounds, once and not each minute.
    const SAID = 'said';
    const MOST_SAID = 50;
    const shownHere = () => String(C.memory.get(SAID) || '').split(' ').filter(Boolean);
    const shownToNobody = new Set();
    async function remind({ event_id: id, starts_at: begins, says, once }) {
        const there = () => Boolean(window.Live && window.Live.there());
        if (document.visibilityState !== 'visible' || (!there() && window.Push && window.Push.on())) return;
        if (!C.config) await start();
        if (!offered()) return;
        const { generation } = C;
        sitDown();
        if (!shownHere().includes(once)) {
            if (!there() && shownToNobody.has(once)) return;
            const has = C.sheets && C.sheets.get(id);
            const sheet = has ? has.sheet : await C.desk.readOne(id).catch(() => null);
            if (generation !== C.generation) return;
            const title = sheet && sheet.words && sheet.words.title;
            offer(title ? `${title}, ${says}` : `You have an event ${says}`, 'info', 'Open',
                () => openEvent(id, begins));
            if (window.Live) window.Live.chime();
            if (!there()) { shownToNobody.add(once); return; }
            C.memory.set(SAID, [...shownHere().slice(1 - MOST_SAID), once].join(' '));
            shownToNobody.delete(once);
        }
        if (there()) api('POST', `/calendar/events/${id}/reminded`, { starts_at: begins }).catch(() => {});
    }
    // One's own event was moved by hand, which is saved at once and happens by accident too. The way back is offered in
    // the corner, and by the keys everybody knows for it. The focus goes back to the event with it.
    function moved(when, undo, id) {
        const day = words().dayText(when.day, { weekday: 'short', day: 'numeric', month: 'short' });
        const clock = when.allDay ? '' : `, ${words().clockText(when.clock)}`;
        C.undo = offer(`Moved to ${day}${clock}`, 'success', 'Undo', async () => {
            const { generation, views } = C;
            if (inFront()) views.focus(id);
            try {
                await undo();
                if (generation === C.generation) views.say('Moved back.');
            } catch (error) {
                if (generation === C.generation) showError(window.CalendarWindow.failure(error));
            }
        });
    }
    function undoKey(event) {
        const asked = (event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey
            && event.key.toLowerCase() === 'z';
        if (!asked || !C.undo || !C.undo.isConnected) return;
        // Where one writes, the keys take back what was written: that is the browser's, always.
        if (event.target.closest('input, textarea, select, [contenteditable]')) return;
        event.preventDefault();
        C.undo.click();
    }

    // The key was opened or locked. Locked, no word of an event that needed it stays on the page, but for one that is
    // being written.
    function keyChanged() {
        const open = Boolean(zkState.privateKey);
        if (!C.views || open === C.open) return;
        C.open = open;
        if (!open) C.locks += 1;
        for (const [id, { sheet }] of C.sheets) {
            if (open ? sheet.why === 'locked' || sheet.why === 'no_key' : sheet.by === 'key') C.sheets.delete(id);
        }
        if (!open && C.window && !window.Dialogs.hasEdits(C.window.modal)) C.window.end();
        C.shown = C.shown.filter((id) => C.sheets.has(id));
        if (!open) C.kinds = null;
        draw();
        drawWhatWaits(true);
        load();
        askWhatWaits();
        readKinds();
    }

    // ---- as the views want them ----

    const CLOSED = 'Cannot be opened';
    function itemsOf(sheet) {
        const { event: e, words: w } = sheet;
        const times = (w && w.times.length ? w.times : e.times).filter((time) => time[2] === D.TAKES_PLACE);
        const gone = e.state === 'cancelled' || Boolean(w && w.state === 'cancelled');
        const vote = !gone && e.state === 'vote';
        const mine = e.people.find((one) => one.id === C.config.me);
        const own = C.kinds && window.CalendarKinds.of(C.kinds.words, e);
        const may = e.own && w && !gone && !vote && !w.months && D.workable(w);
        return shownOf(times).map((time) => {
            const [start, end] = time;
            if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) throw new Error('no time');
            const said = mine && window.CalendarWindow.answerOf(e, mine, start);
            // While it is a vote no time is settled, whatever was said to it.
            const answer = e.own ? (vote ? 'maybe' : null) : !said ? 'ask'
                : said.answer === 'yes' ? (vote ? 'maybe' : null) : said.answer;
            const item = {
                id: times.length > 1 ? `${e.id} ${start}` : e.id, event: e.id, start, answer, gone, own: may,
                title: w ? w.title : sheet.why === 'locked' ? null : CLOSED,
                place: w ? w.place : '', icon: w ? w.icon : '', kind: own ? own.colour : 'teal', called: own && own.name,
                private: e.own && e.readers === 'nobody' && e.people.length === 1,
                repeats: times.length > 1 && !vote || Boolean(e.series),
                yes: !vote && !e.own && Boolean(said) && said.answer === 'yes',
            };
            if (e.all_day) {
                const day = (moment) => T.local(moment, 'UTC').day;
                return { ...item, allDay: true, first: day(start * 1000), last: day(end * 1000 - 1) };
            }
            const clock = T.local(end * 1000, C.habits.zone).clock;
            const early = F.endsEarly(F.parts.minuteOf(clock), C.habits.pause);
            return { ...item, from: start * 1000, to: end * 1000, pause: early ? C.habits.pause : 0 };
        });
    }

    // Of an event with more times than any page writes, those of the days shown, and of these not more than that:
    // beside each other they would take the page longer with every one.
    function shownOf(times) {
        if (times.length <= MOST_DRAWN || !C.range) return times;
        const [from, to] = [T.addDays(C.range.first, -1), T.addDays(C.range.last, 2)]
            .map((day) => T.moment(day, '00:00', 'UTC') / 1000);
        return times.filter(([start, end]) => start < to && end >= from).slice(0, MOST_DRAWN);
    }

    // Each event by itself: one that cannot be drawn takes no other with it, and is said.
    function draw() {
        const sheets = C.shown.map((id) => C.sheets.get(id).sheet);
        const items = [];
        const not = new Set();
        for (const sheet of sheets) {
            try {
                items.push(...itemsOf(sheet));
            } catch (_) {
                not.add(sheet.event.id);
            }
        }
        for (const item of C.views.set(items)) not.add(item.event);
        C.side.replaceChildren(...notes(sheets, not.size));
    }
    // What stands beside the small month: what is not shown, and why.
    function notes(sheets, broken) {
        const note = (icon, text, ...more) => el('div', 'cal-says', words().icon(icon), el('div', null,
            el('p', null, text), ...more));
        const act = (text, onClick) => {
            const b = el('button', 'btn btn-secondary btn-sm', text);
            b.type = 'button';
            b.addEventListener('click', onClick);
            return b;
        };
        const out = [];
        if (C.failed) out.push(note('alert-triangle', C.failed, act('Try again', () => load())));
        if (sheets.some((sheet) => sheet.why === 'locked')) {
            out.push(note('lock', 'Your calendar is locked. Unlock it to read your events.',
                act('Unlock', () => unlock())));
        }
        // An event that tells the server only its months has its days in its text.
        const hidden = sheets.filter((sheet) => !sheet.words && !sheet.event.times.length).length;
        if (hidden) {
            out.push(note('info', hidden === 1 ? 'One event is not shown, because it cannot be opened now.'
                : `${hidden} events are not shown, because they cannot be opened now.`));
        }
        if (broken) {
            out.push(note('alert-triangle',
                `This page cannot read ${broken === 1 ? 'one event' : `${broken} events`}.`));
        }
        return out;
    }

    window.addEventListener('dockvault:signed-in', () => { start(); });
    // The live connection was gone: what changed meanwhile was not heard of here.
    window.addEventListener('dockvault:socket', ({ detail }) => {
        if (detail && detail.state === 'open' && !detail.kept) setTimeout(look, 1500 + (detail.spread || 0));
    });
    document.addEventListener('visibilitychange', look);

    window.Calendar = Object.freeze({ start, openPage, openEvent, reset, keyChanged, onEvent });
}());
