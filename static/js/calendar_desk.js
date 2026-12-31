/*
 * What the calendar's page does with events: it opens what the server hands out, compares what is written in an event
 * with what the server says of it, and saves, answers and cancels (docs/design/vault-calendar-encryption-v1.md,
 * sections 1 and 6). Nothing here draws anything.
 *
 *     const desk = CalendarDesk.make({ api, keys, me, remember, now, changed });
 *
 *     await desk.read(ids)                    sheets of the events among `ids`; open(events) of an answer's
 *     await desk.save(draft, said)            { id } or { asks }
 *     await desk.answer(sheet, answer, said)  the same
 *     await desk.believe(sheet)               one that was closed for its 'sender', opened all the same
 *     await desk.notes(sheet)                 what was written to the answers
 *     await desk.there(events)                which of a file's events are there already; bringIn(events, about) saves
 *                                             them; await desk.mineAll(about) gives the sheets of all one's own events
 *     await desk.kinds()                      the person's own kinds of events; keepKinds(change) saves them
 *
 * A **sheet** is an event as this page knows it: { event, words, copies, by, why, doubts, list }. `event` is what the
 * server says, `words` what is written in it, or null with the reason in `why`: 'locked' (the reader's key is not
 * open), 'no_key' (nobody wrapped it for a key they have), 'later', 'damaged', 'vault' (the vault's copy cannot be
 * opened) or 'sender' (the key beside it is not the organiser's as this page knows it; `sender` has its hash). `by`
 * is 'key', or 'vault' for a text the server's copy opened, which says nothing of who wrote it. `doubts` is a list of
 * { what, people } where the two do not agree. `list` is whom the organiser's page wrapped it for, and `list_why` is
 * why that did not open. `unset`, from readOne() alone: the reader has set up no key yet.
 *
 * **Asking first.** save() and answer() do nothing while there is something to ask: they answer { asks }, each with
 * `what`. Whoever draws them puts what was said yes to into `said` and calls again:
 *
 *     over      the text, or the organiser's list, could not be opened, or the text is older than one seen before: what
 *               is there is lost                                                                   said.over
 *     fewer     the server could read it until now                                                      said.fewer
 *     shown, hidden   everybody will see who is invited, or no longer                                   said.seen
 *     times     this browser works out other times than the ones saved                                  said.times
 *     back      times with an event of their own go back into their series (`count`)                    said.back
 *     keys      people whose key was not used for this event before: `people`, each { id, is: 'new',
 *               'changed' or 'none', fingerprint, sha384, set_up, flagged, unlisted }         said.keys[id] = sha384
 *               `unlisted`: only the server says that they are in the event, the organiser's 'list' does not, or
 *               there is 'no list' that opens
 *               (null: they are in the event and get no key)
 *     out, left people who cannot be invited any more, or have left (`people`)               said.out = [id, ...]
 *     organiser the organiser has another key than the one the event came with, or (`came`) the event came with
 *               another one than their events before: `key`                                   said.organiser = sha384
 *     wider     nobody but its people could read the event until now, and the server can       said.wider
 *
 * onlySaid() is asked by who takes a time of a vote: the window puts it into the same questions.
 *
 * `api(method, path, body)` gives the server's answer or fails with an Error that has its `status`, `reason` and
 * `people`; without a `status` no answer came. `remember` ({ get, set }) keeps the last state seen of each text on this
 * device, and `changed(id)` is told of every event this page changed.
 *
 * What fails is an Error with the server's sentence, or with a `why` of this page: 'locked', 'readers' (who can open it
 * is not what the event itself says), 'unopened', 'strange' (this page cannot work with when it is), 'left_out' (that
 * time of the series does not take place by now), 'answer' (what the server says makes no sense), 'kinds' (the person's
 * own cannot be opened, so they are not written over), 'unknown' (no answer came: it may be saved or not).
 */
(function () {
    'use strict';

    const T = window.CalendarTime;
    const [TAKES_PLACE, LEFT_OUT, ON_ITS_OWN] = [0, 1, 2];
    const ALL = -1;
    const MARK = { nobody: 0, server: 1 };
    const AT_ONCE = 50;
    const BRING_AT_ONCE = 20;                   // events of a file in one request, and the bytes of one
    const MOST_SENT = 384 * 1024;
    const FILE_AT_ONCE = 2000;

    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const seconds = (ms) => Math.round(ms / 1000);
    function problem(why, cause) {
        const error = new Error(why, { cause });
        error.why = why;
        return error;
    }

    // ---- when it is ----

    // What was entered, with its names in the order the format has and nothing else in it.
    function spelt(entered) {
        const { day, clock, minutes, zone, days, rule, without } = entered;
        const out = entered.allDay ? { day, days, allDay: true } : { day, clock, minutes, zone };
        if (rule) {
            const names = ['every', 'step', 'month', 'days', 'weekStart', 'on', 'nth', 'weekday', 'until', 'count',
                'goesOn'];
            out.rule = Object.fromEntries(names.filter((name) => rule[name] !== undefined).map((n) => [n, rule[n]]));
        }
        if (rule && without && without.length) out.without = [...new Set(without)].sort();
        return out;
    }
    // The times of what was entered, as the event names them: [start, end, what]. `own`: the starts of those that have
    // an event of their own.
    function timesOf(when, own = new Set()) {
        const list = when.flatMap((entered) => {
            const left = new Set(entered.without || []);
            return T.times({ ...entered, without: undefined }).map((time) => {
                const [start, end] = entered.allDay
                    ? [Date.parse(`${time.day}T00:00Z`), Date.parse(`${T.addDays(time.last, 1)}T00:00Z`)]
                    : [time.from, time.to];
                const at = seconds(start);
                return [at, seconds(end), own.has(at) ? ON_ITS_OWN : left.has(time.day) ? LEFT_OUT : TAKES_PLACE];
            });
        });
        return list.sort((a, b) => a[0] - b[0]);
    }

    // Whether this page can work with what was entered. Where not (a zone it does not know, the 30th of February), the
    // event is shown from its times, and when it is cannot be changed.
    const workable = (words) => words.when.every((entered) => !T.problem(entered));
    // Whether this browser works out the times an event has. Where not, the data of its time zones are other ones.
    function agrees(words) {
        try {
            const own = words.times.filter((time) => time[2] === ON_ITS_OWN).map((time) => time[0]);
            return same(timesOf(words.when, new Set(own)), words.times);
        } catch (_) {
            return false;
        }
    }

    function make({ api, keys, me, remember, now = () => Date.now(), changed = () => {} }) {
        const unsure = new Map();               // event -> what a save without an answer was: { sha384, wish }
        const opened = new Map();               // event -> the copy the vault handed out, and `of` which text it was
        const strangers = new Set();            // people the server says are in an event, and its organiser's list not
        const answered = new Map();             // event, person and time -> the last answer seen: { number, ends }

        async function ownKey() {
            const own = await keys.own();
            if (!own) throw problem('locked');
            return own;
        }

        // ---- opening ----

        async function read(ids) {
            const events = [];
            let left = [...new Set(ids)];
            while (left.length) {
                const asked = left.slice(0, AT_ONCE);
                const got = await api('POST', '/calendar/read', { ids: asked });
                // Another event than one of these would open too, and be changed or cancelled in its place.
                if (![...got.events.map((event) => event.id), ...got.more].every((id) => asked.includes(id))) {
                    throw problem('answer');
                }
                events.push(...got.events);
                left = [...got.more, ...left.slice(AT_ONCE)];
            }
            return open(events);
        }
        async function readOne(id) {
            const [sheet] = await read([id]);
            if (!sheet) throw problem('gone');
            // Whether what is missing is a key of their own at all: then they choose a passphrase first, and only
            // after that somebody else can do something. Where nobody can say now, the event is shown.
            if (!sheet.event.own && (sheet.why === 'no_key' || sheet.by === 'vault')) {
                sheet.unset = !await keys.own() && !(await publicKeys([me]).catch(() => ({ [me]: true })))[me];
            }
            return sheet;
        }

        // An id has one spelling here. The library opens a text also where the server writes its id in capitals, and
        // what this page remembers of it would then be of another event.
        const ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
        const orderly = (event) => [event.id, event.organiser, ...[event.series].filter(Boolean),
            ...event.people.map((one) => one.id)].every((id) => typeof id === 'string' && ID.test(id))
            && event.people.every((one) => (one.answers || []).every((its) => Number.isSafeInteger(its.time)))
            // One person once, and one answer of theirs to a time: what a note is held against is what is shown.
            && [event.people.map((one) => one.id), ...event.people.map((one) => (one.answers || []).map((its) =>
                its.time))].every((list) => new Set(list).size === list.length);

        // The vault is asked for its copies once for all of them, and only of those this person has no key for: each
        // time it writes down that they asked. So this page keeps a copy as long as the event's text is the same; the
        // last bytes of a sealed text are no other text's.
        const textOf = ({ revision, text }) => `${revision} ${text.length} ${text.slice(-64)}`;
        async function open(events) {
            if (!events.every(orderly)) throw problem('answer');
            // Whose an event is, its text says (its sealing names the organiser), and no other word of the server's.
            for (const event of events) event.own = event.organiser === me;
            const own = await keys.own();
            const hasKey = (event) => event.key && (!own || event.key_sha384 === own.sha384);
            const copies = new Map();
            const asked = new Map();
            for (const event of events.filter((one) => one.readers === 'server' && !hasKey(one))) {
                const had = opened.get(event.id);
                if (had && had.of === textOf(event)) copies.set(event.id, had.copy);
                else asked.set(event.id, event);
            }
            const ids = [...asked.keys()];
            for (let i = 0; i < ids.length; i += AT_ONCE) {
                const got = await api('POST', '/calendar/keys', { ids: ids.slice(i, i + AT_ONCE) });
                for (const copy of got.keys) {
                    copies.set(copy.id, copy);
                    const event = asked.get(copy.id);
                    if (event && copy.key && copy.revision === event.revision) {
                        opened.set(copy.id, { of: textOf(event), copy });
                    }
                }
            }
            const now = await publicKeys([...new Set(events.filter((one) => own && one.key && !one.own
                && one.key_sha384 === own.sha384 && !knownOf(one.organiser).length).map((one) => one.organiser))]);
            return Promise.all(events.map((event) => openOne(event, own, copies.get(event.id), now)));
        }

        async function openOne(event, own, copy, now_) {
            const sheet = {
                event, words: null, copies: null, sha384: null, by: null, why: null, doubts: [], list: null,
            };
            const { text, key, sender_key: sender } = event;
            const place = placeOf(event);
            try {
                let got = null;
                if (key && own && event.key_sha384 === own.sha384) {
                    sheet.by = 'key';
                    await lookAtSender(sheet, own, now_[event.organiser]);
                    got = await keys.open('event', { text, key, sender }, place);
                } else if (copy && copy.key && copy.revision === event.revision) {
                    sheet.by = 'vault';
                    got = await keys.open('event', { text, copy: copy.key }, place);
                } else if (key && own && await keys.fromLater('event', { text, key }, place)) {
                    sheet.why = 'later';
                } else {
                    sheet.why = copy ? 'vault' : key && !own ? 'locked' : 'no_key';
                }
                if (got) Object.assign(sheet, { words: got.words, copies: got.copies, sha384: got.sha384 });
            } catch (error) {
                if (!error.why) throw error;
                sheet.why = error.why;
            }
            if (sheet.words && sheet.by === 'key') await whose(sheet, own);
            if (event.own) await openList(sheet, own);
            compare(sheet);
            return sheet;
        }
        const placeOf = (event) => ({ owner: event.organiser, subject: event.id, number: event.revision });

        // The keys somebody's events came with before in this browser, and the one this person said yes to.
        const fromName = (id) => `from ${me} ${id}`;
        const seenOf = (id) => (remember.get(fromName(id)) || {}).seen || [];
        const knownOf = (id) => [...seenOf(id), ...yesOf(id)];
        const yesOf = (id) => [(remember.get(keyName(id)) || {}).yes].filter(Boolean);
        const cameWith = (id, sha384) => remember.set(fromName(id), { seen: [...seenOf(id), sha384].slice(-8) });
        // Nothing is opened with a key only because it stands beside the event: the server could call an event Carol's
        // that Mallory sealed, and it would open. Where nothing is known of the organiser's key yet, it has to be the
        // one this page is given when it asks for the person itself. Where it is not (they have another by now, or
        // none), the event stays closed until this person wants to see it (believe).
        async function lookAtSender(sheet, own, organiser) {
            const { event } = sheet;
            if (event.own || knownOf(event.organiser).length) return;           // whose() looks at these
            const came = event.sender_key ? await keys.look(event.sender_key) : own;
            if (organiser && organiser.sha384 === came.sha384) return;
            sheet.sender = { sha384: came.sha384, fingerprint: came.fingerprint, has: Boolean(organiser) };
            throw problem('sender');
        }
        function believe({ event, sender }) {
            cameWith(event.organiser, sender.sha384);
            return readOne(event.id);
        }
        // Whose key the event's own was wrapped with. One's own event is wrapped with one's own key, always. Of anybody
        // else the first key counts as theirs, and another one later is said.
        async function whose(sheet, own) {
            const { event } = sheet;
            const { sha384, fingerprint } = event.sender_key ? await keys.look(event.sender_key) : own;
            const id = event.organiser;
            const seen = seenOf(id);
            const known = event.own ? [own.sha384] : knownOf(id);
            if (known.length && !known.includes(sha384)) {
                sheet.doubts.push({ what: 'sender', people: [id] });
                sheet.sender = { sha384, fingerprint, has: true };
            } else if (!event.own && !seen.includes(sha384)) cameWith(id, sha384);
        }

        // The organiser's own list of whom the event's key was wrapped for: { id: the hash of their key, or null }. It
        // is sealed with every text, for the same key: where that opened the text, a list there is none of, or one for
        // another key, is a doubt like one that does not open. `list_why` is why one that is there does not open; one
        // of a newer page is no doubt of the vault, and is not to be written over by mistake.
        async function openList(sheet, own) {
            const { event } = sheet;
            const { list } = event;
            if (!own) return;
            const its = list && { text: list.text, key: list.key };
            const place = list && { ...placeOf(event), number: list.number };
            if (!list || list.key_sha384 !== own.sha384) {
                if (list && await keys.fromLater('list', its, place)) sheet.list_why = 'later';
                if (sheet.by === 'key') sheet.doubts.push({ what: sheet.list_why ? 'list_later' : 'list' });
                return;
            }
            try {
                const { words, sha384 } = await keys.open('list', its, place);
                sheet.list = Object.fromEntries(words.people);
                if (words.revision !== event.revision || (sheet.sha384 && words.text !== sheet.sha384)) {
                    sheet.doubts.push({ what: 'list' });
                }
                look(sheet, `list ${event.organiser} ${event.id}`, list.number, sha384);
            } catch (error) {
                if (!error.why) throw error;
                sheet.list_why = error.why;
                sheet.doubts.push({ what: error.why === 'later' ? 'list_later' : 'list' });
            }
        }

        // The beginning of a text's hash is enough to tell it from another.
        const markOf = (sha384) => sha384.slice(0, 32);
        // A lower number than the last one seen here, or the same with another text, is an older state. `more`: what
        // else is remembered of it.
        function look(sheet, name, number, sha384, ...more) {
            const mark = markOf(sha384);
            const [last, text] = remember.get(name) || [0, null];
            const older = number < last || (number === last && text !== mark);
            if (number > last) remember.set(name, [number, mark, ...more]);
            else if (older && !doubted(sheet, 'older')) sheet.doubts.push({ what: 'older' });
        }
        const doubted = (sheet, what) => sheet.doubts.some((one) => one.what === what);
        const eventName = (event) => `event ${event.organiser} ${event.id}`;
        // An event only its people could read, and now the server can. That is remembered as it was until the person
        // says yes to it, unless they changed it themselves on another device: then their own key says so.
        function lookAtEvent(sheet) {
            const { event: e, copies } = sheet;
            const [, , was] = remember.get(eventName(e)) || [];
            const wider = was === MARK.nobody && copies === MARK.server
                && !(e.own && sheet.by === 'key' && !doubted(sheet, 'sender'));
            look(sheet, eventName(e), e.revision, sheet.sha384, wider ? was : copies);
            if (wider) sheet.doubts.push({ what: 'wider' });
        }
        function mayBeWider({ event }) {
            const [number, mark] = remember.get(eventName(event));
            remember.set(eventName(event), [number, mark, MARK.server]);
        }

        function compare(sheet) {
            const { event: e, words: w } = sheet;
            const doubt = (what, people) => sheet.doubts.push(people ? { what, people } : { what });
            const there = e.people.map((person) => person.id);
            const added = sheet.list || doubted(sheet, 'list') || doubted(sheet, 'list_later')
                ? there.filter((id) => id !== me && !Object.hasOwn(sheet.list || {}, id)) : [];
            for (const id of added) strangers.add(id);
            if (added.length && sheet.list) doubt('unlisted', added);
            if (!w) return;
            lookAtEvent(sheet);
            if (MARK[e.readers] !== sheet.copies) doubt('readers');
            const cancelled = e.state === 'cancelled' && w.state !== 'cancelled';
            if (cancelled) doubt('cancelled');
            else if (e.state !== w.state) doubt('state');
            // Where only the months are told, the server has no times to show.
            const agree = w.months ? !e.times.length && same(w.months, e.months) : same(w.times, e.times);
            if (!agree || w.all_day !== e.all_day || (!cancelled && w.vote_ends !== e.vote_ends)) doubt('times');
            if (w.people_visible !== e.people_visible) doubt('seen');
            // Which time of which series it stands for is the organiser's word: a save seals it anew, and a note is
            // opened as one of that series.
            if (w.series !== e.series || w.replaces !== e.replaces) {
                doubt('series');
                e.series = w.series;
                e.replaces = w.replaces;
            }
            // Which answers count is the organiser's word. 0 is the server's 1 where answers went along with a time.
            if (Math.max(1, e.asked_revision) !== w.asked) {
                doubt('asked');
                e.asked_revision = w.asked;
            } else if (w.asked === 1 && e.asked_revision
                && e.people.some((one) => (one.answers || []).some((its) => !its.revision))) {
                // One that went along and is of before 1 counts here until everybody is asked anew.
                doubt('asked');
                e.asked_revision = 0;
            }
            if (w.beside.length) doubt('more');
            const later = w.people && !e.own ? there.filter((id) => !w.people.includes(id)) : [];
            if (later.length) doubt('later', later);
            const left = (e.left || []).map((person) => person.id);
            const gone = (sheet.list ? Object.keys(sheet.list) : w.people || []).filter(
                (id) => !there.includes(id) && !left.includes(id));
            if (gone.length) doubt('gone', gone);
        }

        // ---- whose key ----

        const keyName = (id) => `key ${me} ${id}`;

        async function publicKeys(ids) {
            const found = {};
            if (!ids.length) return found;
            for (const one of (await api('POST', '/calendar/public-keys', { people: ids })).keys) {
                // One nobody can use is none: the others' events and keys are not held up by it.
                const key = !one.public_key ? null : await keys.look(one.public_key).catch((error) => {
                    if (!error.why) throw error;
                    return null;
                });
                found[one.id] = key && {
                    ...key, set_up: one.registered_at, flagged: one.registered_after_admin_change === true,
                };
            }
            return found;
        }

        /*
         * Whom a text is sealed for, each { id, point, sha384 } or, without a key, { id, sha384: null }.
         *
         * Where the vault can open it too (`readers`), each gets it with the key the server names, and nothing is
         * asked: a false key opens nothing there that the server cannot open anyway. Everywhere else a key goes into
         * `asks` unless this person said yes to it: for this event before (`list` is whom it was wrapped for), for
         * another one in this browser, or now (`said`). `less`: the vault could open it until now, so its list holds
         * keys nobody was asked about, and whoever has none cannot read it any more. Somebody who is in the event as
         * the server says (`there`) and not on its list is asked about whatever was said for another event: nobody but
         * the server put them there. A key that was set up after
         * somebody else changed the account is asked about for each event. A no counts for this event, until its people
         * are let in (giveKeys, which has no `list`).
         */
        async function targets(people, { list, readers, less, quiet, there = [] }, said, asks) {
            const others = people.filter((id) => id !== me);
            const found = await publicKeys(others);
            const answers = said.keys || {};
            const to = [{ id: me, sha384: (await ownKey()).sha384 }];
            const open = [];
            for (const id of others) {
                const key = found[id] || null;
                const its = key ? key.sha384 : null;
                const had = list ? list[id] : undefined;
                const kept = remember.get(keyName(id)) || {};       // { yes: a hash, or '' for "has none"; no: a hash }
                const yes = Object.hasOwn(answers, id) && answers[id] === its;
                const answered = yes || answers[id] === null;
                const unlisted = had === undefined && (there.includes(id) || strangers.has(id));
                const known = !unlisted && ((had === its && !less)
                    || (key ? kept.yes === its && !key.flagged : kept.yes === '' && !less));
                const declined = Boolean(key) && had === null && kept.no === its;
                const gets = key && (readers === 'server' || known || yes);
                to.push(gets ? { id, point: key.point, sha384: its } : { id, sha384: null });
                if (answered) strangers.delete(id);
                if (yes) remember.set(keyName(id), { yes: its || '' });
                else if (answered) remember.set(keyName(id), { ...kept, no: its });
                if (readers === 'server' || known || answered || declined || quiet) continue;
                const { fingerprint, set_up, flagged } = key || {};
                const is = !key ? 'none' : (had || its) === its && (kept.yes || its) === its ? 'new' : 'changed';
                open.push({ id, is, sha384: its, fingerprint, set_up, flagged,
                    unlisted: !unlisted ? null : list ? 'list' : 'no list' });
            }
            const asked = asks.find((ask) => ask.what === 'keys');
            if (asked) asked.people.push(...open.filter(({ id }) => !asked.people.some((one) => one.id === id)));
            else if (open.length) asks.push({ what: 'keys', people: open });
            return to.sort((a, b) => (a.id < b.id ? -1 : 1));
        }

        // What somebody answered while they had no key is the vault's word alone, and nobody is asked about it when a
        // time is taken (onlySaid). It is no more than that once the event is wrapped for a key of theirs (`to`): no
        // note of it ever comes. So what they had answered by then is remembered, as marks.
        const saidName = (event, id) => `said ${event.organiser} ${event.id} ${id}`;
        const saidMark = async (event, id, { time, number, answer: word }) => markOf(
            await keys.hashOf(JSON.stringify([event.id, id, time, number, word])));
        async function keepSaid({ event, list }, to) {
            for (const { id, answers } of event.people) {
                const gets = to.some((one) => one.id === id && one.sha384);
                if (!gets || !list || list[id] !== null || !(answers || []).length) continue;
                remember.set(saidName(event, id), { marks: await Promise.all(
                    answers.map((its) => saidMark(event, id, its))) });
            }
        }

        // ---- saving ----

        // An event as it is to be: { id, base, words, people, readers, quiet }. Asks what there is to ask of it, and
        // gives what seals it: the text and the organiser's list, as the server takes them.
        async function ready({ id, base, words, people, readers, quiet }, said, asks) {
            const event = base && base.event;
            if (base) judge(base, readers, words, said, asks);
            const less = Boolean(event) && event.readers === 'server' && readers === 'nobody';
            const to = await targets([...new Set([me, ...people])].filter((one) => !(said.out || []).includes(one)),
                { list: base && base.list, readers, less, quiet,
                    there: event ? event.people.map((one) => one.id) : [] }, said, asks);
            // Who comes into it now and gets no key: asked about once, and it is so in each event.
            const had = event && !less ? event.people.map((one) => one.id) : [];
            const without = readers !== 'nobody' ? []
                : to.filter((one) => !one.sha384 && !had.includes(one.id)).map((one) => one.id);
            const seal = async () => {
                if (event) await keepSaid(base, to);
                const number = event ? event.revision + 1 : 1;
                const savedAt = now();
                const all = to.map((person) => person.id);
                const its = base && base.words;
                const asked = !event || newTime(base, words) ? number : its.asked;
                const text = await keys.seal('event', { ...words, people: words.people_visible ? all : null, asked,
                    beside: its ? its.beside : [] }, {
                    owner: me, subject: id, number, copies: MARK[readers], savedAt,
                    people: to.filter((one) => one.sha384),
                });
                return { sha384: text.sha384, without, body: {
                    text: text.text, sender_key_sha384: text.keys[me].key_sha384,
                    copies: { shown: readers, before: event ? event.readers : null, key: text.key },
                    people: all.map((one) => ({ id: one, ...(text.keys[one] || {}) })),
                    list: await listOf(event, { id, number, sha384: text.sha384, savedAt }, to),
                    times: words.months ? [] : words.times, months: words.months, state: words.state, asked,
                    vote_ends: words.vote_ends, all_day: words.all_day, people_visible: words.people_visible,
                    // Whom this takes out, and who left meanwhile: they cannot come back by themselves. The server
                    // refuses it where somebody else is in the event by now.
                    ...(event ? { revision: event.revision, text_sha384: base.sha384 || event.text_sha384,
                        out: event.people.map((one) => one.id).filter((one) => !all.includes(one)) } : {}),
                } };
            };
            return Object.assign(seal, { idle: Boolean(event) && standsSo(base, words, readers, to) });
        }
        // Whether the event of `base` stands already as it is to be saved: the same words for the same readers, and the
        // same people with it under the same keys. Only where this page has opened it and nothing about it is in doubt.
        function standsSo({ event, words: its, by, list, doubts }, words, readers, to) {
            return by === 'key' && Boolean(its && list) && !doubts.length && readers === event.readers
                && Object.keys(words).every((name) => same(words[name], its[name]))
                && same(to.map((one) => one.id), event.people.map((one) => one.id).sort())
                && to.every((one) => list[one.id] === one.sha384);
        }
        async function listOf(event, { id, number, sha384, savedAt }, to) {
            const { list = null } = event || {};
            const its = list ? list.number + 1 : 1;
            const words = { revision: number, text: sha384, people: to.map((one) => [one.id, one.sha384]) };
            const { text, keys: { [me]: ownWrap } } = await keys.seal('list', words, {
                owner: me, subject: id, number: its, copies: 0, savedAt, people: [{ id: me }],
            });
            return { text, number: its, own_key: ownWrap, before: list && list.text_sha384 };
        }

        // What has to be asked of a change of `base`, whoever is in it.
        function judge(base, readers, words, said, asks) {
            if (doubted(base, 'readers')) throw problem('readers');
            if (base.why === 'locked') throw problem('locked');
            const { event } = base;
            const lost = !base.words || doubted(base, 'older');
            if ((lost || base.list_why) && !said.over) {
                asks.push({ what: 'over', why: base.why || (lost ? 'older' : `list ${base.list_why}`) });
            }
            if (event.readers === 'server' && readers === 'nobody' && !said.fewer) asks.push({ what: 'fewer' });
            if (doubted(base, 'wider') && readers === 'server' && !said.wider) asks.push({ what: 'wider' });
            if (event.people.length > 1 && event.people_visible !== words.people_visible && !said.seen) {
                asks.push({ what: words.people_visible ? 'shown' : 'hidden' });
            }
        }

        /*
         * One save. `plan(base, said, asks)` gives the event as it is to be, as ready() takes it, with the events that
         * go with the save (`drops`) and its series as that is to be (`series`). `wish` says what is wanted, so that a
         * save whose answer was lost is known again: is it there, it is not sent twice, and what was changed since is
         * saved over it.
         */
        async function put(id, base, wish, plan, said, again = false) {
            await ownKey();
            const lost = unsure.get(id);
            if (lost) {
                const there = await stored(id, lost.sha384);
                if (there && lost.wish === wish) return done(id, there.revision, lost.sha384, lost.copies);
                if (there) [base] = await open([there]);
                unsure.delete(id);
            }
            const asks = [];
            const to = plan(base, said, asks);
            const seal = await ready({ id, base, ...to }, said, asks);
            const sealSeries = to.series && !base ? await ready(to.series, said, asks) : null;
            if (asks.length) return { asks };
            // Nothing is changed, so nothing is sent: it would only be written once more as it is.
            if (seal.idle && !(to.drops || []).length && !to.takes) {
                changed(id);
                return { id, told: {}, without: [] };
            }
            const { body, sha384, without } = await seal();
            const copies = MARK[to.readers];
            if (sealSeries) Object.assign(body, {
                series: { id: to.series.id, ...(await sealSeries()).body }, replaces: to.words.replaces,
            });
            let told;
            try {
                ({ told } = base ? await api('PUT', `/calendar/events/${id}`, { ...body, drops: to.drops || [],
                    takes: to.takes || null }) : await api('POST', '/calendar/events', { ...body, id }));
            } catch (error) {
                const asked = refused(error, said);
                if (asked) return asked;
                if (error.reason === 'keys_changed' && !(error.people || []).includes(me) && !again) {
                    return put(id, base, wish, plan, said, true);
                }
                if (error.status) throw error;
                // It stays unsure where it is not there: it may still be on its way.
                unsure.set(id, { sha384, wish, copies });
                if (!await stored(id, sha384)) throw error;
            }
            return { ...done(id, base ? base.event.revision + 1 : 1, sha384, copies), told, without };
        }
        // The event, where the server has the text of a save that got no answer.
        async function stored(id, sha384) {
            let got;
            try {
                got = await api('POST', '/calendar/read', { ids: [id] });
            } catch (error) {
                throw problem('unknown', error);
            }
            return got.events.find((event) => event.text_sha384 === sha384);
        }
        function done(id, revision, sha384, copies) {
            unsure.delete(id);
            remember.set(eventName({ organiser: me, id }), [revision, markOf(sha384), copies]);
            changed(id);
            return { id };
        }
        // Who cannot be in the event any more comes back as a question.
        function refused(error, said) {
            const what = { not_invited: 'out', has_left: 'left' }[error.reason];
            const people = (error.people || []).filter((id) => !(said.out || []).includes(id));
            return what && people.length ? { asks: [{ what, people }] } : null;
        }

        /*
         * `draft`: { id, base, title, text, place, icon, when, state, vote_ends, people_visible, may_propose, people,
         * readers, months, series, quiet, takes }. `base` is the sheet it changes; `series` is { sheet, start } for an event
         * that is to stand for one time of a series. `quiet` asks nothing about keys, and gives none where there is a
         * question. `takes`: { person, number }, whose suggestion of this time is taken, and the number of the answer it
         * came with; they are not asked again. With the answer comes who was told: { told: { invited, changed, ... } },
         * where one came, and `without`: who came into it now and cannot read it, also where nothing was asked.
         */
        function save(draft, said = {}) {
            const { id, base = null, people, readers, quiet, series, takes } = draft;
            const wish = JSON.stringify({ ...draft, base: null, series: series ? series.start : null });
            return put(id, base, wish, (now_, answers, asks) => ({
                ...written(draft, now_, answers, asks), people, readers, quiet,
                takes: takes && !(answers.out || []).includes(takes.person) ? takes : null,
                series: series && {
                    ...asIs(series.sheet), words: withTime(series.sheet.words, series.start, ON_ITS_OWN),
                },
            }), said);
        }
        const asIs = (sheet) => ({
            id: sheet.event.id, base: sheet, readers: sheet.event.readers,
            people: sheet.event.people.map((one) => one.id),
        });

        // The first and the last month of `times`, as the server counts them.
        function monthsOf(times) {
            const month = (seconds) => Number(new Date(seconds * 1000).toISOString().slice(0, 7).replace('-', ''));
            return [month(times[0][0]), month(Math.max(...times.map((time) => time[1])))];
        }

        // Whether a new event for a time of a series is at that very time, as app/core/calendar.py _is_moved sees it.
        const isThatTime = ({ state, months, when }, times, { sheet, start }) => state === 'planned' && !months
            && Boolean(when[0].allDay) === sheet.words.all_day && times.length === 1
            && sheet.words.times.some((time) => time[0] === start && same(times[0].slice(0, 2), time.slice(0, 2)));
        // The words of a draft, and which events of its series go. The times stay as they are saved while nobody
        // changed when it is.
        function written(draft, base, said, asks) {
            const had = base && base.words;
            const moved = new Map((base && base.event.moved) || []);
            const untouched = had && same(draft.when, had.when)
                && (draft.state === had.state || draft.state === 'cancelled');
            const when = draft.when.map(spelt);
            if (draft.state === 'vote' && !untouched) when.sort((a, b) => timesOf([a])[0][0] - timesOf([b])[0][0]);
            const times = untouched ? had.times : timesOf(when, new Set(moved.keys()));
            if (had && !untouched && !said.times && !agrees(had)) asks.push({ what: 'times' });
            const kept = new Set(times.filter((time) => time[2] === ON_ITS_OWN).map((time) => time[0]));
            const drops = [...moved].filter(([start]) => !kept.has(start)).map(([, event]) => event);
            if (drops.length && !said.back) asks.push({ what: 'back', count: drops.length });
            const its = draft.series;
            const part = base ? base.event
                : { series: its ? its.sheet.event.id : null, replaces: its ? its.start : null };
            return { drops, words: {
                title: draft.title, text: draft.text, place: draft.place, icon: draft.icon || '', when, times,
                months: !draft.months ? null : untouched ? draft.months : monthsOf(times),
                all_day: Boolean(when[0].allDay), people_visible: draft.people_visible, may_propose: draft.may_propose,
                state: draft.state, vote_ends: draft.state === 'vote' ? draft.vote_ends : null,
                series: part.series, replaces: part.replaces,
                // To which revisions of the series an answer went along with this one time: from the one since which
                // they count there to the one there is now. To none where the event is at another time, or where the
                // text that said so cannot be opened: then everybody is asked anew.
                along: had ? had.along : its && isThatTime(draft, times, its)
                    ? [its.sheet.words.asked, its.sheet.event.revision] : null,
            } };
        }

        /*
         * Whose answers do not count any more once the event of `sheet` is saved with `when`, `months` and `people` as a
         * draft has them: it gets a time it did not have, and the server asks them again (app/core/calendar.py
         * _asks_again). `one`: that time of a series, as [start, end], gets an event of its own, which takes the
         * answers along where it stays at that time; `after`: the series is cut there, and goes on as a new one, which
         * takes none.
         */
        function askedAgain(sheet, { when, months = null, people }, { one = null, after = null } = {}) {
            const { event, words } = sheet;
            const about = (time) => time === ALL || (one !== null ? time === one[0] : after === null || time >= after);
            const answered = event.people.filter((person) => person.id !== event.organiser && people.includes(person.id)
                && person.answers.some((its) => its.revision >= event.asked_revision && about(its.time)));
            if (one !== null || after !== null) {
                const stays = one !== null && !months && Boolean(when[0].allDay) === event.all_day
                    && same(timesOf(when.map(spelt)).map((time) => time.slice(0, 2)), [one.slice(0, 2)]);
                return stays ? [] : answered.map((person) => person.id);
            }
            if (words && same(when, words.when) && same(months, words.months)) return [];
            const times = timesOf(when.map(spelt), new Set((event.moved || []).map(([start]) => start)));
            const other = newTime(sheet, { times, months, all_day: Boolean(when[0].allDay) });
            return other ? answered.map((person) => person.id) : [];
        }
        // Whether an event gets a time it did not have. By its own text: the server, which holds a page to the same as
        // far as it is told the times, could name others (app/core/calendar.py _asks_again). Where the text cannot be
        // opened nobody here knows what they answered to, so they are asked anew.
        function newTime({ words: its }, { times, months, all_day }) {
            if (!its) return true;
            const had = new Set(its.times.filter(([, , what]) => what === TAKES_PLACE).map(([a, b]) => `${a} ${b}`));
            return all_day !== its.all_day || Boolean(months) !== Boolean(its.months)
                || (its.times.length ? times.some(([a, b, what]) => what === TAKES_PLACE && !had.has(`${a} ${b}`))
                    : !same(monthsOf(times), its.months));
        }

        /*
         * How many are told when the event of `sheet` is saved so: those in it, where something that is still to come
         * goes to another time (app/core/calendar.py _news). Takes what askedAgain() takes.
         */
        function toldOf(sheet, { when, months = null, people }, { one = null, after = null } = {}) {
            const { event, words } = sheet;
            const others = event.people.filter(({ id }) => id !== event.organiser && people.includes(id)).length;
            const at = Date.now() / 1000;
            const ahead = (times) => times.filter(([start, , what = TAKES_PLACE]) => what === TAKES_PLACE && start > at)
                .map(([start, end]) => `${start} ${end}`).sort();
            if (!others || (words && one === null && after === null && same(when, words.when)
                && same(months, words.months))) return 0;
            const own = new Set(one === null && after === null ? (event.moved || []).map(([start]) => start) : []);
            const times = timesOf(when.map(spelt), own);
            const has = months ? [String(months)] : ahead(times);
            const had = one !== null ? ahead([one.slice(0, 2)])
                : event.times.length ? ahead(event.times) : [String(event.months)];
            const all_day = Boolean(when[0].allDay);
            const other = all_day !== event.all_day || Boolean(months && newTime(sheet, { times, months, all_day }));
            if (after !== null ? !has.length : same(had, has) && !(other && has.length)) return 0;
            return others;
        }
        // Another time stands in the note of this answer, and it can be taken: also where the organiser kept the time.
        const isSuggested = ({ suggestion }) => suggestion === 'made' || suggestion === 'kept';
        /*
         * Whose suggestion the draft of an event takes, with the number of the answer it came with: { person, number },
         * or null. `notes`: what notes() found.
         */
        function takesOf(sheet, { when, months = null, state = 'planned', people }, notes) {
            const times = timesOf(when.map(spelt));
            if (months || state !== 'planned' || times.length !== 1) return null;
            const its = notes.find((note) => note.proposes && !note.differs && people.includes(note.person)
                && same(note.proposes, times[0].slice(0, 2)) && sheet.event.people.some(({ id, answers }) =>
                id === note.person && answers.some((one) => one.time === ALL && one.number === note.number
                    && isSuggested(one) && one.revision >= sheet.event.asked_revision)));
            return its ? { person: its.person, number: its.number } : null;
        }
        // What was suggested to an event, read only where the vault says that something was.
        const suggested = async (sheet) => (sheet.event.own && sheet.event.people.some(({ answers }) =>
            answers.some(isSuggested)) ? notes(sheet).catch(() => []) : []);

        // The draft that saves a sheet as it is, with `changes`.
        function draftOf(sheet, changes = {}) {
            const { words } = sheet;
            if (!words) throw problem(sheet.why === 'locked' ? 'locked' : 'unopened');
            const { title, text, place, icon, when, state, vote_ends, people_visible, may_propose, months } = words;
            return { ...asIs(sheet), title, text, place, icon, when, state, vote_ends, people_visible, may_propose,
                months, ...changes };
        }

        // The words of a series whose time `start` is left out, has an event of its own, or takes place again.
        function withTime(words, start, what) {
            const its = words && words.times.find((time) => time[0] === start);
            if (!its) throw problem('unopened');
            if (!workable(words)) throw problem('strange');
            // Taken out on another page meanwhile: what people answered since was not to it.
            if (what === ON_ITS_OWN && its[2] !== TAKES_PLACE) throw problem('left_out');
            const [entered] = words.when;
            const day = dayOf(entered, start);
            const without = (entered.without || []).filter((one) => one !== day);
            return { ...words, when: [spelt({ ...entered, without: what === LEFT_OUT ? [...without, day] : without })],
                times: words.times.map((time) => (time[0] === start ? [time[0], time[1], what] : time)) };
        }
        const dayOf = (entered, start) => (entered.allDay ? new Date(start * 1000).toISOString().slice(0, 10)
            : T.local(start * 1000, entered.zone).day);
        // A series cut at its time `start`: { before, after }, the draft that leaves the old one with what comes before
        // it (null when nothing does) and what a new one from there on is entered as.
        function split(sheet, start) {
            if (!sheet.words || !workable(sheet.words)) throw problem(sheet.words ? 'strange' : 'unopened');
            const [entered] = sheet.words.when;
            const at = dayOf(entered, start);
            const { before, after } = T.cut(entered.rule, entered.day, at);
            const without = entered.without || [];
            return {
                before: before && draftOf(sheet, { when: [
                    { ...entered, rule: before, without: without.filter((day) => day < at) }] }),
                after: { ...entered, ...after, without: without.filter((day) => day >= at) },
            };
        }

        // One time of a series does not take place, whether it had an event of its own or not; or it does again.
        const setTime = (sheet, start, what, said = {}) => put(sheet.event.id, sheet, JSON.stringify([start, what]),
            (base) => ({ ...asIs(base), words: withTime(base.words, start, what),
                drops: (base.event.moved || []).filter((one) => one[0] === start).map((one) => one[1]) }), said);

        // The event's key for people in it who have none that opens it, over the text this page has opened. Nothing but
        // the organiser's list is sealed anew.
        async function giveKeys(sheet, ids, said = {}) {
            const { event } = sheet;
            if (sheet.by !== 'key' || !sheet.list) return save(draftOf(sheet), said);
            if (doubted(sheet, 'readers')) throw problem('readers');
            const asks = [];
            const all = await targets(ids, { list: null, readers: event.readers }, said, asks);
            if (asks.length) return { asks };
            const to = all.filter((one) => one.id !== me && one.sha384);
            if (!to.length) return { id: event.id };
            await keepSaid(sheet, to);
            const wraps = await keys.again('event', { text: event.text, key: event.key, sender: event.sender_key },
                placeOf(event), to);
            const hashes = { ...sheet.list, ...Object.fromEntries(to.map((one) => [one.id, one.sha384])) };
            const listed = event.people.map(({ id }) => ({ id, sha384: hashes[id] || null }))
                .sort((a, b) => (a.id < b.id ? -1 : 1));
            await api('POST', `/calendar/events/${event.id}/people`, {
                revision: event.revision, text_sha384: sheet.sha384, sender_key_sha384: (await ownKey()).sha384,
                copies: { shown: event.readers }, people: to.map(({ id }) => ({ id, ...wraps[id] })),
                list: await listOf(event, {
                    id: event.id, number: event.revision, sha384: sheet.sha384, savedAt: now(),
                }, listed),
            });
            changed(event.id);
            return { id: event.id };
        }

        // Cancelled for everybody at once, by the vault; then in the organiser's own words where they can be sealed. A
        // series takes along the events that stand for its times: all of them are cancelled before the first is saved,
        // as saving has a limit for the hour and cancelling none but for the minute, which is waited for.
        async function cancel(sheet, said = {}) {
            const { event, words } = sheet;
            const moved = (event.moved || []).map(([, id]) => id);
            for (const id of event.state === 'cancelled' ? moved : [event.id, ...moved]) {
                await patient(() => api('POST', `/calendar/events/${id}/cancel`), {});
                changed(id);
            }
            for (const id of moved) {
                const got = await cancel(await readOne(id), said);
                if (got.asks) return got;
            }
            if (!words || sheet.list_why === 'later' || doubted(sheet, 'readers') || !await keys.own()) {
                return { id: event.id, by: 'vault' };
            }
            if (words.state === 'cancelled') return { id: event.id };
            return save(draftOf(sheet, { state: 'cancelled', vote_ends: null, quiet: true }),
                { ...said, over: true, wider: true });
        }

        // Gone for everybody. One that stands for a time of a series goes with a save of the series, which leaves that
        // time out.
        async function remove(sheet, said = {}) {
            const { event } = sheet;
            if (event.series) return setTime(await readOne(event.series), event.replaces, LEFT_OUT, said);
            await api('DELETE', `/calendar/events/${event.id}`);
            changed(event.id);
            return { id: event.id };
        }

        // ---- the invited ----

        /*
         * `answer`: { answer, time, text, proposes }. Whoever has a key writes a sealed note with it, also an empty
         * one, so that the answer is theirs. Who can open the note is what the event's own text says.
         */
        async function answer(sheet, { answer: word, time = ALL, text = '', proposes = null }, said = {}) {
            const { event } = sheet;
            if (sheet.why === 'locked') throw problem('locked');
            const own = await keys.own();
            const organiser = own && (await publicKeys([event.organiser]))[event.organiser];
            let note = null;
            if (organiser) {
                if (!sheet.words) throw problem('unopened');
                if (doubted(sheet, 'readers')) throw problem('readers');
                const sender = event.sender_key ? await keys.look(event.sender_key) : null;
                const came = sender && sender.sha384;
                if (doubted(sheet, 'sender') && !knownOf(event.organiser).includes(came)) {
                    if (said.organiser !== came) {
                        return { asks: [{ what: 'organiser', person: event.organiser, came: true,
                            key: came === organiser.sha384 ? organiser : sender }] };
                    }
                    cameWith(event.organiser, came);
                }
                if (doubted(sheet, 'wider')) {
                    if (!said.wider) return { asks: [{ what: 'wider' }] };
                    mayBeWider(sheet);
                }
                const known = event.readers === 'server' || came === organiser.sha384 || (!came && !text && !proposes)
                    || ((remember.get(keyName(event.organiser)) || {}).yes === organiser.sha384
                        && !organiser.flagged);
                if (!known && said.organiser !== organiser.sha384) {
                    return { asks: [{ what: 'organiser', person: event.organiser, key: organiser }] };
                }
                if (!known) remember.set(keyName(event.organiser), { yes: organiser.sha384 });
                const number = event.mine.answers + 1;
                const made = await keys.seal('note', {
                    answer: word, time, revision: event.revision, to: toOf(sheet.words, time), text, proposes,
                }, {
                    owner: me, subject: event.id, number, copies: sheet.copies, savedAt: now(),
                    people: [{ id: event.organiser, point: organiser.point }, { id: me }],
                });
                note = {
                    text: made.text, number, organiser_key: made.keys[event.organiser], own_key: made.keys[me],
                    copies: { shown: event.readers, key: made.key },
                };
            } else if (text || proposes) {
                throw problem('no_note');
            }
            // That the note suggests another time is said to the server too, which tells the organiser; which one, the
            // note alone says.
            let told;
            try {
                ({ told } = await api('PUT', `/calendar/events/${event.id}/answer`, {
                    revision: event.revision, text_sha384: sheet.sha384 || event.text_sha384, answer: word, time, note,
                    suggests: Boolean(proposes),
                }));
            } catch (error) {
                // They have a key by now, and this page does not have it open.
                if (error.reason === 'note_needed' && !own) throw problem('locked', error);
                if (error.status || !await arrived(event, word, time)) throw error;
            }
            changed(event.id);
            return { id: event.id, told };
        }
        // Whether the server has an answer to which none came.
        async function arrived(event, word, time) {
            let got;
            try {
                got = await api('POST', '/calendar/read', { ids: [event.id] });
            } catch (error) {
                throw problem('unknown', error);
            }
            const mine = got.events.flatMap((one) => one.people).find((person) => person.id === me);
            return Boolean(mine) && mine.answers.some((one) => one.answer === word && one.time === time
                && one.number > event.mine.answers);
        }

        /*
         * What was written to the answers, for the organiser all of it, for anybody else their own: { person, time,
         * number, answer, text, proposes, why, differs }. `differs`: the note says something else than the vault does,
         * or was answered to something else. `unproved`: it was written with another key than the organiser's list has
         * for them, so that they wrote it is the server's word alone, as it is of somebody who had no key yet when the
         * event was saved. `older`: this page has seen a later one. Each is held against the answer in the event, which
         * is the one that is shown and counted; `why` is 'other' where the note came with another answer than that, and
         * one of the two has to be read again. Where the organiser took the time a note suggests,
         * the answer is a yes that no note has: the event must have that time then.
         */
        async function notes(sheet) {
            const path = `/calendar/events/${sheet.event.id}/notes`;
            const found = [];
            for (let after = null, first = true; first || after; first = false) {
                const got = await api('GET', after ? `${path}?after=${after}` : path);
                found.push(...got.notes);
                after = got.more;
            }
            const own = await keys.own();
            const read_ = await Promise.all(found.map((note) => openNote(sheet, note, own)));
            for (const [i, note] of read_.entries()) {
                if (note.why) continue;
                const ends = found[i].text.slice(-64);          // of its sealed text: no other has the same
                const which = `${sheet.event.id} ${note.person} ${note.time}`;
                const had = answered.get(which) || { number: 0 };
                note.older = note.number < had.number || (note.number === had.number && ends !== had.ends);
                if (!note.older) answered.set(which, { number: note.number, ends });
            }
            return read_;
        }
        // From the start of the first of an event's times to the latest end.
        const spanOf = ({ times }) => [times[0][0], times.reduce((last, [, end]) => Math.max(last, end), 0)];
        // What an answer to `time` is to: that time, or for all of them where they begin and end.
        const toOf = (words, time) => (time === ALL ? spanOf(words)
            : words.times.find(([start]) => start === time).slice(0, 2));
        /*
         * Whether the times of an event contradict what a note says it was to, `said`. A later save that asks nobody
         * again can only take times away, so all that are left lie within, also the one of an event that the answer went
         * `along` with; a time of a series that has been cut is not there any more.
         */
        function isOther(its, revision, said, along) {
            const { time, to } = said;
            const same_ = !along && said.revision === revision;
            if (time !== ALL) {
                const now_ = its.times.find(([start]) => start === time);
                return now_ ? !same(now_.slice(0, 2), to) : same_;
            }
            if (same_) return !same(to, spanOf(its));
            return its.times.some(([start, end, what]) => what === TAKES_PLACE && (start < to[0] || end > to[1]));
        }
        const answerOf = ({ people }, id, time) => ((people.find((one) => one.id === id) || {}).answers || [])
            .find((one) => one.time === time);
        /*
         * Before the time `start` of a vote is taken: whose vote on it is the vault's word alone, because the note says
         * something else, cannot be opened, or is not there although they have a key. Of somebody without a key, as the
         * organiser's own list says, there is never more than the vault's word; without that list nobody is one. That
         * stays so for what they answered before the event was wrapped for a key of theirs. A note under a key they set
         * up since the list was made tells no less than none, so nobody is asked about it either.
         */
        async function onlySaid(sheet, start) {
            const { event, list } = sheet;
            const all = await notes(sheet);
            const valid = (its) => Boolean(its) && its.revision >= event.asked_revision;
            const out = [];
            for (const { id } of event.people.filter((one) => one.id !== event.organiser)) {
                const its = [start, ALL].map((time) => answerOf(event, id, time)).find(valid);
                if (!its) continue;
                const note = all.find((one) => one.person === id && one.time === its.time);
                const keyless = Boolean(list) && list[id] === null;
                const { marks = [] } = (!note && !keyless && remember.get(saidName(event, id))) || {};
                if (note ? note.why || note.differs || note.older || (note.unproved && !keyless)
                    : !keyless && !marks.includes(await saidMark(event, id, its))) out.push(id);
            }
            return out;
        }
        async function openNote(sheet, note, own) {
            const { event, words: its } = sheet;
            const { person, time, answer: word } = note;
            const out = { person, time, number: note.number, answer: word, text: null, proposes: null, why: null,
                differs: false, unproved: false, older: false };
            const { text, key, sender_key: sender } = note;
            const at = (subject) => ({ owner: person, subject, number: note.number });
            if (!own) return { ...out, why: 'locked' };
            const shown = answerOf(event, person, time);
            if (!shown || shown.number !== note.number) return { ...out, why: 'other' };
            if (note.key_sha384 !== own.sha384) {
                const later = key && await keys.fromLater('note', { text, key }, at(event.id));
                return { ...out, why: later ? 'later' : 'no_key' };
            }
            try {
                const as = (subject) => keys.open('note', { text, key, sender }, at(subject));
                // Of an event that stands for a time of a series, an answer that was given in the series went along. It
                // is about that time, so it is none to the event once it is at another one.
                let along = false;
                const { words, copies } = await as(event.id).catch((error) => {
                    if (!event.series || !error.why) throw error;
                    along = true;
                    return as(event.series).catch(() => { throw error; });
                });
                const only = its && its.times.length === 1 ? its.times[0] : null;
                const counts = note.revision >= event.asked_revision;
                const about = !along ? words.time === time
                    : time === ALL && [ALL, event.replaces].includes(words.time);
                // What they answered to, as they saw it.
                const other = counts && note.suggestion !== 'taken' && Boolean(its)
                    && isOther(its, event.revision, words, along);
                const unproved = event.own
                    && (sheet.list || {})[person] !== (await keys.look(note.sender_key)).sha384;
                const taken = note.suggestion === 'taken';
                // It was to the series as that was when the event was made, and since it had asked last. A suggestion
                // can have been taken in the series itself, which asked everybody anew with that.
                const before = Boolean(along && its && its.along) && words.revision <= its.along[1];
                const went = before && words.revision >= its.along[0];
                // Whoever cannot read the event any more has nothing to hold the time that was taken against: only that
                // they suggested one.
                const agrees_ = taken ? word === 'yes' && (along ? before || !its : words.revision < note.revision)
                        && (its ? Boolean(only) && same(only.slice(0, 2), words.proposes) : Boolean(words.proposes))
                    : same([words.answer, Boolean(words.proposes)], [word, isSuggested(note)])
                        && (!along ? words.revision === note.revision
                            // Once everybody was asked anew, none that went along counts.
                            : !counts || !its
                                || (went && its.asked === 1 && Boolean(only) && only[0] === event.replaces));
                const isShown = same([shown.answer, shown.revision, shown.suggestion || null],
                    [word, note.revision, note.suggestion || null]);
                const differs = !isShown || !agrees_ || !about || other || copies !== MARK[note.readers];
                return { ...out, text: words.text, proposes: words.proposes, differs, unproved };
            } catch (error) {
                if (!error.why) throw error;
                return { ...out, why: error.why };
            }
        }

        // ---- calendar files (static/js/calendar_files.js) ----

        // Which of `events`, as a file gives them, this person has already: an event of their own with the same title
        // and a time that begins when the file's does. So a file can be brought in again, and only the rest is new.
        async function there(events, about = {}) {
            const starts = events.map((event) => timesOf(event.when)[0][0]);
            const has = new Map();                      // start -> the titles there
            const all = [...new Set(starts)];
            for (let i = 0; i < all.length; i += FILE_AT_ONCE) {
                const { ids } = await patient(() => api('POST', '/calendar/own', {
                    starts: all.slice(i, i + FILE_AT_ONCE) }), about);
                for (const { words } of await readAll(ids, about)) {
                    for (const [start] of words ? words.times : []) {
                        if (!has.has(start)) has.set(start, new Set());
                        has.get(start).add(words.title);
                    }
                }
            }
            return events.map((event, i) => Boolean(has.get(starts[i]) && has.get(starts[i]).has(event.title)));
        }
        const mineAll = async (about = {}) => readAll(
            (await patient(() => api('POST', '/calendar/own', {}), about)).ids, about);
        // `told(n, of)`: how far it is; `stopped()`: true ends it, with an Error whose `why` is 'stopped'.
        async function readAll(ids, about) {
            const out = [];
            for (let i = 0; i < ids.length; i += AT_ONCE) {
                if (about.told) about.told(out.length, ids.length);
                out.push(...await patient(() => read(ids.slice(i, i + AT_ONCE)), about));
            }
            return out;
        }
        const wait = (ms) => new Promise((go) => { setTimeout(go, ms); });
        // A request that is one of many: it waits where the server says there were too many, for as long as it says.
        async function patient(work, { stopped = () => false }) {
            for (let tries = 1; ; tries += 1) {
                if (stopped()) throw problem('stopped');
                try {
                    return await work();
                } catch (error) {
                    if (![429, 503].includes(error.status) || tries === 8) throw error;
                    for (let left = Math.min(error.retryAfterMs || 5000, 65000); left > 0 && !stopped(); left -= 250) {
                        await wait(250);
                    }
                }
            }
        }

        /*
         * Saves `events` of a file as this person's own, each { title, text, place, when, free }. They have no icon,
         * and nobody is invited. They go to the server up to 20 at once, all of them or none. A request whose answer
         * was lost is sent again as it is, which saves nothing twice. { in: how many came in, out: [{ event, says }], stopped,
         * error }, where `error` is why the rest was left. `about`: { readers, told, stopped }.
         */
        async function bringIn(events, about) {
            const { readers, told = () => {}, stopped = () => false } = about;
            const got = { in: 0, out: [], stopped: false, error: null };
            async function sealed(event) {
                const id = crypto.randomUUID();
                const { words } = written({ ...event, state: 'planned', people_visible: true, may_propose: true },
                    null, {}, []);
                const { body } = await (await ready({ id, words, people: [], readers }, {}, []))();
                return { event, size: JSON.stringify(body).length, body: { ...body, id,
                    shows_as: event.free ? 'free' : 'busy' } };
            }
            async function send(some) {
                const body = { events: some.map((one) => one.body) };
                for (let tries = 1; ; tries += 1) {
                    try {
                        // Once its answer was lost it is asked for until the server says what became of it.
                        const began = performance.now();
                        await patient(() => api('POST', '/calendar/events/bring-in', body),
                            tries === 1 ? { stopped } : {});
                        got.in += some.length;
                        // The server works for others too: a rest as long as the work was.
                        await wait(Math.min(performance.now() - began, 2000));
                        return;
                    } catch (error) {
                        if (error.why === 'stopped') {
                            got.stopped = true;
                            return;
                        }
                        if ((!error.status || error.status >= 500) && tries < 5) {
                            await wait(1000 * tries);
                            continue;
                        }
                        if (error.status !== 422 || error.reason === 'full') throw error;
                        if (some.length === 1) {
                            got.out.push({ event: some[0].event, says: error.message });
                            return;
                        }
                        // One of them is refused: the halves show which.
                        const half = Math.ceil(some.length / 2);
                        await send(some.slice(0, half));
                        await send(some.slice(half));
                        return;
                    }
                }
            }
            await ownKey();
            let next = [];
            let size = 0;
            try {
                for (const event of events) {
                    if (stopped()) got.stopped = true;
                    if (got.stopped) break;
                    const one = await sealed(event);
                    if (next.length === BRING_AT_ONCE || (next.length && size + one.size > MOST_SENT)) {
                        await send(next);
                        [next, size] = [[], 0];
                        told(got.in + got.out.length, events.length);
                    }
                    next.push(one);
                    size += one.size;
                }
                if (next.length && !got.stopped) await send(next);
            } catch (error) {
                got.error = error.why || error.status ? error : problem('unknown', error);
            }
            changed(null);
            return got;
        }

        // ---- the person's own kinds of events (static/js/calendar_kinds.js) ----

        const ownPlace = (number) => ({ owner: me, subject: me, number });
        // { book, words, sha384, why, doubts }: the server's part of the person's calendar, and the encrypted one.
        async function kinds() {
            const book = await api('GET', '/calendar/book');
            const sheet = { book, words: null, sha384: null, why: null, doubts: [] };
            const [last] = remember.get(`own ${me}`) || [0];
            if (!book.text) {
                sheet.words = { kinds: [], of: {} };
                if (last > book.revision) sheet.doubts.push({ what: 'older' });
                return sheet;
            }
            const own = await keys.own();
            if (!own) return { ...sheet, why: 'locked' };
            if (book.key_sha384 !== own.sha384) {
                const later = await keys.fromLater('own', { text: book.text, key: book.key }, ownPlace(book.revision));
                return { ...sheet, why: later ? 'later' : 'no_key' };
            }
            try {
                const got = await keys.open('own', { text: book.text, key: book.key }, ownPlace(book.revision));
                Object.assign(sheet, { words: got.words, sha384: got.sha384 });
                look(sheet, `own ${me}`, book.revision, got.sha384);
            } catch (error) {
                if (!error.why) throw error;
                sheet.why = error.why;
            }
            return sheet;
        }
        /*
         * Saves what `change(words)` makes of them, and gives what is there then. Another page of theirs may have saved
         * meanwhile: the change is then made of that. What cannot be opened here, or is an older state than this page
         * has seen, is written over only with `over`.
         */
        async function keepKinds(change, over = false) {
            await ownKey();
            for (let tries = 1; ; tries += 1) {
                const sheet = await kinds();
                const lost = !sheet.words || doubted(sheet, 'older');
                if (lost && !over) throw problem('kinds');
                const next = await living(change(sheet.words || { kinds: [], of: {} }));
                const number = sheet.book.revision + 1;
                const sealed = await keys.seal('own', next, {
                    ...ownPlace(number), copies: 0, savedAt: now(), people: [{ id: me }],
                });
                try {
                    await api('PUT', '/calendar/book', {
                        revision: sheet.book.revision, text_sha384: sheet.book.text_sha384, text: sealed.text,
                        own_key: sealed.keys[me],
                    });
                } catch (error) {
                    if (error.reason === 'changed' && tries < 3) continue;
                    if (error.status) throw error;
                    const there = await kinds().catch(() => null);          // no answer came: is it there?
                    if (!there || there.book.text_sha384 !== sealed.sha384) throw error;
                }
                remember.set(`own ${me}`, [number, markOf(sealed.sha384)]);
                return { ...sheet, words: next, sha384: sealed.sha384, why: null, doubts: [],
                    book: { ...sheet.book, revision: number, text_sha384: sealed.sha384 } };
            }
        }
        // The words, ordered, without events that are gone. Of many a part is asked for each time, another by chance.
        async function living({ kinds: all, of }) {
            const ids = Object.keys(of).sort();
            const from = Math.floor(Math.random() * ids.length);
            const some = [...ids.slice(from), ...ids.slice(0, from)].slice(0, AT_ONCE);
            const gone = new Set();
            if (some.length) {
                try {
                    const got = await api('POST', '/calendar/read', { ids: some });
                    const there = new Set([...got.events.map((event) => event.id), ...got.more]);
                    for (const id of some) if (!there.has(id)) gone.add(id);
                } catch (_) { /* then with a later save */ }
            }
            return { kinds: all, of: Object.fromEntries(ids.filter((id) => !gone.has(id)).map((id) => [id, of[id]])) };
        }

        const tell = (method, what) => async (id, body) => {
            await api(method, `/calendar/events/${id}/${what}`, body);
            changed(id);
            return { id };
        };

        return Object.freeze({
            read, readOne, open, save, askedAgain, toldOf, takesOf, suggested, draftOf, split, setTime, giveKeys,
            cancel, remove, answer, notes, onlySaid,
            kinds, keepKinds, there, mineAll, bringIn,
            leave: tell('POST', 'leave'),
            comeBack: tell('POST', 'come-back'),
            wayBack: tell('PUT', 'way-back'),                           // { person, open }: somebody who left
            keepTime: tell('PUT', 'keep-time'),         // { person, number }: whose answer suggests another time
            // Every event of one person is left, some at a time; how many they were.
            leaveAll: async (organiser) => {
                for (let count = 0; ;) {
                    const got = await api('POST', '/calendar/leave-all', { organiser });
                    count += got.left;
                    if (!got.more) return count;
                }
            },
            keepMine: tell('PUT', 'mine'),                              // { shows_as, reminder_minutes }
            // { events, more }: the last ones; with `more` as `after`, those before them. Some can be gone meanwhile.
            left: async (after = null) => {
                for (let more = after; ;) {
                    const got = await api('GET', `/calendar/left${more ? `?after=${encodeURIComponent(more)}` : ''}`);
                    if (got.events.length || !got.more) return got;
                    more = got.more;
                }
            },
            believe,
            book: () => api('GET', '/calendar/book'),
            keepHabits: (habits) => api('PUT', '/calendar/habits', habits),
            // `without`: { event, from, until }, an event of one's own, or those of its times, that is being moved.
            busy: async ({ people, from, to, without = null }) => (
                await api('POST', '/calendar/busy', { people, from, to, without })).people,
            newId: () => crypto.randomUUID(),
        });
    }

    window.CalendarDesk = Object.freeze({ make, timesOf, spelt, agrees, workable, TAKES_PLACE, LEFT_OUT, ON_ITS_OWN });
}());
