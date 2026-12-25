'use strict';
// The Rooms page's count of what is new (static/js/rooms.js, GET /rooms/unread), with the page's own scripts
// (tests/js/whole_page.js), a server stood in for and a clock the scenario moves. Run from the root of the tree:
// node tests/js/rooms_count_page.js <scenario>; it prints what the scenario saw as JSON
// (tests/test_rooms_count_asked_again.py).
const path = require('path');
const { document, print } = require(path.resolve('tests/js/whole_page.js')).load({ scripts: ['live.js', 'rooms.js'],
    events: true });
const realImmediate = setImmediate;

// ---- the clock: timers run when the scenario moves it
let now = 0, serial = 0;
const timers = new Map();
global.setTimeout = (fn, ms) => { serial += 1; timers.set(serial, { at: now + (ms || 0), fn }); return serial; };
global.clearTimeout = (id) => { timers.delete(id); };
global.setInterval = (fn, ms) => { serial += 1; timers.set(serial, { at: now + ms, fn, every: ms }); return serial; };
global.clearInterval = (id) => { timers.delete(id); };
const started = Date.now();
Date.now = () => started + now;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now }, configurable: true });
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((done) => realImmediate(done)); };
async function pass(ms) {
    const end = now + ms;
    await settle();
    for (;;) {
        const next = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
        if (!next) break;
        now = Math.max(now, next[1].at);
        if (next[1].every) next[1].at = now + next[1].every; else timers.delete(next[0]);
        next[1].fn();
        await settle();
    }
    now = end;
}

// ---- the server: routes[path] is an answer, or (n) => the answer to the n-th request of that path.
const asked = [];
const routes = {};
const counts = {};
const BUSY = { status: 503, json: { detail: 'The vault is busy with this right now. Try again in a moment.',
    reason: 'busy' }, headers: { 'retry-after': '5' } };
function response(how) {
    const raw = JSON.stringify(how.json === undefined ? {} : how.json);
    const headers = Object.assign({ 'content-type': 'application/json' }, how.headers || {});
    return { ok: how.status < 400, status: how.status, statusText: '',
        headers: { get: (h) => headers[h.toLowerCase()] || null },
        text: async () => raw, json: async () => JSON.parse(raw), clone() { return response(how); } };
}
global.fetch = async (url) => {
    const at = String(url).replace(API_BASE, '');
    const n = counts[at] = (counts[at] || 0) + 1;
    asked.push([now, at]);
    let how = routes[at];
    if (typeof how === 'function') how = how(n);
    if (how === undefined) how = { status: 200, json: {} };
    if (how.status === undefined && !how.fails) how = { status: 200, json: how };
    if (how.takes) await new Promise((done) => global.setTimeout(done, how.takes));
    if (how.fails) throw new TypeError('Failed to fetch');
    return response(how);
};
const ask = (at) => asked.filter(([, p]) => p === at).map(([t]) => t);
const UNREAD = '/rooms/unread';

// ---- the page
const ROOM = '11111111-1111-4111-8111-111111111111';
const SMALL = '22222222-2222-4222-8222-222222222222';
const CHANNEL = '33333333-3333-4333-8333-333333333333';
const HUGE = '55555555-5555-4555-8555-555555555555';
const el = (tag, id, parent, cls) => {
    const made = document.createElement(tag);
    if (id) made.id = id;
    if (cls) made.className = cls;
    (parent || document.body).appendChild(made);
    return made;
};
const section = el('div', 'rooms-section', null, 'content-section active');
el('div', 'rooms-root', section);
el('a', 'nav-rooms');
const told = [];
window.Live.away = (...a) => told.push(['away', a[1]]);
window.Live.news = (n) => told.push(['news', n && n.text]);
window.Live.chime = () => told.push(['chime']);
window.Live.inFront = () => true;
let unread = 0;
// The count says how many people each room has; the company's room only the list knows (joined since).
const counted = () => ({ total: unread, rooms: [{ id: ROOM, unread, members: 100, channels: [{ id: CHANNEL, unread,
    missed_calls: 0, muted: false }] }, { id: SMALL, unread: 0, members: 6, channels: [] }] });
routes['/rooms/config'] = { available: true, may_create: false };
routes['/rooms'] = { rooms: [{ id: ROOM, name: 'Everyone', role: 'member', state: 'active', members: 100, guests: 0 },
    { id: SMALL, name: 'Team', role: 'member', state: 'active', members: 6, guests: 0 },
    { id: HUGE, name: 'Company', role: 'member', state: 'active', members: 400, guests: 0 }] };
routes[UNREAD] = () => ({ status: 200, json: counted() });
// Opened, the room has grown to 200 since the list was read.
routes[`/rooms/${ROOM}`] = { id: ROOM, name: 'Everyone', role: 'member', state: 'active', members: 200, guests: 0,
    channels: [{ id: CHANNEL, name: 'General', members: [] }] };

const said = [];
function signIn() {
    authToken = 'made-up'; currentUser = { id: 'me', username: 'ada', role: 'user' };
    isScopedTemp = false; sessionAccess = {};
    ['showError', 'showWarning', 'showInfo', 'showSuccess'].forEach((n) => {
        globalThis[n] = (m) => { said.push([Math.round(now / 1000), n, m]); };
    });
    globalThis.showToast = (m, t) => { said.push([Math.round(now / 1000), 'toast ' + t, m]); };
}

// Signed in, the rooms' list read once (it knows how many people each room has), then another page in front.
async function ready() {
    signIn();
    window.Rooms.start();
    await pass(1000);
    await window.Rooms.openPage();
    await pass(3000);
    section.classList.remove('active');
    asked.length = 0;
    Object.keys(counts).forEach((k) => { counts[k] = 0; });
}
// Signed in, the Rooms page never opened.
async function signedIn() {
    signIn();
    window.Rooms.start();
    await pass(1000);
}
const message = (room) => window.dispatchEvent(Object.assign(new Event('dockvault:chat'),
    { detail: { room_id: room, conversation_id: CHANNEL, chat_event: 'message', actor_id: 'someone' } }));

// The waits of `times` messages in `room`, each the only one until its count.
async function waits(room, times) {
    const got = [];
    for (let i = 0; i < times; i++) {
        const from = now;
        message(room);
        await pass(17000);
        got.push(...ask(UNREAD).filter((t) => t >= from).map((t) => t - from));
        await pass(3000);
    }
    return got;
}

const S = {
    // A page that never opened Rooms: the count's answer says how many people each room has.
    async never_opened() {
        await signedIn();
        const first = ask(UNREAD).length;
        return { first, large: await waits(ROOM, 100), small: await waits(SMALL, 10),
            unknown: await waits(HUGE, 10) };
    },
    // Changes before the first answer has come (the count was refused): 0.4 to 3 s; after it, as it says.
    async before_first_answer() {
        routes[UNREAD] = { status: 403, json: { detail: 'No.' } };
        await signedIn();
        const before = await waits(SMALL, 40);
        routes[UNREAD] = () => ({ status: 200, json: counted() });
        const answered = await waits(SMALL, 1);
        return { before, answered, small: await waits(SMALL, 10), unknown: await waits(HUGE, 10),
            large: await waits(ROOM, 40) };
    },
    // A message in a room of 100, many times over: when the count is asked after it, and that a burst is one question.
    async spread() {
        await ready();
        const waits = [];
        for (let i = 0; i < 200; i++) {
            const from = now;
            message(ROOM); message(ROOM); message(ROOM);
            await pass(9000);
            const mine = ask(UNREAD).filter((t) => t >= from);
            waits.push(mine.length === 1 ? mine[0] - from : -1);
            await pass(3000);
        }
        const small = [];
        for (let i = 0; i < 20; i++) {
            const from = now;
            message(SMALL);
            await pass(9000);
            small.push(ask(UNREAD).filter((t) => t >= from).map((t) => t - from));
            await pass(3000);
        }
        const huge = [];
        for (let i = 0; i < 40; i++) {
            const from = now;
            message(HUGE);
            await pass(17000);
            huge.push(...ask(UNREAD).filter((t) => t >= from).map((t) => t - from));
            await pass(3000);
        }
        const from = now;
        message('44444444-4444-4444-8444-444444444444');          // a room the page knows nothing of
        await pass(9000);
        const unknown = ask(UNREAD).filter((t) => t >= from).map((t) => t - from);
        return { waits, small, huge, unknown };
    },
    // The room open in front of the person asks as soon as before, however many people it has.
    async in_front() {
        await ready();
        section.classList.add('active');
        window.Rooms.want(ROOM);
        await window.Rooms.openPage();
        await pass(3000);
        const opened = ask(`/rooms/${ROOM}`).length;
        asked.length = 0;
        const from = now;
        message(ROOM);
        await pass(9000);
        const here = ask(UNREAD).map((t) => t - from);
        // A message in a large room that is not open plans a long wait; one in the room in front asks sooner, once.
        await pass(3000);
        let sooner = null;
        for (let i = 0; i < 20 && sooner === null; i++) {
            const at = now;
            message(HUGE);
            await pass(100);
            if (ask(UNREAD).some((t) => t >= at)) { await pass(17000); continue; }
            message(ROOM);
            message(HUGE);
            await pass(17000);
            sooner = ask(UNREAD).filter((t) => t >= at).map((t) => t - at);
        }
        // The same room open, but another page in front of the person: its people are known, and it waits for them.
        section.classList.remove('active');
        const waits = [];
        for (let i = 0; i < 40; i++) {
            const at = now;
            message(ROOM);
            await pass(9000);
            waits.push(...ask(UNREAD).filter((t) => t >= at).map((t) => t - at));
            await pass(3000);
        }
        return { opened, here, sooner, behind: waits };
    },
    // One busy answer: asked again after 2 to 4 seconds, and the new message is told once.
    async one_busy() {
        await ready();
        let n = 0;
        routes[UNREAD] = () => { n += 1; return n === 1 ? BUSY : { status: 200, json: counted() }; };
        unread = 1;
        const from = now;
        message(SMALL);
        await pass(30000);
        return { at: ask(UNREAD).map((t) => t - from), told: told.length };
    },
    // Five busy answers in a row, then one: each wait twice the one before; then six: asked six times in all.
    async five_busy() {
        await ready();
        let n = 0;
        routes[UNREAD] = () => { n += 1; return n <= 5 ? BUSY : { status: 200, json: counted() }; };
        let from = now;
        message(SMALL);
        await pass(200000);
        const five = ask(UNREAD).map((t) => t - from);
        n = -100;                                              // busy from now on
        routes[UNREAD] = () => BUSY;
        await pass(5000);
        from = now;
        message(SMALL);
        await pass(400000);
        const never = ask(UNREAD).filter((t) => t >= from).map((t) => t - from);
        // The next change after the last try is asked again as often.
        from = now;
        message(SMALL);
        await pass(400000);
        const anew = ask(UNREAD).filter((t) => t >= from).map((t) => t - from);
        // A change after the last try asks anew, and is asked again as often.
        routes[UNREAD] = () => ({ status: 200, json: counted() });
        const after = now;
        message(SMALL);
        await pass(9000);
        return { five, never, anew, after: ask(UNREAD).filter((t) => t >= after).length };
    },
    // A connection that is lost: asked again just as for a busy answer; a refusal is not asked again.
    async no_connection() {
        await ready();
        let n = 0;
        routes[UNREAD] = () => { n += 1; return n === 1 ? { fails: true } : { status: 200, json: counted() }; };
        let from = now;
        message(SMALL);
        await pass(30000);
        const lost = ask(UNREAD).map((t) => t - from);
        routes[UNREAD] = { status: 403, json: { detail: 'No.' } };
        from = now;
        message(SMALL);
        await pass(60000);
        return { lost, refused: ask(UNREAD).filter((t) => t >= from).length };
    },
    // Changes while a busy answer is waited out do not plan a second question beside it.
    async no_second_question() {
        await ready();
        let n = 0;
        routes[UNREAD] = () => { n += 1; return n === 1 ? BUSY : { status: 200, json: counted() }; };
        const from = now;
        message(SMALL);
        await pass(1000);
        // Until 2 s: before the soonest the count can be asked for again.
        for (let i = 0; i < 10; i++) { message(ROOM); message(SMALL); await pass(100); }
        await pass(30000);
        const first = ask(UNREAD).map((t) => t - from);
        // Changes while the busy answer is on its way: the question asked again answers them too.
        n = 0;
        routes[UNREAD] = () => { n += 1; return n === 1 ? Object.assign({ takes: 1500 }, BUSY) : counted(); };
        const on = now;
        message(SMALL);
        await pass(1000);
        for (let i = 0; i < 5; i++) { message(ROOM); message(SMALL); await pass(200); }
        await pass(30000);
        return { at: first, during: ask(UNREAD).filter((t) => t >= on).map((t) => t - on) };
    },
    // Messages all the while two counts are not given: each is asked for again only after its wait, then as before.
    async steady() {
        await ready();
        let n = 0;
        routes[UNREAD] = () => { n += 1; return n <= 2 ? BUSY : { status: 200, json: counted() }; };
        const from = now;
        for (let i = 0; i < 100; i++) { message(SMALL); await pass(300); }
        await pass(10000);
        return { at: ask(UNREAD).map((t) => t - from) };
    },
    // Signed out while a question waits after a busy answer: nothing is asked for the next person.
    async signed_out() {
        await ready();
        routes[UNREAD] = () => BUSY;
        message(SMALL);
        await pass(1000);
        const before = ask(UNREAD).length;
        window.Rooms.reset();
        await pass(120000);
        return { before, after: ask(UNREAD).length };
    },
    // A reading here while the count waits: the channel read here is not new when the count comes.
    async read_while_waiting() {
        await ready();
        unread = 1;
        routes[UNREAD] = () => ({ status: 200, json: counted() });
        message(ROOM);
        await pass(100);
        window.Rooms.channelRead(CHANNEL);
        unread = 0;
        await pass(12000);
        const read = { told: told.length, asked: ask(UNREAD).length };
        // The same, unread: told.
        unread = 1;
        message(ROOM);
        await pass(12000);
        return { read, unread: { told: told.length, asked: ask(UNREAD).length } };
    },
};

(async () => {
    const got = await S[process.argv[2]]();
    print(JSON.stringify(got));
    process.exit(0);
})().catch((e) => { print('FAILED ' + e.stack); process.exit(1); });
