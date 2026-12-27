'use strict';
// A room's channel read and left before its read was told (static/js/chat.js sayUpTo, static/js/rooms.js readCounts), with
// the page's own scripts (tests/js/whole_page.js), a vault stood in for that keeps how far the person has read, and a
// clock the scenario moves. Run from the root of the tree: node tests/js/rooms_read_later.js <people in the channel>
// [busy: the vault takes no read once the channel was left; list, room, phone: it is left for the list of the rooms, for
// the room opened again on General, or for a phone's list of its channels, not for another page of the vault]; it prints
// what the page showed as JSON
// (tests/test_rooms_count_asked_again.py).
const path = require('path');
const { document, print } = require(path.resolve('tests/js/whole_page.js')).load({
    scripts: ['live.js', 'follow.js', 'chat.js', 'rooms.js'], events: true, phone: process.argv[3] === 'phone' });
const realImmediate = setImmediate;

// ---- what the conversation's view asks of a document and mini_dom.js does not have
const Element = Object.getPrototypeOf(document.createElement('div'));
Object.defineProperty(Element, 'rows', { set() {}, get() { return []; }, configurable: true });
Element.prepend = function (...all) { all.reverse().forEach((one) => this.insertBefore(one, this.firstChild)); };
document.createDocumentFragment = () => document.createElement('div');
global.requestAnimationFrame = (fn) => global.setTimeout(fn, 16);
['ResizeObserver', 'MutationObserver'].forEach((name) => {
    global[name] = class { observe() {} disconnect() {} takeRecords() { return []; } };
});

// ---- the clock: timers run when the scenario moves it
let now = 0, serial = 0;
const timers = new Map();
global.setTimeout = (fn, ms) => { serial += 1; timers.set(serial, { at: now + (ms || 0), fn }); return serial; };
global.clearTimeout = (id) => { timers.delete(id); };
global.setInterval = (fn, ms) => { serial += 1; timers.set(serial, { at: now + ms, fn, every: ms }); return serial; };
global.clearInterval = global.clearTimeout;
const started = Date.now();
Date.now = () => started + now;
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

// ---- the vault
const ROOM = '11111111-1111-4111-8111-111111111111';
const CHANNEL = '33333333-3333-4333-8333-333333333333';
const GENERAL = '44444444-4444-4444-8444-444444444444';
const vault = { last: 5, read: 5 };
const members = Array.from({ length: Number(process.argv[2]) }, (_, i) => ({ id: i ? 'p' + i : 'me',
    username: 'name' + i, role: 'member', active: true, last_read_seq: 5 }));
const channel = () => ({ id: CHANNEL, kind: 'group', title: 'Files', members, role: 'member', last_seq: vault.last,
    last_read_seq: vault.read, unread: 0, room_id: ROOM, channel: 'private' });
const said = (seq) => ({ id: 'm' + seq, seq, conversation_id: CHANNEL, sender_id: 'p1', sender_name: 'name1',
    kind: 'text', text: 'hello', created_at: '2026-12-01T10:00:00Z', files: [] });
const sent = [];                                         // the reads and the counts, as the page sends them
function answer(at, options) {
    if (at === '/chat/config') return { available: false, channels: true, me: 'me' };
    if (at === '/rooms/config') return { available: true, may_create: false };
    const unread = vault.last - vault.read;
    const room = { id: ROOM, name: 'Tide', role: 'member', state: 'open', members: members.length, unread };
    const general = { ...channel(), id: GENERAL, title: 'General', channel: 'general', last_seq: 0, last_read_seq: 0 };
    if (at === '/rooms') return { rooms: [room] };
    if (at === `/rooms/${ROOM}`) return room;
    if (at === `/rooms/${ROOM}/channels`) return { channels: [general, { ...channel(), unread }] };
    if (at.includes(GENERAL)) return { conversation: general, messages: [], has_older: false, has_newer: false };
    if (at === '/rooms/unread') {
        return { total: unread, rooms: [{ id: ROOM, unread, members: members.length,
            channels: [{ id: CHANNEL, unread, missed_calls: 0, muted: false }] }] };
    }
    if (at.endsWith('/read')) { vault.read = JSON.parse(options.body).seq; return {}; }
    if (at.includes('/messages?')) {
        const after = Number(new URLSearchParams(at.split('?')[1]).get('after') || 0);
        return { conversation: channel(), has_older: false, has_newer: false,
            messages: Array.from({ length: vault.last }, (_, i) => said(i + 1)).filter((m) => m.seq > after) };
    }
    return at.startsWith('/chat/conversations/') ? { conversation: channel() } : {};
}
global.fetch = async (url, options) => {
    const at = String(url).replace(API_BASE, '');
    if (at === '/rooms/unread') sent.push('count');
    if (at.endsWith('/read')) sent.push(`read ${JSON.parse(options.body).seq}`);
    if (at.endsWith('/read')) await new Promise((there) => global.setTimeout(there, 300));   // slower than a count
    const refused = vault.busy && at.endsWith('/read');
    const raw = JSON.stringify(refused ? { detail: 'Busy.' } : answer(at, options));
    return { ok: !refused, status: refused ? 503 : 200, statusText: '', headers: { get: () => 'application/json' },
        text: async () => raw, json: async () => JSON.parse(raw) };
};

// ---- the page
const el = (tag, id, parent, cls) => {
    const made = document.createElement(tag);
    made.id = id;
    made.className = cls || '';
    (parent || document.body).appendChild(made);
    return made;
};
const section = el('div', 'rooms-section', null, 'content-section active');
const root = el('div', 'rooms-root', section);
const news = [];
const numbers = [];
window.Live.news = (n) => news.push(n.text);
window.Live.chime = () => news.push('a sound');
window.Live.inFront = () => true;
window.Live.setCount = (what, n) => { if (what === 'rooms') numbers.push(n); };

// The channel is open and at its end: a message comes, is drawn, and is read.
async function reads(seq) {
    vault.last = seq;
    window.dispatchEvent(Object.assign(new Event('dockvault:chat'), { detail: { chat_event: 'message',
        conversation_id: CHANNEL, room_id: ROOM, actor_id: 'p1', seq, message_id: 'm' + seq } }));
    await pass(100);
    window.Chat._state.channelView.scrollToEnd();
    await pass(400);
}

(async () => {
    authToken = 'made-up'; currentUser = { id: 'me', username: 'me', role: 'user' };
    isScopedTemp = false; sessionAccess = {};
    globalThis.showToast = () => {};
    window.Rooms.start();
    await window.Chat.start();
    await pass(3000);
    await window.Chat.mountChannel(el('div', 'channel', root), channel());
    await pass(3000);
    numbers.length = 0;
    await reads(6);
    await reads(7);
    const here = window.Chat.readIn(CHANNEL);
    const before = sent.splice(0).filter((what) => what !== 'count');
    const cards = [];                                      // the number on the room's card, or the channel's row
    const row = `.rooms-channel-item[data-channel="${CHANNEL}"]`;
    const to = { list: '.rooms-card', room: row, phone: row }[process.argv[3]];
    if (to) {
        if (to === row) window.Rooms.want(ROOM, process.argv[3] === 'room' ? GENERAL : null);
        const drawn = window.Rooms.openPage();
        for (let i = 0; i < 40; i++) {
            await pass(100);
            const card = root.querySelector(to);
            const badge = card && card.querySelector('.rooms-badge');
            if (card) cards.push(badge ? badge.textContent : '');
        }
        await drawn;
    } else {
        section.classList.remove('active');                // another page in front of it
    }
    vault.busy = process.argv[3] === 'busy';
    await pass(vault.busy ? 60000 : 12000);
    print(JSON.stringify({ here, before, sent, news, numbers, cards: [...new Set(cards)] }));
    process.exit(0);
})().catch((e) => { print('FAILED ' + e.stack); process.exit(1); });
