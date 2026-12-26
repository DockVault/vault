/**
 * A sink for decrypted downloads that never holds the file.
 *
 * The page decrypts a zero-knowledge object record by record. Handing the browser the result means
 * producing a Blob, and a Blob is the whole file — measured at about one copy of it, which is why
 * a file larger than the tab can hold cannot be downloaded at all today.
 *
 * This worker removes that ceiling. The page asks for a download slot, gets back a URL, and points
 * the browser at it; the worker answers that URL with a response whose body is a stream the page
 * writes into. The browser saves the bytes as they arrive, so nothing accumulates anywhere.
 *
 * WHAT THIS COSTS, stated here because it is the reason the whole thing is policy-gated: once the
 * browser starts saving, a failed transfer leaves a partial file in Downloads that neither this
 * worker nor the page can remove. There is no web API to delete it. The browser marks it failed;
 * that is the entire remedy available.
 *
 * Resuming makes that rarer than it sounds. The response stays open across a dropped connection —
 * the page re-requests the missing byte range and keeps writing into the SAME stream, so the
 * browser sees one continuous download. A partial only survives if the tab closes or the page
 * gives up.
 *
 * Scope: served from the origin root so it can intercept `/vaults/.../download`-adjacent paths.
 * A script under `/static/js/` would default to that directory as its scope and never see them.
 */
'use strict';

/**
 * Slots handed out whose download the browser has not asked for yet. The browser's request takes
 * the slot out of here, so each slot serves exactly one request.
 */
const PENDING = new Map();

/** The path the page navigates to. Deliberately unlikely to collide with a real route. */
const SINK_PREFIX = '/__dv_sink__/';

/** The type every download is answered under: one a browser only saves, never runs. */
const SINK_CONTENT_TYPE = 'application/octet-stream';

/**
 * A slot expires if the browser never asks for it. Without this, a page that asks for a download
 * and then errors before triggering it leaks the slot — and with it the port, for as long as the
 * worker lives. A slot the page has finished writing is kept this long after it finished.
 */
const SLOT_TTL_MS = 60_000;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('message', event => {
    const data = event.data || {};
    if (data.type === 'dv-notices-close') {
        // The page asks whether this worker closes notices when told to (closeRead, below). An earlier one says
        // nothing.
        if (event.ports && event.ports[0]) event.ports[0].postMessage({ closes: true });
        return;
    }
    if (data.type !== 'dv-sink-open') return;

    const id = data.id;
    const port = event.ports && event.ports[0];
    if (typeof id !== 'string' || !id || !port) return;

    // The filename is the page's, and it ends up in a header. Anything that could terminate the
    // header or escape the quoted string is dropped rather than escaped: this is a worker with no
    // view of what the name is supposed to be, so the conservative choice is the right one.
    const name = String(data.filename || 'download').replace(/[\r\n"\\]/g, '_').slice(0, 200);
    const size = Number.isSafeInteger(data.size) && data.size >= 0 ? data.size : null;

    let controllerRef = null;
    let slot = null;

    // The page can finish before the browser has asked for the download: a small file is written
    // and closed at once, while the hidden frame's request for the slot is still on its way. A closed
    // stream keeps every byte written to it, and an errored one still fails the download it is
    // handed to, so a finished slot stays until that request takes it, and goes when it expires if
    // the request never comes.
    const keepUntilAsked = () => {
        slot.at = Date.now();
        setTimeout(() => { if (PENDING.get(id) === slot) PENDING.delete(id); }, SLOT_TTL_MS);
    };

    const stream = new ReadableStream({
        start(controller) { controllerRef = controller; },
        cancel() {
            // The user cancelled the download, or the browser gave up. Tell the page so it stops
            // decrypting into a stream nobody is reading.
            try { port.postMessage({ type: 'dv-sink-cancelled' }); } catch (_) { /* gone */ }
            PENDING.delete(id);
        },
    });

    port.onmessage = messageEvent => {
        const message = messageEvent.data || {};
        if (!controllerRef) return;
        try {
            if (message.type === 'chunk' && message.bytes) {
                controllerRef.enqueue(new Uint8Array(message.bytes));
            } else if (message.type === 'done') {
                controllerRef.close();
                controllerRef = null;
                keepUntilAsked();
            } else if (message.type === 'abort') {
                // The page failed in a way it cannot resume from. Erroring the stream is what
                // makes the browser mark the download failed rather than complete-but-short,
                // which is the difference between a visible failure and a silently truncated file.
                controllerRef.error(new Error(message.reason || 'aborted'));
                controllerRef = null;
                keepUntilAsked();
            }
        } catch (_) {
            PENDING.delete(id);
        }
    };

    slot = { stream, name, size, port, at: Date.now() };
    PENDING.set(id, slot);
    // `reportsTaken` tells the page this worker says when the browser has asked for the slot, so the
    // page can tell a download that never started from one that did. A page talking to an older
    // worker, which never says so, must not wait for it.
    port.postMessage({ type: 'dv-sink-ready', url: SINK_PREFIX + id, reportsTaken: true });
});

self.addEventListener('fetch', event => {
    const url = new URL(event.request.url);
    if (url.origin !== self.location.origin) return;
    if (!url.pathname.startsWith(SINK_PREFIX)) return;

    const id = url.pathname.slice(SINK_PREFIX.length);
    const slot = PENDING.get(id);

    // Expire anything stale before answering, so a long-lived worker does not accumulate slots
    // whose pages are gone.
    const now = Date.now();
    for (const [key, value] of PENDING) {
        if (value.stream && now - value.at > SLOT_TTL_MS && key !== id) PENDING.delete(key);
    }

    if (!slot) {
        // A second request for a slot already taken (a reload of the download), or a slot that
        // expired. 404 rather than a hang: the browser shows a failed download, which is true,
        // instead of waiting forever on a stream nobody will ever write to.
        event.respondWith(new Response('no such download', { status: 404 }));
        return;
    }

    // A stream can be read once, so this request uses the slot up.
    PENDING.delete(id);
    try { slot.port.postMessage({ type: 'dv-sink-taken' }); } catch (_) { /* page gone */ }

    const headers = {
        // Always plain bytes, whatever type the page says the file has. That type is what the file's
        // uploader claimed, and this address is one of the origin's own: under a script's or a page's
        // type, another page of the origin could name it and have it run. The browser saves the file
        // under the name below, so it does not need the type.
        'Content-Type': SINK_CONTENT_TYPE,
        'Content-Disposition': `attachment; filename="${slot.name}"`,
        // The page knows the plaintext length before it starts, so the browser can show progress
        // and detect a short body. Omitted when it does not.
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    };
    if (slot.size !== null) headers['Content-Length'] = String(slot.size);

    event.respondWith(new Response(slot.stream, { headers }));
});

/*
 * Notices of calls, messages and events that begin soon (app/core/push_notices.py), pushed through the browser's push service once the
 * person turned them on for this device (static/js/push.js). The same worker as the download sink above, so the
 * origin keeps one worker for its one scope.
 *
 * A notice carries only what it shows: a title (who wrote or called, or the vault's name), a few words ("New
 * message", "Missed call"), a tag that replaces the earlier notice of the same conversation or call (on a device
 * whose sign-in has ended, ended-call- and 16 hex characters for each call, which name none, and ended-chat for
 * every message), the address it opens, a path of this origin, and which message it is of (its number in the
 * conversation, for static/js/push.js). Anything else in it is ignored; a notice that cannot be read is shown
 * in general words, as a browser requires every push to show one.
 *
 * One push shows nothing: what the person read on another device ("read"), whose notices of messages it closes here; a
 * call's stay. Some browsers let a site do that now and then, and show a notice of their own when it is too often for
 * how much the site is used; the vault sends one a day at most, only to such browsers and only once this worker has
 * said that it can (the page asks: dv-notices-close; app/core/push_notices.py after_read).
 */
const NOTICE_ICON = '/static/assets/logo-small.png?h=3a6f13f3ee1dc5e1';
const NOTICE_KINDS = new Set(['message', 'ring', 'missed', 'group_started', 'group_missed', 'answered', 'declined',
    'calendar_soon', 'calendar_invited', 'calendar_changed', 'calendar_cancelled', 'calendar_vote',
    'calendar_suggested', 'calendar_taken', 'calendar_kept']);
const NOTICE_TAG = new RegExp('^(?:(?:chat|call)-[0-9a-f-]{36}|room-(?:message|call)|ended-chat|ended-call-[0-9a-f]{16}'
    + '|calendar-(?:soon|invited|changed|cancelled|vote|suggested|taken|kept))$');
const NOTICE_URL = /^\/(?:#chat=[0-9a-f-]{36}|#rooms|#calendar)?$/;
const READ_TAG = /^(?:chat-[0-9a-f-]{36}|room-message)$/;

function noticeText(value, most) {
    if (typeof value !== 'string') return '';
    // No control or direction characters: the words show as they are, never reordered.
    return value.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '').trim().slice(0, most);
}

function readNotice(data) {
    const shown = { title: 'New notice', body: 'Open the vault to see it.', tag: 'notice', url: '/', ring: false,
        two: false, missed: false, quiet: false, event: false };
    if (!data || typeof data !== 'object' || data.v !== 1 || !NOTICE_KINDS.has(data.kind)) return shown;
    const title = noticeText(data.title, 80);
    const body = noticeText(data.body, 120);
    if (!title || !body) return shown;
    shown.title = title;
    shown.body = body;
    if (typeof data.tag === 'string' && NOTICE_TAG.test(data.tag)) shown.tag = data.tag;
    if (typeof data.url === 'string' && NOTICE_URL.test(data.url)) shown.url = data.url;
    if (Number.isFinite(data.at)) shown.at = data.at;
    if (Number.isFinite(data.seq)) shown.seq = data.seq;
    shown.ring = data.kind === 'ring' || data.kind === 'group_started';
    shown.two = data.kind === 'ring';
    shown.missed = data.kind === 'missed' || data.kind === 'group_missed';
    shown.event = data.kind.startsWith('calendar_');
    // A ring answered or declined on another device: its notice is replaced without a sound.
    shown.quiet = data.kind === 'answered' || data.kind === 'declined';
    return shown;
}

// The calls this worker was told the end of, by their notices' tags: what was shown then. A phone that was out of reach
// can be given the ring after the end, and must not ring for a call that is over.
const OVER = new Map();
const OVER_MOST = 50;
// A tag that names one call. A secure room's notices share theirs, whichever call or message they are of: nothing there
// says that this call is over.
const ONE_CALL = /^(?:ended-)?call-/;
// A call between two people rings for less than a minute.
const RING_MOST_MS = 60 * 1000;

// What to show for a ring of a call whose end this device was told of already: that end again, quietly (a browser wants
// something shown for every push). Null for a ring of a call that is not known to be over.
function overAlready(tag, shown) {
    const there = shown.find(n => n.tag === tag && n.data && n.data.ring === false);
    if (there) return { title: there.title, body: there.body, data: there.data };
    return OVER.get(tag) || null;
}

async function showNotice(notice, options) {
    const ofACall = ONE_CALL.test(notice.tag);
    if (ofACall && !notice.ring) {
        OVER.delete(notice.tag);
        OVER.set(notice.tag, { title: notice.title, body: notice.body, data: options.data });
        if (OVER.size > OVER_MOST) OVER.delete(OVER.keys().next().value);
    }
    if (notice.ring) {
        let shown = [];
        try { shown = await self.registration.getNotifications(); } catch (_) { shown = []; }
        // A ring that nothing replaced (static/js/push.js closeOldRings) goes with the next one.
        for (const n of shown) {
            if (n.tag !== notice.tag && n.data && n.data.two && Date.now() - n.timestamp > RING_MOST_MS) n.close();
        }
        const end = ofACall ? overAlready(notice.tag, shown) : null;
        if (end) {
            await self.registration.showNotification(end.title, Object.assign({}, options, {
                body: end.body, data: end.data, renotify: false, requireInteraction: false, silent: true }));
            return;
        }
    }
    await self.registration.showNotification(notice.title, options);
}

// One at a time at the browser's notices: this worker, and every open page of the vault (static/js/push.js). Chromium
// asked for its notices while it is putting one up strikes that one off its list, as it does not see it on the screen
// yet. It then stands there and belongs to nobody: a click on it opens nothing, and neither what is read nor a sign-out
// closes it. Waits NOTICES_WAIT_MS at most: a page that does not give the turn back holds up no notice.
const NOTICES_TURN = 'dockvault.notices';
const NOTICES_WAIT_MS = 1000;

async function inTurn(work) {
    const locks = self.navigator && self.navigator.locks;
    if (!locks) return work();
    const late = new AbortController();
    const timer = setTimeout(() => late.abort(), NOTICES_WAIT_MS);
    let begun = false;
    try {
        return await locks.request(NOTICES_TURN, { signal: late.signal }, () => { begun = true; return work(); });
    } catch (e) {
        if (begun) throw e;
        return work();
    } finally { clearTimeout(timer); }
}

// The notices of the messages read elsewhere, by their tags, closed: not one made after the reading (it tells of
// something newer; the vault's own clock wrote both times).
async function closeRead(data) {
    const read = new Set((Array.isArray(data.read) ? data.read : [])
        .filter(tag => typeof tag === 'string' && READ_TAG.test(tag)));
    const at = Number.isFinite(data.at) ? data.at : 0;
    const shown = await self.registration.getNotifications();
    for (const notice of shown) {
        const about = notice.data || {};
        if (read.has(notice.tag) && !(about.at > at)) notice.close();
    }
}

self.addEventListener('push', event => {
    let data = null;
    try { data = event.data ? event.data.json() : null; } catch (_) { data = null; }
    if (data && data.v === 1 && data.kind === 'read') {
        event.waitUntil(inTurn(() => closeRead(data)));
        return;
    }
    const notice = readNotice(data);
    const options = {
        body: notice.body,
        tag: notice.tag,
        icon: NOTICE_ICON,
        badge: NOTICE_ICON,
        // Whether it rings (an incoming call, a group call's start): a page that takes the call closes it
        // (static/js/push.js closeCall), and leaves a missed call's notice under the same tag.
        // ``two``: a call between two people, which rings for less than a minute. ``at``: when the vault made it, for
        // closeRead. ``seq`` and ``missed``: which message it tells of, and whether it is a missed call, for push.js
        // (isRead).
        data: { url: notice.url, ring: notice.ring, two: notice.two, at: notice.at, seq: notice.seq,
            missed: notice.missed },
        // A call rings again under the same tag, and once more when it was missed: the ring's notice is replaced by one
        // that says so, which nobody would notice without a sound. So is the word that an event begins soon, whose
        // tag is every event's. A message replaces the one before it quietly.
        renotify: notice.ring || notice.missed || notice.event,
        requireInteraction: notice.ring,
        silent: notice.quiet,
    };
    event.waitUntil(inTurn(() => showNotice(notice, options)));
});

// How long a window of the vault is given to say that it took a tapped notice (openNotice). A page that lives answers
// from the message itself, before anything else, so only a page that cannot run (put away by a phone, half gone, or one
// whose every moment is taken for longer than this) stays silent.
const NOTICE_ANSWER_MS = 2500;
let noticeLoads = 0;

// The address a window is loaded with when no page took the notice: the conversation's, with a query of its own that
// differs every time. An address that differs from the window's only after the '#' would load nothing (the page that
// cannot run would stay as it is); the page takes the query out of the address at its start (static/js/app.js).
function noticeAddress(target) {
    noticeLoads += 1;
    return '/?notice=' + Date.now().toString(36) + '-' + noticeLoads.toString(36) + target.slice(1);
}

// Whether ``client`` says, within NOTICE_ANSWER_MS, that it took the notice (static/js/push.js answers on the port).
function noticeTaken(client, target) {
    return new Promise(resolve => {
        let channel = null;
        try { channel = new MessageChannel(); } catch (_) { channel = null; }
        let timer = null;
        const done = taken => {
            clearTimeout(timer);
            if (channel) { channel.port1.onmessage = null; try { channel.port1.close(); } catch (_) { /* closed */ } }
            resolve(taken);
        };
        timer = setTimeout(() => done(false), NOTICE_ANSWER_MS);
        if (channel) channel.port1.onmessage = event => done(!!(event.data && event.data.type === 'dv-notice-taken'));
        try { client.postMessage({ type: 'dv-notice-open', url: target }, channel ? [channel.port2] : []); }
        catch (_) { done(false); }
    });
}

// A tapped notice opens the vault on what it tells of. The window of the vault first in the browser's order (the one
// in front last) is brought forward at once: a browser allows a tap one such step (Chromium) and only shortly after it
// (Firefox), so it is taken before anything is waited for. The page is asked, and a page that answers acts itself (on
// its sign-in screen it keeps the conversation for the sign-in). A window that does not answer is loaded anew with the
// conversation's address; navigate() needs no tap of its own. One that cannot be loaded so (a page the worker does not
// control, or gone) makes the next window asked in its turn, and the last way is a new window, which a browser may
// refuse by then. Only a window that was asked and stayed silent is ever loaded anew: what is typed in another stays.
// Only a window of the vault itself is taken, which is served at '/' alone (an invitation or a reset there takes its
// query out at once and answers as the vault does). The origin's other pages have no notices and never answer: a public
// link (/p/), an upload link (/u/, perhaps with a file on its way), a note's page (/l/), /recording. They are passed
// over, never brought forward, asked or loaded anew.
async function openNotice(target) {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windows) {
        let where = null;
        try { where = new URL(client.url); } catch (_) { where = null; }
        if (!where || where.origin !== self.location.origin || where.pathname !== '/') continue;
        if (client.frameType === 'nested') continue;
        try { await client.focus(); } catch (_) { /* the browser may refuse; the message still goes */ }
        if (await noticeTaken(client, target)) return;
        try { await client.navigate(noticeAddress(target)); return; } catch (_) { /* not ours to load, or gone */ }
    }
    try { if (self.clients.openWindow) await self.clients.openWindow(noticeAddress(target)); }
    catch (_) { /* refused: nothing more can be done for this tap */ }
}

self.addEventListener('notificationclick', event => {
    event.notification.close();
    const asked = event.notification.data && event.notification.data.url;
    const target = (typeof asked === 'string' && NOTICE_URL.test(asked)) ? asked : '/';
    event.waitUntil(openNotice(target));
});
