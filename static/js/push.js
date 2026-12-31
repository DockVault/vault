/*
 * Notices on this device: missed calls and new messages shown by the browser while the vault is not open in front of
 * the person (GET/POST /push/..., app/api/push_router.py; what is sent: app/core/push_notices.py).
 *
 * The person turns notices on for each device from the account menu ("Notices and sounds", where the sound of
 * something new has its switch too: static/js/live.js). The browser asks for
 * its permission, then gives the vault a push address of its push service (Google, Mozilla, Apple or Microsoft) and
 * the keys the vault encrypts each notice with; the server keeps them for this sign-in only. The notices are shown
 * by the vault's one service worker (/download-sw.js, scope "/"), the same one the streamed downloads use.
 *
 * After a sign-out the person asks for, or once another account signs in here, a shared computer shows none of the
 * last person's notices: the sign-out turns them off in the browser too and closes the notices it shows (the server
 * deletes the device with the session), and a sign-in finding the browser's push address given for another account
 * turns it off and closes them before anything else. A sign-in with a temporary credential is somebody else's too,
 * whoever's account it is of. A session that runs out, or that the server refuses, keeps the browser's subscription
 * and the notices shown: the server keeps the device, its notices naming nobody, until the sign-in's renewal limit,
 * and the same person's next sign-in here gives it again.
 *
 * While a page of the vault is in front of the person (visible, with the focus and used in the last three minutes, or
 * in a call: static/js/live.js there), it says so to the server every few seconds, so messages and calls are not pushed
 * to the person's devices while they are at it; a missed call always is. A page left open on an empty desk says that it
 * stopped.
 *
 * What the person has read goes from the screen: this device's notices when they read here or this page learns that
 * they read elsewhere (seen, listed, counted), and the other devices' through the server, once a day and where their
 * browsers allow it (app/core/push_notices.py after_read). An iPhone or iPad, Safari and Firefox do not: there it goes
 * when the vault is opened on that device. A notice of a message newer than what was read stays, and so does a missed
 * call, until the person looks at that conversation on this device.
 *
 * Built with createElement and textContent only. Uses app.js's apiRequest, showToast and currentUser.
 */
(function () {
    'use strict';

    const OWNER_KEY = 'dockvault.push.owner';
    const SAY_AGAIN_MS = 2000;
    const CHAT_LINK = /^\/#chat=([0-9a-f-]{36})$/i;
    // The start of the tag of a call's notices to a device whose sign-in had ended (app/core/push_notices.py
    // ended_call_tag); 16 hex characters of a keyed hash of this device and that call follow it.
    const ENDED_CALL_PREFIX = 'ended-call-';
    const RING_MOST_MS = 60 * 1000;     // a call between two people rings for less than a minute
    const CLOSE_READ_MS = 300;          // what is read in a moment is closed in one go
    const WORKER_ANSWERS_MS = 2000;
    // The turn at the browser's notices, one for all pages and the worker (static/js/download-sw.js), and the longest
    // wait for it.
    const NOTICES_TURN = 'dockvault.notices';
    const NOTICES_WAIT_MS = 1000;

    const P = {
        config: null,        // GET /push/config for this sign-in
        turn: 0,             // counts sign-ins and sign-outs: an answer for an earlier one changes nothing
        starting: null,      // the sign-in's start() while it runs: the key of the call tags comes with its answer
        page: null,          // this tab's random name, for the "in front" mark
        here: false,         // what was said last
        hereTimer: null,
        sayTimer: null,
        lastSaid: 0,
        closing: null,       // what has been read and is closed in a moment: {tags, urls} (closeSoon)
        counts: {},          // the numbers in the side menu, as last answered
    };

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function request(path, options) {
        if (typeof apiRequest !== 'function') return Promise.reject(new Error('not signed in'));
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function me() {
        try {
            return (typeof currentUser !== 'undefined' && currentUser && currentUser.id) ? String(currentUser.id) : null;
        } catch (_) { return null; }
    }

    // Whether this sign-in is a temporary credential's. It carries the id of the account it is of, and is somebody
    // else's all the same: nobody whose notices this browser holds.
    function temporary() {
        try { return !!(_tokenClaims(authToken) || {}).is_temporary; } catch (_) { return false; }
    }

    function toast(text, kind) {
        if (typeof showToast === 'function') showToast(text, kind || 'info');
    }

    // ------------------------------------------------------------------ what this browser can do

    function supported() {
        return !!(window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window
                  && 'Notification' in window);
    }

    function appleTouch() {
        const ua = navigator.userAgent || '';
        return /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
    }

    function installed() {
        try {
            return window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
        } catch (_) { return false; }
    }

    function keyBytes(text) {
        const b64 = String(text).replace(/-/g, '+').replace(/_/g, '/');
        const raw = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
        const out = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i += 1) out[i] = raw.charCodeAt(i);
        return out;
    }

    function b64url(buffer) {
        const bytes = new Uint8Array(buffer);
        let s = '';
        for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function sameKey(subscription, key) {
        try {
            const given = subscription.options && subscription.options.applicationServerKey;
            return !!given && b64url(given) === key;
        } catch (_) { return false; }
    }

    function registration() {
        // The one worker of the origin, at its one scope: the same registration the streamed downloads use.
        return navigator.serviceWorker.register('/download-sw.js', { scope: '/' });
    }

    async function existing() {
        if (!supported()) return null;
        try {
            const reg = await navigator.serviceWorker.getRegistration('/');
            return reg ? await reg.pushManager.getSubscription() : null;
        } catch (_) { return null; }
    }

    function owner() {
        try { return localStorage.getItem(OWNER_KEY); } catch (_) { return null; }
    }

    function setOwner(id) {
        try {
            if (id) localStorage.setItem(OWNER_KEY, id);
            else localStorage.removeItem(OWNER_KEY);
        } catch (_) { /* storage refused: the server's checks still hold */ }
    }

    // The notices ``reg`` shows (``filter``: of one tag) that ``which`` picks, closed. Never while the worker puts one
    // up: the browser would lose that one (static/js/download-sw.js inTurn).
    async function closeWhere(reg, which, filter) {
        if (!reg || typeof reg.getNotifications !== 'function') return;
        await inTurn(async () => {
            const shown = await (filter ? reg.getNotifications(filter) : reg.getNotifications());
            (shown || []).filter(which).forEach((n) => { try { n.close(); } catch (_) { /* gone already */ } });
        });
    }

    async function inTurn(work) {
        if (!navigator.locks) { await work(); return; }
        const late = new AbortController();
        const timer = setTimeout(() => late.abort(), NOTICES_WAIT_MS);
        let begun = false;
        try {
            await navigator.locks.request(NOTICES_TURN, { signal: late.signal },
                () => { begun = true; return work(); });
        } catch (e) {
            if (begun) throw e;
            await work();                       // not given back in time: what has to go goes
        } finally { clearTimeout(timer); }
    }

    // The vault's notices this browser shows, closed: the next person at the computer sees none of the last one's.
    async function closeShown() {
        try {
            await closeWhere(await navigator.serviceWorker.getRegistration('/'), () => true);
        } catch (_) { /* nothing shown, or nothing that can be closed */ }
    }

    // The tag a call's notices carried on this device while its sign-in had ended: ENDED_CALL_PREFIX and the first
    // 16 hex characters of HMAC-SHA256 of the call's id, under the key of this device's call tags, which the server
    // gives this page alone (call_tag_key: GET /push/config, POST /push/subscriptions). Null without the key, or
    // where the browser cannot make it.
    async function endedCallTag(id) {
        const key = P.config && P.config.call_tag_key;
        const subtle = typeof crypto !== 'undefined' && crypto && crypto.subtle;
        if (typeof key !== 'string' || !key || !subtle || typeof TextEncoder !== 'function') return null;
        try {
            const hmac = await subtle.importKey('raw', keyBytes(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
            const mac = new Uint8Array(await subtle.sign('HMAC', hmac, new TextEncoder().encode(String(id))));
            let hex = '';
            for (let i = 0; i < 8; i += 1) hex += mac[i].toString(16).padStart(2, '0');
            return ENDED_CALL_PREFIX + hex;
        } catch (_) { return null; }
    }

    // The ringing notice of one call (an incoming call, a group call's start: tag call-<id>), closed: the page
    // answered, declined or joined that call, or learnt that it no longer rings (static/js/calls.js,
    // static/js/group_calls.js). A device that showed the ring and took the call in the page does not keep saying it
    // rings. A missed call's notice, under the same tag, stays. A ring of the same call shown while this browser's
    // sign-in had ended names no call (endedCallTag): it is closed too; another call's stays. Its key comes with the
    // answer to the sign-in's subscribe (start): a call taken before that answer came waits for it to close the
    // nameless ring, the named one closed at once.
    async function closeCall(id) {
        if (!id || typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
        try {
            const reg = await navigator.serviceWorker.getRegistration('/');
            if (!reg || typeof reg.getNotifications !== 'function') return;
            await closeRing(reg, 'call-' + id);
            if (!(P.config && P.config.call_tag_key) && P.starting) {
                try { await P.starting; } catch (_) { /* no key: the nameless ring stays */ }
            }
            const ended = await endedCallTag(id);
            if (ended) await closeRing(reg, ended);
        } catch (_) { /* nothing shown, or nothing that can be closed */ }
    }

    // A call between two people rings for less than a minute. Its notice that still says so later was never replaced
    // (the vault stopped meanwhile, say, or the browser's push service lost the end of it): it goes when the vault is
    // opened. The missed call itself is counted in the vault.
    async function closeOldRings() {
        if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
        try {
            await closeWhere(await navigator.serviceWorker.getRegistration('/'),
                (n) => !!(n.data && n.data.two) && Date.now() - n.timestamp > RING_MOST_MS);
        } catch (_) { /* nothing shown, or nothing that can be closed */ }
    }

    function closeRing(reg, tag) {
        return closeWhere(reg, (n) => n.tag === tag && n.data && n.data.ring === true, { tag });
    }

    // ------------------------------------------------------------------ read: its notice goes

    // ``tags``: [tag, the number of the last message read there (Infinity: whatever it tells of)]. ``urls``: [address,
    // whether the person looked at it here]: a call's notices are known by the address they open.
    function closeSoon(tags, urls) {
        if (typeof navigator === 'undefined' || !('serviceWorker' in navigator) || !me()) return;
        if (!P.closing) {
            const turn = P.turn;
            P.closing = { tags: new Map(), urls: new Map() };
            setTimeout(() => {
                const read = P.closing;
                P.closing = null;
                // Signed out meanwhile: the sign-out decided what becomes of the notices (reset).
                if (turn === P.turn) closeRead(read);
            }, CLOSE_READ_MS);
        }
        const now = Date.now();
        tags.forEach(([tag, upTo]) => {
            const was = P.closing.tags.get(tag);
            P.closing.tags.set(tag, { upTo: Math.max(upTo, was ? was.upTo : 0), at: now });
        });
        urls.forEach(([url, looked]) => {
            const was = P.closing.urls.get(url);
            P.closing.urls.set(url, { looked: looked || !!(was && was.looked), at: now });
        });
    }

    async function closeRead(read) {
        try {
            await closeWhere(await navigator.serviceWorker.getRegistration('/'), (n) => isRead(n, read));
        } catch (_) { /* nothing shown, or nothing that can be closed */ }
    }

    // Not a message newer than what was read: known by the number the notice carries, else (a room's, one to a device
    // whose sign-in had ended) by when it was shown here. Of a call never the ring, and a missed one only once the
    // person looked at its conversation here: the call's line there is read by any page left open on it.
    function isRead(n, read) {
        const about = n.data || {};
        const message = read.tags.get(n.tag);
        if (message) return Number.isFinite(about.seq) ? about.seq <= message.upTo : !(n.timestamp > message.at);
        const call = read.urls.get(about.url);
        return !!call && !about.ring && (call.looked || about.missed === false) && !(n.timestamp > call.at);
    }

    // A conversation read up to the message ``upTo``, or muted or left (static/js/live.js seen): "chat:" and its id.
    // ``looked``: the person has it in front of them on this page.
    function seen(key, upTo = Infinity, looked = false) {
        const m = /^chat:([0-9a-f-]{36})$/i.exec(String(key));
        if (m) closeSoon([['chat-' + m[1], upTo]], looked ? [['/#chat=' + m[1], true]] : []);
    }

    // The Chats list as the server answered it (static/js/chat.js): each conversation with no new message (a missed
    // call has a notice of its own), up to where it was read (read_to); read to its end, also that a call there was
    // taken or declined elsewhere.
    function listed(conversations) {
        const tags = [], urls = [];
        (conversations || []).forEach((c) => {
            if (c.unread > (c.missed_calls || 0)) return;
            tags.push(['chat-' + c.id, c.read_to || 0]);
            if (!c.unread && (c.last_read_seq || 0) >= (c.last_seq || 0)) urls.push(['/#chat=' + c.id, false]);
        });
        if (tags.length) closeSoon(tags, urls);
    }

    // The numbers in the side menu as the server answered them (static/js/live.js setCount): every channel read, the
    // one notice of all channels goes; everything read, so does the one a device whose sign-in had ended was sent.
    function counted(section, n) {
        if (!me()) return;
        P.counts[section] = n;
        if (n || (section !== 'rooms' && section !== 'chats')) return;
        const tags = section === 'rooms' ? ['room-message'] : [];
        if (P.counts.chats === 0 && !P.counts.rooms) tags.push('ended-chat');
        if (tags.length) closeSoon(tags.map((tag) => [tag, Infinity]), []);
    }

    // Whether the worker in charge closes notices when the vault tells it to: one of an earlier release says nothing,
    // and would show a notice instead.
    async function workerCloses() {
        try {
            const reg = await navigator.serviceWorker.ready;
            const worker = reg && reg.active;
            if (!worker || typeof MessageChannel !== 'function') return false;
            return await new Promise((resolve) => {
                const line = new MessageChannel();
                const end = (does) => { clearTimeout(timer); line.port1.close(); resolve(does); };
                const timer = setTimeout(() => end(false), WORKER_ANSWERS_MS);
                line.port1.onmessage = (event) => end(!!(event.data && event.data.closes));
                worker.postMessage({ type: 'dv-notices-close' }, [line.port2]);
            });
        } catch (_) { return false; }
    }

    // ------------------------------------------------------------------ the sign-in

    // What the server says of notices, or null where it is not known. The last answer of this sign-in stays then: one
    // that did not come says nothing against it.
    async function loadConfig(options) {
        const turn = P.turn;
        let config = null;
        try { config = await request('/push/config', options); } catch (_) { config = null; }
        if (turn !== P.turn) return null;
        if (config) P.config = config;
        return config;
    }

    async function send(sub, turn) {
        const json = sub.toJSON();
        const closes = await workerCloses();
        if (turn !== P.turn) throw new Error('You signed out.');
        const out = await request('/push/subscriptions', {
            method: 'POST',
            body: JSON.stringify({ endpoint: json.endpoint, keys: { p256dh: json.keys.p256dh, auth: json.keys.auth },
                                   closes }),
        });
        if (turn === P.turn && P.config) Object.assign(P.config, out || {});
        return out;
    }

    // At each sign-in (dockvault:signed-in, below). Kept while it runs (P.starting): closeCall waits for it.
    function start() {
        const run = startTurn();
        P.starting = run;
        const over = () => { if (P.starting === run) P.starting = null; };
        run.then(over, over);
        return run;
    }

    async function startTurn() {
        P.turn += 1;
        P.config = null;
        const turn = P.turn;
        AccountMenu.show('push-notices-btn', me());  // also where notices cannot be turned on: the sound has its switch
        const config = await loadConfig();
        if (turn !== P.turn) return;
        const sub = await existing();
        if (turn !== P.turn) return;
        const account = me();
        const mine = temporary() ? null : account;
        const last = owner();
        if ((sub || last) && (!mine || last !== mine)) {
            // The browser's push address was given for someone else on this device, or for nobody known here: it
            // goes, with the notices shown, so this person never sees the last one's. The notices go also where the
            // browser gave the address up by itself. They wait for nothing: a push service may be slow to answer.
            setOwner(null);
            const going = [closeShown()];
            if (sub) going.push(sub.unsubscribe().catch(() => { /* gone already */ }));
            // The account a temporary credential is of: the server lets this sign-in delete that device at once. Any
            // other account's goes when its next notice is refused.
            if (sub && last && last === account) going.push(forgetAtTheServer(sub.endpoint).catch(() => {}));
            await Promise.all(going);
        } else if (sub && config && config.available) {
            // Given again for this sign-in, so the server ties it to the session in force.
            try {
                if (!sameKey(sub, config.key)) {
                    await sub.unsubscribe();
                    setOwner(null);
                } else {
                    await send(sub, turn);
                }
            } catch (_) { /* tried again at the next sign-in */ }
        }
        watchHere();
        closeOldRings();
    }

    // ------------------------------------------------------------------ turning notices on and off

    async function turnOn() {
        const turn = P.turn;
        const config = P.config;
        if (!config || !config.available || !supported()) throw new Error('Notices cannot be turned on here.');
        // Asked from the person's own click: a browser refuses the question otherwise.
        const answer = await Notification.requestPermission();
        if (answer !== 'granted') throw new Error('The browser did not allow notices for this site.');
        const reg = await registration();
        await navigator.serviceWorker.ready;
        let sub = await reg.pushManager.getSubscription();
        if (sub && (owner() !== me() || !sameKey(sub, config.key))) {
            await sub.unsubscribe();
            sub = null;
        }
        if (!sub) {
            sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(config.key) });
        }
        if (turn !== P.turn) {
            try { await sub.unsubscribe(); } catch (_) { /* gone */ }
            return;
        }
        setOwner(me());
        try {
            await send(sub, turn);
        } catch (e) {
            try { await sub.unsubscribe(); } catch (_) { /* gone */ }
            setOwner(null);
            throw e;
        }
        watchHere();
    }

    function forgetAtTheServer(endpoint) {
        return request('/push/unsubscribe', { method: 'POST', body: JSON.stringify({ endpoint }) });
    }

    async function turnOff() {
        const sub = await existing();
        if (sub) {
            const endpoint = sub.endpoint;
            try { await sub.unsubscribe(); } catch (_) { /* gone */ }
            try {
                const out = await forgetAtTheServer(endpoint);
                if (P.config) Object.assign(P.config, out || {});
            } catch (_) { /* the push service now refuses the address: the server deletes it at its next notice */ }
        }
        setOwner(null);
        if (P.config) P.config.this_device = false;
    }

    // Whether this browser shows this person notices.
    function on() {
        return !!(P.config && P.config.this_device && me() && owner() === me() && 'Notification' in window
                  && Notification.permission === 'granted');
    }

    async function setHideNames(hide) {
        const out = await request('/push/settings', { method: 'PUT', body: JSON.stringify({ hide_names: !!hide }) });
        if (P.config) Object.assign(P.config, out || {});
        return out;
    }

    // ------------------------------------------------------------------ "in front of the person"

    function randomName() {
        const bytes = new Uint8Array(16);
        crypto.getRandomValues(bytes);
        return b64url(bytes);
    }

    function inFront() {
        if (window.Live && typeof window.Live.there === 'function') return window.Live.there();
        return document.visibilityState === 'visible' && document.hasFocus();
    }

    function wanted() {
        return !!(P.config && P.config.available && P.config.devices > 0 && me());
    }

    function every() {
        return Math.max(10, Number(P.config && P.config.here_every) || 30) * 1000;
    }

    function say(here, leaving) {
        if (!P.page) P.page = randomName();
        P.here = here;
        P.lastSaid = Date.now();
        request('/push/here', {
            method: 'POST', keepalive: !!leaving, body: JSON.stringify({ page: P.page, here: !!here }),
        }).catch(() => {});
    }

    function sayNow(leaving) {
        if (P.sayTimer) { clearTimeout(P.sayTimer); P.sayTimer = null; }
        const here = wanted() && inFront();
        if (here === P.here && (!here || Date.now() - P.lastSaid < every())) return;
        say(here, leaving);
    }

    function changed(leaving) {
        if (!wanted() && !P.here) return;
        if (leaving) { sayNow(true); return; }
        // Many changes in a moment (a window switched back and forth) are said once.
        if (P.sayTimer) return;
        const wait = Math.max(0, SAY_AGAIN_MS - (Date.now() - P.lastSaid));
        P.sayTimer = setTimeout(() => { P.sayTimer = null; sayNow(false); }, wait);
    }

    function watchHere() {
        if (P.hereTimer) clearInterval(P.hereTimer);
        P.hereTimer = null;
        if (!wanted()) return;
        P.hereTimer = setInterval(() => { if (inFront()) say(true, false); }, every());
        changed(false);
    }

    function stopHere(tell) {
        if (P.hereTimer) clearInterval(P.hereTimer);
        P.hereTimer = null;
        if (P.sayTimer) clearTimeout(P.sayTimer);
        P.sayTimer = null;
        if (tell && P.here) say(false, true);
        P.here = false;
    }

    // ------------------------------------------------------------------ the dialog

    function dialog() {
        const id = 'push-notices-modal';
        let modal = document.getElementById(id);
        if (!modal) {
            modal = el('div', 'modal account-page');
            modal.id = id;
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', id + '-title');
            const content = el('div', 'modal-content');
            const header = el('div', 'modal-header');
            const heading = el('h3', null, 'Notices and sounds');
            heading.id = id + '-title';
            const close = el('button', 'modal-close', '\u00d7');
            close.type = 'button';
            close.setAttribute('aria-label', 'Close');
            close.addEventListener('click', () => modal.classList.remove('active'));
            header.append(heading, close);
            const body = el('div', 'modal-body');
            body.id = id + '-body';
            const footer = el('div', 'modal-footer');
            const done = el('button', 'btn btn-secondary', 'Close');
            done.type = 'button';
            done.addEventListener('click', () => modal.classList.remove('active'));
            footer.appendChild(done);
            content.append(header, body, footer);
            modal.appendChild(content);
            document.body.appendChild(modal);
        }
        return { modal, body: document.getElementById(id + '-body') };
    }

    // What the push service learns (app/core/push_settings.py says the same to the administrator).
    const PRIVACY = 'Notices reach you through this browser\'s push service (Google, Mozilla, Apple or Microsoft). '
        + 'It cannot read them. It sees that this vault (its address) sent a notice to this browser, when, and '
        + 'whether it was urgent, as a call is.';

    // What there is a notice of. Of events for whoever has a calendar (app/core/push_notices.py EVENT_WORDS).
    function tells(events) {
        return 'A notice on this device when someone calls you or writes to you while you are not using the vault. It '
            + 'says who it was, never what was written. A notice of a secure room names nothing.' + (events
            ? ' You also get one when someone invites you to an event, and when an event of yours gets another time, '
              + 'is cancelled or begins soon. It never says which event.' : '');
    }

    // How long a device gets notices: up to its sign-in's renewal limit, which the server words (``kept_for``), and
    // without names once the sign-in has ended (app/core/push_notices.py).
    function lasts(keptFor, remindersFor) {
        return 'Notices reach this device for up to ' + (keptFor || 'the time your administrator set') + ' after you '
            + 'sign in on it, also while the vault is closed, and without names once your sign-in has ended. Signing '
            + 'out stops them at once.' + (remindersFor ? ' Only reminders of your events reach it for ' + remindersFor
            + ': they say that something begins soon, and never what.' : '');
    }

    function switchRow(label, checked, onChange) {
        const row = el('label', 'checkbox-label');
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = !!checked;
        box.addEventListener('change', () => onChange(box));
        row.append(box, el('span', null, label));
        return { row, box };
    }

    // The sound of something new (static/js/live.js): this browser's switch, and the sound itself to listen to.
    function soundPart() {
        const part = el('div', 'sound-part');
        if (!window.Live || !window.Sounds) return part;
        const choice = switchRow('Play a sound for new messages and notices', window.Live.soundOn(),
                                 (box) => window.Live.setSound(box.checked));
        const hear = el('button', 'btn btn-secondary btn-sm', 'Play it');
        hear.type = 'button';
        hear.addEventListener('click', () => {
            const audio = window.Sounds.context();
            if (audio) Promise.resolve(audio.resume()).then(() => window.Sounds.cue('message')).catch(() => {});
        });
        const row = el('div', 'sound-row');
        row.append(choice.row, hear);
        part.append(row, el('p', 'text-muted', 'For this browser. Calls ring whether this is on or off. Nothing else '
            + 'makes a sound during a call.'));
        return part;
    }

    // A switch cannot be used while its change is on its way, and loses the keyboard with that: given back, unless the
    // person went on to something else.
    function keyboardTo(box) {
        const at = document.activeElement;
        if (!at || at === document.body) box.focus({ preventScroll: true });
    }

    // Draws the dialog. The sound's switch (``sound``: the one that stands there) stays the same element while the rest
    // is read and drawn: the keyboard, which begins there, stays on it. Answers with the switch of this device, or the
    // next one while that cannot be used.
    async function draw(body, sound = soundPart()) {
        const turn = P.turn;
        const over = () => turn !== P.turn || sound.parentElement !== body;      // signed out, or opened again
        const rest = (...parts) => {
            while (sound.nextSibling) sound.nextSibling.remove();
            body.append(...parts);
        };
        if (sound.parentElement !== body) body.replaceChildren(sound);
        rest(el('p', 'text-muted', 'Reading\u2026'));
        // Just signed in: the address this browser holds may still be on its way to the server for this sign-in, and
        // the switch would show off for a device whose notices are on.
        if (P.starting) {
            try { await P.starting; } catch (_) { /* what the server says below stands */ }
            if (over()) return;
        }
        const config = await loadConfig({ whenFree: true });
        if (over()) return;
        const sub = await existing();
        if (over()) return;
        const parts = [el('p', null, tells(!!config && !!config.reminders_for))];
        if (!config) {
            parts.push(listNotLoaded('Whether notices can be turned on here could not be loaded.', null,
                () => { draw(body, sound).catch(() => {}); }));
            rest(...parts);
            return;
        }
        if (!config.available) {
            parts.push(el('p', 'text-muted', config.reason || 'Notices cannot be turned on now.'));
            rest(...parts);
            return;
        }
        if (!supported()) {
            parts.push(el('p', 'text-muted', appleTouch() && !installed()
                ? 'On an iPhone or iPad, add the vault to your Home Screen first (Share, then Add to Home Screen), '
                  + 'and open it from there.'
                : 'This browser cannot show notices from the vault.'));
            rest(...parts);
            return;
        }
        const on = !!(sub && owner() === me() && config.this_device);
        const blocked = Notification.permission === 'denied';
        const device = switchRow('Notices on this device', on, async (box) => {
            box.disabled = true;
            try {
                if (box.checked) {
                    await turnOn();
                    toast('Notices are on for this device.');
                } else {
                    await turnOff();
                    toast('Notices are off for this device.');
                }
            } catch (e) {
                toast((e && e.message) || 'Not changed', 'error');
            }
            if (over()) return;
            draw(body, sound).then((now) => { if (now) keyboardTo(now); }).catch(() => {});
        });
        device.box.disabled = blocked && !on;
        parts.push(device.row);
        if (blocked && !on) {
            parts.push(el('p', 'text-muted', 'Notices are blocked for this site in the browser\'s settings. Allow '
                + 'them there, then turn them on here.'));
        }
        const names = switchRow('Hide names in notices', !!config.hide_names, async (box) => {
            box.disabled = true;
            try {
                await setHideNames(box.checked);
                toast(box.checked ? 'Your notices no longer name anyone.' : 'Your notices name who wrote or called.');
            } catch (e) {
                box.checked = !box.checked;
                toast((e && e.message) || 'Not changed', 'error');
            }
            box.disabled = false;
            keyboardTo(box);
        });
        // The person's choice, for every device, also before the first.
        parts.push(names.row);
        parts.push(el('p', 'text-muted', PRIVACY));
        parts.push(el('p', 'text-muted', lasts(config.kept_for, config.reminders_for)));
        rest(...parts);
        return device.box.disabled ? names.box : device.box;
    }

    function open() {
        if (window.AccountMenu) window.AccountMenu.close();
        const { modal, body } = dialog();
        modal.classList.add('active');
        draw(body).catch(() => { body.replaceChildren(el('p', 'text-muted', 'Notices cannot be read now.')); });
    }

    // ------------------------------------------------------------------ a click on a notice

    function opened(url) {
        // Nobody signed in on this page yet (its sign-in screen, or a session still being looked at): what the notice
        // tells of is kept for the sign-in, as a link the page was loaded with is (app.js keepNoticeForSignIn).
        if (!me()) {
            if (typeof window.keepNoticeForSignIn === 'function') window.keepNoticeForSignIn(url);
            return;
        }
        if (url === '/#rooms' || url === '/#calendar') {
            if (typeof navigateToSection === 'function') navigateToSection(url.slice(2));
            return;
        }
        const m = String(url || '').match(CHAT_LINK);
        if (!m) return;
        try {
            if (window.Chat && typeof window.Chat.want === 'function') window.Chat.want(m[1]);
            if (typeof navigateToSection === 'function') navigateToSection('chats');
        } catch (_) { /* the page stays where it is */ }
    }

    // ------------------------------------------------------------------ the sign-out

    // From app.js's logout: ``mode`` 'end' is a full sign-out of this browser's session, ``asked`` whether the person
    // chose it. A sign-out the person asked for closes the notices shown, and the browser's push address goes too
    // when it was given for the person signing out (the server deletes it with the session). A session that ran out
    // or was refused keeps the address and its owner: the server keeps the device, its notices naming nobody, until
    // the sign-in's renewal limit, and start() gives it again at the same person's next sign-in. A tab told that
    // another tab signed out, or leaving alone, only stops saying it is in front. So does a sign-out in a tab that had
    // slept while the same person signed in again elsewhere (``stillHere``): that session goes on in this browser, and
    // its notices with it. Returns a promise, settled once the shown notices are closed and the address turned off: the
    // page waits for it, a short while, before it goes. The notices are closed first, on their own: a push service slow
    // to answer the turning off never keeps them.
    function reset(mode, asked, stillHere) {
        const leaving = me();
        P.turn += 1;
        P.counts = {};
        stopHere(true);
        AccountMenu.show('push-notices-btn', false);
        const modal = document.getElementById('push-notices-modal');
        if (modal) {
            modal.classList.remove('active');
            const body = document.getElementById('push-notices-modal-body');
            if (body) body.replaceChildren();
        }
        P.config = null;
        if (mode !== 'end' || !asked || stillHere || !leaving) return Promise.resolve();
        const mine = owner() === leaving;
        if (mine) setOwner(null);
        const closing = closeShown();
        const turningOff = existing().then((sub) => (sub && mine ? sub.unsubscribe() : null)).catch(() => {});
        return Promise.all([closing, turningOff]).then(() => {}, () => {});
    }

    function wire() {
        const item = document.getElementById('push-notices-btn');
        if (item) item.addEventListener('click', open);
        document.addEventListener('visibilitychange', () => changed(document.visibilityState !== 'visible'));
        window.addEventListener('focus', () => changed(false));
        window.addEventListener('blur', () => changed(false));
        // The person came to the page or left it, also without a change of tab or window (static/js/live.js).
        window.addEventListener('dockvault:front', () => changed(false));
        window.addEventListener('pagehide', () => { if (P.here) say(false, true); });
        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.addEventListener('message', (event) => {
                const data = event.data || {};
                if (data.type !== 'dv-notice-open') return;
                // The answer first: the worker loads this window anew when none comes in a moment
                // (download-sw.js openNotice), and a page that lives keeps what is typed in it.
                const port = event.ports && event.ports[0];
                if (port) { try { port.postMessage({ type: 'dv-notice-taken' }); } catch (_) { /* gone */ } }
                opened(data.url);
            });
        }
    }

    window.addEventListener('dockvault:signed-in', () => { start().catch(() => {}); });
    window.Push = { start, reset, open, turnOn, turnOff, setHideNames, opened, closeCall, seen, listed, counted, on,
                    config: () => P.config };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();
})();
