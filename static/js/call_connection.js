/*
 * When a call loses its connection, for calls between two and group calls (static/js/calls.js,
 * static/js/group_calls.js): noticed within about two seconds, and shown so that nobody talks on to nobody.
 *
 * A browser calls a connection "disconnected" only after about five seconds of silence, and "failed" after half a
 * minute. A page in a call looks sooner:
 * - flow() counts what arrives on a connection. The other side's sound arrives all the time, muted or not, so nothing
 *   at all for STALL_MS means the connection is gone. After PROBE_MS of silence it asks for a sign of life first (a
 *   small message on the call's data channel, whose receipt is itself something that arrives), so a person whose
 *   microphone was unplugged is not taken for a lost connection.
 * - watch() tells the page at once when the device goes offline or comes back, when it changes networks, and when
 *   the app's own socket closes (a hint: the connection is then given only DOUBT_MS of silence).
 * - line() is this device's way to the vault, which the call is set up anew through. On a network that swallows
 *   everything without a word (a lift, a tunnel), requests hang, and those begun meanwhile hang on long after it is
 *   back. So a lost call asks nothing of the vault until the app's socket, opened anew again and again, opens.
 * lostPanel() is what a call shows meanwhile, over its whole view: that the connection is lost, that it is being made
 * again, and for how long. It is read out once, as an alert.
 *
 * The statistics stay in this browser. Nothing here uses markup strings: every node is built with createElement and
 * textContent.
 */
(function () {
    'use strict';

    // How often a connected call looks whether anything arrived.
    const POLL_MS = 500;
    // Silence after which a sign of life is asked for, and after which the connection counts as lost.
    const PROBE_MS = 1000;
    const STALL_MS = 2000;
    // The silence that is enough while something else says the network went (DOUBT_FOR_MS after it said so).
    const DOUBT_MS = 1000;
    const DOUBT_FOR_MS = 5000;
    // How long a lost call tries to come back before it ends. The vault ends a call one side of which was silent for
    // STALE_SECONDS (app/core/calls.py), which leaves room for this, for the wait between two words that the page is
    // there, and for a slow way back.
    const GIVE_UP_MS = 45000;
    // An offer to connect anew is made again when it was not answered, or did not connect, for this long.
    const UNANSWERED_MS = 3000;
    const UNCONNECTED_MS = 8000;
    // The device's two ways to say that it is back (online, another kind of network) count as one within this long.
    const TOGETHER_MS = 300;

    // What a connection has received so far, in bytes: of the transport, or (a browser that does not report one) of
    // its candidate pairs, and of the sound and picture.
    function received(report) {
        let transport = null;
        let pairs = 0;
        let media = 0;
        let counted = false;
        if (report && typeof report.forEach === 'function') {
            report.forEach((s) => {
                const n = s && typeof s.bytesReceived === 'number' && isFinite(s.bytesReceived) ? s.bytesReceived : 0;
                if (!s) return;
                if (typeof s.bytesReceived === 'number') counted = true;
                if (s.type === 'transport') transport = (transport || 0) + n;
                else if (s.type === 'candidate-pair') pairs += n;
                else if (s.type === 'inbound-rtp') media += n;
            });
        }
        return { path: transport === null ? pairs : transport, media, counted };
    }

    // Follows what arrives on one connection, from when it connected. note(report, now) takes a reading; silent(now)
    // says how long nothing came, counted from the first reading while nothing has: a connection can be lost before a
    // second one. cameSince(at) says whether something came after a moment. A browser that counts nothing of what
    // arrives is not judged by it: never silent, and only the connection's own state speaks. ``probe`` is called
    // once per silence, to ask the other side for a sign of life. Times are of one steady clock (performance.now).
    function flow(probe) {
        let last = null;
        let from = null;      // the first reading
        let at = null;        // when something last arrived
        let probed = false;
        let blind = false;    // nothing has been counted so far
        return {
            note(report, now) {
                const seen = received(report);
                blind = !seen.counted && (blind || last === null);
                if (blind) return false;
                const more = last !== null && (seen.path > last.path || seen.media > last.media);
                // Fewer than before: the browser let a network path go and its count with it. Counted on from there.
                last = seen;
                if (from === null) from = now;
                if (more) { at = now; probed = false; }
                else if (!probed && this.silent(now) >= PROBE_MS) {
                    probed = true;
                    if (probe) probe();
                }
                return more;
            },
            silent: (now) => (blind || from === null ? 0 : now - (at === null ? from : at)),
            cameSince: (moment) => blind || (at !== null && at > moment),
        };
    }

    // Whether the device says it has a network at all. (A browser that does not say counts as having one.)
    function online() { return navigator.onLine !== false; }

    // Tells a call what the device says of its network, until stop(): ``lost`` when it goes offline, ``back`` when
    // it is online again or on another kind of network (Wi-Fi to mobile), ``doubt`` when the app's socket closes,
    // ``socket`` when that is open again.
    function watch(on) {
        const link = navigator.connection || null;
        let kind = link ? link.type : undefined;
        let backAt = -Infinity;
        const lost = () => on.lost();
        const back = () => {
            const now = performance.now();
            if (now - backAt < TOGETHER_MS) return;
            backAt = now;
            on.back();
        };
        // The event also tells of each new guess of the network's speed: only another kind of network counts.
        const change = () => {
            if (link.type === kind) return;
            kind = link.type;
            if (kind !== 'none' && online()) back();
        };
        const socket = (e) => {
            const state = e.detail && e.detail.state;
            if (state === 'open') on.socket();
            else if (state === 'closed' || state === 'error') on.doubt();
        };
        window.addEventListener('offline', lost);
        window.addEventListener('online', back);
        window.addEventListener('dockvault:socket', socket);
        if (link && link.addEventListener) link.addEventListener('change', change);
        return function stop() {
            window.removeEventListener('offline', lost);
            window.removeEventListener('online', back);
            window.removeEventListener('dockvault:socket', socket);
            if (link && link.removeEventListener) link.removeEventListener('change', change);
        };
    }

    // This device's way to the vault during one call. ask(path, options) sends one of the call's requests with
    // ``send`` (the page's own way to ask the vault). Any answer, a refusal too, says that the vault is reached.
    // deaf(now): the vault has left something unanswered for UNANSWERED_MS, and has not been heard since.
    // While the call is lost, fresh(now) comes before each new try, and says whether to send one: only while the app's
    // socket is open. It is opened anew the first time (it can look open on a network that is gone), then while it
    // does not open: each time is a new connection, tried again within a second or so. A request sent on a dead
    // network waits ever longer between its own tries, and one given up leaves its half-made connection to the next
    // request, wait and all: so none is sent. A slow network keeps a try long enough to open. The first answer after
    // that opens the socket at once.
    function line(send) {
        const going = new Set();
        let waiting = null;           // since when something is unanswered, nothing having been heard since
        let renewedAt = null;         // when the socket was last opened anew, in this loss
        let heardSince = true;        // whether the vault was heard after that
        const ready = () => window.dockvaultSocketState === 'open';
        const deaf = (now) => waiting !== null && now - waiting >= UNANSWERED_MS;
        function renew(now) {
            renewedAt = now;
            heardSince = false;
            if (typeof renewAppSocket === 'function') renewAppSocket();
        }
        function heard() {
            const now = performance.now();
            const first = !heardSince;
            waiting = null;
            heardSince = true;
            if (first && !ready() && now - renewedAt >= 1000) { renew(now); heardSince = true; }
        }
        function cut(now, age) { going.forEach((one) => { if (now - one.at >= age) one.stop.abort(); }); }
        return {
            ask(path, options) {
                const one = { at: performance.now(), stop: new AbortController() };
                const over = () => { going.delete(one); };
                going.add(one);
                if (waiting === null) waiting = one.at;
                return send(path, Object.assign({}, options, { signal: one.stop.signal })).then(
                    (out) => { over(); heard(); return out; },
                    (e) => { over(); if (e && e.status) heard(); throw e; });
            },
            deaf, ready,
            lost() { renewedAt = null; heardSince = true; },
            back(now) { cut(now, 0); renew(now); },
            fresh(now) {
                const since = now - renewedAt;
                const due = ready() ? deaf(now) && since >= UNCONNECTED_MS : since >= 2 * UNANSWERED_MS;
                if (renewedAt === null || due) {
                    renew(now);
                } else if (ready() && deaf(now)) {
                    // The network is there, by the socket: what hangs since before holds connections in vain.
                    cut(now, 2 * UNANSWERED_MS);
                }
                return ready();
            },
        };
    }

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    // The panel over a call whose connection is lost. One node for the whole call, put in each drawing of it, so what
    // it says is read out when it changes and not each time the call is drawn. show(seconds) and hide(); the seconds
    // count on without being read out.
    function lostPanel() {
        const node = el('div', 'call-lost');
        node.hidden = true;
        const box = el('div', 'call-lost-box');
        const spin = el('span', 'call-lost-spin');
        spin.setAttribute('aria-hidden', 'true');
        const words = el('div', 'call-lost-words');
        const title = el('div', 'call-lost-title');
        const sub = el('div', 'call-lost-sub');
        words.append(title, sub);
        const time = el('span', 'call-lost-time');
        time.setAttribute('aria-hidden', 'true');
        box.append(spin, words, time);
        node.appendChild(box);
        // Outside the call, in the page from the start: a live region that only appears as it speaks may not be read
        // out, nor one inside a call that is small (static/js/call_dock.js).
        const said = el('div', 'sr-only call-lost-said');
        said.setAttribute('role', 'alert');
        said.setAttribute('aria-live', 'assertive');
        document.body.appendChild(said);
        const say = (text) => { if (said.textContent !== text) said.textContent = text; };
        return {
            node,
            time: () => time.textContent,
            remove() { node.remove(); said.remove(); },
            show(seconds) {
                node.hidden = false;
                if (!title.textContent) { title.textContent = 'Connection lost.'; sub.textContent = 'Reconnecting...'; }
                const s = Math.max(0, Math.floor(seconds));
                const text = `${Math.floor(s / 60)}:${('0' + (s % 60)).slice(-2)}`;
                if (time.textContent !== text) time.textContent = text;
                say('Connection lost. Reconnecting...');
            },
            hide() {
                if (node.hidden) return;
                node.hidden = true;
                say('Connected again.');
            },
        };
    }

    window.CallConnection = {
        POLL_MS, PROBE_MS, STALL_MS, DOUBT_MS, DOUBT_FOR_MS, GIVE_UP_MS, UNANSWERED_MS, UNCONNECTED_MS,
        received, flow, online, watch, line, lostPanel,
    };
})();
