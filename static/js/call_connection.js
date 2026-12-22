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
    // 60 seconds (app/core/calls.py, STALE_SECONDS).
    const GIVE_UP_MS = 45000;
    // An offer to connect anew is made again when it was not answered, or did not connect, for this long.
    const UNANSWERED_MS = 3000;
    const UNCONNECTED_MS = 8000;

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
        const lost = () => on.lost();
        const back = () => on.back();
        // The event also tells of each new guess of the network's speed: only another kind of network counts.
        const change = () => {
            if (link.type === kind) return;
            kind = link.type;
            if (kind !== 'none' && online()) on.back();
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
        received, flow, online, watch, lostPanel,
    };
})();
