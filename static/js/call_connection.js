/*
 * When a call loses its connection, for calls between two and group calls (static/js/calls.js,
 * static/js/group_calls.js): noticed within about two seconds, and shown so that nobody talks on to nobody.
 *
 * A browser calls a connection "disconnected" only after about five seconds of silence, and "failed" after half a
 * minute. A page in a call looks sooner:
 * - flow() counts what arrives on a connection. The other side's sound arrives all the time, muted or not, so nothing
 *   at all for STALL_MS means the connection is gone. After PROBE_MS of silence it asks for a sign of life first (a
 *   small message on the call's data channel, which the other page answers), so a person whose microphone was
 *   unplugged is not taken for a lost connection. The answer is needed: Firefox counts no receipt of a message.
 *   It also says how long no sound came from somebody whose microphone is on: a connection can be up and carry none.
 * - watch() tells the page at once when the device goes offline or comes back, when it changes networks, and when
 *   the app's own socket closes (a hint: the connection is then given only DOUBT_MS of silence).
 * - line() is this device's way to the vault, which the call is set up anew through. On a network that swallows
 *   everything without a word (a lift, a tunnel), requests hang, and those begun meanwhile hang on long after it is
 *   back. So a lost call asks nothing of the vault until the app's socket, opened anew again and again, opens.
 * - newAddresses() makes the offer of a connection that goes on over another network, with the addresses there, and
 *   ranked() puts these no lower than the ones before, so that the other browser goes there at once. raised() does the
 *   rest on the side that hears of them.
 * - renewals() bounds how often one person's connection is made anew, of() ends the wait for a connection that was
 *   closed, insist() repeats the end of a call until the vault has heard it, and within() gives up a request that
 *   hangs, so that a person who pressed Accept or Join is told and can press again.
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
    // No sound for this long from somebody whose microphone is on: said, though the connection is up.
    const SOUND_MS = 5000;
    // A connection made anew that was heard for this long starts the count of renewals() again.
    const WHOLE_MS = 3000;
    const RENEW_MOST = 10;
    const RENEW_WAIT_MS = 8000;
    // An offer with new addresses waits this long at most for the browser to find them: its own at once, those that a
    // relay or a server on the internet tells it after a round trip. One that does not answer would take seconds.
    const ADDRESSES_MS = 300;
    // The ranks of addresses (ranked): a browser's own go up to 2 ** 31, and a 1024th of one has room in each search.
    // They begin above those that browsers give their relay's addresses (6 * 2 ** 24 at most) and end below those of an
    // address nobody named (110 * 2 ** 24 at least). After so many searches it begins again. The ones above the rank of
    // an address nobody named (raised) are the last there are.
    const RANKS = 2 ** 21;
    const LEAST = 64;
    const SEARCHES = 815;
    const ABOVE = 888;
    const PLACES_ABOVE = 136;
    // How long of() waits for a browser that says nothing.
    const ANSWER_MS = 10000;
    // The end of a call is repeated for this long: by then the vault has ended it itself (STALE_SECONDS).
    const INSIST_MS = 80000;
    const HUNG_MS = 4000;
    // A question (ASK_MS), and a press that the vault acts on (PRESS_MS: given up sooner, it might be taken all the
    // same), are waited for this long.
    const ASK_MS = 5000;
    const PRESS_MS = 10000;
    // A request sent just after a change of network is given up, and sent again, after each of these (line).
    const AGAIN_MS = [1000, 2000, 3000];
    // The device's two ways to say that it is back (online, another kind of network) count as one within this long.
    const TOGETHER_MS = 300;

    // What a connection has received so far, in bytes: of the transport, or (a browser that does not report one) of
    // its candidate pairs, and of the sound and picture. ``sound``: how many packets of sound.
    function received(report) {
        let transport = null;
        let pairs = 0;
        let media = 0;
        let sound = 0;
        let counted = false;
        if (report && typeof report.forEach === 'function') {
            report.forEach((s) => {
                const n = s && typeof s.bytesReceived === 'number' && isFinite(s.bytesReceived) ? s.bytesReceived : 0;
                if (!s) return;
                if (typeof s.bytesReceived === 'number') counted = true;
                if (s.type === 'transport') transport = (transport || 0) + n;
                else if (s.type === 'candidate-pair') pairs += n;
                else if (s.type === 'inbound-rtp') {
                    media += n;
                    if (s.kind === 'audio' && s.packetsReceived > 0) sound += s.packetsReceived;
                }
            });
        }
        return { path: transport === null ? pairs : transport, media, sound, counted };
    }

    // Whether the way in use goes to an address that nobody named: learned from a packet that came before the name
    // did, or from one of a network that translates addresses ("prflx"). Null while no way is in use.
    function unnamed(report) {
        if (!report || typeof report.forEach !== 'function') return null;
        const by = new Map();
        report.forEach((s) => { if (s && s.id) by.set(s.id, s); });
        let used = null;
        by.forEach((s) => {
            if (s.type === 'transport' && by.has(s.selectedCandidatePairId)) used = by.get(s.selectedCandidatePairId);
            else if (!used && s.type === 'candidate-pair' && s.selected) used = s;
        });
        const theirs = used && by.get(used.remoteCandidateId);
        return theirs ? theirs.candidateType === 'prflx' : null;
    }

    // Follows what arrives on one connection, from when it connected. note(report, now) takes a reading; silent(now)
    // says how long nothing came, counted from the first reading while nothing has: a connection can be lost before a
    // second one. cameSince(at) says whether something came after a moment. A browser that counts nothing of what
    // arrives is not judged by it: never silent, and only the connection's own state speaks. ``probe`` is called
    // once per silence, to ask the other side for a sign of life (one that returns false could not ask yet, and is
    // called again at the next reading); came(now) says that one came, or any other word of the other page.
    // unheard(now, due) says how long no sound came while some was due (``due`` at each reading: the connection is
    // up, and the other side's microphone on). Times are of one steady clock (performance.now). note()'s ``pc``: the
    // connection read, so that raised() knows what kind of address is in use.
    function flow(probe) {
        let last = null;
        let from = null;      // the first reading
        let at = null;        // when something last arrived
        let probed = false;
        let blind = false;    // nothing has been counted so far
        let soundAt = null;   // when sound last arrived, or was not due
        return {
            note(report, now, pc) {
                const seen = received(report);
                const hidden = pc ? unnamed(report) : null;
                if (hidden !== null) toUnnamed.set(pc, hidden);
                blind = !seen.counted && (blind || last === null);
                if (blind) return false;
                const more = last !== null && (seen.path > last.path || seen.media > last.media);
                if (last !== null && seen.sound > last.sound) soundAt = now;
                // Fewer than before: the browser let a network path go and its count with it. Counted on from there.
                last = seen;
                if (from === null) from = now;
                if (more) { at = now; probed = false; }
                else if (!probed && this.silent(now) >= PROBE_MS) {
                    probed = !probe || probe() !== false;
                }
                return more;
            },
            came(now) { at = now; probed = false; },
            unheard(now, due) {
                if (blind || !due || soundAt === null) soundAt = now;
                return now - soundAt;
            },
            silent: (now) => (blind || from === null ? 0 : now - (at === null ? from : at)),
            cameSince: (moment) => blind || (at !== null && at > moment),
        };
    }

    // Asks the other page for a sign of life. Not while new addresses are on their way (``waits``: an offer, or a
    // request for one, is without an answer) or being tried: there may be no way that stands, and Firefox ends the
    // connection's own encryption when it has to send over none. The call would then need another connection. False:
    // not asked.
    function asks(pc, channel, waits) {
        if (waits || !['connected', 'completed'].includes(pc.iceConnectionState)) return false;
        if (channel && channel.readyState === 'open') {
            try { channel.send(JSON.stringify({ t: 'ping' })); } catch (_) { /* closed */ }
        }
        return true;
    }

    // The other page's word on the call's data channel, or null: a sign of life is answered here.
    function word(channel, text) {
        let msg = null;
        try { msg = JSON.parse(text); } catch (_) { return null; }
        if (!msg || typeof msg !== 'object') return null;
        if (msg.t === 'ping' && channel && channel.readyState === 'open') {
            try { channel.send(JSON.stringify({ t: 'pong' })); } catch (_) { /* closed */ }
        }
        return msg;
    }

    // The connection offered with new addresses (an ICE restart): when this ends, the offer is the connection's own
    // text and names the addresses this device was found to have within ADDRESSES_MS. What is found later goes after
    // the offer by itself. Named after it only, an address can be heard of later than the first packet from it. For
    // Chromium that is a way nobody spoke of: it lets go of it, and goes on sending to the network of before until
    // nothing has come from there for two and a half seconds. The person who changed networks hears nothing for so
    // long. The end of the search is what the browser says of this one: iceGatheringState still says "complete" of the
    // search before.
    async function newAddresses(pc) {
        let over = null;
        const found = new Promise((go) => { over = go; });
        const heard = (e) => { if (!e.candidate) over(); };
        pc.addEventListener('icecandidate', heard);
        try {
            await pc.setLocalDescription(await pc.createOffer({ iceRestart: true }));
            const timer = setTimeout(over, ADDRESSES_MS);
            await found;
            clearTimeout(timer);
        } finally {
            pc.removeEventListener('icecandidate', heard);
        }
    }

    // What this side says of its addresses, in the text of an offer or an answer or one by one, with the ranks that the
    // other side is to have for them. Every address has a rank, and Chromium leaves a way that ranks below the one in
    // use alone until nothing has come over that one for two and a half seconds, though the network at its end is gone.
    // Browsers rank by the kind of an address and by the adapter: the network somebody moves to is mostly the lower
    // one. So the addresses of each search (an ICE restart begins one) are ranked above those of all searches before
    // it, in the order the browser gave them. They all stay below the rank that a browser gives to an address nobody
    // named, which it learns from a packet: that is a new way too, and with Firefox answering, the packet mostly comes
    // before the answer. And they stay above the ranks of a relay's addresses: of two ways a browser takes the one
    // whose lower rank is higher, so one through its own relay stays below every direct one. No address is added, and
    // all else in the text stays. This browser goes by its own ranks.
    // ``name``: the search that an address said by itself belongs to (its usernameFragment). A text names its own.
    const searches = new WeakMap();      // a connection -> the names of its searches, the first one first
    const named = (sdp) => (/^a=ice-ufrag:(\S+)/m.exec(sdp) || [])[1];
    const RANK = /(candidate:\S+ \d+ \S+ )(\d+)/g;

    function ranked(pc, text, name) {
        const all = searches.get(pc) || [];
        searches.set(pc, all);
        const search = named(text) || name || named((pc.localDescription || {}).sdp);
        if (!all.includes(search)) all.push(search);
        const from = (LEAST + (all.indexOf(search) % SEARCHES)) * RANKS;
        return text.replace(RANK, (_, one, rank) => one + (from + Math.floor(rank / 1024)));
    }

    // What the other side says of its addresses, as this browser is to get it. While the way in use goes to an address
    // that nobody named, those of their next search rank below it, and Chromium would leave them alone for two and a
    // half seconds. The other page cannot know, so they are raised above it here, and so are those of every search
    // after that. An address on a network that translates then ranks below the way in use, as it would by the browsers'
    // own ranks. Nothing else in the text changes, and ranks that no page of ours wrote stay too.
    const raisedOf = new WeakMap();      // a connection -> whether raising began, and their searches from before that
    const toUnnamed = new WeakMap();     // a connection -> whether the way in use goes to an address nobody named

    function raised(pc, text, name) {
        const it = raisedOf.get(pc) || { before: new Set(), began: false };
        raisedOf.set(pc, it);
        const search = named(text) || name || named((pc.remoteDescription || {}).sdp);
        if (it.before.has(search)) return text;
        it.began = it.began || !!toUnnamed.get(pc);
        if (!it.began) { it.before.add(search); return text; }
        return text.replace(RANK, (said, one, rank) => {
            const place = Math.floor(rank / RANKS) - LEAST;
            if (place < 0 || place >= SEARCHES) return said;
            return one + ((ABOVE + (place % PLACES_ABOVE)) * RANKS + (rank % RANKS));
        });
    }

    // The same of an address said by itself.
    function raisedOne(pc, c) {
        if (!c || typeof c.candidate !== 'string') return c;
        return { ...c, candidate: raised(pc, c.candidate, c.usernameFragment) };
    }

    // How often one person's connection may be made anew: at once the first time, then after 1, 2, 4 ... s, at most
    // RENEW_WAIT_MS, and no more than ``most`` times until one was heard for WHOLE_MS. Else a connection that ends at
    // once, by itself or by a changed page on the other side, keeps this browser making new ones for nothing. A call
    // between two counts its own (static/js/calls.js, beginAnew).
    // due(now): how long to wait still (Infinity: no more). ``theirs``: made because the other side did, which counted
    // its own wait a moment earlier: half of it is enough here, and it is never the last (they may have pressed a
    // button).
    function renewals(most) {
        let n = 0;
        let at = -Infinity;
        let since = null;
        return {
            due(now, theirs) {
                if (n >= most && !theirs) return Infinity;
                const wait = n ? Math.min(1000 * 2 ** (n - 1), RENEW_WAIT_MS) : 0;
                return Math.max(0, at + (theirs ? wait / 2 : wait) - now);
            },
            made(now) { n += 1; at = now; since = null; },
            // At each look: whether the connection is whole now.
            stands(now, whole) {
                if (!whole) since = null;
                else if (since === null) since = now;
                else if (now - since >= WHOLE_MS) n = 0;
            },
            again() { n = 0; at = -Infinity; },
        };
    }

    // What a connection answers, or an error as soon as this page has closed it (shut), or after ANSWER_MS: for one
    // that was closed meanwhile a browser may never answer, and whatever waits for it would wait for good.
    const closing = new WeakMap();

    function gone(pc) {
        let one = closing.get(pc);
        if (!one) {
            one = {};
            one.said = new Promise((_, no) => { one.say = () => no(new Error('closed')); });
            one.said.catch(() => {});
            closing.set(pc, one);
        }
        return one;
    }

    function of(pc, answer) {
        let timer = null;
        const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('no answer')), ANSWER_MS); });
        const out = Promise.race([answer, gone(pc).said, late]);
        const over = () => clearTimeout(timer);
        out.then(over, over);
        return out;
    }

    function shut(pc) {
        gone(pc).say();
        try { pc.close(); } catch (_) { /* closed */ }
    }

    // The end of a call, sent until the vault answers (a refusal is an answer: the call has ended already): again
    // after 1, 2, 4 and then every 8 s, and at once when the app's socket opens. ``send(signal)`` sends it once.
    // ``answered`` never fails; stop() when it no longer counts, the one on its way cut off too; enough() when the
    // vault has said by itself that the call is over: the answer to the one on its way is a moment behind.
    function insist(send) {
        const from = performance.now();
        let wait = 1000;
        let timer = null;
        let last = null;
        let over = false;
        let say = null;
        const answered = new Promise((yes) => { say = yes; });
        const back = () => { wait = 1000; go(); };
        const opened = (e) => { if (e.detail && e.detail.state === 'open') back(); };
        function enough() {
            if (over) return;
            over = true;
            clearTimeout(timer);
            window.removeEventListener('dockvault:socket', opened);
            window.removeEventListener('online', back);
            say();
        }
        function stop() {
            if (last && !over) last.abort();
            enough();
        }
        function go() {
            if (over) return;
            clearTimeout(timer);
            if (last) last.abort();              // hung on a network that went: it holds a connection in vain
            if (performance.now() - from >= INSIST_MS) { stop(); return; }
            const one = new AbortController();
            last = one;
            timer = setTimeout(go, HUNG_MS);
            // One that is answered is left to itself: cut off now, the browser would call it broken off.
            const heard = () => { if (last === one) last = null; stop(); };
            send(one.signal).then(heard, (e) => {
                if (over || last !== one) return;
                if (e && e.status && e.status < 500 && e.status !== 429) { heard(); return; }
                clearTimeout(timer);
                timer = setTimeout(go, wait);
                wait = Math.min(wait * 2, 8000);
            });
        }
        window.addEventListener('dockvault:socket', opened);
        window.addEventListener('online', back);
        go();
        return { answered, stop, enough };
    }

    // One request, given up after ``ms`` as if it had failed on its way: on a network that swallows everything it would
    // hang for minutes. ``send(signal)`` sends it.
    function within(ms, send) {
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), ms);
        const over = () => clearTimeout(timer);
        const out = send(stop.signal);
        out.then(over, over);
        return out;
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
        let closedAt = -Infinity;     // when the socket was last found closed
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
            // Asked while nothing was heard since the socket was opened anew, it may go over a connection the browser
            // still keeps from the network before (Firefox tries each of them, and one hangs for seconds): sent again
            // soon, while the socket is open. Hearing a setup message twice does nothing on the other side.
            ask(path, options) {
                const one = { at: performance.now(), stop: null };
                const doubted = !heardSince;
                going.add(one);
                if (waiting === null) waiting = one.at;
                return new Promise((yes, no) => {
                    function go(n) {
                        const stop = new AbortController();
                        let timer = null;
                        let left = false;
                        one.stop = stop;
                        function late() {
                            if (!ready()) { timer = setTimeout(late, AGAIN_MS[0]); return; }
                            left = true;
                            stop.abort();
                            go(n + 1);
                        }
                        const over = (then, what) => {
                            if (left) return;
                            clearTimeout(timer);
                            going.delete(one);
                            if (then === yes || (what && what.status)) heard();
                            then(what);
                        };
                        if (doubted && n < AGAIN_MS.length) timer = setTimeout(late, AGAIN_MS[n]);
                        send(path, Object.assign({}, options, { signal: stop.signal }))
                            .then((out) => over(yes, out), (e) => over(no, e));
                    }
                    go(0);
                });
            },
            deaf, ready,
            closed() { closedAt = performance.now(); },
            // The socket has opened: what was asked before it closed and is still unanswered hangs on the network that
            // went, and what is to be said next would wait behind it.
            opened() {
                const before = Math.max(closedAt, renewedAt === null ? -Infinity : renewedAt);
                going.forEach((one) => { if (one.at < before) one.stop.abort(); });
            },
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
        POLL_MS, PROBE_MS, STALL_MS, DOUBT_MS, DOUBT_FOR_MS, GIVE_UP_MS, UNANSWERED_MS, UNCONNECTED_MS, SOUND_MS,
        RENEW_MOST, ASK_MS, PRESS_MS,
        received, flow, asks, word, newAddresses, ranked, raised, raisedOne, renewals, of, shut, insist, within, online,
        watch, line, lostPanel,
    };
})();
