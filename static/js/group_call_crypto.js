/*
 * An encrypted group call (static/js/group_calls.js shows it). Up to six people talk browser to browser: one encrypted
 * connection to each of the others on the call's list (static/js/call_list.js).
 *
 * - Whoever is not on the list gets no connection, no tile and no sound, and everybody who is on it has a tile.
 * - Whoever comes later offers to those who were there. Each connection has a certificate of its own and a secret of
 *   its own, made by the two tabs' keys (static/js/call_keys.js). Everything sent and heard goes through the call's
 *   worker (static/js/call_crypto.js), and a message about the keys is dealt with whole before the next one of the
 *   same person is looked at.
 * - Who left takes their connection and its secret along, at once.
 * - When something is wrong with one person, their connection alone ends or is made anew, and their tile says so. When
 *   the list or this device's own encryption is wrong, this tab leaves the call and says why.
 * - Who left is learnt from the vault. So when it has not answered for VAULT_MS in a call of three or more, sending and
 *   playing stop: somebody who left could still be listening. Between two there is nobody else to keep out.
 * - The vault may take the call through a media server (static/js/media_room.js), and back between the browsers when
 *   that server is gone. On the way there the direct connections go on until the first frame has come through the
 *   server. On the way back the room is left first, and every direct connection is a new one.
 *
 * What the page around it does (the microphone, the tiles, a try again after a lost network) stays in
 * static/js/group_calls.js, which hands its part in as ``page``.
 */
(function () {
    'use strict';

    // How long the vault may leave this tab without an answer in a call of three or more.
    const VAULT_MS = 75000;
    // A page that slept asks first, and is given this long to hear the answer.
    const WOKE_MS = 5000;
    // An offer of somebody who is not on the list yet waits this long for the change that brings them: one for each
    // key, and so many in all.
    const EARLY_MS = 10000;
    const EARLY_AT_MOST = 5;
    const HELD_AT_MOST = 200;
    // Somebody new who offers nothing for this long is not reached: their tile says so, with a button to try.
    const NO_OFFER_MS = 60000;
    // A connection that opens nothing is made anew no more often than this, and so many times in a row.
    const STEP_MS = 4000;
    const MOST_ANEW = 5;
    // Two offers cross within this time. An offer that comes later is of somebody who never got this side's.
    const CROSS_MS = 2000;
    // Nothing right comes and nothing goes: then it was changed on the way.
    const REFUSED_MS = 5000;
    // An offer in the place of a connection that was up is made again when no answer came for this long: it may have
    // gone over the network that ended the one before.
    const UNANSWERED_MS = 3000;
    // The direct connections stay for this long at most while the call moves to a media server.
    const MOVE_MS = 5000;
    // Without the newest secret for this long, somebody is offered to join again.
    const STUCK_MS = 20000;
    const BEAT_MS = 1000;

    // ---------------------------------------------------------------- the connections

    /** One thing after another. */
    class Turns {
        constructor(broke) { Object.assign(this, { last: Promise.resolve(), broke }); }

        take(step) {
            const done = this.last.then(step).catch((e) => this.broke(e));
            this.last = done;
            return done;
        }
    }

    /** What this tab has with one other tab on the list. ``wrong``: null, 'cannot-hear', 'no-keys' or 'changed';
     *  ``late``: they offered nothing for NO_OFFER_MS. ``met``: a connection to them has been up. ``replaced``: how
     *  many offers of this side, each time one was said, ended unanswered, so how many answers may still be on their
     *  way that no longer open. */
    function withThem(entry, pair, broke) {
        return {
            ...entry, pair, peer: null, wrong: null, late: false, met: false, anew: 0, replaced: 0,
            begunAt: -Infinity, timers: {}, held: [], turns: new Turns(broke),
        };
    }

    /** The encrypted side of one group call in this tab.
     *
     *  ``page`` is group_calls.js's part, with ``peer`` its own object for one connection ({ pc, stream, state,
     *  connected, offerer, tries, ... }):
     *    me, device         this person's id, and the vault's name of this tab
     *    readList()         the vault's whole list
     *    make(person, device, offers, certificate)     a connection, on the page's own books; the one before is closed
     *    drop(person)       closes it and takes it off the books
     *    rests(person)      how long a new one has to wait for the relay to have let go of the one before (ms)
     *    send(peer, data)   a setup message
     *    lines(peer)        the empty lines of a connection this side offers
     *    open(peer, sdp)    the lines of one it answers, open the ways this page uses
     *    outgoing()         { audio, video, shows }: the tracks to send, and what the picture shows
     *    isOn(track)        whether the person has this one on (not muted, the camera not turned off)
     *    sending(peer)      the picture line is about to send, or has another track: what it may carry is set
     *    offered(peer), answered(peer)     the page watches whether it comes up
     *    again(peer)        new network addresses, now
     *    saysAgain(peer)    the offer nobody has answered, once more; or new addresses, where it was said often enough
     *    asks()             a word to the vault now: it was not heard for a while
     *    room()             what a media room needs of the page: { where, limits, sending, keys, silent }
     *    changed()          there is something new to show
     *    listed()           somebody came or went
     *    stop(why)          this tab leaves the call: 'list', 'vault', 'worker' or 'alarm'
     */
    class Mesh {
        /** With the worker loaded and tried and this tab's key made. Throws CallCrypto.CannotCall, with the words for
         *  the person. */
        static async open(page) {
            const mesh = new Mesh(page);
            mesh.seal = await window.CallCrypto.Seal.make({
                opened: (link, kind, source) => mesh.opened(link, kind, source),
                deaf: (link, times) => mesh.hearsNothing(link, times),
                trouble: (why) => mesh.stop(why),
            });
            return mesh;
        }

        constructor(page) {
            Object.assign(this, {
                page, seal: null, tab: null, list: null, all: [], over: false, ones: new Map(), devices: new Map(),
                early: new Map(), ahead: [], heardAt: 0, beatAt: 0,
                wokeAt: -Infinity, timer: null, room: null, leaving: null, going: false, fell: false, moving: null,
                ending: false,
            });
        }

        // ---- joining

        /** What goes to the vault with this tab's start or join. ``id`` is the call's when it is known: a call only
         *  begun gets one with the vault's answer (begin). Null when it is over. */
        async speaks(id) {
            this.tab = await this.seal.join(id || null);
            return this.tab ? { media: { v: window.CallCrypto.VERSION }, key: this.tab.publicKey } : null;
        }

        /** This tab waits outside the call: it has a place, and is on nobody's list. Its way to the media server is made
         *  meanwhile. */
        waits(info) {
            if (this.tab.call === null) this.tab.begins(String(info.id));
            this.notes(info);
            this.room = this.makesRoom();
            this.room.enters();
        }

        /** Whether this tab that waits outside can go in: its way to the media server stands, or the vault said that
         *  the call goes between the browsers now. */
        get ready() { return this.fell || (!!this.room && this.room.ready); }

        /** Whether the newest secret of a call through the media server is here. */
        get holds() { return !!this.room && this.room.holds; }

        /** This tab is in: the call as the vault answered it, and its list. Those on it get an offer. */
        async begin(info, list) {
            if (this.tab.call === null) this.tab.begins(String(info.id));
            this.list = new CallList.List({
                me: { person: this.page.me, name: this.tab.name, key: this.tab.publicKey },
                paths: ['mesh', 'server'],
                read: () => this.page.readList(),
                // The key has to be the one of the name on the list, for that name is what people check.
                fits: async (key, name) => !!(await this.tab.meet('direct', key, name)),
                changed: (change) => this.listed(change),
                stands: (out, since) => { if (this.room) this.room.secret.standing(out, since); },
                // Without an answer of this page's own the list is as good as any: it is this device that hangs.
                failed: (why) => this.stop(why === 'slow' ? 'worker' : 'list'),
            });
            this.heardAt = this.beatAt = performance.now();
            this.timer = setInterval(() => this.beat(), BEAT_MS);
            this.notes(info);
            await this.list.begin(list);
        }

        // ---- the list

        /** The vault told one change. */
        change(told) {
            if (this.over) return null;
            // This tab is off the list: the vault's answer says whether another window took its place.
            if (told && Array.isArray(told.left) && told.left.includes(this.tab.name)) this.page.asks();
            return this.list.change(told);
        }

        /** The vault answered this tab's word that it is here. */
        word(info) {
            this.heardAt = performance.now();
            this.notes(info);
            if (this.list && !this.over) this.list.heard(info.n);
        }

        notes(info) {
            (info.people || []).forEach((p) => { if (p.device) this.devices.set(String(p.user_id), p.device); });
        }

        /** One change of the list. It counts once this is done. */
        async listed(change) {
            change.left.forEach((one) => this.gone(one.name));
            this.all = change.people;
            await (change.path === 'server' ? this.through(change) : this.between(change));
            if (this.over) return;
            await this.tab.checks.listed(this.shown());
            if (this.over) return;
            this.page.listed();
            this.page.changed();
            this.replay();
        }

        entry(entry) {
            const one = withThem(entry, null, () => this.failed(one));
            this.ones.set(one.name, one);
            return one;
        }

        /** The call goes between the browsers: a connection to each of the others. */
        async between({ people }) {
            const { name: mine } = this.tab;
            const { room } = this;
            this.ahead = [];
            this.going = false;
            if (room) {
                clearTimeout(this.moving);
                // Nobody's offer is taken before the way through the media server has ended here: it is kept.
                this.ending = true;
                this.room = null;
                this.leaving = room.close();
                await this.leaving;
                // What they had before the media server is over on one side or the other, so all of it is made anew.
                for (const one of this.ones.values()) {
                    Object.values(one.timers).forEach(clearTimeout);
                    Object.assign(one, {
                        timers: {}, wrong: null, late: false, met: false, anew: 0, begunAt: -Infinity,
                    });
                    await this.closes(one);
                }
                this.ending = false;
            }
            // Whoever came later speaks first.
            const before = people.slice(0, people.findIndex((one) => one.name === mine));
            for (const entry of people) {
                if (this.over) return;
                if (entry.name === mine || (!room && this.ones.has(entry.name))) continue;
                const one = this.ones.get(entry.name) || this.entry(entry);
                one.key = entry.key;
                // One key has one pair here for the whole call: its numbers only go up.
                if (!one.pair && entry.key) one.pair = await this.tab.meet('direct', entry.key, entry.name);
                if (this.over) return;
                if (!one.pair) one.wrong = 'no-keys';
                else if (before.some((other) => other.name === one.name)) this.inTurn(one, () => this.offers(one));
                else this.later(one, 'offer', () => { one.late = true; this.page.changed(); }, NO_OFFER_MS);
            }
        }

        /** The call goes through a media server. Whoever has a direct connection keeps it until sound or a picture has
         *  come through the server, so that nobody is cut off in between. */
        async through(change) {
            const { name: mine } = this.tab;
            change.people.forEach((entry) => {
                if (entry.name !== mine && !this.ones.has(entry.name)) this.entry(entry);
            });
            if (this.going) { await this.room.listed(change); return; }
            // Whoever waited outside has a room already.
            const room = this.room = this.room || this.makesRoom();
            this.going = true;
            this.moving = setTimeout(() => this.arrived(room), MOVE_MS);
            await room.listed({ ...change, joined: change.people, left: [] });
            this.ahead.splice(0).forEach(({ what, data }) => this.about(what, data));
        }

        makesRoom() {
            const room = new MediaRoom.Room({
                ...this.page.room(), seal: this.seal, call: this.tab.call, outgoing: () => this.page.outgoing(),
                isOn: (track) => this.page.isOn(track),
                // Without a list yet, the only word it can have is that the call no longer goes that way.
                read: () => { if (this.list) this.list.readNow(); else this.fell = true; },
                heard: (n) => { if (this.list) this.list.heard(n); }, changed: () => this.page.changed(),
                flows: () => this.arrived(room), stop: (why) => this.stop(why),
            });
            return room;
        }

        /** A message about the call's secret: 'pair', 'secret', 'step' or 'held'. One that comes before the list that
         *  says the call goes through a media server waits for it. */
        about(what, data) {
            if (this.over || !data) return;
            if (this.going) this.room.secret[what](data);
            else if (this.ahead.length < HELD_AT_MOST) this.ahead.push({ what, data });
        }

        /** The call has moved to the media server: the direct connections end. */
        arrived(room) {
            if (this.room !== room || this.over) return;
            clearTimeout(this.moving);
            this.ones.forEach((one) => {
                Object.values(one.timers).forEach(clearTimeout);
                one.timers = {};
                if (one.peer) this.closes(one);
            });
            this.page.changed();
        }

        /** Everybody in the call as this page shows them, this person with them. */
        shown() { return this.all.map(({ person, shown, name }) => ({ person, shown, name })); }

        /** The same, once every change that has come was taken. */
        async settled() {
            await this.list.turns;
            return this.shown();
        }

        nameOf(person) {
            const one = this.all.find((o) => o.person === person);
            return one ? one.shown : null;
        }

        with(person) {
            return Array.from(this.ones.values()).find((one) => one.person === person) || null;
        }

        /** Who left takes everything of theirs along, at once. */
        gone(name) {
            const one = this.ones.get(name);
            if (!one) return;
            this.ones.delete(name);
            Object.values(one.timers).forEach(clearTimeout);
            this.closes(one);
        }

        /** The connection of one person ends here, and its secret is forgotten. A new one has new halves. */
        closes(one) {
            const { peer } = one;
            Object.assign(one, { peer: null, held: [] });
            if (peer) one.replaced += peer.asks;
            if (peer) this.page.drop(one.person, peer);
            return one.pair ? one.pair.close() : null;
        }

        /** The vault told that a tab joined: which one the messages to that person go to. */
        joined(person, device) { this.devices.set(person, device); }

        /** The vault told that a tab left. Its connection closes now; that nobody is left out of the list by it, the
         *  list itself has to say. */
        left(person, device) {
            const one = this.with(person);
            if (!one || (device && this.devices.get(person) !== device)) return;
            this.closes(one);
            this.later(one, 'left', () => this.list.readNow(), BEAT_MS);
            this.page.changed();
        }

        // ---- somebody who is not on the list yet

        keeps(person, device, ev) {
            const at = `${person} ${device}`;
            for (const [other, kept] of this.early) {
                if (kept.key === ev.signal.key) this.early.delete(other);
            }
            if (this.early.size >= EARLY_AT_MOST) return;
            const kept = { key: ev.signal.key, events: [ev], until: performance.now() + EARLY_MS };
            this.early.set(at, kept);
            this.list.readNow();
        }

        /** The offers kept, looked at again: the list has changed. */
        replay() {
            if (this.room || this.ending) return;
            for (const [at, kept] of Array.from(this.early)) {
                const one = this.with(String(kept.events[0].actor_id));
                if (one && one.key === kept.key) {
                    this.early.delete(at);
                    kept.events.forEach((ev) => this.signal(ev));
                }
            }
        }

        // ---- one person's turn

        inTurn(one, step) {
            return one.turns.take(() => (this.has(one) ? step() : null));
        }

        has(one) { return !this.over && this.ones.get(one.name) === one; }

        on(one, peer) { return this.has(one) && one.peer === peer; }

        later(one, what, fn, ms) {
            clearTimeout(one.timers[what]);
            one.timers[what] = setTimeout(() => { one.timers[what] = null; if (this.has(one)) fn(); }, ms);
        }

        calms(one, what) {
            clearTimeout(one.timers[what]);
            one.timers[what] = null;
        }

        /** Something of theirs could not be done here. What stands goes on; what does not is watched by the page,
         *  which tries again. */
        failed(one) {
            if (this.has(one) && one.peer && !one.peer.link.flows) this.refused(one);
        }

        /** Their connection ends, and their tile says why. The others go on. */
        ends(one, why) {
            this.closes(one);
            this.calms(one, 'anew');
            one.wrong = why;
            this.page.changed();
        }

        // ---- a connection

        /** ``offers``: whether this side speaks first on it. Null when they left meanwhile. */
        async connects(one, offers, { certificate, fingerprint }) {
            const rest = this.page.rests(one.person);
            if (rest > 0) await new Promise((go) => { setTimeout(go, rest); });
            // The call may have moved to the media server meanwhile: nobody would end this connection any more.
            if (!this.has(one) || this.room) return null;
            const peer = this.page.make(one.person, this.devices.get(one.person), offers, certificate);
            // ``theirs``: the number they gave this connection; ``peer.gen`` is this side's. ``waits``: candidates go
            // once the message with the number has gone.
            Object.assign(peer, {
                link: this.seal.link(peer.pc), fingerprint, theirs: 0, tried: 0, asks: 0, waits: true, shows: {},
            });
            one.peer = peer;
            this.puts(peer);
            return peer;
        }

        /** What this browser says of itself has the certificate the keys are bound to; anything else is no use. The
         *  ranks of its addresses are those that the other side is to have (static/js/call_connection.js, ranked). */
        ownText(peer) {
            const { sdp } = peer.pc.localDescription;
            if (CallKeys.fingerprintIn(sdp) !== peer.fingerprint) throw new Error('another certificate');
            return window.CallConnection.ranked(peer.pc, sdp);
        }

        /** The other side's text, as the browser is to get it. */
        theirText(pc, sdp) { return window.CallConnection.raised(pc, window.CallCrypto.taken(sdp)); }

        /** A new connection, offered: new certificate, new number, new half. */
        async offers(one) {
            if (this.room) return;
            await this.closes(one);
            const made = await this.seal.certificate();
            const peer = this.has(one) && await this.connects(one, true, made);
            if (!peer) return;
            // A new offer has its own time for something right to come.
            this.calms(one, 'offer');
            this.calms(one, 'refused');
            one.late = false;
            this.page.lines(peer);
            if (!await peer.link.carry()) throw new Error('the lines of the call');
            await peer.pc.setLocalDescription(await peer.pc.createOffer());
            const sdp = this.ownText(peer);
            const half = await one.pair.offer(peer.fingerprint);
            if (!this.on(one, peer)) return;
            if (!half) { this.ends(one, 'changed'); return; }
            peer.gen = half.number;
            peer.spokeAt = performance.now();
            peer.asks += 1;
            this.page.send(peer, { type: 'offer', sdp, key: this.tab.publicKey, half: half.half });
            this.said(peer);
            this.page.offered(peer);
        }

        /** The same connection offered again with new network addresses: the same number and half, so the frames go on
         *  counting where they were. ``n`` is the page's number of this try. */
        offersAgain(peer, n) {
            const one = this.of(peer);
            if (!one) return null;
            return this.inTurn(one, async () => {
                if (one.peer !== peer || !peer.offerer || peer.tries !== n) return;
                const half = one.pair.again();
                if (!half || half.number !== peer.gen) return;
                peer.tried = n;
                peer.waits = true;              // what is found meanwhile goes after the offer (said)
                await window.CallConnection.newAddresses(peer.pc);
                if (!this.on(one, peer)) return;
                peer.spokeAt = performance.now();
                peer.asks += 1;
                this.page.send(peer, {
                    type: 'offer', sdp: this.ownText(peer), key: this.tab.publicKey, half: half.half, try: n,
                });
                this.said(peer);
            });
        }

        /** The offer that nobody has answered, once more as it is: the same number, half and addresses. Its first
         *  answer is taken, whichever of the two it is for. A second one with the same half changes nothing, and one
         *  with another half means that they have begun anew (takesAnswer). */
        saysAgain(peer) {
            const one = this.of(peer);
            if (!one) return null;
            return this.inTurn(one, async () => {
                if (one.peer !== peer || !peer.offerer || peer.pc.signalingState !== 'have-local-offer') return;
                const half = one.pair.again();
                if (!half || half.number !== peer.gen) return;
                peer.spokeAt = performance.now();
                peer.asks += 1;
                this.page.send(peer, {
                    type: 'offer', sdp: this.ownText(peer), key: this.tab.publicKey, half: half.half,
                    ...(peer.tried ? { try: peer.tried } : null),
                });
            });
        }

        said(peer) {
            peer.waits = false;
            if (peer.flush) peer.flush();
        }

        of(peer) { return Array.from(this.ones.values()).find((one) => one.peer === peer) || null; }

        /** How a connection is: told by group_calls.js when the browser says that it changed, and looked at with each
         *  beat besides, should it not say so. A new one takes its place when the connection's own encryption has
         *  ended, not only the way to the other side: no new address brings that back (Firefox called by Chromium,
         *  after another network). The other side may not know. */
        moved(peer) {
            const { pc } = peer;
            const one = this.of(peer);
            // Connected once: only then has the other side taken this side's text, with the certificate the keys
            // belong to. It stays so over a gap of the same connection.
            if (pc.connectionState === 'connected') peer.met = true;
            if (!one || !peer.met) return;
            one.met = true;
            const over = pc.getSenders().some(({ transport }) => !!transport && transport.state === 'failed');
            if (over) this.inTurn(one, () => (one.peer === peer ? this.beginAnew(one) : null));
        }

        /** Again from the start, by this side: nothing they send opens, or their answer was for another connection. */
        beginAnew(one) {
            const now = performance.now();
            if (now - one.begunAt < STEP_MS) {
                if (one.timers.anew) return null;
                this.later(one, 'anew', () => this.inTurn(one, () => this.beginAnew(one)),
                    STEP_MS - (now - one.begunAt));
                return null;
            }
            this.calms(one, 'anew');
            one.begunAt = now;
            one.anew += 1;
            if (one.anew > MOST_ANEW) { this.ends(one, 'changed'); return null; }
            return this.offers(one);
        }

        /** This device's network came back, or is another one: it is known why the last connections ended. */
        networkBack() {
            if (this.room) this.room.moved();
            this.ones.forEach((one) => { Object.assign(one, { anew: 0, begunAt: -Infinity }); });
        }

        /** With each beat: a connection that stood for a while was no failure, also when nobody has a microphone and so
         *  nothing comes that could open. One of which nothing opens stays one. */
        stood(one, now) {
            const { peer } = one;
            const stands = peer.pc.connectionState === 'connected' && peer.link.flows && one.wrong !== 'cannot-hear';
            if (!stands) peer.since = 0;
            else if (!peer.since) peer.since = now;
            else if (now - peer.since >= STEP_MS) one.anew = 0;
        }

        /** The person pressed Try again on a tile. */
        tryAgain(person) {
            const one = this.with(person);
            if (!one || !one.pair || this.room) return null;
            this.calms(one, 'anew');
            Object.assign(one, { wrong: null, late: false, anew: 0 });
            this.page.changed();
            return this.inTurn(one, () => this.offers(one));
        }

        // ---- their messages

        /** A setup message for this tab. */
        signal(ev) {
            if (this.over || !this.list) return null;
            const person = String(ev.actor_id || '');
            const data = ev.signal || {};
            const kept = data.type !== 'offer' && this.early.get(`${person} ${ev.device}`);
            if (kept) {
                if (kept.events.length < HELD_AT_MOST) kept.events.push(ev);
                return null;
            }
            const one = this.with(person);
            // Through a media server nobody offers: they have heard already that the call goes between the browsers.
            const early = this.room || this.ending || !one || one.key !== data.key || !one.pair;
            if (data.type === 'offer' && data.key && early) {
                this.keeps(person, ev.device, ev);
                return null;
            }
            if (!one || !one.pair) return null;
            return this.inTurn(one, () => this.hears(one, ev.device, data));
        }

        async hears(one, device, data) {
            const { peer } = one;
            if (data.type === 'restart') {
                if (peer && peer.offerer) this.page.again(peer);
                return;
            }
            if (data.type === 'candidate' || data.type === 'candidates') { await this.candidates(one, data); return; }
            if (data.type !== 'offer' && data.type !== 'answer') return;
            if (data.type === 'answer' && !(peer && peer.offerer)) return;
            const flows = !!peer && peer.link.flows;
            if (!data.half || !data.gen || (data.type === 'offer' && !data.key)) {
                // Said of whoever is not heard yet; a connection that stands is not taken down by it.
                if (!flows) this.ends(one, 'no-keys');
                return;
            }
            // Before the browser sees it, and before anything is made of the keys that came with it.
            if (!window.CallCrypto.fits(data.sdp)) { this.ends(one, 'changed'); return; }
            await (data.type === 'offer' ? this.takesOffer(one, device, data) : this.takesAnswer(one, data));
        }

        async takesOffer(one, device, data) {
            const was = one.peer;
            // Both offered at once. Both go by the same rule, so exactly one offer stands: that of the larger id.
            // Theirs stands: this side's half is thrown away with its connection.
            const crossed = !!was && was.offerer && was.pc.signalingState === 'have-local-offer';
            if (crossed && !was.unreachable && this.page.me > one.person) {
                if (performance.now() - was.spokeAt > CROSS_MS) this.page.saysAgain(was);
                return;
            }
            // A connection of another number is another connection, with a certificate of its own.
            const other = !was || was.offerer || data.gen !== was.theirs;
            const made = other ? await this.seal.certificate() : was;
            const theirs = { number: data.gen, half: data.half, sdp: data.sdp };
            let heard = this.has(one) && await one.pair.offered(theirs, made.fingerprint);
            if (heard && heard.result === 'same' && other) {
                // Answered before, on a connection that did not come to be: its secret is gone, so a new half.
                await one.pair.close();
                heard = await one.pair.offered(theirs, made.fingerprint);
            }
            if (!heard || !this.has(one) || heard.result === 'old') return;
            if (heard.result === 'refused') { this.refused(one); return; }
            this.accepted(one);
            if (device) this.devices.set(one.person, device);
            if (other && was) {
                one.peer = null;
                this.page.drop(one.person, was);
            }
            const peer = other ? await this.connects(one, false, made) : was;
            if (!peer) return;
            const { pc, link } = peer;
            peer.asked = false;
            if (other) this.calms(one, 'anew');         // theirs is the new one
            await pc.setRemoteDescription({ type: 'offer', sdp: this.theirText(pc, data.sdp) });
            if (!await link.carry()) { this.unfit(one, peer); return; }
            await this.page.open(peer, data.sdp);
            if (!this.on(one, peer)) return;
            await pc.setLocalDescription(await pc.createAnswer());
            const sdp = this.ownText(peer);
            peer.theirs = data.gen;
            peer.gen = heard.answer.number;
            if (heard.secret && !await link.unlock(heard.secret, one.name)) { this.unlockFailed(one, peer); return; }
            if (!this.on(one, peer)) return;
            this.page.send(peer, {
                type: 'answer', sdp, half: heard.answer.half, ...(data.try ? { try: data.try } : null),
            });
            this.said(peer);
            this.page.answered(peer);
            await this.flows(one, peer);
        }

        async takesAnswer(one, data) {
            const { peer } = one;
            const heard = await one.pair.answered({ number: data.gen, half: data.half, sdp: data.sdp });
            if (!this.on(one, peer) || heard.result === 'old') return;
            if (['not opened', 'number'].includes(heard.why) && one.replaced > 0) {
                // Made for an offer of the connection before this one, on a slow network. Nobody changed anything.
                one.replaced -= 1;
                return;
            }
            if (heard.result === 'refused') {
                // Another answer to what was offered once: they have begun anew, and this secret is not theirs. The
                // keys module says whether it is time for a new connection.
                if (heard.why !== 'answered') this.refused(one);
                else if (heard.startOver) await this.beginAnew(one);
                return;
            }
            this.accepted(one);
            peer.asks = Math.max(0, peer.asks - 1);
            peer.theirs = data.gen;
            if (heard.secret && !await peer.link.unlock(heard.secret, one.name)) {
                this.unlockFailed(one, peer);
                return;
            }
            // An answer to an offer replaced since is left: its addresses do not fit the one that stands.
            if (peer.pc.signalingState !== 'have-local-offer' || (data.try || 0) !== peer.tried) return;
            await peer.pc.setRemoteDescription({ type: 'answer', sdp: this.theirText(peer.pc, data.sdp) });
            await this.flows(one, peer);
        }

        /** The worker did not take the secret of a connection that still stands: it is no use for any other either. */
        unlockFailed(one, peer) {
            if (this.on(one, peer) && !peer.link.over) this.stop('worker');
        }

        /** The browser made other lines of it than a call has. */
        unfit(one, peer) {
            if (this.on(one, peer)) this.ends(one, 'changed');
        }

        /** Both texts stand: the browsers agreed to what a call has, and the tracks go on. */
        async flows(one, peer) {
            if (!await peer.link.carry() || !peer.link.agreed()) { this.unfit(one, peer); return; }
            if (!this.on(one, peer)) return;
            const held = one.held.splice(0);
            held.forEach((data) => { this.candidates(one, data); });
            // Wanted before there was a line to put it on: what the picture may carry is set before its first frame.
            this.page.sending(peer);
            await peer.link.flow();
            this.page.changed();
        }

        /** Candidates carry the number of their connection: one of a connection replaced since is not taken for
         *  another, and those of one not there yet wait. */
        async candidates(one, data) {
            const { peer } = one;
            const theirs = peer ? peer.theirs : 0;
            if (data.gen < theirs) return;
            if (!peer || data.gen !== theirs || !peer.pc.remoteDescription) {
                if (one.held.length < HELD_AT_MOST) one.held.push(data);
                return;
            }
            const list = data.type === 'candidates' ? data.candidates || [] : [data.candidate];
            for (const c of list) {
                const it = window.CallConnection.raisedOne(peer.pc, c);
                if (it) await peer.pc.addIceCandidate(it).catch(() => { /* stale */ });
            }
        }

        /** Refused by the keys module: as if it had never come, so that nobody takes a running connection down with a
         *  half they made up. But when nothing goes yet and nothing right comes either, it is said. */
        refused(one) {
            if (this.room || one.timers.refused || (one.peer && one.peer.link.flows)) return;
            this.later(one, 'refused', () => {
                if (!one.peer || !one.peer.link.flows) this.ends(one, 'changed');
            }, REFUSED_MS);
        }

        accepted(one) {
            this.calms(one, 'refused');
            this.calms(one, 'offer');
            if (one.wrong !== 'cannot-hear') one.wrong = null;
            Object.assign(one, { late: false, replaced: 0 });
        }

        // ---- what goes out, and what comes in

        /** What this page sends has changed. */
        sends() {
            this.ones.forEach((one) => { if (one.peer) this.puts(one.peer); });
            if (this.room) this.room.sends();
        }

        /** The person turned the microphone or the camera on or off. The tracks stay what they are: only the media
         *  server is told, which passes nothing on of what is muted. */
        turned() {
            if (this.room) this.room.sends();
        }

        puts(peer) {
            const { audio, video, shows } = this.page.outgoing();
            const done = [peer.link.put('audio', audio, 'microphone'), peer.link.put('video', video, shows)];
            done[1].then(() => this.page.sending(peer)).catch(() => {});
            done[0].catch(() => { /* the worker's next beat tries again */ });
        }

        /** A line's first frame opened, or it shows something else now: by its seal, never by what a message says. Only
         *  now does its track go to the player. */
        opened(link, kind, source) {
            if (link.opens) { link.opens(kind, source); return; }
            const one = Array.from(this.ones.values()).find((o) => o.peer && o.peer.link === link);
            if (!one || this.over) return;
            const { peer } = one;
            const { track } = link.carried.get(kind).transceiver.receiver;
            peer.shows[kind] = source;
            Object.assign(one, { anew: 0, wrong: null });
            if (!peer.stream.getTracks().includes(track)) {
                peer.stream.addTrack(track);
                track.onunmute = track.onmute = () => this.page.changed();
            }
            this.page.changed();
        }

        /** Sound comes from them, and none of it opens: said after two seconds, and after four a new connection is
         *  made. */
        hearsNothing(link, times) {
            const one = Array.from(this.ones.values()).find((o) => o.peer && o.peer.link === link);
            if (!one) return;
            const wrong = times ? 'cannot-hear' : one.wrong === 'cannot-hear' ? null : one.wrong;
            if (wrong !== one.wrong) { one.wrong = wrong; this.page.changed(); }
            if (times === 2) this.inTurn(one, () => this.beginAnew(one));
        }

        // ---- the time

        beat() {
            if (this.over) return;
            const now = performance.now();
            for (const [at, kept] of this.early) {
                if (kept.until > now) continue;
                this.early.delete(at);
                // They offer with a key the list does not give them: nothing goes on it, and it is said.
                const one = this.with(String(kept.events[0].actor_id));
                if (one && !this.room && !(one.peer && one.peer.link.flows)) this.ends(one, 'changed');
            }
            this.ones.forEach((one) => {
                const { peer } = one;
                if (!peer) return;
                this.moved(peer);
                this.stood(one, now);
                const waits = one.met && !peer.met && peer.offerer && peer.pc.signalingState === 'have-local-offer';
                if (waits && now - peer.spokeAt >= UNANSWERED_MS) this.page.saysAgain(peer);
            });
            // The page slept: the vault was not asked meanwhile, so it is asked first.
            if (now - this.beatAt > WOKE_MS) {
                this.wokeAt = now;
                this.page.asks();
            }
            this.beatAt = now;
            const silent = now - this.heardAt >= VAULT_MS && now - this.wokeAt >= WOKE_MS;
            if (silent && (this.all.length > 2 || this.room)) this.stop('vault');
        }

        // ---- the end

        /** Nothing goes out or is played any more, whatever comes after, and the page leaves the call. */
        stop(why) {
            if (this.over) return;
            this.close();
            this.page.stop(why);
        }

        /** The call is over for this tab: the keys go now, and the worker a second after the room is left. */
        close() {
            if (this.over) return;
            this.over = true;
            clearInterval(this.timer);
            this.ones.forEach((one) => { Object.values(one.timers).forEach(clearTimeout); });
            clearTimeout(this.moving);
            if (this.list) this.list.close();
            const left = this.room ? this.room.close() : this.leaving;
            if (this.seal) this.seal.end(left);
        }

        // ---- what the page shows

        /** How the way through the media server stands: null (the call goes between the browsers), 'moves' (the direct
         *  connections still carry it), 'enters', 'on', 'again' (being connected again) or 'over'. */
        get way() {
            if (!this.room) return null;
            const direct = Array.from(this.ones.values()).some((one) => one.peer);
            return direct && this.room.state !== 'over' ? 'moves' : this.room.state;
        }

        /** Whether nothing comes from the media server any more, so that the connection counts as lost. */
        get lost() { return this.way !== 'moves' && !!this.room && this.room.lost; }

        /** When the vault last said that the media server is gone (performance.now()). */
        get goneAt() { return this.room ? this.room.goneAt : -Infinity; }

        /** What is wrong with the way through the media server for the whole call: { is, again }, or null. ``again``:
         *  joining again is offered. */
        get whole() {
            const { room } = this;
            if (!room || this.way === 'moves') return null;
            const mine = room.out.get(this.tab.name);
            const stuck = room.secret.without >= STUCK_MS || mine === 'cause';
            if (room.paused) return { is: 'paused', again: stuck };
            if (mine) return { is: 'out-of-step', again: stuck };
            if (stuck) return { is: 'no-secret', again: true };
            if (room.unsent) return { is: 'not-sent', again: true };
            return room.deafening ? { is: 'no-sound', again: true } : null;
        }

        /** What stands with one of the others through the media server, in the form of a direct connection. */
        served(one) {
            const { room } = this;
            const { person, shown, name } = one;
            const there = room.of(name);
            const connected = !!there && room.state === 'on' && room.holds && room.has(name);
            const out = room.out.has(name);
            const deaf = !!there && there.late >= MediaRoom.DEAF_LOOKS;
            const peer = there && {
                ...there, userId: person, connected, quiet: false, unheard: false, unreachable: false, served: true,
            };
            return { person, shown, name, peer, wrong: out ? 'out-of-step' : deaf ? 'cannot-hear' : null, late: false,
                flows: connected, connected };
        }

        /** Each of the others with what stands with them: { person, shown, name, peer, wrong, late, flows,
         *  connected }. ``flows``: encrypted, over a connection that has been up. */
        get each() {
            return Array.from(this.ones.values(), (one) => {
                if (this.room && !one.peer) return this.served(one);
                const { person, shown, name } = one;
                const flows = !!one.peer && !!one.peer.met && one.peer.link.flows && !one.peer.link.over;
                return { person, shown, name, peer: one.peer || null, wrong: one.wrong || null, late: !!one.late, flows,
                    connected: flows && !!one.peer.connected };
            });
        }
    }

    window.GroupCallCrypto = Object.freeze({ VAULT_MS, Mesh });
})();
