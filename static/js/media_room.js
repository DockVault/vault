/*
 * The way of a group call through a media server, in one tab. Everybody sends one sound and one picture there, and it
 * passes them on to the others. LiveKit's client (static/js/vendor/livekit) makes the connection; the frames are sealed
 * and opened by static/js/call_frames.worker.js with the call's secret, which static/js/call_secret.js looks after. The
 * media server and LiveKit's client get sealed frames only.
 *
 * - The worker is put on each sender in the moment it is made, before anything is negotiated, and on each receiver as
 *   it appears. LiveKit's own encryption is not used: its place is taken by ``Slot``, which can be switched off by
 *   nobody. In Chromium a line without the worker sends nothing at all.
 * - Who is in the call is the vault's list, never what the media server says. A stream of somebody who is not on it is
 *   not asked for and not shown; the name a stream comes under decides with whose keys the worker opens it, so a wrong
 *   name opens nothing. A stream goes to the player once its first frame has opened.
 * - Everybody's sound is received, and nine pictures at most: a screen first, then whoever spoke last.
 * - When nothing arrives any more the vault is asked. It asks the media server itself and decides for the whole call
 *   whether to go on between the browsers; no page decides that alone. A room lost for another reason is entered again.
 * - On another network LiveKit's client notices only that its line to the vault has been quiet for more than ten
 *   seconds. The page closes that line at once, and the client goes on over a new one: the same place in the room, the
 *   same senders and keys (``moved``).
 *
 *   const room = new MediaRoom.Room({
 *       seal,                           the call's worker and keys (CallCrypto.Seal)
 *       call,                           the call's id
 *       where: () => ({ url, token }),  the vault's passage to the media server, and what goes into its address
 *       outgoing: () => ({ audio, video, shows }),      what this page sends now, as for a direct connection
 *       isOn: (track) => boolean,       whether the person has this one on: not muted, the camera not turned off
 *       limits: () => ({ maxBitrate, maxFramerate }),   of the picture it sends
 *       sending: (sender) => ...,       the picture's sender has another track
 *       keys: async (data) => ...,      one message about the keys to the vault (CallSecret's ``send``)
 *       silent: async () => ...,        asks the vault whether the media server is alive
 *       read: () => ..., heard: (n) => ...,             the list is to be read again; its newest number
 *       changed: () => ...,             there is something new to show
 *       flows: () => ...,               the first frame from the media server has opened
 *       stop: (why) => ...,             the call ends for this tab: 'list', 'worker' or 'alarm'
 *   });
 *   room.enters()                       goes in before there is a list: this tab waits outside the call, sends nothing that
 *                                       opens and is sent nothing (app/core/media_server.py)
 *   room.ready                          the way there stands in both directions
 *   await room.listed(change)           each change of the list, as call_list.js gives it; the first one goes in, if this
 *                                       tab is not there yet
 *   room.sends()                        what this page sends has changed
 *   room.moved()                        this device is on another network, or on one again
 *   room.said(message)                  what the worker said by itself
 *   room.opens(stream, source)          a stream's first frame opened
 *   room.of(name)                       what there is of one of the others: { stream, shows, state, connected, late }
 *   room.state                          'enters', 'on', 'again' (it is being connected again), 'over'
 *   room.paused                         nobody hears this tab: no new secret came
 *   await room.close()                  out of the room, and the secret forgotten: from here on nothing is sent there
 *
 * Towards CallCrypto.Seal it looks like one of its connections (``sent``, ``behind``, ``quiet``), so its beat watches
 * over what is sent here as over the direct ones.
 */
const MediaRoom = (() => {
    'use strict';

    const LIBRARY_MS = 20000;
    const PICTURES = 9;
    // Nothing arrived for so long while somebody's sound is on: the vault is asked, and again so often.
    const SILENT_MS = 1500;
    const SILENT_AGAIN_MS = 5000;
    // Its answers come only about twice a second: by them alone a silence looks that much longer than it is.
    const ANSWERS_MS = 500;
    // Longer than the vault itself waits for the media server (HEALTH_SECONDS in app/core/media_server.py): without a
    // word by then, the vault is not reached either.
    const WORD_MS = 1250;
    // The connection counts as lost when nothing arrives for this long and the vault does not say that the media server
    // is alive. When it does say so, that is said after this time.
    const LOST_MS = 4000;
    const NOTHING_MS = 10000;
    const LOOK_MS = 250;
    // A room lost is entered again after these pauses; the last one stays.
    const AGAIN_MS = Object.freeze([1000, 2000, 4000, 5000]);
    // So many refusals in a row before the page says that what it sends does not go out.
    const REFUSED_AT_MOST = 3;
    // The vault's passage closes for a page that sends too much at once (100 messages, then 20 a second).
    const ASKS_AT_ONCE = 50;
    const ASKS_PER_SECOND = 12;
    // Sound came and none of it opened, this many looks of the call's beat in a row.
    const DEAF_LOOKS = 2;
    const BEHIND_AT_MOST = 4;
    // Told of another network, the page looks for so long whether the sound stops, which it has after so long without
    // any; and so long after the client's line was closed it may be back.
    const GOES_MS = 3000;
    const QUIET_MS = 200;
    const BACK_MS = 1000;
    // The vault opens twenty passages a minute for one session: so many at most because the network changed.
    const CUTS_AT_MOST = 10;
    const CUTS_MS = 60000;

    let library = null;
    // Where the newest room's passage is, when the client's newest line to it was asked for, and how it is closed.
    let passage = null;
    let askedAt = -Infinity;
    let cut = null;

    /** Keeps hold of each line that LiveKit's client opens to the vault's passage at ``url``. Nobody can tell the
     *  client that it is on another network, but a line that closes it opens again at once. The page's other lines
     *  are left alone. */
    function holds(url) {
        const first = !passage;
        passage = url;
        cut = null;
        if (!first) return;
        window.WebSocket = new Proxy(window.WebSocket, {
            construct(Native, args, made) {
                const socket = Reflect.construct(Native, args, made);
                if (!socket.url.startsWith(passage)) return socket;
                let over = false;
                askedAt = performance.now();
                // The client hears of it once: the browser gives a dead line up only seconds after it was closed.
                socket.addEventListener('close', (e) => {
                    if (over) e.stopImmediatePropagation();
                    over = true;
                });
                cut = () => {
                    if (over) return false;
                    socket.close();
                    socket.dispatchEvent(new CloseEvent('close', { wasClean: true, reason: 'another network' }));
                    return true;
                };
                return socket;
            },
        });
    }

    /** LiveKit's client, fetched when a call first needs it. Its tag waits in a <template>, integrity value too. */
    function load() {
        if (!library) {
            library = new Promise((resolve, reject) => {
                if (window.LivekitClient) { resolve(window.LivekitClient); return; }
                const waiting = document.getElementById('media-library').content.querySelector('script');
                const tag = document.importNode(waiting, true);
                let late = null;
                const failed = () => {
                    clearTimeout(late);
                    tag.remove();
                    reject(new Error('the media library did not load'));
                };
                late = setTimeout(failed, LIBRARY_MS);
                tag.onerror = failed;
                tag.onload = () => {
                    if (!window.LivekitClient) { failed(); return; }
                    clearTimeout(late);
                    // It writes the call's and the people's names there to the browser's console otherwise.
                    window.LivekitClient.setLogLevel('silent');
                    resolve(window.LivekitClient);
                };
                document.head.append(tag);
            });
            library.catch(() => { library = null; });
        }
        return library;
    }

    /** What LiveKit takes for its encryption: ours, always on. It only hands over the lines as they are made. */
    class Slot {
        constructor(room) {
            this.room = room;
            this.heard = new Map();
            this.isDataChannelEncryptionEnabled = false;
        }

        get isEnabled() { return true; }

        setup(made) {
            made.localParticipant.on('localSenderCreated', (sender, track) => this.room.sender(sender, track));
        }

        setupEngine(engine) {
            engine.on('mediaTrackAdded', (track, stream, receiver) => this.room.receiver(track, receiver));
        }

        // Neither a message of the media server nor anything else turns it off.
        setParticipantCryptorEnabled() {}

        setLocalParticipantCryptorEnabled() {}

        // Frames the media server makes itself are dropped like any that do not open.
        setSifTrailer() {}

        // There are no messages between pages this way.
        async encryptData() { throw new Error('nothing but sound and pictures'); }

        async handleEncryptedData() { throw new Error('nothing but sound and pictures'); }

        on(event, take) {
            this.heard.set(event, [...(this.heard.get(event) || []), take]);
            return this;
        }

        off(event, take) {
            this.heard.set(event, (this.heard.get(event) || []).filter((one) => one !== take));
            return this;
        }

        emit(event, ...said) {
            (this.heard.get(event) || []).forEach((take) => take(...said));
            return true;
        }
    }

    let rooms = 0;

    const connected = ({ sender }) => !!sender.transport && sender.transport.state === 'connected';

    class Room {
        constructor(on) {
            rooms += 1;
            Object.assign(this, {
                on, seal: on.seal, me: on.seal.tab.name, line: `room ${rooms}`, live: null, lib: null, state: 'enters',
                paused: false, flowing: false, names: new Set(), order: [], people: new Map(), spoke: new Map(),
                // Streams this tab receives, by the worker's name for them, and its senders.
                carried: new Map(), outs: new Set(), sources: new WeakMap(), sending: { audio: null, video: null },
                asks: [], asksLeft: ASKS_AT_ONCE, askedAt: performance.now(), count: 0, tries: 0, over: false, blind: 0,
                theirs: null, answers: null, silentAt: -Infinity, aliveAt: -Infinity, goneAt: -Infinity,
                looking: false, begun: false, refusals: 0, sendAt: 0, busy: 0, ended: new WeakSet(),
                turns: Promise.resolve(), again: null, moving: false, movedAt: 0, cuts: [],
            });
            this.secret = new CallSecret.Secret({
                tab: this.seal.tab,
                send: on.keys,
                take: (what) => this.takes(what),
                left: (number) => this.tell({ op: 'left', line: this.line, number }),
                held: (number) => this.tell({ op: 'held', line: this.line, number }),
                read: on.read, heard: on.heard, changed: on.changed, stop: on.stop,
            });
            this.seal.links.add(this);
            this.timer = setInterval(() => this.look(), LOOK_MS);
        }

        // ---- the worker

        async tell(message, ms, move) {
            const answer = await this.seal.frames.tell(message, ms, move);
            return !!answer && answer.ok;
        }

        async takes({ secret, number, list, names }) {
            const took = await this.tell({
                op: 'secret', kind: 'server', line: this.line, secret, me: this.me, call: this.on.call, number, list,
                names,
            }, 8000, [secret.buffer]);
            if (!took && !this.over) this.on.stop('worker');
            return took;
        }

        said({ op, line, number }) {
            if (line !== this.line || this.over) return;
            if (op === 'newer') this.secret.newer(number);
            if (op !== 'paused' && op !== 'resumed') return;
            this.paused = op === 'paused';
            this.on.changed();
        }

        /** Puts the worker on one end of a line. ``end`` is a sender or a receiver without one. */
        wraps(end, name) {
            const put = new window.RTCRtpScriptTransform(this.seal.frames.worker, { stream: name });
            end.transform = put;
            return put;
        }

        // ---- the list

        listed(change) {
            const { people, joined, left } = change;
            this.order = people.map((one) => one.name);
            this.names = new Set(this.order);
            left.forEach(({ name }) => this.gone(name));
            joined.forEach(({ name }) => { if (name !== this.me && !this.people.has(name)) this.comes(name); });
            const done = this.secret.listed(change);
            if (!this.begun && !this.over) this.enters();
            this.chooses();
            return done;
        }

        comes(name) {
            // ``state``: what the media server says of their microphone and picture. It is shown and decides nothing.
            this.people.set(name, {
                name, stream: new MediaStream(), shows: { audio: null, video: null },
                state: { mic: true, cam: false, screen: false }, connected: false, late: 0,
                heard: { opened: 0, dropped: 0 },
            });
        }

        gone(name) {
            const one = this.people.get(name);
            this.people.delete(name);
            this.spoke.delete(name);
            if (one) one.stream.getTracks().forEach((track) => one.stream.removeTrack(track));
            for (const [id, it] of this.carried) if (it.name === name) this.loses(id, it);
        }

        of(name) { return this.people.get(name) || null; }

        /** Whether the media server has them. */
        has(name) { return !!this.live && this.live.remoteParticipants.has(name); }

        get holds() { return this.secret.holds > 0; }

        /** Whether the way to the media server stands in both directions. LiveKit connects what comes in before it says
         *  that it is connected; what goes out has a connection of its own, made with the first track. */
        get ready() {
            if (this.state !== 'on' || !this.stands('audio')) return false;
            return !(this.wants('audio') || this.wants('video')) || Array.from(this.outs).some(connected);
        }

        /** How long nothing has arrived although somebody's sound is on, or this page's own was answered (ms). */
        get silence() {
            const it = this.theirs || (this.answers && this.answers.came.size ? this.answers : null);
            return this.state === 'on' && it ? performance.now() - it.at : 0;
        }

        get alive() { return performance.now() - this.aliveAt < 2 * SILENT_AGAIN_MS; }

        get lost() { return this.state === 'again' || (this.silence >= LOST_MS && !this.alive); }

        /** The media server answers the vault and passes nothing on. */
        get deafening() { return this.silence >= NOTHING_MS && this.alive; }

        /** Something of this page's was refused several times in a row. */
        get unsent() { return this.state === 'on' && this.refusals >= REFUSED_AT_MOST; }

        /** Whose page holds another secret. */
        get out() { return this.secret.out; }

        // ---- in and out

        async enters() {
            clearTimeout(this.again);
            this.again = null;
            this.begun = true;
            let live = null;
            try {
                this.lib = await load();
                if (this.over) return;
                live = this.makes();
                const { url, token } = this.on.where();
                holds(url);
                // Marked as encrypted from here on: the vault passes no other track on.
                await live.localParticipant.setE2EEEnabled(true);
                await live.connect(url, token, { autoSubscribe: false, maxRetries: 0 });
                if (this.over || this.live !== live) { live.disconnect(false).catch(() => {}); return; }
                if (!live.isE2EEEnabled && !live.localParticipant.isE2EEEnabled) { this.on.stop('alarm'); return; }
                this.isOn();
                this.sends();
            } catch (_) {
                if (!this.over && this.live === live) this.dropped(live);
            }
        }

        makes() {
            const { Room: LiveRoom } = this.lib;
            const slot = new Slot(this);
            const live = new LiveRoom({
                encryption: { e2eeManager: slot }, singlePeerConnection: false, adaptiveStream: false, dynacast: false,
                stopLocalTrackOnUnpublish: false, disconnectOnPageLeave: false,
                publishDefaults: {
                    dtx: false, red: false, simulcast: false, videoCodec: 'vp8', backupCodec: false,
                    stopMicTrackOnMute: false, forceStereo: false,
                },
            });
            Object.assign(this, { live, asks: [], sendAt: 0, refusals: 0 });
            this.carried.clear();
            this.outs.clear();
            this.sending = { audio: null, video: null };
            const me = live.localParticipant;
            const { unpublishTrack } = me;
            // Whoever ends a line of pictures, LiveKit itself included, when a screen is no longer shown or the vault
            // allows no pictures any more: first all that was made of it goes through the worker.
            me.unpublishTrack = async (track, ...more) => {
                await this.empties(track).catch(() => {});
                return unpublishTrack.call(me, track, ...more);
            };
            const mine = (take) => (...said) => { if (this.live === live && !this.over) take(...said); };
            live.on('trackPublished', mine(() => this.chooses()));
            live.on('trackUnpublished', mine((pub, { identity }) => { this.shown(identity); this.chooses(); }));
            live.on('trackSubscribed', mine((track, pub, { identity }) => this.belongs(track, pub, identity)));
            live.on('trackUnsubscribed', mine((track, pub) => this.without(pub)));
            live.on('trackMuted', mine((pub, { identity }) => this.shown(identity)));
            live.on('trackUnmuted', mine((pub, { identity }) => this.shown(identity)));
            live.on('activeSpeakersChanged', mine((all) => this.speak(all)));
            // Only the passage is gone, as when the vault starts anew: sound and pictures go on.
            live.on('signalReconnecting', mine(() => this.asksServer()));
            live.on('reconnecting', mine(() => this.isAgain()));
            live.on('reconnected', mine(() => { this.isOn(); this.sends(); }));
            live.on('disconnected', mine(() => this.dropped(live)));
            return live;
        }

        isOn() {
            // Another line to the vault alone brings no sound: a silence goes on, and is said, until something comes.
            if (this.state !== 'on') Object.assign(this, { theirs: null, answers: null });
            Object.assign(this, { state: 'on', tries: 0, backAt: performance.now() });
            this.chooses();
            this.on.changed();
        }

        isAgain() {
            this.state = 'again';
            this.asksServer();
            this.on.changed();
        }

        /** Out of the room without having asked for it. */
        dropped(live) {
            if (this.live !== live || this.again) return;
            this.live = null;
            if (live) { live.removeAllListeners(); live.disconnect(false).catch(() => {}); }
            const streams = [...this.carried.keys(), ...Array.from(this.outs, (out) => out.id)];
            for (const [id, it] of this.carried) this.loses(id, it);
            this.carried.clear();
            this.outs.clear();
            streams.forEach((stream) => this.tell({ op: 'forget', stream }));
            this.isAgain();
            const pause = AGAIN_MS[Math.min(this.tries, AGAIN_MS.length - 1)];
            this.tries += 1;
            // Fifty pages lose it in the same moment.
            this.again = setTimeout(() => { if (!this.over) this.enters(); }, pause * (0.5 + Math.random()));
        }

        /** Nothing leaves here any more, whether or not the worker still answers. */
        quiet() {
            this.over = true;
            this.state = 'over';
            clearInterval(this.timer);
            clearTimeout(this.again);
            for (const { sender } of this.outs) {
                try { sender.replaceTrack(null).catch(() => {}); } catch (_) { /* closed */ }
            }
        }

        async close() {
            if (this.closed) return this.closed;
            const { live } = this;
            this.quiet();
            this.secret.close();
            this.live = null;
            this.seal.links.delete(this);
            this.closed = (async () => {
                if (live) {
                    live.removeAllListeners();
                    // LiveKit says goodbye to the server and may wait for that; the lines are off already.
                    await Promise.race([live.disconnect(false).catch(() => {}),
                        new Promise((go) => { setTimeout(go, 1000); })]);
                }
                const streams = [...this.carried.keys(), ...Array.from(this.outs, (out) => out.id)];
                this.people.forEach(({ stream }) => {
                    stream.getTracks().forEach((track) => stream.removeTrack(track));
                });
                this.carried.clear();
                this.outs.clear();
                await Promise.all([this.tell({ op: 'forget', line: this.line }),
                    ...streams.map((stream) => this.tell({ op: 'forget', stream }))]);
            })();
            return this.closed;
        }

        // ---- what goes out

        /** LiveKit made a sender: in this very moment, before it is negotiated, the worker is put on it. */
        sender(sender, track) {
            const source = this.sources.get(track.mediaStreamTrack);
            this.count += 1;
            const out = { id: `${this.line} out ${this.count}`, sender, media: track.kind, source, put: null };
            out.put = this.wraps(sender, out.id);
            for (const old of this.outs) if (old.sender === sender || !this.uses(old.sender)) this.outs.delete(old);
            this.outs.add(out);
            if (!source || this.over) { sender.replaceTrack(null).catch(() => {}); return; }
            this.tell({
                op: 'stream', stream: out.id, side: 'send', media: track.kind, line: this.line, source, even: false,
            }).then((took) => { if (!took && !this.over && this.outs.has(out)) this.on.stop('worker'); });
        }

        /** Whether something can still go out of this sender. One without a track is in use while its line is
         *  published: LiveKit takes the microphone off while the device keeps it (a phone call), and puts it back. */
        uses(sender) {
            return !!sender.track || this.published().some((pub) => pub.track.sender === sender);
        }

        /** What LiveKit has published, by its own word. */
        published() {
            return this.live ? Array.from(this.live.localParticipant.trackPublications.values())
                .filter((pub) => pub.track) : [];
        }

        /**
         * What is sent of this kind. When LiveKit enters the room anew by itself it publishes everything again, and the
         * media server can take a line away: the publication in use is the one that carries the track now. ``strays``:
         * what LiveKit published again of what this page had ended meanwhile.
         */
        current(kind) {
            const own = this.sending[kind];
            if (this.state !== 'on') return { own, strays: [] };
            const all = this.published().filter((pub) => pub.kind === kind);
            if (own && !all.includes(own.pub)) {
                own.pub = all.find((pub) => pub.track.mediaStreamTrack === own.track) || null;
                if (!own.pub) this.sending[kind] = null;
            }
            const now = this.sending[kind];
            return { own: now, strays: all.filter((pub) => !now || pub !== now.pub) };
        }

        /** Brings what this page sends to where the page wants it, one step after another. */
        sends() {
            this.busy += 1;
            this.turns = this.turns.then(async () => {
                const { live } = this;
                let refused = false;
                for (const kind of ['audio', 'video']) {
                    try { await this.settle(kind); } catch (_) { refused = true; }
                }
                // Of a room that has ended meanwhile it says nothing.
                if (this.over || this.live !== live) return;
                const was = this.unsent;
                this.refusals = refused ? this.refusals + 1 : 0;
                this.sendAt = refused
                    ? performance.now() + AGAIN_MS[Math.min(this.refusals, AGAIN_MS.length) - 1] : 0;
                if (this.unsent !== was) this.on.changed();
            }).catch(() => { /* the page's own drawing: the next look goes on */ }).then(() => { this.busy -= 1; });
            return this.turns;
        }

        /**
         * LiveKit turns on what it is given (as it takes a track, and again as another takes its place), some time
         * after it was asked: a microphone muted meanwhile would be open while the page shows it muted. So a track
         * given to it is on when this page says so, whoever writes, and for as long as the track lives.
         */
        kept(track) {
            const { get, set } = Object.getOwnPropertyDescriptor(MediaStreamTrack.prototype, 'enabled');
            const { on } = this;
            Object.defineProperty(track, 'enabled', {
                configurable: true, enumerable: true,
                get() { return get.call(track); }, set() { set.call(track, on.isOn(track)); },
            });
            track.enabled = on.isOn(track);
        }

        /** LiveKit stops a track that it could not publish in time, and a stopped track does not say so. The page hears
         *  of it as of a device that has gone, and opens another. */
        stopped() {
            const { audio, video } = this.on.outgoing();
            for (const track of [audio, video]) {
                if (!track || track.readyState !== 'ended' || this.ended.has(track)) continue;
                this.ended.add(track);
                track.dispatchEvent(new Event('ended'));
            }
        }

        wants(kind) {
            const { audio, video, shows } = this.on.outgoing();
            const track = kind === 'audio' ? audio : video;
            return track && track.readyState !== 'ended'
                ? { track, source: kind === 'audio' ? 'microphone' : shows, muted: !this.on.isOn(track) } : null;
        }

        stands(kind) {
            const want = this.wants(kind);
            const { own: now, strays } = this.current(kind);
            if (strays.length) return false;
            if (!want || !now) return !want && !now;
            return now.track === want.track && now.source === want.source && now.pub.isMuted === want.muted;
        }

        async settle(kind) {
            const { live } = this;
            if (!live || this.state !== 'on' || this.over || this.stands(kind)) return;
            const want = this.wants(kind);
            const now = this.sending[kind];
            const me = live.localParticipant;
            for (const pub of this.current(kind).strays) await me.unpublishTrack(pub.track, false);
            if (this.over || this.live !== live) return;
            if (now && (!want || now.source !== want.source)) {
                // Another source has other keys, so it is another line.
                this.sending[kind] = null;
                await me.unpublishTrack(now.pub.track, false);
            }
            if (this.over || this.live !== live || !want) return;
            this.sources.set(want.track, want.source);
            this.kept(want.track);
            const had = this.sending[kind];
            if (!had) {
                const pub = await me.publishTrack(want.track, {
                    source: want.source === 'screen' ? 'screen_share' : want.source, simulcast: false,
                    ...(kind === 'video' ? { videoEncoding: this.on.limits(), videoCodec: 'vp8', backupCodec: false }
                        : { dtx: false, red: false }),
                });
                this.sending[kind] = { track: want.track, source: want.source, pub };
            } else if (had.track !== want.track) {
                if (!this.through(had.pub.track.sender)) { this.on.stop('alarm'); return; }
                await had.pub.track.replaceTrack(want.track, true);
                had.track = want.track;
            }
            const sent = this.sending[kind];
            // As the page has it by now. LiveKit also mutes a microphone that went away, and never unmutes the next.
            const muted = !this.on.isOn(want.track);
            if (sent.pub.isMuted !== muted) await (muted ? sent.pub.mute() : sent.pub.unmute());
            if (kind === 'video') this.on.sending(sent.pub.track.sender);
        }

        async empties(track) {
            const out = track && Array.from(this.outs).find(({ sender }) => sender === track.sender);
            if (out && out.media === 'video' && connected(out)) await this.seal.empties(this, out.sender, out.id);
        }

        /** Whether the worker is still on this sender: asked before any other track goes on it. */
        through(sender) {
            return Array.from(this.outs).some((out) => out.sender === sender && sender.transform === out.put);
        }

        // ---- what comes in

        /** A receiver appeared: the worker is put on it. It drops everything until it is told whose it is. */
        receiver(track, receiver) {
            const had = this.lineOf(receiver);
            if (had) return had;
            this.count += 1;
            const id = `${this.line} in ${this.count}`;
            const it = { id, receiver, media: track.kind, name: null, told: null, pub: null, track, source: null,
                opened: false };
            this.carried.set(id, it);
            this.wraps(receiver, id);
            this.hears(it);
            return it;
        }

        lineOf(receiver) {
            return Array.from(this.carried.values()).find((it) => it.receiver === receiver) || null;
        }

        hears(it) {
            const { name } = it;
            return this.tell({
                op: 'stream', stream: it.id, side: 'receive', media: it.media, line: name ? this.line : null,
                from: name,
            }).then((took) => { it.told = name; return took; });
        }

        /** The media server says whose stream it is. That may be the first word of the receiver, too. */
        belongs(track, pub, name) {
            const it = this.receiver(track.mediaStreamTrack, track.receiver);
            // The line carried somebody else, and the word that theirs has ended may come later or not at all.
            if (it.name && it.name !== name) this.loses(it.id, it);
            if (!this.people.has(name)) { this.asksFor(pub, false); return; }
            Object.assign(it, { name, track: track.mediaStreamTrack, pub });
            this.hears(it);
            this.shown(name);
        }

        /** What somebody published is received no more. The line may carry another by then: LiveKit uses it again, and
         *  its word that the one before is gone can come after the first of the next. */
        without(pub) {
            for (const [id, it] of this.carried) if (it.pub === pub) this.loses(id, it);
            this.on.changed();
        }

        /** Whatever comes on this line next is somebody else's. */
        loses(id, it) {
            const one = this.people.get(it.name);
            // Their next picture may be there already, on another line: that one stays.
            if (one && one.stream.getTracks().includes(it.track)) {
                one.stream.removeTrack(it.track);
                one.shows[it.media] = null;
            }
            Object.assign(it, { name: null, pub: null, opened: false, source: null });
            if (!this.over) this.hears(it);
        }

        /** What call_crypto.js names a stream by. */
        stream(id) { return id; }

        /** A stream's first frame opened, or it shows something else now: by its seal, whatever anybody says of it. */
        opens(id, source) {
            const it = this.carried.get(id);
            const one = it && this.people.get(it.name);
            // Until the worker has answered whose the line is now, its word is about whoever was on it before.
            if (!one || this.over || it.told !== it.name) return;
            Object.assign(it, { opened: true, source });
            one.shows[it.media] = source;
            for (const old of one.stream.getTracks()) {
                if (old.kind === it.media && old !== it.track) one.stream.removeTrack(old);
            }
            if (!one.stream.getTracks().includes(it.track)) {
                one.stream.addTrack(it.track);
                it.track.onmute = it.track.onunmute = () => this.on.changed();
            }
            Object.assign(one, { connected: true, late: 0 });
            if (!this.flowing) {
                this.flowing = true;
                this.on.flows();
            }
            this.on.changed();
        }

        // ---- which streams are received

        speak(all) {
            const now = performance.now();
            all.forEach(({ identity }) => { if (this.people.has(identity)) this.spoke.set(identity, now); });
            this.chooses();
        }

        pubsOf(name) {
            const them = this.live && this.live.remoteParticipants.get(name);
            return them ? Array.from(them.trackPublications.values()) : [];
        }

        /** The picture of one person that would be shown: a screen before a camera. */
        pictureOf(name) {
            const all = this.pubsOf(name).filter((pub) => pub.kind === 'video' && !pub.isMuted);
            return all.find((pub) => pub.source === 'screen_share') || all.find((pub) => pub.source === 'camera')
                || null;
        }

        /** Asks for everybody's sound and for the pictures that are shown, and for no others. */
        chooses() {
            if (!this.live || this.state !== 'on') return;
            const showing = this.order.filter((name) => this.people.has(name))
                .map((name, at) => ({ name, at, pub: this.pictureOf(name), spoke: this.spoke.get(name) || 0 }))
                .filter(({ pub }) => pub);
            const screen = ({ pub }) => (pub.source === 'screen_share' ? 1 : 0);
            showing.sort((a, b) => screen(b) - screen(a) || b.spoke - a.spoke || a.at - b.at);
            const pictures = new Set(showing.slice(0, PICTURES).map(({ pub }) => pub));
            this.live.remoteParticipants.forEach((them, name) => {
                const listed = this.people.has(name);
                them.trackPublications.forEach((pub) => {
                    this.asksFor(pub, listed && (pub.kind === 'audio' ? pub.source === 'microphone'
                        : pictures.has(pub)));
                });
                if (listed) this.shown(name);
            });
        }

        /** Each of these is a message on the vault's passage, which has a pace. */
        asksFor(pub, wanted) {
            if (pub.isDesired === wanted && !this.asks.some((ask) => ask.pub === pub)) return;
            this.asks = this.asks.filter((ask) => ask.pub !== pub);
            // The sounds before the pictures, and what is to end before either.
            const first = !wanted ? 0 : pub.kind === 'audio' ? 1 : 2;
            this.asks.push({ pub, wanted, first });
            this.asks.sort((a, b) => a.first - b.first);
            this.asking();
        }

        asking() {
            const now = performance.now();
            this.asksLeft = Math.min(ASKS_AT_ONCE, this.asksLeft + (now - this.askedAt) / 1000 * ASKS_PER_SECOND);
            this.askedAt = now;
            while (this.asks.length && this.asksLeft >= 1 && this.state === 'on') {
                this.asksLeft -= 1;
                const { pub, wanted } = this.asks.shift();
                pub.setSubscribed(wanted);
            }
        }

        /** What the media server says of somebody's microphone and picture, for their tile. */
        shown(name) {
            const one = this.people.get(name);
            if (!one) return;
            const pubs = this.pubsOf(name);
            const on = (source) => pubs.some((pub) => pub.source === source && !pub.isMuted);
            const state = { mic: on('microphone'), cam: on('camera'), screen: on('screen_share') };
            if (Object.keys(state).every((what) => one.state[what] === state[what])) return;
            one.state = state;
            this.on.changed();
        }

        // ---- the time

        look() {
            if (this.over) return;
            this.asking();
            if (this.state === 'again') this.asksServer();
            this.stopped();
            const stands = this.stands('audio') && this.stands('video');
            // One try at a time: the pause after a refusal begins when it has come.
            if (!stands && !this.busy && performance.now() >= this.sendAt) this.sends();
            this.arrives();
        }

        /** The sound of somebody who has the microphone on: it comes all the time, also while they say nothing. */
        sounds() {
            return Array.from(this.carried.values()).find((one) => {
                const them = one.media === 'audio' && this.people.get(one.name);
                return !!them && them.state.mic;
            });
        }

        /** This page's own sound on its way out. Also a microphone that is off sends silence. */
        speaks() {
            return Array.from(this.outs).find((one) => one.media === 'audio' && one.sender.track);
        }

        /** Whether anything still comes from the media server. When nobody has a microphone on, that is its answers to
         *  this page's own sound, which come about twice a second. */
        async arrives() {
            if (this.looking || this.state !== 'on') return;
            this.looking = true;
            try {
                this.theirs = await this.counts(this.theirs, this.sounds());
                this.answers = await this.counts(this.answers, this.speaks());
            } catch (_) { /* closed meanwhile */ } finally { this.looking = false; }
            if (this.silence < SILENT_MS + (this.theirs ? 0 : ANSWERS_MS)) return;
            // Often the browser says nothing of another network. While the answers come, it is the only other person
            // who is gone, else this device's own way or the media server. A line asked for in this silence is left
            // alone, since the client is trying already, until the client is back on it and still no sound came for a
            // while. A way over which nothing has come yet is left alone too.
            const { at, came } = this.answers || {};
            const now = performance.now();
            const both = !!came && came.size > 0 && now - at >= SILENT_MS;
            this.asksServer(both ? at : -Infinity);
            const tries = askedAt >= at && (this.backAt < askedAt || now - this.backAt < SILENT_AGAIN_MS);
            if (both && !tries && this.ownWay(now)) this.renews();
        }

        /** Neither sound nor answers arrive: whether this device's own way is gone, and not the media server standing
         *  still for a moment. That goes on by itself, and a new line in the middle of it often costs a Chromium's own
         *  sound another two and a half seconds. The vault's word decides: the media server is alive, and since then
         *  there was time for its sound to come. A Firefox does not wait: the new line costs it nothing, and on another
         *  network its question goes out over the connection that is gone. */
        ownWay(now) {
            if (/\bFirefox\//.test((window.navigator || {}).userAgent || '')) return true;
            const word = Math.max(this.aliveAt, this.goneAt);
            if (word < this.silentAt) return now - this.silentAt >= WORD_MS;
            return this.aliveAt >= this.goneAt && now - word >= QUIET_MS;
        }

        /** What the connection of this one brought so far, by the browser's own count, and when it last was more. */
        async counts(was, it) {
            if (!it) return null;
            const all = was || { came: new Map(), at: performance.now() };
            // One line's numbers hold those of its whole connection. Of a way that leads nowhere the browser says now 0
            // and now what it had counted: only more than ever is an arrival. Each way is counted by itself, since one
            // that is given up takes its numbers with it.
            (await (it.receiver || it.sender).getStats()).forEach((s, id) => {
                const bytes = s.type === 'transport' || s.type === 'candidate-pair' ? s.bytesReceived || 0 : 0;
                if (bytes <= (all.came.get(id) || 0)) return;
                all.came.set(id, bytes);
                all.at = performance.now();
            });
            return all;
        }

        /** This device is on another network, or on one again. The client's line to the vault went with the one before,
         *  which it notices by itself only after 12 to 15 seconds. It is closed as soon as the sound stops: a second
         *  network beside the one in use changes nothing, and some networks go a moment after the browser's word. */
        async moved() {
            // It waits for its next try: now. While the network comes and goes all the time the pauses grow as before,
            // and there is an end to it: the vault counts the tries too, and would let the page wait for a minute.
            if (this.again) {
                if (!this.may()) return;
                if (!this.cuts.length) this.tries = 0;
                this.cuts.push(performance.now());
                this.enters();
                return;
            }
            this.movedAt = performance.now();
            // While the room is being entered there is nothing yet that could go on.
            if (this.state !== 'on' || this.moving) return;
            this.moving = true;
            const it = this.sounds();
            // The client gets a moment to come back before its new line is closed too.
            let at = Math.max(this.movedAt, (this.cuts.at(-1) || 0) + BACK_MS);
            let now = this.movedAt;
            for (let most = -1; this.state === 'on' && now - at < QUIET_MS && now - this.movedAt < GOES_MS;) {
                const count = it ? await this.packets(it) : -1;
                now = performance.now();
                if (count > most) { most = count; at = Math.max(at, now); }
                await new Promise((go) => { setTimeout(go, QUIET_MS / 4); });
            }
            this.moving = false;
            if (now - at >= QUIET_MS) this.renews();
        }

        /** Closes the client's line to the vault: it opens another, and looks for new ways to the media server. */
        renews() {
            if (this.state === 'on' && this.may() && cut && cut()) this.cuts.push(performance.now());
        }

        /** Whether the page may open another passage because the network changed: ten a minute at most. */
        may() {
            const now = performance.now();
            this.cuts = this.cuts.filter((one) => now - one < CUTS_MS);
            return this.cuts.length < CUTS_AT_MOST;
        }

        /** How many packets of this one came so far. */
        async packets(it) {
            let count = 0;
            try {
                (await it.receiver.getStats()).forEach((s) => {
                    if (s.type === 'inbound-rtp') count += s.packetsReceived || 0;
                });
            } catch (_) { /* closed meanwhile */ }
            return count;
        }

        /** The vault asks the media server, and tells every page if the call goes on without it. */
        asksServer(since = -Infinity) {
            const now = performance.now();
            if (this.over || (now - this.silentAt < SILENT_AGAIN_MS && this.silentAt >= since)) return;
            this.silentAt = now;
            Promise.resolve(this.on.silent()).then((answer) => {
                if (answer) this[answer.alive ? 'aliveAt' : 'goneAt'] = performance.now();
                if (answer && answer.path && answer.path !== 'server' && !this.over) this.on.read();
            }).catch(() => { /* the vault is away too: said by the call's own watch */ });
        }

        // ---- what CallCrypto.Seal's beat asks of every connection

        /** What the browser says each sender sent, as CallCrypto's connections say it; null when it says nothing in
         *  time. */
        async sent() {
            const read = async (out) => {
                const all = { audio: 0, video: 0, at: null };
                (await out.sender.getStats()).forEach((s) => {
                    if (s.type !== 'outbound-rtp') return;
                    all.at = s.timestamp;
                    all.audio += (s.bytesSent || 0) - (s.retransmittedBytesSent || 0);
                    all.video += s.framesSent || 0;
                });
                return [out, all[out.media], all.at];
            };
            let timer = null;
            const late = new Promise((done) => { timer = setTimeout(() => done(null), 1500); });
            const said = await Promise.race([Promise.all(Array.from(this.outs, read)).catch(() => null), late]);
            clearTimeout(timer);
            // Closed and made again by LiveKit, a sender says nothing for a moment, and sends nothing.
            if (!said) return this.state === 'on' ? null : [];
            // A sender that has lost the worker sent more than the worker ever had, whatever it sent.
            return said.filter(([out]) => this.outs.has(out)).map(([out, n, at]) => (
                { stream: out.id, media: out.media, n: out.sender.transform === out.put ? n : Infinity, at }));
        }

        /** One beat; true when the browser has not said what it sent for too many of them. */
        behind(sent) {
            this.blind = sent ? 0 : this.blind + 1;
            return this.blind >= BEHIND_AT_MOST;
        }

        /** Looks at each person's sound: ``late`` counts how often some came and none of it opened. */
        deaf(streams) {
            const { holds } = this.secret;
            for (const it of this.carried.values()) {
                const one = it.media === 'audio' && this.people.get(it.name);
                const said = streams[it.id];
                if (!one || !said || !holds) continue;
                const dropped = Object.entries(said.dropped)
                    .reduce((sum, [why, n]) => (['empty', 'repeat', 'old'].includes(why) ? sum : sum + n), 0);
                const bad = said.opened === one.heard.opened && dropped > one.heard.dropped;
                const was = one.late;
                one.heard = { opened: said.opened, dropped };
                one.late = bad ? one.late + 1 : 0;
                if ((was >= DEAF_LOOKS) !== (one.late >= DEAF_LOOKS)) this.on.changed();
            }
            return 0;
        }
    }

    return Object.freeze({ Room, Slot, load, PICTURES, DEAF_LOOKS });
})();

if (typeof module === 'object' && module.exports) module.exports = MediaRoom;
