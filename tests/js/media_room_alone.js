'use strict';

// One media room of the page (static/js/media_room.js) in Node, with everything around it pretended: LiveKit's client,
// the frame worker, the call's secret and the vault. The clock is the test's own. tests/test_media_room.py drives it;
// that sound and pictures really go through is what tests/test_ui_group_calls_server.py shows.
const path = require('path');

globalThis.window = globalThis;

// ---- the clock

let now = 1000;
let timers = [];
let last = 0;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now } });
const realImmediate = setImmediate;
const puts = (fn, ms, every) => { last += 1; timers.push({ id: last, at: now + (ms || 0), fn, every }); return last; };
globalThis.setTimeout = (fn, ms) => puts(fn, ms, 0);
globalThis.setInterval = (fn, ms) => puts(fn, ms, ms);
globalThis.clearTimeout = globalThis.clearInterval = (id) => { timers = timers.filter((t) => t.id !== id); };
const quiet = async () => { for (let i = 0; i < 12; i += 1) await new Promise((go) => { realImmediate(go); }); };
/** So many milliseconds go by, each timer in its turn. */
async function goes(ms) {
    const end = now + ms;
    await quiet();
    for (;;) {
        const [next] = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at || a.id - b.id);
        if (!next) break;
        now = Math.max(now, next.at);
        if (next.every) next.at += next.every;
        else timers = timers.filter((t) => t !== next);
        next.fn();
        await quiet();
    }
    now = end;
    await quiet();
}

// ---- the browser

globalThis.MediaStreamTrack = class {
    constructor(kind) { Object.assign(this, { kind, readyState: 'live', is: true, turned: [], said: [] }); }

    dispatchEvent(e) { this.said.push(e.type); }

    get enabled() { return this.is; }

    set enabled(value) { this.turned.push(!!value); this.is = !!value; }
};
globalThis.MediaStream = class {
    constructor(tracks) { this.all = [...(tracks || [])]; }

    getTracks() { return [...this.all]; }

    addTrack(track) { this.all.push(track); }

    removeTrack(track) { this.all = this.all.filter((one) => one !== track); }
};
globalThis.RTCRtpScriptTransform = class { constructor(worker, options) { Object.assign(this, { worker, options }); } };

// A line to the vault. The browser gives a dead one up long after it was closed (``ends``).
globalThis.CloseEvent = class extends Event { constructor(type, how) { super(type); Object.assign(this, how); } };
globalThis.WebSocket = class extends EventTarget {
    constructor(url) { super(); Object.assign(this, { url, closed: 0 }); }

    close() { this.closed += 1; }

    ends() { this.dispatchEvent(new CloseEvent('close', { reason: 'given up' })); }
};

class Sender {
    constructor(track) { Object.assign(this, { track, transform: null, had: [] }); }

    async replaceTrack(track) { this.track = track; this.had.push(track); }

    /** The media server answers all the time, unless the test says how much of that came (``back``). */
    async getStats() {
        return new Map([['o', { type: 'outbound-rtp' }],
            ['t', { type: 'transport', bytesReceived: this.back === undefined ? now : this.back }]]);
    }
}

// ---- LiveKit's client, as far as the room uses it

class Events {
    constructor() { this.takes = new Map(); }

    on(event, take) { this.takes.set(event, [...(this.takes.get(event) || []), take]); return this; }

    removeAllListeners() { this.takes.clear(); }

    says(event, ...said) { (this.takes.get(event) || []).forEach((take) => take(...said)); }
}

const lives = [];

class LiveRoom extends Events {
    constructor(options) {
        super();
        const live = this;
        Object.assign(this, { options, state: 'new', remoteParticipants: new Map(), log: [], lines: [] });
        this.isE2EEEnabled = false;
        const me = new Events();
        Object.assign(me, {
            isE2EEEnabled: false, trackPublications: new Map(),
            async setE2EEEnabled(on) { live.log.push('encrypted'); live.isE2EEEnabled = LiveRoom.encrypts && on; },
            async publishTrack(track, how) {
                live.log.push(`publish ${how.source}`);
                const own = new Sender(track);
                own.encodings = how.videoEncoding;
                me.says('localSenderCreated', own, { kind: track.kind, mediaStreamTrack: track });
                await LiveRoom.publishing;
                if (LiveRoom.takesNone) throw new Error('not taken');
                track.enabled = true;                           // as LiveKit's LocalTrack does
                return live.published(own, track, how);
            },
            async unpublishTrack(track) {
                if (!track) return;
                live.log.push(`unpublish ${track.mediaStreamTrack.kind}`);
                live.unpublished(track);
            },
        });
        this.localParticipant = me;
        options.encryption.e2eeManager.setup(this);
        const engine = new Events();
        options.encryption.e2eeManager.setupEngine(engine);
        this.engine = engine;
        lives.push(this);
    }

    async connect(url, token, how) {
        Object.assign(this, { url, token, how });
        this.log.push('connect');
        await LiveRoom.connecting;
        if (LiveRoom.refuses) throw new Error('refused');
        this.state = 'connected';
        this.opens();
    }

    /** Its line to the vault, and another one as soon as that is over. */
    opens() {
        const line = new WebSocket(`${this.url}/rtc/v1?reconnect=${this.lines.length}`);
        this.lines.push(line);
        line.addEventListener('close', (e) => { this.log.push(`line over: ${e.reason}`); this.opens(); });
    }

    async disconnect() { this.state = 'disconnected'; this.log.push('disconnect'); }

    /** What this page sends stands there as published. */
    published(own, track, how) {
        const live = this;
        const { trackPublications } = this.localParticipant;
        const pub = {
            source: how.source, kind: track.kind, isMuted: false,
            track: {
                sender: own, mediaStreamTrack: track,
                async replaceTrack(other) {
                    live.log.push('replace');
                    await LiveRoom.publishing;
                    await own.replaceTrack(other);
                    this.mediaStreamTrack = other;
                    other.enabled = !pub.isMuted;
                },
            },
            async mute() {
                live.log.push('mute');
                pub.isMuted = true;
                this.track.mediaStreamTrack.enabled = false;
            },
            async unmute() {
                live.log.push('unmute');
                pub.isMuted = false;
                this.track.mediaStreamTrack.enabled = true;
            },
        };
        this.count = (this.count || 0) + 1;
        trackPublications.set(`own ${this.count}`, pub);
        return pub;
    }

    unpublished(track) {
        const { trackPublications } = this.localParticipant;
        trackPublications.forEach((pub, at) => {
            if (pub.track !== track) return;
            trackPublications.delete(at);
            pub.track = undefined;                              // as LiveKit leaves it
            track.sender.track = null;
        });
    }

    /** It enters the room anew by itself: every track is published again, on new senders, before it says so. */
    async anew() {
        const all = Array.from(this.localParticipant.trackPublications.values());
        this.says('reconnecting');
        for (const pub of all) {
            const { source, track } = pub;
            const media = track.mediaStreamTrack;
            this.unpublished(track);
            await LiveRoom.entering;
            await this.localParticipant.publishTrack(media, { source });
        }
        this.says('reconnected');
    }

    /** Somebody publishes a sound or a picture. */
    comes(identity, source, { muted = false } = {}) {
        const kind = source === 'microphone' ? 'audio' : 'video';
        const them = this.remoteParticipants.get(identity) || { identity, trackPublications: new Map() };
        this.remoteParticipants.set(identity, them);
        const live = this;
        const pub = {
            source, kind, isMuted: muted, isDesired: false,
            setSubscribed(on) {
                pub.isDesired = on;
                live.log.push(`${on ? 'asks for' : 'leaves'} ${identity} ${source}`);
            },
        };
        them.trackPublications.set(`${identity} ${source}`, pub);
        this.says('trackPublished', pub, them);
        return pub;
    }

    /** Its track is there, on a line of its own or on one that carried another (``on``). */
    track(identity, pub, on) {
        const receiver = on || { transform: null, bytes: 0, packets: 0, track: new MediaStreamTrack(pub.kind) };
        const { track } = receiver;
        receiver.getStats = async () => new Map([
            ...Object.entries(receiver.ways || { t: receiver.bytes })
                .map(([id, bytesReceived]) => [id, { type: 'transport', bytesReceived }]),
            ['i', { type: 'inbound-rtp', packetsReceived: receiver.packets }]]);
        this.engine.says('mediaTrackAdded', track, null, receiver);
        pub.track = { mediaStreamTrack: track, receiver };
        this.says('trackSubscribed', pub.track, pub, { identity });
        return receiver;
    }

    /** It is received no more. LiveKit has often forgotten the receiver by the time it says so. */
    ends(identity, pub, { receiver = false } = {}) {
        const { track } = pub;
        pub.track = null;
        if (!receiver) track.receiver = undefined;
        this.says('trackUnsubscribed', track, pub, { identity });
    }
}
Object.assign(LiveRoom, { encrypts: true, refuses: false, connecting: null, publishing: null, entering: null, takesNone: false });

// The library is there already: how it is loaded is tests/test_livekit_vendor_js.py's.
globalThis.LivekitClient = { Room: LiveRoom, setLogLevel() {} };

globalThis.CallSecret = {
    Secret: class {
        constructor(on) { Object.assign(this, { on, holds: 1, lists: [], out: [] }); }

        async listed(change) { this.lists.push(change.n); }

        newer() {}

        close() { this.closed = true; }
    },
};
const MediaRoom = require(path.resolve(__dirname, '../../static/js/media_room.js'));

/** One room of this page, whose name is 'me'. */
function makes(more = {}) {
    const told = [];
    const stops = [];
    const asked = [];
    const page = { audio: null, video: null, shows: 'camera', off: new Set() };
    const seal = {
        tab: { name: 'me' }, links: new Set(),
        frames: {
            worker: {},
            async tell(message) { told.push(message); return more.worker ? more.worker(message) : { ok: true }; },
        },
    };
    const room = new MediaRoom.Room({
        seal, call: 'the call', where: () => ({ url: more.url || 'wss://vault/media', token: 'session.device' }),
        outgoing: () => ({ audio: page.audio, video: page.video, shows: page.shows }),
        isOn: (track) => !page.off.has(track.kind),
        limits: () => ({ maxBitrate: 250000, maxFramerate: 15 }), sending() {}, keys: async () => null,
        silent: async () => { asked.push(now); return more.silent ? more.silent() : { alive: false, path: 'server' }; },
        read: () => stops.push('read'), heard: () => 1, changed() {}, flows: () => stops.push('flows'),
        stop: (why) => { stops.push(why); room.quiet(); },
    });
    const names = [];
    const lists = async (...all) => {
        const joined = all.filter((name) => !names.includes(name)).map((name) => ({ name }));
        const left = names.filter((name) => !all.includes(name)).map((name) => ({ name }));
        names.splice(0, names.length, ...all);
        await room.listed({ n: 1, people: all.map((name) => ({ name })), joined, left });
        await quiet();
    };
    return { room, told, stops, asked, page, seal, lists };
}

module.exports = {
    MediaRoom, LiveRoom, Sender, makes, goes, quiet, lives, clock: () => now, timers: () => timers.length,
};
