'use strict';

// The page of a group call itself (static/js/group_calls.js) in Node, in one call with the pretended pages of
// tests/js/mesh_of_tabs.js and over the same pretended vault. Pretended are the browser's parts it uses: connections,
// microphone, camera and screen, and the requests to the vault. tests/test_group_call_page.py drives it.
//
//   const ada = await page(vault, 'ada');      signed in, not in a call
//   await ada.joins();                         starts the call, or joins the one there is
//   ada.lacks = 'why';                         this page cannot encrypt a call, said before joining
const { Vault, Connection, fast, rest, run } = require('./mesh_of_tabs.js');

const listeners = {};
window.addEventListener = (type, f) => { (listeners[type] = listeners[type] || []).push(f); };
window.removeEventListener = (type, f) => { listeners[type] = (listeners[type] || []).filter((one) => one !== f); };
window.dispatchEvent = (e) => { (listeners[e.type] || []).slice().forEach((f) => f(e)); return true; };
window.dockvaultSocketState = 'open';
window.Sounds = { cue() {} };
run('static/js/call_connection.js');
// A copy: a test may pretend the way to the media server.
globalThis.MediaRoom = { ...require('../../static/js/media_room.js') };
run('static/js/call_waiting.js');

class Track {
    constructor(kind, name) {
        Object.assign(this, { kind, name, readyState: 'live', enabled: true, muted: false, on: {} });
    }
    addEventListener(type, f) { this.on[type] = f; }
    getSettings() { return {}; }
    stop() { this.readyState = 'ended'; }
    toString() { return this.name; }
}

class Stream {
    constructor(tracks) { this.all = (tracks || []).slice(); }
    getTracks() { return this.all.slice(); }
    getAudioTracks() { return this.all.filter((t) => t.kind === 'audio'); }
    getVideoTracks() { return this.all.filter((t) => t.kind === 'video'); }
    addTrack(t) { if (!this.all.includes(t)) this.all.push(t); }
    removeTrack(t) { this.all = this.all.filter((one) => one !== t); }
}
window.MediaStream = Stream;

const made = [];            // the connections this page made
const direct = [];          // the tracks it put on a sender itself
let late = 0;               // how long this browser takes to say that its own text stands (ms)

class PageConnection extends Connection {
    constructor(config) {
        super(config.certificates ? config.certificates[0] : { fingerprint: `sha-256 ${made.length}` });
        this.config = config;
        this.moves = () => this.onconnectionstatechange();
        made.push(this);
    }
    line(kind, track, init) {
        const pc = this;
        const sender = {
            track,
            get transport() { return pc.transport || null; },
            setStreams() {},
            getParameters: () => ({ encodings: [{}] }),
            setParameters: async () => {},
            replaceTrack: async (t) => { direct.push(String(t)); sender.track = t; },
        };
        const line = { receiver: { track: { kind } }, sender, mid: String(this.lines.length), ...init };
        Object.defineProperty(line, 'currentDirection', { get: () => line.direction });
        this.lines.push(line);
    }
    addLines() { for (const kind of ['audio', 'video']) this.line(kind, null, { direction: 'recvonly' }); }
    addTransceiver(what, init) {
        const track = typeof what === 'string' ? null : what;
        if (track) direct.push(String(track));
        this.line(track ? track.kind : what, track, init);
    }
    getSenders() { return this.lines.map((l) => l.sender); }
    // Something arrives all the time, unless ``mute`` says that nothing does.
    async getStats() {
        this.came = (this.came || 0) + (this.mute || this.connectionState !== 'connected' ? 0 : 100);
        return new Map([['path', { type: 'transport', bytesReceived: this.came }]]);
    }
    createDataChannel() { return { readyState: 'connecting', close() {}, send() {} }; }
    async setLocalDescription(d) {
        await super.setLocalDescription(d);
        this.onicecandidate({ candidate: { toJSON: () => ({ candidate: this.fingerprint, sdpMid: '0' }) } });
        await rest(late);
    }
}
window.RTCPeerConnection = PageConnection;

async function page(vault, who) {
    const it = {
        who, id: vault.idOf(who), device: null, lacks: null, line: Promise.resolve(), stopped: null,
        config: { available: true, video: true, screen_share: true, ice_servers: [] }, slow: (ms) => { late = ms; },
        asked: [], toasts: [], opened: 0, made, direct, media: (body) => body.media, before: null,
        // The vault gives this tab a place outside first. ``enters``: before the vault answers its
        // word that it is ready.
        waits: false, outside: false, enters: null,
        get call() { return window.GroupCalls._state.call; },
        get mesh() { return it.last.mesh; },
        get sign() { return it.last.sign; },
        to(other) { return (it.call && it.call.people.get(vault.idOf(other))) || null; },
        hears(ev) {
            const detail = { call_id: vault.id, conversation_id: 'talk', kind: 'audio', state: 'active', ...ev };
            listeners['dockvault:group-call'].forEach((f) => f({ detail }));
        },
        // The buttons above the conversation, until the page is in the call or has given up.
        async joins(kind) {
            const bar = document.createElement('div');
            window.GroupCalls.attach(bar, 'talk');
            const button = () => bar.querySelectorAll('button').find((b) => (kind === 'video'
                ? ['Join with video', 'With video'] : ['Join', 'Start a group call']).includes(b.textContent));
            while (!button() || (vault.places.length && !button().textContent.startsWith('Join'))) await rest(2);
            button().click();
            while (it.call ? !it.call.id || (!it.call.stage && !it.call.outside) : !it.toasts.length) await rest(2);
        },
        // The page's socket was down and is back: it says that it is there at once.
        async catchesUp() {
            const said = () => it.asked.filter(([what]) => what === 'alive').length;
            const before = said();
            listeners['dockvault:catch-up'].forEach((f) => f({}));
            while (said() === before) await rest(2);
            await rest(20);
        },
        // What stands on the tile of somebody.
        tile: (other) => {
            const t = it.call.tiles.get(other === who ? 'self' : vault.idOf(other));
            return t ? t.tile : null;
        },
    };
    window.currentUser = { id: it.id, username: who };
    window.Chat = { _state: {
        config: { settings: { calls: true, group_calls: true } },
        byId: new Map([['talk', { id: 'talk', kind: 'group',
            get members() { return vault.order.map((name) => ({ id: vault.idOf(name), username: name })); } }]]),
    } };
    window.showToast = (text) => { it.toasts.push(text); };
    const { CallCrypto } = window;
    window.CallCrypto = Object.freeze({ ...CallCrypto, lacks: () => it.lacks });
    const devices = {
        getUserMedia: async ({ audio, video }) => {
            it.opened += 1;
            return new Stream([...(audio ? [new Track('audio', `microphone ${it.opened}`)] : []),
                ...(video ? [new Track('video', 'camera')] : [])]);
        },
        getDisplayMedia: async () => new Stream([new Track('video', 'screen')]),
    };
    Object.defineProperty(globalThis, 'navigator', { value: { mediaDevices: devices }, configurable: true });
    const info = (media) => ({
        ...vault.info(), kind: 'audio', state: 'active', media: media || null, alive_seconds: 15,
        started_by: vault.places.length ? vault.places[0].id : null,
        you_in: vault.places.some((p) => p.id === it.id), you_wait: it.outside, ...it.more,
    });
    window.apiRequest = async (path, options) => {
        const body = options && options.body ? JSON.parse(options.body) : null;
        it.asked.push([path.split('/').pop().split('?')[0], body]);
        await rest(1);
        if (path.endsWith('/calls/config')) return { ...it.config };
        if (path.endsWith('/join') || (path.endsWith('/group-call') && body)) {
            it.last = it.call;
            it.device = body.device;
            it.outside = it.waits && !!body.waits;
            if (it.outside) return { call: info(it.media(body)), ice_servers: [], relay_only: false };
            if (body.media) vault.enters(it);
            const list = vault.change(it, { whole: vault.whole() }).whole;
            const answer = { call: info(it.media(body)), list, ice_servers: [], relay_only: false };
            if (it.before) await it.before();
            return answer;
        }
        if (path.endsWith('/enter')) {
            if (it.enters) await it.enters();
            it.outside = false;
            vault.enters(it);
            return { call: info({ v: 1 }), list: vault.whole(), ice_servers: [], relay_only: false };
        }
        if (path.endsWith('/group-call')) return { call: vault.places.length ? info(null) : null };
        if (path.endsWith('/signal')) {
            const { to_user: to, to_device: device, data } = body;
            vault.passes({
                call_event: 'signal', actor_id: it.id, device: it.device, to, to_device: device, signal: data,
            });
            return {};
        }
        if (path.includes('/keys')) return body ? vault.checks(it, body.data) : vault.reads(it);
        if (path.endsWith('/alive')) return { call: info(it.media({ media: it.last.mesh ? { v: 1 } : null })) };
        if (path.endsWith('/leave')) { vault.leaves(it, { stays: true }); return {}; }
        throw new Error(`nobody asked for ${path}`);
    };
    run('static/js/group_calls.js');
    return it;
}

module.exports = { Vault, fast, rest, page };
