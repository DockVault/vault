'use strict';

// Several tabs of one encrypted group call in one Node process, with a pretended vault between them: the page's own
// list, keys and connections (static/js/call_list.js, call_keys.js, group_call_crypto.js) are the real ones, with the
// page's own cryptography. Pretended are the browser's connections, which only exchange their texts and
// notice when two of them name each other's certificate, and the frame worker, of which only the secrets it was given
// are kept. tests/test_group_call_crypto.py drives it; tests/test_group_call_sign.py drives the page's sign and check.
//
//   const vault = new Vault();
//   const ada = await vault.tab('ada');        joins (the first one begins the call)
//   await vault.quiet();                       until no message is on its way and nobody works on one
//   vault.change = (to, ev) => ev;             a vault that changes what one tab is told; null drops it
//   fast(50);                                  every wait and every clock of the page fifty times as fast
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { fast, rest } = require('./still_clock.js');

const ROOT = path.resolve(__dirname, '../..');
const run = (file) => vm.runInThisContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), { filename: file });

globalThis.window = globalThis;
globalThis.CallPrimitives = require('./call_page_functions.js').pageFunctions().functions;
globalThis.CallKeys = require(path.join(ROOT, 'static/js/call_keys.js'));
globalThis.CallList = require(path.join(ROOT, 'static/js/call_list.js'));
run('static/js/call_connection.js');
run('static/js/call_crypto.js');
run('static/js/group_call_crypto.js');
require('./mini_dom.js').install();
run('static/js/group_call_sign.js');


const hex = (bytes) => Buffer.from(bytes).toString('hex');
const TOP = ['v=0', 'o=- 1 2 IN IP4 127.0.0.1', 's=-', 't=0 0', 'a=group:BUNDLE 0 1 2'];
const PARTS = [
    ['m=audio 9 UDP/TLS/RTP/SAVPF 111', 'a=mid:0', 'a=sendrecv', 'a=rtpmap:111 opus/48000/2'],
    ['m=video 9 UDP/TLS/RTP/SAVPF 96', 'a=mid:1', 'a=sendrecv', 'a=rtpmap:96 VP8/90000'],
    ['m=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'a=mid:2', 'a=sctp-port:5000'],
];
const textOf = (fingerprint) => [...TOP, `a=fingerprint:${fingerprint}`, ...PARTS.flat(), ''].join('\r\n');

// ---- the browser's part

const open = new Set();         // every connection there is

class Connection {
    constructor(certificate) {
        Object.assign(this, {
            fingerprint: certificate.fingerprint, signalingState: 'stable', localDescription: null,
            remoteDescription: null, lines: [], candidates: [], restarts: 0, connectionState: 'new',
            says: certificate.fingerprint,          // the certificate its own text names
            listen: new Set(),
        });
        open.add(this);
    }
    getTransceivers() { return this.lines; }
    addLines() {
        for (const kind of ['audio', 'video']) this.lines.push({ receiver: { track: { kind } }, sender: {} });
    }
    async createOffer(options) {
        if (options && options.iceRestart) this.restarts += 1;
        return { type: 'offer', sdp: textOf(this.says) };
    }
    async createAnswer() { return { type: 'answer', sdp: textOf(this.says) }; }
    async setLocalDescription(d) {
        this.localDescription = d;
        this.signalingState = d.type === 'offer' ? 'have-local-offer' : 'stable';
        this.meets();
        this.looks();
    }
    // The browser looks for this device's addresses with each text of its own: over at once here, unless a test says
    // otherwise. One it finds is in the text from then on; null is the end.
    looks() { this.finds(null); }
    finds(candidate) {
        if (candidate) {
            const { type, sdp } = this.localDescription;
            this.localDescription = { type, sdp: `${sdp}a=candidate:${candidate}\r\n` };
        }
        this.listen.forEach((fn) => fn({ candidate }));
    }
    addEventListener(type, fn) { if (type === 'icecandidate') this.listen.add(fn); }
    removeEventListener(type, fn) { this.listen.delete(fn); }
    async setRemoteDescription(d) {
        if (this.signalingState === 'closed') throw new Error('closed');
        // The lines of an offer are there once the browser has read it, not at once.
        if (!this.lines.length) await rest(1);
        if (this.signalingState === 'closed') throw new Error('closed');
        this.remoteDescription = d;
        this.signalingState = d.type === 'offer' ? 'have-remote-offer' : 'stable';
        if (!this.lines.length) this.addLines();
        this.meets();
    }
    get names() { return this.remoteDescription && CallKeys.fingerprintIn(this.remoteDescription.sdp); }
    meets() {
        for (const other of open) {
            const both = other !== this && other.names === this.fingerprint && this.names === other.fingerprint;
            if (!both || this.signalingState !== 'stable' || other.signalingState !== 'stable') continue;
            [this, other].forEach((one) => one.goes('connected'));
        }
    }
    goes(state, transport = 'connected') {
        Object.assign(this, { connectionState: state, transport: { state: transport } });
        if (this.moves) this.moves();
    }
    getSenders() { return this.lines.map(() => ({ transport: this.transport || null })); }
    async addIceCandidate(c) { this.candidates.push(c.candidate); }
    close() {
        this.signalingState = this.connectionState = 'closed';
        open.delete(this);
    }
}

class Link {
    constructor(seal, pc) {
        Object.assign(this, { seal, pc, wants: {}, secret: null, secrets: 0, has: false, flows: false, over: false });
        this.carried = new Map();
    }
    async carry() {
        const kinds = this.pc.getTransceivers().map((t) => t.receiver.track.kind).join();
        if (this.over || kinds !== 'audio,video') return false;
        this.pc.getTransceivers().forEach((transceiver) => {
            this.carried.set(transceiver.receiver.track.kind, { transceiver });
        });
        return true;
    }
    agreed() { return true; }
    async unlock(secret, name) {
        if (this.seal.refuses) return false;
        Object.assign(this, { secret: hex(secret), with: name, has: !this.over });
        this.secrets += 1;
        this.seal.given.push(this.secret);
        return this.has;
    }
    async flow() { if (this.has && !this.over) { this.flows = true; this.goesOn(); } }
    put(kind, track, source) {
        this.wants[kind] = track ? `${track} as ${source}` : null;
        this.tracks = { ...this.tracks, [kind]: track || null };
        // On the sender a moment later, as the worker is asked first, and never before both texts stand.
        return Promise.resolve().then(() => { if (this.flows) this.goesOn(); });
    }
    goesOn() { this.carried.forEach((it, kind) => { it.transceiver.sender.track = this.tracks[kind]; }); }
    quiet() { this.over = true; }
    close() { this.over = true; this.secret = null; this.seal.links.delete(this); }
}

class Seal {
    static async make(on) { return Object.assign(new Seal(), { on, links: new Set(), given: [], over: false }); }
    async join(call) { this.tab = await CallKeys.join(window.CallPrimitives, call); return this.tab; }
    async certificate() {
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        const pairs = Array.from(bytes, (b) => b.toString(16).padStart(2, '0').toUpperCase());
        const fingerprint = `sha-256 ${pairs.join(':')}`;
        return { certificate: { fingerprint }, fingerprint };
    }
    link(pc) { const link = new Link(this, pc); this.links.add(link); return link; }
    end() { this.over = true; this.links.forEach((link) => link.quiet()); if (this.tab) this.tab.leave(); }
}
window.CallCrypto = Object.freeze({ ...window.CallCrypto, Seal });

// ---- the page's part (static/js/group_calls.js)

class Tab {
    constructor(vault, who, id) {
        Object.assign(this, {
            vault, who, id, device: `${who}-${++vault.windows}`, books: new Map(), made: 0, stopped: null, asked: 0,
            sound: `${who}'s voice`, picture: null, shows: 'camera', again: 0, line: Promise.resolve(),
            tiles: new Map(), log: [], limited: [], sign: new window.GroupCallSign.People((data) => vault.checks(this, data)),
        });
    }
    page() {
        const tab = this;
        const { vault } = this;
        const tells = () => { if (tab.mesh) tab.sign.stands(tab.mesh.each); };
        return {
            me: this.id, device: this.device,
            readList: async () => { await rest(1); return vault.reads(tab); },
            make(person, device, offers, certificate) {
                const old = tab.books.get(person);
                if (old) tab.close(old);
                const pc = new Connection(certificate);
                const all = [];
                const stream = { getTracks: () => all, addTrack: (t) => { all.push(t); } };
                const peer = {
                    userId: person, device, offerer: offers, connected: false, tries: 0, gen: 0, pc, stream,
                };
                tab.log.push(pc.fingerprint);
                if (tab.says) pc.says = tab.says;
                pc.moves = () => {
                    peer.connected = pc.connectionState === 'connected';
                    if (tab.mesh) tab.mesh.moved(peer);
                    tells();
                };
                peer.flush = () => {
                    tab.sends(peer, { type: 'candidates', candidates: [{ candidate: pc.fingerprint }] });
                };
                tab.books.set(person, peer);
                tab.made += 1;
                return peer;
            },
            drop(person, peer) {
                tab.close(peer);
                if (tab.books.get(person) === peer) tab.books.delete(person);
            },
            rests: () => 0,
            send: (peer, data) => tab.sends(peer, data),
            lines: (peer) => peer.pc.addLines(),
            open: () => {},
            outgoing: () => ({ audio: tab.sound, video: tab.picture, shows: tab.shows }),
            // What a picture may carry is set on its line, where there is one: whether it was on its way already.
            sending: (peer) => {
                if (peer.pc.getTransceivers().length) tab.limited.push([peer.userId, peer.link.flows]);
            },
            offered: () => {},
            answered: () => {},
            again(peer) {
                tab.again += 1;
                peer.tries += 1;
                tab.mesh.offersAgain(peer, peer.tries);
            },
            // As static/js/group_calls.js (sayAgain) counts them.
            saysAgain(peer) {
                peer.said = (peer.said || 0) + 1;
                if (peer.said > 2) { peer.said = 0; this.again(peer); return; }
                tab.again += 1;
                tab.mesh.saysAgain(peer);
            },
            asks: () => { tab.asked += 1; },
            changed: tells,
            listed: () => {
                tab.sign.listed(tab.mesh.shown());
                tab.mesh.shown().forEach(({ person }) => {
                    if (person !== tab.id) tab.sign.boxOn(tab.tile(person), person);
                });
            },
            stop(why) {
                tab.stopped = why;
                tab.books.forEach((peer) => tab.close(peer));
                tab.books.clear();
            },
        };
    }
    // The tile of one person on this page.
    tile(person) {
        if (!this.tiles.has(person)) this.tiles.set(person, document.createElement('div'));
        return this.tiles.get(person);
    }
    close(peer) {
        peer.link.close();
        peer.pc.close();
        peer.connected = false;
    }
    sends(peer, data) {
        this.vault.passes({
            call_event: 'signal', actor_id: this.id, device: this.device, to: peer.userId, to_device: peer.device,
            signal: { ...data, gen: peer.gen },
        });
    }
    to(who) { return this.books.get(this.vault.idOf(who)) || null; }
    // What stands with each of the others, by their name.
    each() { return Object.fromEntries(this.mesh.each.map((one) => [one.shown, one])); }
}

// ---- the vault's part

class Vault {
    constructor() {
        Object.assign(this, {
            id: '00000000-1111-2222-3333-444444444444', n: 0, places: [], windows: 0, busy: 0, log: [], down: false,
            order: [], round: 0, runs: false, change: (to, ev) => ev, path: 'mesh',
        });
    }
    // The ids are in the order in which they are first asked for, so a test says whose is the larger one.
    idOf(who) {
        if (!this.order.includes(who)) this.order.push(who);
        return `user-${String(this.order.indexOf(who)).padStart(3, '0')}`;
    }
    person(p) { return [p.id, p.who, p.mesh.tab.name]; }
    info() { return { id: this.id, n: this.n, people: this.places.map((p) => ({ user_id: p.id, device: p.device })) }; }
    keysOf(places) { return Object.fromEntries(places.map((p) => [p.mesh.tab.name, p.mesh.tab.publicKey])); }
    // Through a media server the first makes the call's secrets.
    keeps() {
        const [keeper, next] = this.path === 'mesh' ? [] : this.places.map((p) => p.mesh.tab.name);
        return { keeper: keeper || null, next: next || null };
    }
    whole() {
        return {
            n: this.n, path: this.path, people: this.places.map((p) => this.person(p)), ...this.keeps(), out: [],
            keys: this.keysOf(this.places),
        };
    }
    async reads(tab) {
        this.log.push(['read', tab.who]);
        if (this.down || !this.places.includes(tab)) throw new Error('no answer');
        return this.change(tab, { whole: this.whole() }).whole;
    }
    // Somebody in the call whose page does nothing: on the list, with keys.
    async somebody(who) {
        const tab = Object.assign(new Tab(this, who, this.idOf(who)), { hears() {} });
        tab.mesh = await window.GroupCallCrypto.Mesh.open(tab.page());
        await tab.mesh.speaks(this.places.length ? this.id : null);
        this.enters(tab);
        return tab;
    }
    async tab(who, more) {
        const tab = Object.assign(new Tab(this, who, this.idOf(who)), more);
        tab.mesh = await window.GroupCallCrypto.Mesh.open(tab.page());
        await tab.mesh.speaks(this.places.length ? this.id : null);
        this.enters(tab);
        setInterval(() => { if (!this.down && this.places.includes(tab)) tab.mesh.word(this.info()); }, 10000);
        tab.sign.ready(tab.mesh.tab, () => tab.mesh.settled());
        tab.sign.dressOwn(tab.tile(tab.id));
        await tab.mesh.begin(this.info(), this.change(tab, { whole: this.whole() }).whole);
        return tab;
    }
    enters(tab) {
        const before = this.places.find((p) => p.id === tab.id);
        this.places = this.places.filter((p) => p !== before).concat(tab);
        this.tells({ joined: [tab], left: before ? [before] : [] });
        if (before) before.mesh.close();
    }
    leaves(tab, more) {
        this.places = this.places.filter((p) => p !== tab);
        if (!(more && more.stays)) tab.mesh.close();
        this.tells({ joined: [], left: [tab] });
    }
    tells({ joined, left }) {
        this.n += 1;
        const told = {
            n: this.n, path: this.path, joined: joined.map((p) => this.person(p)), left: left.map((p) => p.mesh.tab.name),
            ...this.keeps(), keys: this.keysOf(joined),
        };
        this.places.filter((p) => !joined.includes(p)).forEach((p) => {
            joined.forEach((one) => { this.gives(p, { call_event: 'joined', actor_id: one.id, device: one.device }); });
            this.gives(p, { call_event: 'change', about_keys: told });
        });
    }
    // A step of the check: a press begins a round, or joins the one that runs unless that is over for its page.
    async checks(tab, { type, ...data }) {
        await rest(1);
        if (!this.places.includes(tab)) throw new Error('not in the call');
        const from = tab.mesh.tab.name;
        if (data.kind === 'begin') {
            if (this.runs && data.after !== this.round) return { round: this.round, status: 'runs' };
            this.round += 1;
            this.runs = true;
            this.places.forEach((p) => this.says_check(p, { kind: 'round', round: this.round, from }));
            return { round: this.round, status: 'begun' };
        }
        this.places.filter((p) => p !== tab).forEach((p) => this.says_check(p, { ...data, from }));
        return { status: 'sent' };
    }
    says_check(tab, told) { this.gives(tab, { call_event: 'check', about_keys: told }); }
    passes(ev) {
        const to = this.places.find((p) => p.id === ev.to && p.device === ev.to_device);
        if (to) this.gives(to, ev);
    }
    // One after another to each tab, and every message as a copy, as over a socket.
    gives(tab, ev) {
        this.busy += 1;
        tab.line = tab.line.then(() => rest(1)).then(() => {
            const told = this.change(tab, structuredClone(ev));
            if (!told || tab.stopped) return;
            this.log.push([tab.who, told.call_event === 'signal' ? told.signal.type : told.call_event]);
            this.says(tab, told);
        }).finally(() => { this.busy -= 1; });
    }
    says(tab, ev) {
        if (tab.hears) return tab.hears(ev);           // the real page, tests/js/group_call_page.js
        if (ev.call_event === 'check') return tab.sign.hear(ev.about_keys);
        if (ev.call_event === 'joined') return tab.mesh.joined(ev.actor_id, ev.device);
        return ev.call_event === 'change' ? tab.mesh.change(ev.about_keys) : tab.mesh.signal(ev);
    }
    async quiet() {
        for (let still = 0; still < 8;) {
            const busy = this.busy;
            await Promise.all(this.places.flatMap((p) => [p.mesh.list && p.mesh.list.turns, p.sign.turns,
                p.sign.rounds && p.sign.rounds.turns,
                ...Array.from(p.mesh.ones.values(), (one) => one.turns.last)]));
            await rest(3);
            still = busy || this.busy ? 0 : still + 1;
        }
    }
    // Whether every two in the call are connected and hold one secret, which nobody else holds.
    get complete() {
        const secrets = [];
        for (const a of this.places) {
            for (const b of this.places) {
                if (a === b) continue;
                const [one, two] = [a.to(b.who), b.to(a.who)];
                if (!one || !two || !one.link.flows || !one.connected) return false;
                if (one.link.secret !== two.link.secret) return false;
                secrets.push(one.link.secret);
            }
        }
        return new Set(secrets).size === secrets.length / 2 && !secrets.includes(null);
    }
}

module.exports = { Vault, Connection, fast, rest, run };
