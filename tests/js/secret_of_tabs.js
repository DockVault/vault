'use strict';

// Several tabs of one group call through a media server in one Node process, with a pretended vault between them: the
// list, the keys, the secret and the frame worker of the page (static/js/call_list.js, call_keys.js, call_secret.js,
// call_frames.worker.js) are the real ones, with the page's own cryptography. Pretended are the vault, which
// follows the main rules of app/core/call_list.py, and the media server, which hands each frame to everybody else.
// tests/test_call_secret.py drives it.
//
//   const vault = new Vault();
//   const ada = await vault.joins('ada');
//   await vault.agree();                       until everybody holds the newest secret
//   vault.change = (tab, event, told) => told; a vault that changes what one tab is told; null drops it
//   vault.answers = (tab, data) => null;       or throws in the place of an answer: { status, wait }
//   await vault.talk();                        a frame of each to all: who heard whom, 'ada>ben'
//   fast(10);                                  every wait and every clock of the page ten times as fast
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '../..');
const run = (file) => vm.runInThisContext(fs.readFileSync(path.join(ROOT, file), 'utf8'), { filename: file });

globalThis.window = globalThis;
globalThis.CallPrimitives = require('./call_page_functions.js').pageFunctions().functions;
const CallKeys = require(path.join(ROOT, 'static/js/call_keys.js'));
globalThis.CallKeys = CallKeys;
const CallList = require(path.join(ROOT, 'static/js/call_list.js'));
const CallSecret = require(path.join(ROOT, 'static/js/call_secret.js'));
const CallFrames = require(path.join(ROOT, 'static/js/call_frames.worker.js'));

const realTimeout = setTimeout;
const realInterval = setInterval;
const realNow = performance.now.bind(performance);
let speed = 1;
let began = realNow();
Object.defineProperty(globalThis, 'performance', { value: { now: () => (realNow() - began) * speed } });
globalThis.setTimeout = (fn, ms) => realTimeout(fn, (ms || 0) / speed);
globalThis.setInterval = (fn, ms) => realInterval(fn, ms / speed);
const fast = (times) => { began = realNow() - performance.now() / times; speed = times; };
const rest = (ms) => new Promise((go) => { realTimeout(go, ms); });
const waits = (ms) => new Promise((go) => { setTimeout(go, ms); });    // on the page's clock

const CALL = '00000000-1111-2222-3333-444444444444';
const LINE = 'the call';

class Tab {
    constructor(vault, who, id) {
        Object.assign(this, {
            vault, who, id, line: Promise.resolve(), stopped: null, reads: 0, said: [], open: new Map(), count: 0,
            gave: [], held: [], paused: false, frames: new Map(), sentAt: performance.now(),
        });
        const scope = { postMessage: (message) => this.worker(message) };
        CallFrames.start(scope);
        this.scope = scope;
    }

    async opens() {
        this.tab = await CallKeys.join(window.CallPrimitives, CALL);
        this.name = this.tab.name;
        this.list = new CallList.List({
            me: { person: this.id, name: this.name, key: this.tab.publicKey }, paths: ['server'],
            read: async () => { this.reads += 1; await rest(1); return this.vault.whole(this); },
            fits: async (key, name) => !!(await this.tab.meet('server', key, name)),
            changed: async (change) => {
                await this.secret.listed(change);
                for (const one of change.joined) await this.hearsFrom(one.name);
            },
            stands: (names, since) => this.secret.standing(names, since),
            failed: (why) => { this.stopped = why; },
        });
        this.secret = new CallSecret.Secret({
            tab: this.tab,
            send: (data) => this.vault.takes(this, data),
            take: async (what) => {
                this.gave.push(what.number);
                const said = await this.tell({ op: 'secret', kind: 'server', line: LINE, me: this.name, call: CALL,
                    ...what });
                return said.ok;
            },
            left: (n) => { this.tell({ op: 'left', line: LINE, number: n }); },
            held: (n) => { this.held.push(n); this.tell({ op: 'held', line: LINE, number: n }); },
            read: () => { this.list.readNow(); },
            heard: (n) => { this.list.heard(n); },
            changed: () => {},
            stop: (why) => { this.stopped = why; },
        });
        this.pipe('out');
        await this.tell({ op: 'stream', stream: 'out', side: 'send', media: 'audio', line: LINE,
            source: 'microphone', even: false });
    }

    worker(message) {
        if (message.op === 'answer') {
            this.open.get(message.id)(message);
            this.open.delete(message.id);
        } else if (message.op === 'newer') this.secret.newer(message.number);
        else if (message.op === 'paused' || message.op === 'resumed') this.paused = message.op === 'paused';
    }

    tell(message) {
        return new Promise((done) => {
            this.count += 1;
            this.open.set(this.count, done);
            this.scope.onmessage({ data: { ...message, id: this.count } });
        });
    }

    // A stream of frames through the worker: what goes in at ``writer`` comes out in ``out``.
    pipe(stream) {
        const into = new TransformStream();
        const out = [];
        this.frames.set(stream, { writer: into.writable.getWriter(), out });
        this.scope.onrtctransform({ transformer: {
            options: { stream }, readable: into.readable,
            writable: new WritableStream({ write: (frame) => { out.push(new Uint8Array(frame.data)); } }),
        } });
    }

    async hearsFrom(name) {
        if (name === this.name || this.frames.has(name)) return;
        this.pipe(name);
        await this.tell({ op: 'stream', stream: name, side: 'receive', media: 'audio', line: LINE, from: name });
    }

    async through(stream, bytes) {
        const { writer, out } = this.frames.get(stream);
        const before = out.length;
        const had = await this.dealtWith(stream);
        await writer.write({ data: Uint8Array.from(bytes).buffer });
        // Until the worker says that it is through with it, however busy the computer is.
        for (let n = 0; had >= 0 && n < 5000 && await this.dealtWith(stream) === had; n += 1) await rest(1);
        for (let n = 0; n < 6 && out.length === before; n += 1) await rest(1);
        return out.length > before ? out[out.length - 1] : null;
    }

    // How many frames of a stream the worker has sealed, opened or dropped.
    async dealtWith(stream) {
        const one = (await this.tell({ op: 'alive' })).streams[stream];
        return one ? one.sealed + one.opened + Object.values(one.dropped).reduce((sum, n) => sum + n, 0) : -1;
    }

    closes() {
        this.gone = true;
        this.secret.close();
        this.list.close();
    }
}

class Vault {
    constructor() {
        Object.assign(this, {
            n: 0, places: [], everybody: 0, keeper: null, next: null, passed: new Map(), sentAt: 0, owedAt: null,
            asked: new Map(), loneAt: -Infinity, tags: new Map(), log: [], tookOver: 0, since: 0, sent: [],
            change: (tab, event, told) => told, answers: () => null,
        });
    }

    async joins(who) {
        this.everybody += 1;
        const tab = new Tab(this, who, `user-${String(this.everybody).padStart(3, '0')}`);
        await tab.opens();
        this.places.push(tab);
        this.moves([tab], []);
        await tab.list.begin(this.change(tab, 'whole', this.whole(tab)));
        return tab;
    }

    leaves(...tabs) {
        this.places = this.places.filter((p) => !tabs.includes(p));
        tabs.forEach((tab) => tab.closes());
        this.moves([], tabs);
    }

    order() {
        const at = (p) => (this.passed.has(p) ? 1e6 + this.passed.get(p) : this.places.indexOf(p));
        return [...this.places].sort((a, b) => at(a) - at(b));
    }

    // One change with its number: who came, who went, and who is named.
    moves(joined, left) {
        this.n += 1;
        const was = [this.keeper, this.next];
        const order = this.order();
        if (!this.places.includes(this.keeper)) this.keeper = this.places.includes(this.next) ? this.next : order[0];
        if (this.next === this.keeper || !this.places.includes(this.next)) {
            this.next = order.find((p) => p !== this.keeper) || null;
        }
        if (this.owedAt === null || was[0] !== this.keeper) this.owedAt = performance.now();
        const named = [this.keeper, this.next].filter((p) => p && !was.includes(p));
        const told = {
            n: this.n, path: 'server', joined: joined.map((p) => this.person(p)), left: left.map((p) => p.name),
            ...this.named(), keys: this.keysOf(named),
        };
        this.places.filter((p) => !joined.includes(p)).forEach((p) => this.gives(p, 'change', told));
    }

    person(p) { return [p.id, p.who, p.name]; }

    keysOf(places) { return Object.fromEntries(places.map((p) => [p.name, p.tab.publicKey])); }

    named() { return { keeper: this.keeper.name, next: this.next ? this.next.name : null }; }

    whole() {
        return {
            n: this.n, path: 'server', people: this.places.map((p) => this.person(p)), ...this.named(), out: [],
            keys: this.keysOf([this.keeper, this.next].filter(Boolean)),
        };
    }

    // A message of a tab, 2 ms on its way, and its answer as long.
    async takes(tab, data) {
        await rest(2);
        const refused = this.answers(tab, data);
        if (refused) throw refused;
        if (!this.places.includes(tab)) throw { status: 409 };
        this.log.push([tab.who, data.type, data.kind || data.n || '']);
        tab.said.push({ ...data, at: performance.now() });
        this[{ pair: 'pairs', secrets: 'secrets', tag: 'marks', 'no-secret': 'asks' }[data.type]](tab, data);
        await rest(2);
        return { n: this.n };
    }

    pairs(tab, data) {
        const to = this.places.find((p) => p.name === data.to);
        if (!to) throw { status: 409 };
        this.gives(to, 'pair', { ...data, from: tab.name });
    }

    secrets(tab, { n, sealed }) {
        if (tab !== this.keeper) throw { status: 409 };
        this.owedAt = null;
        this.sent.push(n);
        for (const [name, one] of sealed) {
            const to = this.places.find((p) => p.name === name);
            if (to) this.gives(to, 'secret', { n, from: tab.name, sealed: one });
        }
    }

    marks(tab, { n, tag }) {
        if (!this.tags.has(n)) this.tags.set(n, new Map());
        this.tags.get(n).set(tab, tag);
        if (tab === this.keeper) this.owedAt = null;
        const right = this.tags.get(n).get(this.keeper);
        for (const [one, mark] of right ? this.tags.get(n) : []) {
            if (mark === right && one.isOut) this.steps(one, n, 'in');
            if (mark !== right && !one.isOut) {
                this.steps(one, n, 'out');
                this.takesOver();
            }
        }
        if (right && n === this.n && this.places.every((p) => this.tags.get(n).get(p) === right)) {
            this.places.forEach((p) => this.gives(p, 'held', { n }));
        }
    }

    steps(tab, n, step) {
        tab.isOut = step === 'out';
        this.places.forEach((p) => this.gives(p, 'step', { n, name: tab.name, step }));
    }

    asks(tab, { n }) {
        if (n < this.since) return;             // of the keeper before this one, as in app/core/call_list.py
        this.asked.set(tab, n);
        const now = performance.now();
        const silent = this.owedAt !== null && now - this.owedAt >= 2000;
        const all = [...this.asked].filter(([p, at]) => at === n && this.places.includes(p));
        const lone = all.length < 2 && now - this.loneAt >= 30000;
        if (!silent && all.length < 2 && !lone) return;
        if (!silent && lone) this.loneAt = now;
        this.takesOver();
    }

    takesOver() {
        if (this.places.length < 2) return;
        this.passed.set(this.keeper, this.passed.size);
        this.tookOver += 1;
        this.asked.clear();
        this.keeper = this.next;
        this.next = null;
        this.owedAt = null;                     // the new one's first change is this one
        this.moves([], []);
        this.since = this.n;
    }

    // One after another to each tab, and every message as a copy, as over a socket.
    gives(tab, event, message) {
        tab.line = tab.line.then(() => rest(1)).then(() => {
            const told = this.change(tab, event, structuredClone(message));
            if (!told || tab.gone || tab.asleep) return;
            if (event === 'change') tab.list.change(told);
            else if (tab.secret) tab.secret[event](told);
        });
    }

    get agreed() { return this.places.every((p) => p.secret.holds === this.n && p.list.n === this.n); }

    // Until everybody holds the newest secret: how long it took on the page's clock, or null after ``ms``.
    async agree(ms = 20000) {
        const from = performance.now();
        while (!this.agreed) {
            if (performance.now() - from > ms) return null;
            await rest(2);
        }
        return performance.now() - from;
    }

    // One frame of sound of each to all the others.
    async talk(speakers = this.places) {
        const heard = [];
        for (const one of speakers) {
            const sealed = await one.through('out', Array.from({ length: 40 }, (_, i) => i + 1));
            if (!sealed) continue;
            for (const other of this.places) {
                if (other === one || !other.frames.has(one.name)) continue;
                if (await other.through(one.name, sealed)) heard.push(`${one.who}>${other.who}`);
            }
        }
        return heard;
    }
}

module.exports = { Vault, Tab, fast, rest, waits, CallSecret };
