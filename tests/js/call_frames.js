#!/usr/bin/env node
'use strict';

// Runs the frame worker of a call (static/js/call_frames.worker.js) on Node's own WebCrypto and streams, step by step.
// Reads one JSON request on stdin and writes one JSON answer on stdout.
//
//   {"break": "...", "steps": [...]}   ->   {"results": [...]}
//
// Each step gives one result:
//
//   {"do": "tell", "message": {...}}       sends the worker one message and gives its answer. A value {"hex": "..."}
//                                          in it becomes bytes
//   {"do": "attach", "stream": id}         gives the worker the frames of one sender or receiver
//   {"do": "frames", "stream", "data"}     puts these frames (hex) in one after another, each once the worker is done
//                                          with the last: for each, the bytes that came out, or null
//   {"do": "at-once", "streams", "data"}   puts one frame into each of these streams at the same moment
//   {"do": "wait", "ms", "timers"}         moves the worker's clock, and runs its timers that are due (none of them
//                                          with "timers": false, as in a page the browser holds back)
//   {"do": "begin", "stream", "data"}      puts one frame in and stops where the platform seals or opens it
//   {"do": "begin-secret", "message"}      sends a secret, and holds it as its keys are made
//   {"do": "finish"}                       lets what was held go on, and gives what came out, or the answer
//   {"do": "said"}                         what the worker sent by itself since the last time
//   {"do": "asked", "stream"}              how often the worker asked for a whole picture: a receiver asks the sender,
//                                          a sender asks its own camera
//   {"do": "held", "line"}                 the numbers of the secrets a line still holds
//   {"do": "together", "messages"}         sends these messages without waiting for an answer in between
//   {"do": "count-on", "line", "to"}       sets the counters a line seals with, as after that many frames
//   {"do": "uses", "line"}                 what the browser lets each key of a line do: those it seals with, and those
//                                          it opens with
//   {"do": "headers", "read", "write"}     the SFrame headers, alone: hex to [key number, counter] or null, and back
//   {"do": "sframe", ...}                  one SFrame frame from a base key, sealed and opened
//
// "break" makes the platform wrong before the worker sees it: "encrypt throws", "encrypt fails once", "encrypt lies",
// "decrypt accepts", "nothing else covered" (sealing and opening both leave out what the tag must also cover), "keys
// fail once" (the first key cannot be made).

const { webcrypto } = require('crypto');
const realNow = performance.now.bind(performance);
const pause = ms => new Promise(done => { setImmediate(() => realTimeout(done, ms)); });
const realTimeout = setTimeout;

const clock = { now: 1000, timers: [] };
Object.defineProperty(performance, 'now', { value: () => clock.now, configurable: true });
globalThis.setTimeout = (run, ms) => { clock.timers.push({ at: clock.now + ms, run }); };

const gate = { shut: null, begun: null };
function hold() {
    for (const name of ['encrypt', 'decrypt', 'deriveBits']) {
        const real = webcrypto.subtle[name].bind(webcrypto.subtle);
        Object.defineProperty(webcrypto.subtle, name, {
            configurable: true,
            value: async (...all) => {
                const shut = gate.shut && gate.shut.on.includes(name) ? gate.shut : null;
                const made = await real(...all);
                if (shut) {
                    shut.reached();
                    await shut.opened;
                }
                return made;
            },
        });
    }
}

const hex = bytes => Buffer.from(bytes).toString('hex');
const raw = text => new Uint8Array(Buffer.from(text, 'hex')).slice();

function broken(how) {
    if (!how) return;
    const subtle = webcrypto.subtle;
    const real = { encrypt: subtle.encrypt.bind(subtle), decrypt: subtle.decrypt.bind(subtle) };
    const put = (name, value) => Object.defineProperty(subtle, name, { value, configurable: true });
    if (how === 'encrypt throws') put('encrypt', async () => { throw new Error('no'); });
    let failed = false;
    if (how === 'encrypt fails once') put('encrypt', async (...all) => {
        if (failed) return real.encrypt(...all);
        failed = true;
        throw new Error('no');
    });
    if (how === 'encrypt lies') put('encrypt', async (a, k, data) => {
        const out = new Uint8Array(data.byteLength + 16);
        out.set(new Uint8Array(data));
        return out.buffer;
    });
    if (how === 'decrypt accepts') put('decrypt', async (a, k, data) => real.decrypt(a, k, data)
        .catch(() => data.slice(0, data.byteLength - 16)));
    if (how === 'nothing else covered') {
        const less = ({ additionalData, ...rest }) => rest;
        put('encrypt', (a, k, data) => real.encrypt(less(a), k, data));
        put('decrypt', (a, k, data) => real.decrypt(less(a), k, data));
    }
    if (how === 'keys fail once') {
        const derive = subtle.deriveBits.bind(subtle);
        put('deriveBits', async (...all) => {
            if (failed) return derive(...all);
            failed = true;
            throw new Error('no');
        });
    }
    const known = ['encrypt throws', 'encrypt fails once', 'encrypt lies', 'decrypt accepts', 'nothing else covered',
        'keys fail once'];
    if (!known.includes(how)) {
        throw new Error('unknown ' + how);
    }
}

async function main(request) {
    broken(request.break);
    hold();
    const CallFrames = require('../../static/js/call_frames.worker.js');
    const said = [];
    const answers = new Map();
    const scope = {
        postMessage(message) {
            if (message.op === 'answer') answers.get(message.id)(message);
            else said.push(message);
        },
    };
    const frames = CallFrames.start(scope);
    const streams = new Map();
    let asks = 0;

    const tell = message => new Promise(done => {
        const id = ++asks;
        answers.set(id, answer => {
            const { op, id: _, ...rest } = answer;
            done(rest);
        });
        const real = Object.fromEntries(Object.entries(message).map(([name, value]) => (
            [name, value && value.hex !== undefined ? raw(value.hex) : value])));
        tell.last = real;
        scope.onmessage({ data: { ...real, id } });
    });
    const seen = async id => {
        const counts = ((await tell({ op: 'alive' })).streams || {})[id];
        return counts ? counts.sealed + counts.opened + Object.values(counts.dropped).reduce((a, b) => a + b, 0) : null;
    };

    const receives = id => frames.streams.get(id).side === 'receive';
    function attach(id) {
        const stream = { asked: 0, out: [] };
        const readable = new ReadableStream({ start(controller) { stream.put = frame => controller.enqueue(frame); } });
        const writable = new WritableStream({ write(frame) { stream.out.push(frame); } });
        streams.set(id, stream);
        scope.onrtctransform({
            transformer: {
                options: { stream: id }, readable, writable,
                // As in a browser: each has one of the two, and the other one refuses.
                sendKeyFrameRequest: async () => {
                    if (!receives(id)) throw new Error('not a receiver');
                    stream.asked += 1;
                },
                generateKeyFrame: async () => {
                    if (receives(id)) throw new Error('not a sender');
                    stream.asked += 1;
                },
            },
        });
    }
    async function put(id, data) {
        const stream = streams.get(id);
        const before = await seen(id);
        const frame = { data: raw(data).buffer };
        stream.put(frame);
        const until = realNow() + 5000;
        for (;;) {
            await pause(0);
            const now = await seen(id);
            if (now === null) { await pause(20); break; }
            if (now > before) { await pause(0); break; }
            if (realNow() > until) throw new Error('the worker did not finish a frame of ' + id);
        }
        return stream.out.includes(frame) ? hex(new Uint8Array(frame.data)) : null;
    }

    /** Starts something, and holds it at the first of these steps of the browser's cryptography. */
    async function begin(on, run) {
        const shut = { on };
        shut.opened = new Promise(done => { shut.open = done; });
        const there = new Promise(done => { shut.reached = done; });
        gate.shut = shut;
        gate.begun = run();
        await there;
        gate.shut = null;
        gate.release = shut.open;
        return true;
    }

    const steps = {
        tell: async step => tell(step.message),
        attach: step => { attach(step.stream); return true; },
        async frames(step) {
            const out = [];
            for (const data of step.data) out.push(await put(step.stream, data));
            return out;
        },
        // Handed over by the browser, and not waited for: what of them came through in the end is said by 'went'.
        async hand(step) {
            for (const data of step.data) streams.get(step.stream).put({ data: raw(data).buffer });
            for (let n = 0; n < 5; n += 1) await pause(0);
            return true;
        },
        went: async step => {
            for (let n = 0; n < 20; n += 1) await pause(1);
            return streams.get(step.stream).out.map(frame => hex(new Uint8Array(frame.data)));
        },
        'at-once': step => Promise.all(step.streams.map(id => put(id, step.data))),
        wait(step) {
            clock.now += step.ms;
            const due = clock.timers.filter(timer => timer.at <= clock.now);
            clock.timers = clock.timers.filter(timer => timer.at > clock.now);
            if (step.timers !== false) for (const timer of due) timer.run();
            return true;
        },
        begin: step => begin(['encrypt', 'decrypt'], () => put(step.stream, step.data)),
        'begin-secret': step => begin(['deriveBits'], () => tell(step.message)),
        finish() {
            gate.release();
            return gate.begun;
        },
        said: () => said.splice(0),
        asked: step => streams.get(step.stream).asked,
        together: step => Promise.all(step.messages.map(tell)),
        'count-on': step => {
            for (const key of frames.lines.get(step.line).held.at(-1).sending) key.next = step.to;
            return true;
        },
        uses: async step => {
            const held = frames.lines.get(step.line).held.at(-1);
            const opens = await Promise.all(held.hearing.values());
            return { sealing: held.sending.map(key => key.key.usages), opening: opens.map(key => key.key.usages) };
        },
        held: step => (frames.lines.has(step.line) ? frames.lines.get(step.line).held.map(held => held.number) : null),
        'secret-after': () => hex(tell.last.secret),
        readable: async step => {
            const key = await CallFrames.frameKey(raw(step.base), step.number, 'encrypt');
            return webcrypto.subtle.exportKey('raw', key.key).then(() => true, () => false);
        },
        headers: step => ({
            read: step.read.map(data => {
                const got = CallFrames.readHeader(raw(data));
                return got && [String(got.keyNumber), String(got.counter), got.length];
            }),
            write: step.write.map(([key, counter]) => {
                try {
                    return hex(CallFrames.writeHeader(Number(key), Number(counter)));
                } catch (e) {
                    return null;
                }
            }),
        }),
        async sframe(step) {
            const key = await CallFrames.frameKey(raw(step.base), step.number, 'encrypt');
            const opener = await CallFrames.frameKey(raw(step.base), step.number, 'decrypt');
            const sealed = await CallFrames.sealWith(key, step.counter, raw(step.plain), raw(step.metadata));
            const given = raw(step.sealed);
            const opened = await CallFrames.openWith(opener, CallFrames.readHeader(given), given, raw(step.metadata))
                .then(hex, () => null);
            return { salt: hex(key.salt), sealed: hex(sealed), opened };
        },
    };
    const results = [];
    for (const step of request.steps) results.push(await steps[step.do](step));
    return { results };
}

let input = '';
process.stdin.on('data', part => { input += part; });
process.stdin.on('end', () => {
    main(JSON.parse(input)).then(answer => {
        // Ended only once all of it is written: a pipe takes a long answer in parts.
        process.stdout.write(JSON.stringify(answer), () => process.exit(0));
    }, error => {
        process.stderr.write(String(error && error.stack || error));
        process.exit(1);
    });
});
