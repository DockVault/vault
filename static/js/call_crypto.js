/**
 * Encrypted calls: what a page needs around its connections, for calls between two (static/js/calls.js) and made so
 * that group calls can use it too.
 *
 * The keys come from static/js/call_keys.js, the frames are sealed and opened by static/js/call_frames.worker.js. This
 * file joins the two to the browser's connections, and holds the rules that must never bend in one place:
 *
 * - Nothing is sent before the worker is in the way. A connection is made with senders that carry nothing. Each sender
 *   and receiver gets its transform at once, and Link.put, the one function that gives a sender a track, does so only
 *   on a sender with that transform, and only once the worker has the connection's secret.
 * - A connection has one line of sound, one of pictures and one of data, in this order. A session text with anything
 *   else, another codec than Opus and VP8 included, is refused before the browser sees it (fits).
 * - How loud a person speaks does not go along in a header that others on the way can read (taken).
 * - What arrives is played only once a frame of it opened, and is a camera or a screen by what its seal says.
 * - Every two seconds the browser's count of what it sent is held against the worker's count of what came to it, and
 *   the worker is asked for a sign of life. If the browser sent more, or the worker is silent twice, every track comes
 *   off and the call ends.
 *
 * There is no other kind of call. A page that cannot make one like this makes none and says why: lacks() for what is
 * known at once (a file that is missing, a browser that has no way to put a worker in front of what it sends), and
 * whyNot() after everything a call needs was loaded and tried.
 */
(function () {
    'use strict';

    const VERSION = 1;                                              // of the calls' encryption, said to the vault
    const WORKER = '/static/js/call_frames.worker.js?h=d9421ee048fcd018';
    const WRITTEN_FOR = Object.freeze({ format: 1, messages: 1 });  // of the worker's file

    // How often the counts are compared and the worker is asked for a sign of life, and how long its answer may take.
    // Two answers missed end the call: the tracks are off within six seconds of the worker's last sign.
    const BEAT_MS = 2000;
    const ANSWER_MS = 1500;
    const END_MS = 1000;       // the worker has dropped its keys, and is ended so much later
    const MISSED_AT_MOST = 2;
    // What the page wants sent and does not get on its way is tried again at every beat, and the browser's count is
    // asked for again. After so many beats in a row without it the call ends: nobody speaks for long to somebody who
    // hears nothing, and no call goes on for long without its counts.
    const BEHIND_AT_MOST = 4;
    // A browser counts a picture as sent when it was made, a moment before the worker has it. So numbers that do not
    // fit are looked at again soon: with a picture on its way they fit at one of the next looks, and after one that
    // went past the worker they never do again. After so many looks that show more than the worker ever had, the call
    // ends with an alarm. Where the page is too slow to tell, it ends after this time, and so many looks at least, as
    // for a worker that does not answer. Every beat compares again, for as long as the call lasts.
    const LOOKS = 8;
    const LOOK_MS = 150;
    const DOUBT_MS = 10000;
    const DOUBT_LOOKS = 4;
    // Sound past the worker shows at some looks only. What was seen counts until so many looks in a row have fitted.
    const FORGETS = 100;
    // The last pictures of a line that is to end: how often they are looked for, for how long none may have come, which
    // is also four times what the browser needs for one, and when a device is too slow for this. On a very busy machine
    // Firefox was seen to count one more after 132 ms without any. The first pictures of a line take the browser
    // longest, and nothing is known yet of how long it needs: such a line waits longer.
    const EMPTY_LOOK_MS = 50;
    const EMPTY_QUIET_MS = 500;
    const EMPTY_YOUNG = 5;
    const EMPTY_YOUNG_MS = 2000;
    const EMPTY_MS = 8000;
    // Until the browser has counted anew it is asked again after this pause, and not more often than this.
    const COUNT_MS = 10;
    const COUNTS_AT_MOST = 20;
    // A timer this late was held up by a page that slept, and says nothing about the worker.
    const LATE_MS = 1000;
    // The first answer waits for the file, over whatever network there is. While a connection is made nothing is sent
    // yet, so there is time as well: a busy device is slowest then, and a worker that is gone is noticed by the beat.
    const TRY_MS = 8000;

    // A check whose other pages do not answer in this time is over, without a number.
    const CHECK_MS = 10000;
    // Steps kept of a round that this page has not heard of yet.
    const EARLY_AT_MOST = 100;

    const UNSUPPORTED = "This browser can't make encrypted calls. Use Chrome or Edge 141, Firefox 142 or Safari 15.4, "
        + 'or newer. You can still chat here.';
    const OLD_PAGE = 'This page is from before the update. Reload it, then call.';
    const NO_FILE = 'Calls cannot start: a file is missing. Tell your administrator.';

    /** The one place where the page asks for the cryptography its keys need: the object that static/js/call_keys.js
     *  describes at its top (static/js/call_primitives.js), or null where its file did not load. */
    function primitives() {
        return window.CallPrimitives || null;
    }

    /** Loads what the keys need and has it check itself: null, or why no call can be made with it, in the words the
     *  page has for that. */
    async function notReady() {
        try {
            await primitives().ready();
            return null;
        } catch (e) {
            return e && e.isCryptoError === true && typeof safeMessageForCode === 'function'
                ? safeMessageForCode(e.code, 'call') : NO_FILE;
        }
    }

    /** Asked of the browser's own types: where a transform is not supported, setting one is taken without a word. */
    function browserCan() {
        const has = (type, name) => typeof type === 'function' && name in type.prototype;
        // Firefox has it since 117, and could freeze a call before 142.
        const firefox = (navigator.userAgent || '').match(/\bFirefox\/(\d+)/);
        return typeof window.RTCRtpScriptTransform === 'function' && typeof window.Worker === 'function'
            && has(window.RTCRtpSender, 'transform') && has(window.RTCRtpReceiver, 'transform')
            && has(window.RTCRtpTransceiver, 'setCodecPreferences') && has(window.RTCCertificate, 'getFingerprints')
            && typeof window.RTCPeerConnection.generateCertificate === 'function'
            && !(firefox && Number(firefox[1]) < 142);
    }

    /** Why this page makes no call at all, in words for the person, or null: what is known without loading anything. */
    function lacks() {
        if (typeof CallKeys !== 'object' || !primitives()) return NO_FILE;
        return browserCan() ? null : UNSUPPORTED;
    }

    /** Why no encrypted call can be made here, in words for the person. */
    class CannotCall extends Error {}

    // ---------------------------------------------------------------- session texts

    const CODECS = Object.freeze({ audio: ['opus'], video: ['vp8', 'rtx'] });

    /** The parts of a session text, one for each of its m lines: [{ kind, media, lines }]. Null for a text that a
     *  browser might cut into lines in another way. */
    function partsOf(sdp) {
        if (typeof sdp !== 'string' || /\r(?!\n)|[\0\u2028\u2029]/.test(sdp)) return null;
        const parts = [];
        for (const line of sdp.split(/\r?\n/)) {
            if (/^\s*m\s*=/i.test(line)) parts.push({ kind: line.slice(2).split(' ')[0], media: line, lines: [] });
            else if (parts.length) parts[parts.length - 1].lines.push(line);
        }
        return parts;
    }

    /** Whether a part lists only codecs a call uses, each by its name: a number without one has a meaning of its
     *  own. */
    function codecsFit({ kind, media, lines }) {
        const listed = media.split(' ').slice(3);
        const named = lines.map((line) => line.match(/^a=rtpmap:(\d+) ([^/\s]+)\//)).filter(Boolean);
        return listed.length > 0 && listed.every((number) => named.some((one) => one[1] === number))
            && named.every((one) => CODECS[kind].includes(one[2].toLowerCase()));
    }

    /** Whether a session text says what a call has and no more: one line of sound, one of pictures, one of data, in
     *  this order, and each picture sent once. */
    function fits(sdp) {
        const parts = partsOf(sdp);
        return !!parts && parts.map((p) => p.kind).join() === 'audio,video,application'
            && parts.every((p) => p.kind === 'application' || codecsFit(p))
            && !parts.some((p) => p.lines.some((line) => /^a=(simulcast|rid):/i.test(line)));
    }

    /** The other side's text, asking for sound in frames of one size: the parameters of a text say what its writer
     *  likes to receive. Some browsers make them so; for the others the worker fills the frames up. */
    function evenSound(sdp) {
        const sound = (partsOf(sdp) || []).find((p) => p.kind === 'audio');
        const map = sound && sound.lines.map((l) => l.match(/^a=rtpmap:(\d+) opus\//i)).find(Boolean);
        if (!map) return sdp;
        const own = `a=fmtp:${map[1]} `;
        const kept = (sound.lines.find((l) => l.startsWith(own)) || own).slice(own.length).split(';')
            .map((one) => one.trim())
            .filter((one) => one && !/^(cbr|maxaveragebitrate|usedtx)=/i.test(one));
        const said = own + kept.concat('cbr=1', 'maxaveragebitrate=32000').join(';');
        return sdp.split('\n').filter((l) => !l.startsWith(own))
            .flatMap((l) => (l.trimEnd() === map.input ? [l, said + (l.endsWith('\r') ? '\r' : '')] : [l]))
            .join('\n');
    }

    /** The other side's text without the header that says how loud each packet of sound is. Browsers offer it, and it
     *  goes outside our seal and outside the encryption of the connection: whoever passes the packets on could read
     *  from it who speaks when, and how. A browser sends only headers that the other side's text names. */
    function withoutLoudness(sdp) {
        return sdp.split('\n').filter((l) => !/^\s*a\s*=\s*extmap\b.*audio-level/i.test(l)).join('\n');
    }

    /** The other side's text without lines about codecs it does not list. Firefox (seen in 153) leaves the codecs a
     *  call does not use out of the list, but goes on saying what it can do with them; Chromium takes no such text. */
    function withoutStrays(sdp) {
        let listed = null;
        return sdp.split('\n').filter((line) => {
            if (line.startsWith('m=')) listed = /^m=(audio|video) /.test(line) && line.trim().split(' ').slice(3);
            const about = listed && line.match(/^a=(?:rtpmap|fmtp|rtcp-fb):(\d+)\s/);
            return !about || listed.includes(about[1]);
        }).join('\n');
    }

    /** The other side's text, once it fits, as the browser is to get it: every one, also of a later offer or answer. */
    function taken(sdp) { return evenSound(withoutLoudness(withoutStrays(sdp))); }

    /** Whether the browser's own description of the connection still says frames of one size. */
    function saysEven(pc) {
        const said = pc.currentRemoteDescription || pc.remoteDescription;
        const sound = ((said && partsOf(said.sdp)) || []).find((p) => p.kind === 'audio');
        return !!sound && sound.lines.some((l) => /^a=fmtp:\d+ (.*;)?\s*cbr=1\s*(;|$)/i.test(l));
    }

    /** Only the codecs of a call are offered and agreed to. */
    function preferCodecs(transceiver, kind) {
        const can = RTCRtpReceiver.getCapabilities(kind);
        transceiver.setCodecPreferences(((can && can.codecs) || [])
            .filter((c) => CODECS[kind].includes(c.mimeType.split('/')[1].toLowerCase())));
    }

    // ---------------------------------------------------------------- the worker

    /** The worker of one call, and the answers it owes. */
    class Frames {
        constructor(on) {
            this.on = on;
            this.open = new Map();      // id of a message without an answer yet -> what takes the answer
            this.count = 0;
            this.stopped = false;
            this.worker = new Worker(WORKER);
            this.worker.onmessage = ({ data }) => {
                if (!data || this.stopped) return;
                if (data.op !== 'answer') { this.on.said(data); return; }
                const take = this.open.get(data.id);
                this.open.delete(data.id);
                if (take) take(data);
            };
            // It did not load, or something in it broke: nothing it says counts any more.
            this.worker.onerror = (e) => {
                if (e && e.preventDefault) e.preventDefault();
                if (!this.stopped) this.on.broke();
            };
        }

        /** The worker's answer; null when none came in this time or the worker is gone. */
        tell(message, ms = ANSWER_MS, move = []) {
            if (this.stopped) return Promise.resolve(null);
            return new Promise((done) => {
                const id = ++this.count;
                let timer = null;
                const wait = (again) => {
                    const from = performance.now();
                    timer = setTimeout(() => {
                        // The page slept: the answer may be waiting behind this timer.
                        if (!again && performance.now() - from > ms + LATE_MS) { wait(true); return; }
                        this.open.delete(id);
                        done(null);
                    }, ms);
                };
                this.open.set(id, (answer) => { clearTimeout(timer); done(answer); });
                wait(false);
                this.worker.postMessage({ ...message, id }, move);
            });
        }

        /** ``closed``: a promise for the end of the connections, for a page that has to wait for it. */
        stop(closed = null) {
            if (this.stopped) return;
            this.stopped = true;
            // The keys go now and nothing passes any more. The worker itself is ended a moment after the connections:
            // cut off while the browser still hands it frames, Firefox now and then writes an error of its own into the
            // page's log.
            this.worker.postMessage({ op: 'end', id: ++this.count });
            const ends = () => { setTimeout(() => this.worker.terminate(), END_MS); };
            Promise.resolve(closed).then(ends, ends);
            const open = Array.from(this.open.values());
            this.open.clear();
            open.forEach((take) => take(null));
        }
    }

    // ---------------------------------------------------------------- one connection

    /** Whether the browser sent more on this line than the worker had by these counts of it. The browser counts sound
     *  once the worker let it out, and a picture before the worker has it. */
    function past(line, streams) {
        const had = streams[line.stream];
        return line.n > ((had && had[line.media === 'audio' ? 'bytes' : 'came']) || 0);
    }

    /** What the looks at one connection's numbers have shown so far. */
    class Doubts {
        constructor() { Object.assign(this, { open: false, from: 0, looks: 0, more: 0, sound: 0, fine: 0 }); }

        /** One look: what the browser sent on each line ([{ stream, media, n, before }], ``before`` with the worker's
         *  counts from the moment the browser was asked), and the worker's counts from after it had answered. Gives why
         *  the call must end, or null. */
        look(sent, after) {
            const more = sent.filter((line) => past(line, after));
            const sound = more.some((line) => line.media === 'audio');
            // Sound on its way from the worker can hide a little that went past it, at most looks when the device is
            // slow: one look that fits proves nothing of it.
            this.sound = sound ? this.sound + 1 : this.sound;
            // Every picture the browser had counted had come when it was asked: none went another way.
            if (sound || sent.some((line) => line.media === 'video' && past(line, line.before))) {
                this.fine = 0;
                return this.none(more.length > 0);
            }
            this.open = false;
            this.fine += 1;
            if (this.fine >= FORGETS) this.sound = 0;
            return null;
        }

        /** One look without numbers that fit; ``more``: the browser sent more than the worker had by then. Without
         *  numbers at all it says nothing, but a doubt stays one. */
        none(more = null) {
            if (more === null && !this.open) return null;
            if (!this.open) Object.assign(this, { open: true, from: performance.now(), looks: 0, more: 0 });
            this.looks += 1;
            if (more) this.more += 1;
            if (Math.max(this.more, this.sound) >= LOOKS) return 'alarm';
            return this.looks >= DOUBT_LOOKS && performance.now() - this.from >= DOUBT_MS ? 'worker' : null;
        }
    }

    /** For how many ms no picture of this sender may have come before its line ends. ``on``: whether a track was on
     *  it. */
    async function quietFor(sender, on) {
        let made = 0;
        let ms = 0;                     // what the browser needed for each picture
        (await sender.getStats()).forEach((s) => {
            if (s.type !== 'outbound-rtp' || !s.framesEncoded) return;
            made = Math.max(made, s.framesEncoded);
            ms = Math.max(ms, 1000 * (s.totalEncodeTime || 0) / s.framesEncoded);
        });
        return Math.max((made || on) && made < EMPTY_YOUNG ? EMPTY_YOUNG_MS : EMPTY_QUIET_MS, 4 * ms);
    }

    /** Turns the pictures of a sender on or off. With its track taken off alone, Firefox goes on sending the last one,
     *  once a second. */
    async function shows(sender, on) {
        const all = sender.getParameters();
        const other = (all.encodings || []).filter((one) => (one.active !== false) !== on);
        other.forEach((one) => { one.active = on; });
        if (other.length) await sender.setParameters(all);
    }

    let links = 0;

    /** One direct connection to one other tab, whose sound and pictures go through the call's worker. */
    class Link {
        constructor(seal, pc) {
            this.seal = seal;
            this.pc = pc;
            links += 1;
            this.line = `line ${links}`;
            this.carried = new Map();       // 'audio' and 'video' -> what carries it
            this.wants = {};                // the same -> { track, source } as the page wants it sent
            this.peer = null;               // the other tab's key name
            this.has = false;               // whether the worker has this connection's secret
            this.flows = false;             // whether tracks may go on
            this.over = false;
            this.turns = Promise.resolve();
            this.heard = { opened: 0, dropped: 0, bad: 0 };
            this.late = 0;                  // beats in a row at which something wanted was not on its way
            this.blind = 0;                 // beats in a row at which the browser did not say what it sent
        }

        stream(kind, side) { return `${this.line} ${side} ${kind}`; }

        /** Puts the worker on both directions of every line the connection has. False when these are not one of sound
         *  and one of pictures, or not the ones from before: then nothing may go over this connection. Also false when
         *  the worker does not take them, and the call is told that itself. */
        async carry() {
            const all = this.pc.getTransceivers();
            const kinds = all.map((t) => t.receiver.track.kind);
            if (this.over || all.length !== 2 || kinds.join() !== 'audio,video') return false;
            const waits = [];
            for (const [i, kind] of kinds.entries()) {
                const transceiver = all[i];
                const { sender, receiver } = transceiver;
                const had = this.carried.get(kind);
                if (had) {
                    if (had.transceiver !== transceiver || !this.through(had)) return false;
                    continue;
                }
                if (sender.track) return false;
                const { worker } = this.seal.frames;
                const out = new RTCRtpScriptTransform(worker, { stream: this.stream(kind, 'send') });
                const into = new RTCRtpScriptTransform(worker, { stream: this.stream(kind, 'receive') });
                sender.transform = out;
                receiver.transform = into;
                preferCodecs(transceiver, kind);
                // ``now``: what of ``wants`` its sender has. ``source`` and ``even``: what the worker goes by,
                // undefined while that is not known.
                this.carried.set(kind, { transceiver, out, into, now: null, source: undefined, even: undefined });
                waits.push(this.sends(kind, null, TRY_MS), this.receives(kind));
            }
            const took = (await Promise.all(waits)).every(Boolean);
            if (!took && !this.over) this.seal.trouble('worker');
            return took && !this.over;
        }

        through({ transceiver, out, into }) {
            return transceiver.sender.transform === out && transceiver.receiver.transform === into;
        }

        async told(message, ms, move) {
            const answer = await this.seal.frames.tell(message, ms, move);
            return !!answer && answer.ok;
        }

        /** Whether the browser agreed to sound in frames of one size. */
        evenly(kind) { return kind === 'audio' && saysEven(this.pc); }

        async sends(kind, source, ms = ANSWER_MS) {
            const it = this.carried.get(kind);
            const even = this.evenly(kind);
            it.source = undefined;
            const took = await this.told({
                op: 'stream', stream: this.stream(kind, 'send'), side: 'send', media: kind, line: this.line,
                source, even,
            }, ms);
            if (took) Object.assign(it, { source, even });
            return took;
        }

        receives(kind) {
            return this.told({
                op: 'stream', stream: this.stream(kind, 'receive'), side: 'receive', media: kind,
                line: this.peer ? this.line : null, from: this.peer,
            }, TRY_MS);
        }

        /** The secret of this connection, and the name of the tab it is shared with. False when the worker did not
         *  take it. */
        async unlock(secret, peer) {
            this.peer = peer;
            const told = await Promise.all(Array.from(this.carried.keys(), (kind) => this.receives(kind)));
            this.has = await this.told({
                op: 'secret', kind: 'direct', line: this.line, secret, me: this.seal.tab.name, peer,
            }, TRY_MS, [secret.buffer]) && told.every(Boolean) && !this.over;
            return this.has;
        }

        /** Both texts stand and the worker has the secret: what the page wants sent is sent from here on. */
        async flow() {
            if (!this.has || this.over) return;
            this.flows = true;
            await Promise.all(Object.keys(this.wants).map((kind) => this.settle(kind)));
        }

        /** What is sent on this line from now on: a track and what it shows ('microphone', 'camera', 'screen'), or
         *  null. The only way a track gets on a sender of an encrypted call. */
        put(kind, track, source) {
            this.wants[kind] = { track: track || null, source: track ? source : null };
            return this.settle(kind);
        }

        /** Whether the page's last wish for this line is on its sender, and the worker goes by it. Nothing is to be on
         *  a line that was emptied to end, until it is to send again. */
        stands(kind) {
            const want = this.wants[kind];
            const it = this.carried.get(kind);
            return !want || !it || (it.emptied && it.transceiver.direction === 'recvonly')
                || (it.now === want && this.known(kind, want.source));
        }

        known(kind, source) {
            const it = this.carried.get(kind);
            return it.source === source && it.even === this.evenly(kind);
        }

        /** Takes one line to where the page wants it. An answer of the worker that does not come leaves it on the way
         *  there: the next beat goes on from that point. */
        settle(kind) {
            const done = this.turns.then(async () => {
                if (!this.flows || this.over || this.stands(kind)) return;
                const want = this.wants[kind];
                const it = this.carried.get(kind);
                const { sender } = it.transceiver;
                if (!this.through(it)) { this.seal.trouble('alarm'); return; }
                if (it.now !== want) {
                    // Another source has another key: until the worker knows of it, nothing leaves. What is to end ends
                    // at once, whether or not the worker answers.
                    const other = want.track && it.source !== null && it.source !== want.source;
                    if (other && !await this.sends(kind, null)) return;
                    if (this.over) return;
                    await sender.replaceTrack(want.track);
                    if (this.over) { sender.replaceTrack(null).catch(() => {}); return; }
                    if (want.track) await shows(sender, true);
                    it.now = want;
                }
                // The source of the track that is on, also when the page wants another one by now.
                if (!this.known(kind, want.source)) await this.sends(kind, want.source);
            });
            this.turns = done.catch(() => {});
            return done;
        }

        /** Ends a line of pictures: its track comes off, what was made of it goes to the worker, and only then it is to
         *  send no more. All in one turn: a beat that puts the track back on in between has pictures made that the
         *  browser counts and throws away. If the line is to send again, the next beat puts the track back on. */
        empties(kind) {
            this.turns = this.turns.then(async () => {
                const it = this.carried.get(kind);
                if (this.over || !it) return;
                it.now = null;
                await this.seal.empties(this, it.transceiver.sender, this.stream(kind, 'send'));
                it.emptied = true;
                it.transceiver.direction = 'recvonly';
            }).catch(() => {});
            return this.turns;
        }

        /** One beat: tries again whatever is wanted and is not on its way. True when that, or the browser's own count
         *  (``sent``, null when it said none), has not come for too many beats. */
        behind(sent) {
            const late = this.flows ? Array.from(this.carried.keys()).filter((kind) => !this.stands(kind)) : [];
            this.late = late.length ? this.late + 1 : 0;
            this.blind = sent ? 0 : this.blind + 1;
            late.forEach((kind) => { this.settle(kind).catch(() => {}); });
            return Math.max(this.late, this.blind) >= BEHIND_AT_MOST;
        }

        /** Whether what the browser agreed to is what a call uses. A browser that does not say is not judged. */
        agreed() {
            const codecsOf = (end) => {
                try { return end.getParameters().codecs || []; } catch (_) { return []; }
            };
            return Array.from(this.carried).every(([kind, { transceiver }]) => (
                [transceiver.sender, transceiver.receiver].flatMap(codecsOf)
                    .every((c) => CODECS[kind].includes(String(c.mimeType).split('/').pop().toLowerCase()))));
        }

        /** What the browser says it sent on each line, and when it counted it (``at``): of the sound its bytes, without
         *  what was sent again, and of the pictures how many. Null when it says nothing in time. The browser is asked
         *  before this returns. */
        async sent() {
            let timer = null;
            const late = new Promise((done) => { timer = setTimeout(() => done(null), ANSWER_MS); });
            const read = (async () => this.pc.getStats())().catch(() => null);
            const report = await Promise.race([read, late]);
            clearTimeout(timer);
            if (!report) return null;
            const out = { audio: 0, video: 0 };
            let at = null;
            report.forEach((s) => {
                if (s.type !== 'outbound-rtp') return;
                at = s.timestamp;
                if (s.kind === 'audio') out.audio += (s.bytesSent || 0) - (s.retransmittedBytesSent || 0);
                else if (s.kind === 'video') out.video += s.framesSent || 0;
            });
            return Object.keys(out)
                .map((kind) => ({ stream: this.stream(kind, 'send'), media: kind, n: out[kind], at }));
        }

        /** How many readings in a row sound came of which nothing opened. */
        deaf(streams) {
            const sound = streams[this.stream('audio', 'receive')];
            if (!sound || !this.has) return 0;
            const dropped = Object.entries(sound.dropped)
                .reduce((sum, [why, n]) => (['empty', 'repeat', 'old'].includes(why) ? sum : sum + n), 0);
            const was = this.heard;
            const bad = sound.opened === was.opened && dropped > was.dropped;
            this.heard = { opened: sound.opened, dropped, bad: bad ? was.bad + 1 : 0 };
            return this.heard.bad;
        }

        /** Nothing more goes out on this connection, whether or not the worker still answers. */
        quiet() {
            this.over = true;
            for (const { transceiver } of this.carried.values()) {
                try { transceiver.sender.replaceTrack(null).catch(() => {}); } catch (_) { /* closed */ }
            }
        }

        /** This connection is replaced by another one, in the same call. */
        close() {
            this.quiet();
            this.seal.links.delete(this);
            const { frames } = this.seal;
            frames.tell({ op: 'forget', line: this.line });
            for (const kind of this.carried.keys()) {
                for (const side of ['send', 'receive']) frames.tell({ op: 'forget', stream: this.stream(kind, side) });
            }
        }
    }

    // ---------------------------------------------------------------- one call

    /** What this tab has for one encrypted call: its worker, its key pair, its connections. ``on`` is the call's:
     *  opened(link, kind, source) as a stream opens or changes what it shows, deaf(link, times) with each reading, and
     *  trouble(why) with 'worker' or 'alarm': the tracks are off already, the call must end. */
    class Seal {
        /** With the worker and the cryptography of the keys loaded and tried. Throws CannotCall, with the words for the
         *  person, when either is no use. */
        static async make(on) {
            const why = lacks();
            if (why) throw new CannotCall(why);
            const seal = new Seal();
            Object.assign(seal, {
                on: on || {}, links: new Set(), tab: null, over: false, missed: 0, timer: null, came: new Map(),
                slow: 0,
            });
            let broke = null;
            const broken = new Promise((done) => { broke = () => done(null); });
            seal.frames = new Frames({
                said: (message) => seal.said(message),
                broke: () => { broke(); if (seal.timer) seal.trouble('worker'); },
            });
            const [answer, unready] = await Promise.all([
                Promise.race([seal.frames.tell({ op: 'try', ...WRITTEN_FOR }, TRY_MS), broken]), notReady(),
            ]);
            const ours = answer && Object.keys(WRITTEN_FOR).every((what) => answer[what] === WRITTEN_FOR[what]);
            if (!answer || !answer.ok || !ours || unready) {
                seal.frames.stop();
                throw new CannotCall((answer && !ours && OLD_PAGE) || unready || NO_FILE);
            }
            seal.timer = setInterval(() => { seal.beat(); }, BEAT_MS);
            return seal;
        }

        /** This tab's key pair for this call; null when the call was over meanwhile. */
        async join(call) {
            const tab = await CallKeys.join(primitives(), call);
            if (this.over) { tab.leave().catch(() => {}); return null; }
            this.tab = tab;
            return tab;
        }

        /** A certificate for one connection, and its fingerprint as the keys take it. */
        async certificate() {
            const certificate = await RTCPeerConnection.generateCertificate({ name: 'ECDSA', namedCurve: 'P-256' });
            const fingerprint = certificate.getFingerprints()
                .map((f) => CallKeys.fingerprintOf(`${f.algorithm} ${f.value}`)).find(Boolean);
            if (!fingerprint) throw new Error('a certificate without a fingerprint');
            return { certificate, fingerprint };
        }

        link(pc) {
            const link = new Link(this, pc);
            this.links.add(link);
            return link;
        }

        said(message) {
            if (message.op !== 'opened') {
                // About a line for the whole call: the media room's (media_room.js).
                this.links.forEach((link) => { if (link.said) link.said(message); });
                return;
            }
            if (!this.on.opened) return;
            for (const link of this.links) {
                for (const kind of link.carried.keys()) {
                    if (message.stream === link.stream(kind, 'receive')) this.on.opened(link, kind, message.source);
                }
            }
        }

        async beat() {
            if (this.over || this.beating) return;
            this.beating = true;
            try {
                for (let again = await this.look(true); again && !this.over; again = await this.look(false)) {
                    await new Promise((go) => { setTimeout(go, LOOK_MS); });
                }
            } finally {
                this.beating = false;
            }
        }

        /** Holds the numbers of every connection against each other once. True when some do not fit, and are to be
         *  looked at again soon. ``first``: the first look of a beat, which sees to everything else as well. */
        async look(first) {
            const links = Array.from(this.links);
            const sent = await this.counted(links);
            const after = sent && await this.frames.tell({ op: 'alive' });
            if (this.over) return false;
            const alive = !!after && after.ok;
            this.missed = alive ? 0 : this.missed + 1;
            const ends = (why) => { this.trouble(why); return false; };
            if (this.missed >= MISSED_AT_MOST || (first && alive && this.waits(after.streams))) return ends('worker');
            let again = false;
            for (const [i, link] of links.entries()) {
                if (link.over) continue;
                if (first && alive && link.behind(sent[i])) return ends('worker');
                if (!link.doubts) link.doubts = new Doubts();
                const why = alive && sent[i] ? link.doubts.look(sent[i], after.streams) : link.doubts.none();
                if (why) return ends(why);
                again = again || link.doubts.open;
                if (first && alive) {
                    const times = link.deaf(after.streams);
                    if (this.on.deaf) this.on.deaf(link, times);
                }
            }
            return again;
        }

        /** What the browser counted on every connection, each line with what the worker had in the moment in which the
         *  browser was asked (``before``): it answers after all that had come before the question, however slow it is.
         *  A browser may say again what it said a moment ago (Chromium does for 50 ms, whoever asked), and a picture
         *  past the worker would hide behind one that came since. So it is asked until it has counted anew. Null when
         *  the worker does not answer; for a connection null when the browser does not. */
        async counted(links) {
            const first = new Map();        // the worker's name for a line -> when the browser had counted it
            const lines = links.map(() => new Map());
            let open = links.map((_, i) => i);
            for (let n = 0; n < COUNTS_AT_MOST && open.length && !this.over; n += 1) {
                if (n) await new Promise((go) => { setTimeout(go, COUNT_MS); });
                const asked = this.frames.tell({ op: 'alive' });
                const said = await Promise.all(open.map((i) => links[i].sent()));
                const before = await asked;
                if (!before || !before.ok) return null;
                open = open.filter((i, k) => {
                    if (!said[k]) { lines[i] = null; return false; }
                    const old = said[k].filter((line) => {
                        if (lines[i].has(line.stream)) return false;
                        const anew = !line.n || line.n === Infinity
                            || (first.has(line.stream) && first.get(line.stream) !== line.at);
                        if (anew) lines[i].set(line.stream, { ...line, before: before.streams });
                        else first.set(line.stream, line.at);
                        return !anew;
                    });
                    return old.length > 0;
                });
            }
            open.forEach((i) => { lines[i] = null; });
            return lines.map((all) => all && Array.from(all.values()));
        }

        /** Takes the track off a sender whose line is to end, and waits for the pictures it still has: ended at once,
         *  the browser throws away what it has already counted as sent, and the numbers would never fit again.
         *  ``stream``: the worker's name for this sender. */
        async empties(link, sender, stream) {
            const on = !!sender.track;
            await sender.replaceTrack(null);
            await shows(sender, false).catch(() => {});
            const quiet = await quietFor(sender, on).catch(() => EMPTY_YOUNG_MS);
            const from = performance.now();
            let since = from;
            let was = null;
            while (!this.over && !link.over) {
                const sent = await link.sent();
                const answer = await this.frames.tell({ op: 'alive' });
                const line = sent && sent.find((one) => one.stream === stream);
                if (sent && !line) return;
                const had = answer && answer.ok && answer.streams[stream];
                const now = performance.now();
                if (!line || !had || line.n !== was || line.n > had.came) {
                    since = now;
                    was = line && line.n;
                } else if (now - since >= quiet) return;
                if (now - from >= EMPTY_MS) { this.trouble('worker'); return; }
                await new Promise((go) => { setTimeout(go, EMPTY_LOOK_MS); });
            }
        }

        /** Whether a picture waited in the worker for longer than a beat, at too many beats in a row. This device seals
         *  fewer than its camera makes then, and the others see everything later and later. */
        waits(streams) {
            const slow = Object.entries(streams).some(([id, s]) => (
                this.came.get(id) > Object.values(s.dropped).reduce((sum, n) => sum + n, s.sealed)));
            this.came = new Map(Object.entries(streams).map(([id, s]) => [id, s.came]));
            this.slow = slow ? this.slow + 1 : 0;
            return this.slow >= BEHIND_AT_MOST;
        }

        trouble(why) {
            if (this.over) return;
            this.links.forEach((link) => link.quiet());
            if (this.on.trouble) this.on.trouble(why);
        }

        /** The call is over for this tab: nothing goes out, and the keys are dropped. ``closed``: as in Frames.stop. */
        end(closed = null) {
            if (this.over) return;
            this.over = true;
            clearInterval(this.timer);
            this.links.forEach((link) => link.quiet());
            this.frames.stop(closed);
            if (this.tab) this.tab.leave().catch(() => {});
        }
    }

    /** Whether an encrypted call can be taken in this window now: null, or why not. A worker is tried and let go. */
    async function whyNot() {
        try {
            (await Seal.make()).end();
            return null;
        } catch (e) {
            return e instanceof CannotCall ? e.message : NO_FILE;
        }
    }

    // ---------------------------------------------------------------- the check

    /** The rounds of the check in one call, over whatever carries its messages. ``send`` takes the fields of a step,
     *  ``changed`` is called when there is something new to show and reads ``view``:
     *  { round, is: 'waiting' | 'numbers' | 'failed', codes, at (when the numbers came), people, why }, null before
     *  the first round. why: 'no-answer', 'did-not-fit' or 'over'. */
    class Rounds {
        constructor(tab, send, changed) {
            Object.assign(this, { tab, send, changed, view: null, check: null, newest: 0, early: [], over: false });
            this.turns = Promise.resolve();
        }

        /** The number of the last round that is over for this page, 0 when there is none: a press that begins a new one
         *  says so, for the vault joins a press to a round that still runs. */
        get past() { return this.view && this.view.is !== 'waiting' ? this.view.round : 0; }

        turn(step) {
            this.turns = this.turns.then(() => (this.over ? null : step())).catch(() => this.fail('did-not-fit'));
            return this.turns;
        }

        /** The vault began a round with these people, [{ person, shown, name }], as this page shows them. */
        begin(round, people) {
            return this.turn(async () => {
                if (!Number.isSafeInteger(round) || round <= this.newest) return;
                this.newest = round;
                clearTimeout(this.timer);
                this.check = null;
                this.view = { round, is: 'waiting', codes: null, at: 0, people, why: null };
                this.changed();
                const listed = await this.tab.checks.listed(people);
                const check = listed.result === 'refused' ? null : await this.tab.checks.begin(round);
                if (!check) { this.fail(listed.result === 'refused' ? 'did-not-fit' : 'over'); return; }
                this.check = check;
                this.timer = setTimeout(() => this.turn(() => {
                    if (this.check !== check || this.view.is !== 'waiting') return;
                    check.stop();
                    this.fail('no-answer');
                }), CHECK_MS);
                this.send({ kind: 'promise', round, promise: check.promise });
                for (const { from, data } of this.early.splice(0)) await this.take(from, data);
            });
        }

        /** Somebody's promise or value, by the name of their tab. */
        heard(from, data) {
            return this.turn(async () => {
                if (data.round <= this.newest) await this.take(from, data);
                else if (this.early.length < EARLY_AT_MOST) this.early.push({ from, data });
            });
        }

        async take(from, data) {
            if (!this.check || data.round !== this.newest || this.view.is !== 'waiting') return;
            const end = data.kind === 'promise' ? await this.check.promised(from, data.promise)
                : await this.check.showed(from, data.value);
            if (end.result === 'refused') {
                // Something malformed is as if it had never come; anything else ended the round.
                if (end.why !== 'malformed') this.fail('did-not-fit');
                return;
            }
            if (end.value) this.send({ kind: 'value', round: this.newest, value: end.value });
            if (!end.codes) return;
            clearTimeout(this.timer);
            Object.assign(this.view, { is: 'numbers', codes: end.codes, at: performance.now() });
            this.changed();
        }

        fail(why) {
            clearTimeout(this.timer);
            this.check = null;
            if (this.over || !this.view) return;
            Object.assign(this.view, { is: 'failed', codes: null, why });
            this.changed();
        }

        close() {
            this.over = true;
            clearTimeout(this.timer);
        }
    }

    window.CallCrypto = Object.freeze({
        VERSION, UNSUPPORTED, OLD_PAGE, NO_FILE, CannotCall, lacks, primitives, whyNot, fits, evenSound, taken, saysEven,
        Seal, Rounds,
    });
})();
