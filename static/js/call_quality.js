/*
 * How a call's connections are doing, for calls between two and group calls (static/js/calls.js,
 * static/js/group_calls.js).
 *
 * Each page reads every connection's statistics (getStats) every few seconds and hands each reading to follow(),
 * which turns it into a few numbers (read), the numbers into good, fair or poor (grade), and holds the level shown
 * steady, worse after two readings in a row and better after three, so the mark does not flicker (hold). It says how
 * far a page lowers what it sends on a connection whose upload or processor cannot keep up (adapt, lowered), and what
 * to tell the person about their own side (hint). The first readings of a connection only start the counts: while a
 * connection starts, the browser is still finding how much it can send. mark() draws the sign shown on each person:
 * bars and a word, never colour alone.
 *
 * Nothing leaves the browser: the statistics go to no server, and nothing is logged.
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    // How often a page reads its connections (read when a call starts).
    const INTERVAL_MS = 2500;
    // The readings of a new connection that only start the counts.
    const WARMUP = 2;
    const LEVELS = ['good', 'fair', 'poor'];
    // A level shown changes once readings say so this many times in a row: worse quickly, better slowly.
    const WORSE_AFTER = 2;
    const BETTER_AFTER = 3;
    // What makes a connection poor, or fair: the time a packet takes there and back (seconds), the share of packets
    // lost (either way), the jitter of what arrives (seconds), the pictures that froze since the reading before.
    const POOR = { rtt: 0.5, loss: 0.08, jitter: 0.1, freezes: 2 };
    const FAIR = { rtt: 0.25, loss: 0.02, jitter: 0.03, freezes: 1 };
    // Fewer packets than this since the reading before say nothing about the share lost.
    const FEW_PACKETS = 20;
    // A picture sent with less room than this on the way out is fair at best.
    const LOW_OUTGOING = 100000;
    // What a page sends on a connection is lowered a step once its upload or processor held it back, or the other
    // side lost much of it, this many readings in a row; raised a step after this many readings with nothing holding
    // it back. At most this many steps.
    const LOWER_AFTER = 2;
    const RAISE_AFTER = 4;
    const MAX_STEP = 2;
    // A raise is on trial for this many readings, or for as many as it waited, when more, and until nothing holds the
    // picture back; then watched for WATCH readings more, as a limit can take that long to come back while the rate
    // climbs. Undone meanwhile (the connection could not carry more after all), the next raise waits twice as many
    // readings, at most RAISE_MAX; held through both, half as many, at least RAISE_AFTER.
    const TRIAL = 8;
    const WATCH = 32;
    const RAISE_MAX = 32;

    function entries(report) {
        const out = [];
        if (report && typeof report.forEach === 'function') report.forEach((s) => { if (s && typeof s === 'object') out.push(s); });
        return out;
    }

    function num(x) { return typeof x === 'number' && isFinite(x) ? x : null; }

    // One reading of a connection (an RTCStatsReport, or a list of its entries) against the one before (``prev``:
    // what read() returned then, or null). Returns { rtt, loss, outLoss, inLoss, jitter, freezes, limited,
    // outgoing, sendingVideo, totals }: ``limited`` is what holds back the picture sent ('bandwidth', 'cpu' or '');
    // ``outgoing`` the room the browser sees on the way out (bits a second, or null); packets lost and pictures
    // frozen are counted since the reading before.
    function read(report, prev) {
        const all = entries(report);
        const byId = new Map(all.map((s) => [s.id, s]));
        let pair = null;
        all.forEach((s) => {
            if (s.type === 'transport' && s.selectedCandidatePairId && byId.has(s.selectedCandidatePairId)) pair = byId.get(s.selectedCandidatePairId);
        });
        if (!pair) pair = all.find((s) => s.type === 'candidate-pair' && (s.selected || (s.nominated && s.state === 'succeeded'))) || null;
        let rtt = pair ? num(pair.currentRoundTripTime) : null;
        const outgoing = pair ? num(pair.availableOutgoingBitrate) : null;
        let outLoss = 0;
        let jitter = 0;
        let lost = 0;
        let received = 0;
        let frozen = 0;
        let limited = '';
        let sendingVideo = false;
        all.forEach((s) => {
            if (s.type === 'remote-inbound-rtp') {
                const f = num(s.fractionLost);
                if (f !== null && f > outLoss) outLoss = Math.min(1, f);
                const r = num(s.roundTripTime);
                if (rtt === null && r !== null) rtt = r;
            } else if (s.type === 'inbound-rtp') {
                lost += Math.max(0, num(s.packetsLost) || 0);
                received += Math.max(0, num(s.packetsReceived) || 0);
                frozen += Math.max(0, num(s.freezeCount) || 0);
                const j = num(s.jitter);
                if (j !== null && j > jitter) jitter = j;
            } else if (s.type === 'outbound-rtp' && s.kind === 'video') {
                if ((num(s.framesSent) || num(s.bytesSent) || 0) > 0 && s.active !== false) sendingVideo = true;
                const why = s.qualityLimitationReason;
                if (why === 'cpu' || (why === 'bandwidth' && limited !== 'cpu')) limited = why;
            }
        });
        const before = (prev && prev.totals) || null;
        const dLost = before ? Math.max(0, lost - before.lost) : lost;
        const dReceived = before ? Math.max(0, received - before.received) : received;
        const inLoss = dLost + dReceived >= FEW_PACKETS ? dLost / (dLost + dReceived) : 0;
        return {
            rtt: rtt || 0,
            outLoss,
            inLoss,
            loss: Math.max(outLoss, inLoss),
            jitter,
            freezes: before ? Math.max(0, frozen - before.frozen) : 0,
            limited,
            outgoing,
            sendingVideo,
            totals: { lost, received, frozen },
        };
    }

    // Good, fair or poor, from one reading.
    function grade(m) {
        if (!m) return 'good';
        if (m.rtt >= POOR.rtt || m.loss >= POOR.loss || m.jitter >= POOR.jitter || m.freezes >= POOR.freezes) return 'poor';
        if (m.rtt >= FAIR.rtt || m.loss >= FAIR.loss || m.jitter >= FAIR.jitter || m.freezes >= FAIR.freezes || m.limited
            || (m.sendingVideo && m.outgoing !== null && m.outgoing < LOW_OUTGOING)) return 'fair';
        return 'good';
    }

    function rank(level) { return LEVELS.indexOf(level); }

    // The level shown, held steady (``state``: what hold() returned before, or null; it starts at good). Readings
    // worse than the level shown move it after WORSE_AFTER in a row, to the least bad of them; better ones after
    // BETTER_AFTER in a row, to the least good of them. A reading at the level shown starts both counts again.
    function hold(state, level) {
        const s = state || { shown: 'good', down: 0, downTo: null, up: 0, upTo: null };
        const r = rank(level);
        const now = rank(s.shown);
        if (r < 0 || r === now) return { shown: s.shown, down: 0, downTo: null, up: 0, upTo: null };
        if (r > now) {
            const down = s.down + 1;
            const downTo = s.downTo === null || r < rank(s.downTo) ? level : s.downTo;
            if (down >= WORSE_AFTER) return { shown: downTo, down: 0, downTo: null, up: 0, upTo: null };
            return { shown: s.shown, down, downTo, up: 0, upTo: null };
        }
        const up = s.up + 1;
        const upTo = s.upTo === null || r > rank(s.upTo) ? level : s.upTo;
        if (up >= BETTER_AFTER) return { shown: upTo, down: 0, downTo: null, up: 0, upTo: null };
        return { shown: s.shown, down: 0, downTo: null, up, upTo };
    }

    // How far a page lowers what it sends on one connection (``state``: what adapt() returned before, or null): a
    // step lower once its upload or processor held back the picture, or the other side lost much of what it sent,
    // LOWER_AFTER readings in a row; a step back after ``wait`` readings with nothing holding it back (RAISE_AFTER,
    // doubled each time a raise is undone on trial or while watched, halved each time one holds through both: TRIAL,
    // WATCH, RAISE_MAX). Only what holds back what this side sends counts: a reading slow there and back, poor for
    // what comes in, with some of what is sent lost (under POOR.loss) or with little room on the way out counts toward
    // a raise as well, as none of these lowers what is sent (a raise goes back to what the connection carried before
    // it was lowered, and its trial undoes one it cannot carry); one held back starts the count again.
    //
    // ``why`` is what held back what this side sends ('bandwidth' or 'cpu'), held as the level shown is: set as the
    // page lowers for it (or, at the lowest step, once held back again after it was let go), and let go once nothing
    // held it back for as long as a raise waits and is on trial, and TRIAL readings more, lowered or not. So the
    // words that go with it (hint) neither come and go with each reading, nor while a raise is tried (a limit back
    // soon after it keeps them, as it doubles the wait until they outlast it), nor change with what holds it back
    // from one reading to the next; and they go once the connection carries what is sent.
    function adapt(state, m) {
        const s = Object.assign({ step: 0, held: 0, clear: 0, why: '', quiet: 0, wait: RAISE_AFTER, trial: null },
            state || {});
        const limit = (m && (m.limited === 'cpu' || m.limited === 'bandwidth')) ? m.limited : '';
        const outLoss = (m && m.outLoss) || 0;
        const strained = !!(limit || outLoss >= POOR.loss);
        const next = { step: s.step, held: 0, clear: s.clear, why: s.why, quiet: limit ? 0 : s.quiet + 1,
            wait: s.wait, trial: s.trial === null ? null : s.trial + 1 };
        if (strained) {
            next.held = s.held + 1;
            next.clear = 0;
            if (next.held >= LOWER_AFTER) {
                if (s.step < MAX_STEP) {
                    if (limit) next.why = limit;
                    next.step = s.step + 1;
                    next.held = 0;
                    if (next.trial !== null) next.wait = Math.min(RAISE_MAX, s.wait * 2);
                    next.trial = null;
                } else if (limit && !next.why) {
                    next.why = limit;
                }
            }
        } else {
            next.clear = s.clear + 1;
            if (next.clear >= s.wait && s.step > 0) {
                next.step = s.step - 1;
                next.clear = 0;
                next.trial = 0;
            }
        }
        if (next.trial !== null && next.held === 0 && next.trial >= Math.max(TRIAL, next.wait) + WATCH) {
            next.wait = Math.max(RAISE_AFTER, next.wait / 2);
            next.trial = null;
        }
        if (next.why && next.quiet >= next.wait + Math.max(TRIAL, next.wait) + TRIAL) next.why = '';
        return next;
    }

    // What one connection's picture may carry at a step (``base``: the encoding the page sets, with maxBitrate,
    // maxFramerate and scaleResolutionDownBy as it has them). A camera is made smaller and slower first; a screen
    // shown keeps its size, so its text stays readable, and only its frame rate drops.
    function lowered(kind, step, base) {
        const b = Object.assign({}, base || {});
        if (!step) return b;
        const deep = step >= 2;
        if (kind === 'screen') {
            b.maxFramerate = Math.max(1, Math.round((b.maxFramerate || 15) / (deep ? 4 : 2)));
            return b;
        }
        b.scaleResolutionDownBy = (b.scaleResolutionDownBy || 1) * (deep ? 4 : 2);
        b.maxFramerate = Math.max(5, Math.round((b.maxFramerate || 30) / (deep ? 3 : 2)));
        if (b.maxBitrate) b.maxBitrate = Math.round(b.maxBitrate / (deep ? 4 : 2));
        return b;
    }

    // What to tell this person about their own side of the call, or '' when nothing: their upload or processor holds
    // back what they send on most of their connections (``list``: one { shown, limited } a connection, ``limited``
    // the reason held, or ''), or, with two connections or more, every one is poor (what they share is this side).
    // ``what``: { camera, screen }, what they send, so the words say what will help. The reason held is the
    // picture's (the browser gives it for the picture sent): with no picture sent it says nothing, so turning the
    // camera off or stopping a screen, as told, takes the words back rather than saying the sound may break up.
    function hint(list, what) {
        const all = list || [];
        if (!all.length) return '';
        const w = what || {};
        const held = (w.camera || w.screen) ? all.filter((c) => c.limited === 'bandwidth' || c.limited === 'cpu') : [];
        const poor = all.filter((c) => c.shown === 'poor');
        if (!(held.length * 2 > all.length || (all.length >= 2 && poor.length === all.length))) return '';
        const cpu = held.length > 0 && held.every((c) => c.limited === 'cpu');
        const who = cpu ? 'Your device is struggling' : 'Your connection is struggling';
        if (w.screen) return `${who}: stopping the screen you show will help.`;
        if (w.camera) return `${who}: turning video off will help.`;
        return `${who}: the sound may break up.`;
    }

    // Whether a reading's picture is held back by the rate the page lets it carry, not by the connection (``cap``: that
    // rate, bits a second, or none). The browser says the picture is held back for bandwidth whenever its encoder has
    // fewer bits than the picture wants, and the bits it has are the lower of the room on the way out and that rate.
    // With room for the whole rate, the rate is what holds the picture back. A picture hard to compress (much
    // movement, a noisy camera) is held back so at every step, each lower one more than the one above it: counted
    // against the connection, it lowered the picture to the lowest step on a connection with room to spare, and kept
    // it there for the rest of the call, as nothing then counted toward a raise.
    function heldByItsRate(m, cap) {
        return !!(m && m.limited === 'bandwidth' && typeof cap === 'number' && cap > 0 && m.outgoing !== null
                  && m.outgoing >= cap);
    }

    // One connection followed (``state``: what follow() returned for it before, or null): the reading read against the
    // one before, then graded, held and adapted once the first WARMUP readings are past. ``cap``: the rate the page
    // lets the picture carry at the step in force (its maxBitrate), or none; a picture held back by that rate alone
    // (heldByItsRate) counts as nothing holding it back. Returns the state to keep, with ``shown`` (the level shown),
    // ``step`` (how far what is sent is lowered) and ``strained`` (what holds back what this side sends, held as adapt
    // holds it: 'bandwidth', 'cpu' or '').
    function follow(state, report, cap) {
        const s = state || { m: null, seen: 0, hold: null, adapt: null, shown: 'good', step: 0, strained: '' };
        const m = read(report, s.m);
        const seen = s.seen + 1;
        if (seen <= WARMUP) return Object.assign({}, s, { m, seen });
        const now = heldByItsRate(m, cap) ? Object.assign({}, m, { limited: '' }) : m;
        const level = grade(now);
        const h = hold(s.hold, level);
        const a = adapt(s.adapt, now);
        return { m, seen, hold: h, adapt: a, shown: h.shown, step: a.step, strained: a.why };
    }

    const WORDS = { good: 'Good', fair: 'Fair', poor: 'Poor' };
    const TIPS = {
        good: 'good.',
        fair: 'fair: some delay, or some sound or picture lost.',
        poor: 'poor: the sound and picture may break up.',
    };
    const BARS = { good: 3, fair: 2, poor: 1 };

    // The sign of a connection's level: bars (three for good, two for fair, one for poor) and the word, with a plain
    // tooltip. ``name``: whom the connection is with. Made once (mark), then kept up to date (setMark).
    function mark(level, name) {
        const span = document.createElement('span');
        span.className = 'call-signal';
        setMark(span, level, name);
        return span;
    }

    function setMark(span, level, name) {
        const l = WORDS[level] ? level : 'good';
        const tip = `Connection with ${name || 'them'}: ${TIPS[l]}`;
        if (span.dataset.level === l && span.title === tip) return;
        span.dataset.level = l;
        span.title = tip;
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('viewBox', '0 0 12 12');
        svg.setAttribute('aria-hidden', 'true');
        [4, 7, 10].forEach((h, i) => {
            const bar = document.createElementNS(NS, 'rect');
            bar.setAttribute('x', String(i * 4 + 0.5));
            bar.setAttribute('y', String(11 - h));
            bar.setAttribute('width', '3');
            bar.setAttribute('height', String(h));
            bar.setAttribute('rx', '0.5');
            if (i < BARS[l]) bar.setAttribute('class', 'is-on');
            svg.appendChild(bar);
        });
        const word = document.createElement('span');
        word.className = 'call-signal-word';
        word.textContent = WORDS[l];
        const said = document.createElement('span');
        said.className = 'sr-only';
        said.textContent = ` connection with ${name || 'them'}`;
        span.replaceChildren(svg, word, said);
    }

    window.CallQuality = { INTERVAL_MS, LEVELS, read, grade, hold, adapt, follow, lowered, hint, mark, setMark };
})();
