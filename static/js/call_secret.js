/*
 * The secret of a group call through a media server, in one tab: who has to have one with whom, when a new one is made,
 * and what is done when one is missing. The keys themselves are static/js/call_keys.js's, the list of who is in the
 * call static/js/call_list.js's, and the frames are sealed with the secret by static/js/call_frames.worker.js.
 *
 * - One person's page, the keeper, makes the call's secret, a new one for every change of who is in the call, and seals
 *   it for each of the others. The next in line stands by. The vault names both; it never learns a secret.
 * - Everybody has a pair secret with the keeper and with the next in line. The next speaks first to the keeper, and
 *   everybody else speaks first to both. When both speak at once, the offer of the smaller key name counts.
 * - The first change is answered with a secret at once. Later ones wait until a second after the last, and go together.
 *   When people only joined, a large call waits a little longer.
 * - A tab without the newest secret sends the keeper its half again after two seconds, and says so to the vault after
 *   four, which may then name another keeper. In a large call each tab adds a wait of its own, or fifty would all ask
 *   in the same moment and hold up the keeper they ask for.
 * - A tab tells the vault a mark made from each secret it takes. One whose mark differs from the keeper's is out of
 *   step; it says the same mark again until it is told that it is in step.
 * - Who left is told to the worker at once. It stops sealing and opening under what they know when no new secret comes.
 *
 *   const secret = new CallSecret.Secret({
 *       tab,                            this tab's keys (CallKeys.Tab)
 *       send: async (data) => ...,      one message about the keys to the vault; its answer, { n }. Fails with
 *                                       { status, wait }: the answer's status and how long to wait (ms), if it said so
 *       take: async (what) => ...,      a secret for the worker: { secret, number, list, names }; true once it has it
 *       left: (n) => ...,               somebody left with this number: for the worker
 *       held: (n) => ...,               everybody the secret with this number was made for has it: for the worker
 *       read: () => ...,                the whole list is to be read again
 *       heard: (n) => ...,              the list's newest number, as the vault answered
 *       changed: () => ...,             there is something new to show
 *       stop: (why) => ...,             'list': the vault's list is in no order
 *   });
 *   await secret.listed(change)         each change of the list, as call_list.js gives it
 *   secret.pair(m), secret.secret(m), secret.step(m), secret.held(m)     what the vault passed on
 *   secret.newer(n)                     a frame came that is sealed under a newer number
 *   secret.holds                        the number of the newest secret here, 0 for none
 *   secret.without                      how long the newest one has been missing (ms), 0 when it is here
 *   secret.out                          key name -> 'out' or 'cause': whose page holds another secret
 *   secret.close()
 */
const CallSecret = (() => {
    'use strict';

    // Whatever is due is looked at so often.
    const LOOK_MS = 100;
    // The keeper gathers the changes of this long after its last secret; when people only joined, this long for each
    // person in a call of more than so many.
    const GATHER_MS = 1000;
    const GATHER_EACH_MS = 50;
    const GATHER_MANY = 20;
    // A new next in line hears from the others at random moments within this.
    const NEXT_MS = 3000;
    // Without the newest secret: the half goes again, the vault is asked, and it is asked again. After a change of
    // keeper everybody has a pair secret with the new one already, so the first ask comes sooner.
    const HALF_MS = 2000;
    const ASK_MS = 4000;
    const ASK_NEW_KEEPER_MS = 2500;
    const ASK_EVERY_MS = 2500;
    // The same after somebody left, at the latest: before the worker stops, ten seconds after that.
    const HALF_LEFT_MS = 6000;
    const ASK_LEFT_MS = 9000;
    // With more people than this, the waits grow and each tab has its own.
    const SPREAD_FROM = 10;
    // The next in line has not answered: the half goes again.
    const NEXT_AGAIN_MS = 5000;
    // Two offers cross within this time. One that comes later is of somebody who never got this side's.
    const CROSS_MS = 2000;
    // Lists kept, to judge a secret of an older number; secrets kept that came before their list or their pair; and
    // offers of somebody who is not on the list yet.
    const LISTS_AT_MOST = 8;
    const EARLY_SECRETS = 4;
    const EARLY_OFFERS = 5;
    const KEPT_MS = 10000;
    // The list is read for a number that nobody vouches for: once in this time when it then does not show it.
    const NEWER_MS = 10000;
    const READ_MS = 1000;
    // A message the vault did not take: again after what it said and a pause that doubles, so many times.
    const TRIES = 5;
    const PAUSE_MS = 250;
    const PAUSES_AT_MOST = 8;
    const BUSY_MS = 1000;
    // Whoever comes meanwhile waits no longer than this for the vault to take the secrets of those before them.
    const HANDED_MS = 2000;

    const isNumber = (value) => Number.isSafeInteger(value) && value >= 1;
    const between = (low, high) => low + Math.random() * (high - low);
    const rest = (ms) => new Promise((go) => { setTimeout(go, ms); });

    /** Whether the vault may take the same message a moment later: it was busy, or not reached. */
    function passes(status) {
        return !status || status === 503 || status === 429;
    }

    class Secret {
        constructor(on) {
            Object.assign(this, {
                on, me: on.tab.name, over: false, list: null, lists: new Map(), changes: [], ones: new Map(),
                holds: 0, mark: null, made: 0, madeAt: -Infinity, giving: new Map(), out: new Map(), stepped: new Map(),
                early: { secrets: new Map(), offers: new Map() }, halfAt: Infinity, askAt: Infinity, tagAt: Infinity,
                asking: false, busy: {}, handing: { n: 0, done: null }, readAt: -Infinity, readDue: Infinity,
                newerAt: -Infinity, turns: Promise.resolve(),
            });
            this.timer = setInterval(() => this.look(), LOOK_MS);
        }

        get keeper() { return this.list && this.list.keeper ? this.list.keeper.name : null; }

        get next() { return this.list && this.list.next ? this.list.next.name : null; }

        get isKeeper() { return this.keeper === this.me; }

        get without() {
            const since = this.lacks;
            return since ? performance.now() - since.at : 0;
        }

        /** The oldest change for which there is no secret here, or null. */
        get lacks() { return this.changes.find((change) => change.n > this.holds) || null; }

        /** One thing after another: what changes the list or the keys never mixes. */
        turn(step) {
            const done = this.turns.then(() => (this.over ? null : step()));
            this.turns = done.catch(() => { /* this one message; what is missing for it is asked for again */ });
            return done;
        }

        close() {
            this.over = true;
            clearInterval(this.timer);
            this.giving.clear();
            Object.values(this.early).forEach((kept) => kept.clear());
        }

        // ---- the list

        listed(change) {
            const { n, people, joined, left, keeper, next } = change;
            // At once, before anything that waits: from now on it counts what they know.
            if (left.length && this.list) this.on.left(n);
            return this.turn(async () => {
                const now = performance.now();
                const was = this.list;
                const before = this.keeper;
                this.list = { n, people, keeper, next };
                this.lists.set(n, this.list);
                for (const old of Array.from(this.lists.keys()).slice(0, -LISTS_AT_MOST)) this.lists.delete(old);
                this.changes = this.changes.filter((one) => one.n > this.holds);
                const missed = !!this.lacks;
                this.changes.push({ n, at: now, left: !!was && left.length > 0, came: !was });
                for (const { name } of left) await this.gone(name);
                const mine = joined.length ? new Set(joined.map((one) => one.name)) : null;
                if (mine) this.out.forEach((_, name) => { if (mine.has(name)) this.out.delete(name); });
                for (const [name, first] of [[this.keeper, true], [this.next, before === null]]) {
                    if (this.speaksTo(name)) await this.meets(name, first ? now : now + between(0, NEXT_MS));
                }
                if (this.over) return;
                if (!missed) this.waits(now);
                else if (left.length) {
                    this.halfAt = Math.min(this.halfAt, now + HALF_LEFT_MS);
                    this.askAt = Math.min(this.askAt, now + ASK_LEFT_MS);
                }
                if (missed && before !== this.keeper) {
                    this.askAt = now + Math.min(ASK_NEW_KEEPER_MS + this.spread(), ASK_LEFT_MS);
                }
                this.replays();
                this.look();
            });
        }

        async gone(name) {
            const one = this.ones.get(name);
            this.ones.delete(name);
            this.out.delete(name);
            this.stepped.delete(name);
            this.giving.delete(name);
            if (one) await one.pair.close();
        }

        /** Whether this tab is the one that speaks first to that one. */
        speaksTo(name) {
            if (!name || name === this.me || this.isKeeper) return false;
            return name === this.keeper || (name === this.next && this.next !== this.me);
        }

        /** What this tab has with one of the others, made when it is first needed; null when there is no such key. */
        async with(name, key) {
            const had = this.ones.get(name);
            if (had) return had;
            const entry = this.list && this.list.people.find((one) => one.name === name);
            if (!entry || !(entry.key || key)) return null;
            const pair = await this.on.tab.meet('server', entry.key || key, name);
            if (!pair || this.over) return null;
            // ``offered``: when this side's half went last, null when it has none out; ``answered``: it was; ``anew``:
            // the same half again is no use.
            const one = { name, pair, paired: false, offerAt: Infinity, offered: null, answered: false, anew: false };
            this.ones.set(name, one);
            return one;
        }

        async meets(name, at) {
            const one = await this.with(name);
            if (one && !one.paired && one.offered === null) one.offerAt = Math.min(one.offerAt, at);
        }

        // ---- the time

        /** The pause between two asks: longer, and each tab's own, with many people. */
        pause() {
            const many = this.list ? this.list.people.length : 0;
            return many > SPREAD_FROM ? ASK_EVERY_MS * (many / SPREAD_FROM) * between(0.8, 1.2) : ASK_EVERY_MS;
        }

        spread() {
            const many = this.list ? this.list.people.length : 0;
            return many > SPREAD_FROM ? Math.random() * this.pause() : 0;
        }

        /** When something is done about the secret that is missing: counted from the oldest change without one. */
        waits(now) {
            const since = this.lacks;
            if (!since) {
                this.halfAt = this.askAt = Infinity;
                return;
            }
            const gone = this.changes.find((one) => one.n > this.holds && one.left);
            const soon = (ms, latest) => Math.max(now, Math.min(since.at + ms + this.spread(),
                gone ? gone.at + latest : Infinity));
            this.halfAt = soon(HALF_MS, HALF_LEFT_MS);
            this.askAt = soon(ASK_MS, ASK_LEFT_MS);
        }

        /** Does whatever is due. */
        look() {
            if (this.over || !this.list) return;
            const now = performance.now();
            for (const kept of Object.values(this.early)) {
                kept.forEach((one, at) => { if (one.until <= now) kept.delete(at); });
            }
            for (const one of this.ones.values()) {
                if (one.offerAt > now) continue;
                one.offerAt = Infinity;
                if (this.speaksTo(one.name)) this.turn(() => this.offers(one));
            }
            if (this.isKeeper) {
                if (this.list.n > this.made && now >= this.madeAt + this.gather()) this.turn(() => this.makes());
                if (this.giving.size) this.gives();
            } else if (this.keeper && this.lacks) {
                if (now >= this.halfAt) {
                    this.halfAt = Infinity;
                    this.halfAgain();
                }
                if (now >= this.askAt && !this.asking) this.asks();
            }
            if (now >= this.tagAt) this.tags();
            if (now >= this.readDue) this.reads();
        }

        /** How long after its last secret the keeper makes another. */
        gather() {
            const { people } = this.list;
            const onlyCame = this.changes.every((one) => one.n <= this.made || !one.left);
            return onlyCame && people.length > GATHER_MANY ? people.length * GATHER_EACH_MS : GATHER_MS;
        }

        // ---- the keeper

        async makes() {
            const { n, people } = this.list;
            if (!this.isKeeper || n <= this.made) return;
            this.made = n;
            this.madeAt = performance.now();
            const heard = await this.on.tab.shared.make({ number: n, people: people.map(plain) });
            if (this.over) return;
            if (heard.result !== 'new') { this.refuses(heard); return; }
            this.giving.clear();
            for (const one of this.ones.values()) if (one.paired) await this.giveTo(one);
            if (!await this.holding(heard)) return;
            // Everybody's in one message, and this tab's mark once the others can have it.
            this.marks(n, heard.mark);
        }

        /** Not waited for in the turn: the vault may be slow, and the next change of the list must not wait. */
        async marks(n, mark) {
            await this.gives();
            if (!this.over && this.holds === n) this.says({ type: 'tag', n, tag: mark }, () => this.holds === n);
        }

        /** The secret made last, sealed for one of the others; it goes with the next message. */
        async giveTo(one) {
            const sealed = this.isKeeper && this.made ? await this.on.tab.shared.sealFor(one.pair) : null;
            if (sealed) this.giving.set(one.name, sealed);
        }

        /** One message at a time for a number, also to a vault that is busy: what is ready meanwhile goes after it. A
         *  newer secret does not wait for the message of an older one. */
        gives() {
            const n = this.made;
            if (this.handing.n === n) return this.handing.done;
            const handing = this.handing = { n, done: null };
            handing.done = (async () => {
                while (!this.over && this.handing === handing) {
                    const all = Array.from(this.giving);
                    this.giving.clear();
                    const sealed = all.filter(([, one]) => one.number === n).map(([name, one]) => [name, one.sealed]);
                    if (!sealed.length) break;
                    const said = this.says({ type: 'secrets', n, sealed }, () => this.isKeeper && this.made === n);
                    await Promise.race([said, rest(HANDED_MS)]);
                }
                if (this.handing === handing) this.handing = { n: 0, done: null };
            })();
            return handing.done;
        }

        // ---- two tabs

        async offers(one) {
            if (this.ones.get(one.name) !== one) return;
            const half = await one.pair.offer();
            if (!half) { this.on.stop('list'); return; }         // a key on the list that is none
            Object.assign(one, { offered: performance.now(), answered: false, anew: false });
            this.speaks(one, half);
        }

        speaks(one, half) {
            one.offered = performance.now();
            if (one.name !== this.keeper) one.offerAt = one.offered + NEXT_AGAIN_MS + this.spread();
            this.says({
                type: 'pair', to: one.name, kind: 'offer', number: half.number, key: this.on.tab.publicKey,
                half: half.half,
            }, () => this.ones.get(one.name) === one);
        }

        /** The same half to the keeper again: its answer was lost, or the secret, and it gives both again. */
        halfAgain() {
            return this.turn(async () => {
                const one = this.speaksTo(this.keeper) && await this.with(this.keeper);
                if (!one) return;
                const half = one.offered !== null && !one.anew && one.pair.again();
                if (half) this.speaks(one, half);
                else await this.offers(one);
            });
        }

        pair(message) {
            return this.turn(async () => {
                const { from, kind } = message || {};
                if (!this.list || typeof from !== 'string') return;
                const listed = this.list.people.some((one) => one.name === from);
                if (kind === 'offer' && !listed) { this.puts(this.early.offers, from, message, EARLY_OFFERS); return; }
                const one = listed && await this.with(from, message.key);
                if (one) await (kind === 'offer' ? this.takesOffer(one, message) : this.takesAnswer(one, message));
            });
        }

        async takesOffer(one, message) {
            if (one.offered !== null && !one.answered && this.me < one.name) {
                // Both spoke at once, and this side's counts. Theirs comes late: they never got it.
                const half = performance.now() - one.offered > CROSS_MS && one.pair.again();
                if (half) this.speaks(one, half);
                return;
            }
            const heard = await one.pair.offered({ number: message.number, half: message.half });
            if (heard.secret) heard.secret.fill(0);               // the pair keeps its own
            if (this.over || !heard.answer) return;
            Object.assign(one, { paired: true, offered: null, answered: false, offerAt: Infinity });
            const { number, half } = heard.answer;
            // The answer first: a secret that comes before it does not open.
            const said = this.says({ type: 'pair', to: one.name, kind: 'answer', number, half },
                () => this.ones.get(one.name) === one);
            said.then(() => this.turn(() => this.giveTo(one)));
            this.replays();
        }

        async takesAnswer(one, message) {
            const heard = await one.pair.answered({ number: message.number, half: message.half });
            if (heard.secret) heard.secret.fill(0);
            if (this.over) return;
            if (heard.result === 'new') {
                Object.assign(one, { paired: true, answered: true, offerAt: Infinity });
                await this.giveTo(one);                           // named keeper since this side spoke
                this.replays();
            } else if (heard.why === 'answered' && heard.startOver) await this.offers(one);
            else if (heard.why === 'not opened') one.anew = true;
        }

        // ---- a secret from the keeper

        /** Everybody the newest secret was made for says that they have it, this tab too: it is used at once. */
        held(message) {
            const { n } = message || {};
            if (!this.over && isNumber(n) && n === this.holds) this.on.held(n);
        }

        secret(message) {
            return this.turn(() => this.takes(message));
        }

        async takes(message) {
            const { n, from, sealed } = message || {};
            if (!isNumber(n) || n <= this.holds || !this.list) return;
            const list = this.lists.get(n);
            if (!list) {
                if (n > this.list.n) { this.puts(this.early.secrets, n, message, EARLY_SECRETS); this.reads(); }
                return;
            }
            if (!list.keeper || list.keeper.name !== from || from === this.me) return;
            // New here, and somebody left since: whoever left knows it. The next one is on its way.
            if (!this.holds && this.changes.some((one) => one.n > n && one.left)) return;
            const heard = await this.on.tab.shared.take({
                number: n, people: list.people.map(plain), keeper: from, sealed,
            });
            if (this.over) return;
            if (heard.result === 'new') {
                if (await this.holding(heard)) this.tags();
            } else if (['no pair', 'not opened'].includes(heard.why)) {
                // The answer to this side's half is still on its way, or another half counts for them by now.
                const one = this.ones.get(from);
                if (!one || !one.paired || !message.again) {
                    this.puts(this.early.secrets, n, { ...message, again: true }, EARLY_SECRETS);
                }
            } else this.refuses(heard);
        }

        /** The worker gets a secret, and this tab goes by it. False when the worker did not take it. */
        async holding({ number, list, names, secret, mark }) {
            if (!await this.on.take({ secret, number, list, names }) || this.over) return false;
            this.holds = number;
            this.mark = mark;
            this.changes = this.changes.filter((one) => one.n > number);
            this.early.secrets.forEach((_, n) => { if (n <= number) this.early.secrets.delete(n); });
            this.tagAt = Infinity;
            this.waits(performance.now());
            this.on.changed();
            return true;
        }

        /** The vault names somebody as the keeper, or as one of those in the call, who is not on the list shown. */
        refuses({ why }) {
            if (why === 'list' || why === 'keeper') this.on.stop('list');
        }

        // ---- what the vault is told

        tags() {
            const { holds: n, mark } = this;
            this.tagAt = this.out.get(this.me) === 'out' ? performance.now() + this.pause() : Infinity;
            if (n && mark) this.says({ type: 'tag', n, tag: mark }, () => this.holds === n);
        }

        /** No secret for the newest number: the vault may name another keeper. One ask at a time, and the half with
         *  it. */
        async asks() {
            const { n } = this.list;
            this.asking = true;
            this.askAt = Infinity;
            const said = await this.says({ type: 'no-secret', n }, () => !!this.lacks, 1);
            this.asking = false;
            if (this.over || !this.lacks) return;
            if (said.ok) await this.halfAgain().catch(() => {});
            this.askAt = performance.now() + this.pause() + (said.ok ? 0 : said.wait);
        }

        /** Whose page is out of step, and whose no longer. */
        step({ name, step }) {
            this.stepped.set(name, performance.now());
            if (step === 'in') this.out.delete(name);
            else this.out.set(name, step);
            if (name === this.me) this.tagAt = step === 'out' ? performance.now() + this.pause() : Infinity;
            this.on.changed();
        }

        /** The same from a whole list, asked for at ``since``: a step may have been lost, or told before this tab came.
         *  One heard after that is newer than the list. */
        standing(names, since) {
            if (this.over || !this.list || !Array.isArray(names)) return;
            for (const { name } of this.list.people) {
                const is = names.includes(name);
                if (is === this.out.has(name) || this.stepped.get(name) >= since) continue;
                this.step({ name, step: is ? 'out' : 'in' });
            }
        }

        /** One message to the vault: { ok, wait }. Again when it was busy or not reached, for as long as ``still``. */
        async says(data, still, tries = TRIES) {
            for (let n = 1; ; n += 1) {
                let failed = null;
                try {
                    const answer = await this.on.send(data);
                    this.busy[data.type] = 0;
                    if (!this.over && answer && isNumber(answer.n)) this.on.heard(answer.n);
                    return { ok: true, wait: 0 };
                } catch (e) { failed = e || {}; }
                if (!passes(failed.status)) {
                    // Somebody left, or another keeper was named, and this tab has not heard of it.
                    if (!this.over && failed.status === 409) this.reads();
                    return { ok: false, wait: 0 };
                }
                // Counted for each kind of message: one that was taken says nothing of another.
                const busy = Math.min(PAUSES_AT_MOST, (this.busy[data.type] || 0.5) * 2);
                this.busy[data.type] = busy;
                const wait = (failed.wait || BUSY_MS) + busy * PAUSE_MS * between(0.5, 1.5);
                if (n >= tries || this.over) return { ok: false, wait };
                await rest(wait);
                if (this.over || !still()) return { ok: false, wait: 0 };
            }
        }

        // ---- what came too soon

        puts(kept, at, message, most) {
            if (kept.size >= most && !kept.has(at)) {
                // Of the secrets the newest stay; of the offers the first, or somebody could push the others out.
                const least = kept === this.early.secrets ? Math.min(...kept.keys()) : null;
                if (least === null || at < least) return;
                kept.delete(least);
            }
            const had = kept.get(at);
            kept.set(at, { message, until: had ? had.until : performance.now() + KEPT_MS });
            if (kept === this.early.offers) this.reads();
        }

        /** What was kept, looked at again: the list or a pair secret is new. */
        replays() {
            for (const [name, { message }] of Array.from(this.early.offers)) {
                if (!this.list.people.some((one) => one.name === name)) continue;
                this.early.offers.delete(name);
                this.pair(message);
            }
            for (const [n, { message }] of Array.from(this.early.secrets)) if (this.lists.has(n)) this.secret(message);
        }

        reads() {
            const now = performance.now();
            if (now - this.readAt < READ_MS) { this.readDue = this.readAt + READ_MS; return; }
            Object.assign(this, { readAt: now, readDue: Infinity });
            this.on.read();
        }

        /** A frame under a number this tab does not know. Nobody vouches for it, so it is a reason to look, no more. */
        newer(n) {
            const now = performance.now();
            if (!this.list || n <= this.list.n || now - this.newerAt < NEWER_MS) return;
            this.newerAt = now;
            this.on.read();
        }
    }

    const plain = ({ person, name }) => ({ person, name });

    return Object.freeze({ Secret, GATHER_MS, HALF_MS, ASK_MS, ASK_EVERY_MS });
})();

if (typeof module === 'object' && module.exports) module.exports = CallSecret;
