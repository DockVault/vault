/*
 * Who is in an encrypted call of several people, as this tab knows it: the vault's numbered list (app/core/call_list.py
 * keeps it). It holds for a call between the browsers ('mesh') and for one through a media server ('server'), and knows
 * nothing of connections, secrets or what a page looks like.
 *
 * - Every change has the next number. Only that one is taken: when one was missed, or one does not fit what is here,
 *   the whole list is read, and that one has to add up. It does not when a person has two keys, a key two people, a
 *   full key is not the one of its name, there are more people than such a call takes, the one who makes the secret is
 *   not on it, one number comes with two lists, or this tab is not on it. Then this list is over, and ``failed`` says
 *   'list': the page stops sending and playing, for it no longer knows who listens.
 * - A change is taken only once whoever listens has answered (``changed``, a promise): until then the number stays the
 *   one before, and the next change waits. An answer that does not come in LISTEN_MS, or that is an error, ends the
 *   list too ('slow'). Nothing goes on in silence.
 * - Who left is off the list at once (``has``), and who came is on it once the change is taken.
 * - The name shown for a person stays as it was for as long as they are in the call.
 *
 *   const list = new CallList.List({
 *       me: { person, name, key },      this tab: the person's id, its key's name and the full public key
 *       paths: ['mesh'],                the ways this page can go
 *       read: async () => ...,          the whole list from the vault
 *       fits: async (key, name) => ..., whether a full key is the one of that name
 *       changed: async (change) => ..., { n, path, was, people, joined, left, keeper, next }; ``was`` is the path
 *                                       before, null with the first list
 *       failed: (why) => ...,           'list' or 'slow', once
 *   });
 *   await list.begin(whole)             the list that came with the start or the join; true once it is taken
 *   list.change(told)                   one change, as the vault told it
 *   list.heard(n)                       the number that came with the vault's answer to "I am here"
 *   list.readNow(), list.close()
 *   list.n, list.path, list.people, list.others, list.keeper, list.next
 *   list.has(name), list.named(name), list.of(person)
 *
 * A person is { person, shown, name, key }: the user's id, the name shown, the name of their key, and the full public
 * key where the vault gave it (everybody's in a mesh; else those of the one who makes the secret and of the next in
 * line), or null.
 */
const CallList = (() => {
    'use strict';

    // The most people of each kind of call (MAX_PEOPLE in app/core/group_calls.py, PEOPLE_AT_MOST in call_keys.js).
    const AT_MOST = Object.freeze({ mesh: 6, server: 50 });
    // How long whoever listens may take over one change.
    const LISTEN_MS = 10000;
    // A page that slept finds this timer run out before the answer that waits behind it.
    const LATE_MS = 500;
    // The whole list could not be read: asked again so soon, so many times, and then with the vault's next number.
    const AGAIN_MS = 2000;
    const AGAIN_AT_MOST = 3;

    const isName = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{64}$/.test(value);
    const isNumber = (value) => Number.isSafeInteger(value) && value >= 1;
    const refused = (why) => ({ result: 'refused', why });

    class List {
        constructor(on) {
            Object.assign(this, {
                on, n: 0, path: null, people: [], keeper: null, next: null, over: false, coming: null,
                turns: Promise.resolve(), tries: 0, timer: null,
            });
        }

        get others() { return this.people.filter((one) => one.name !== this.on.me.name); }

        named(name) { return this.people.find((one) => one.name === name) || null; }

        of(person) { return this.people.find((one) => one.person === person) || null; }

        /** Whether this key is on the list: not any more from the moment a change without it comes. */
        has(name) {
            return !this.over && !!this.named(name) && !(this.coming && this.coming.left.some((o) => o.name === name));
        }

        // ---- what the vault says

        /** The first list. It is from before anything this tab was told since. */
        begin(whole) { return this.turn(() => this.whole(whole, -Infinity)); }

        change(told) {
            return this.turn(async () => {
                const next = this.changing(told);
                return next.result === 'gap' ? this.reads() : this.takes(next);
            });
        }

        heard(n) { return isNumber(n) && n > this.n && !this.coming ? this.readNow() : Promise.resolve(false); }

        readNow() { return this.turn(() => this.reads()); }

        close() {
            this.over = true;
            clearTimeout(this.timer);
        }

        turn(step) {
            this.turns = this.turns.then(() => (this.over ? false : step())).catch(() => { this.fails('list'); });
            return this.turns.then(Boolean);
        }

        async reads() {
            let whole = null;
            const since = performance.now();
            clearTimeout(this.timer);
            try { whole = await this.on.read(); } catch (_) {
                this.tries += 1;
                if (this.tries <= AGAIN_AT_MOST && !this.over) {
                    this.timer = setTimeout(() => { this.readNow(); }, AGAIN_MS);
                }
                return false;
            }
            this.tries = 0;
            return this.whole(whole, since);
        }

        /** A whole list as the vault gave it, asked for at ``since``: also who is out of step, which has no number. */
        async whole(whole, since) {
            const next = this.reading(whole);
            const took = await this.takes(next);
            if (!this.over && next.result !== 'old' && this.on.stands) this.on.stands(whole.out, since);
            return took;
        }

        fails(why) {
            if (this.over) return;
            this.close();
            this.on.failed(why);
        }

        async takes(next) {
            if (this.over || next.result === 'old' || next.result === 'same') return false;
            if (next.result === 'refused') { this.fails('list'); return false; }
            for (const one of next.people) {
                const was = this.named(one.name);
                const mine = one.name === this.on.me.name;
                if (mine || !one.key || (was && was.key === one.key)) continue;
                if (!await this.on.fits(one.key, one.name)) { this.fails('list'); return false; }
                if (this.over) return false;
            }
            const { n, path, people, joined, left, keeper, next: after } = next;
            this.coming = next;
            const answered = await this.listened({
                n, path, was: this.path, people, joined, left, keeper, next: after,
            });
            if (this.over) return false;
            if (!answered) { this.fails('slow'); return false; }
            Object.assign(this, { n, path, people, keeper, next: after, coming: null });
            return true;
        }

        /** Whether whoever listens took the change in time. */
        async listened(change) {
            let timer = null;
            const late = new Promise((done) => {
                const wait = (again) => {
                    const from = performance.now();
                    timer = setTimeout(() => {
                        if (!again && performance.now() - from > LISTEN_MS + LATE_MS) wait(true);
                        else done(false);
                    }, LISTEN_MS);
                };
                wait(false);
            });
            const taken = (async () => { await this.on.changed(change); return true; })().catch(() => false);
            const answered = await Promise.race([taken, late]);
            clearTimeout(timer);
            return answered;
        }

        // ---- what it would be; nothing below changes anything

        /** The whole list: 'new', 'same', 'old' or 'refused' with why. */
        reading(whole) {
            const { n, path, people, keys, keeper, next } = whole || {};
            if (!isNumber(n)) return refused('form');
            if (n < this.n) return { result: 'old' };
            const all = this.entries(people, keys);
            const to = all && this.stands(n, path, all, keeper, next);
            if (!to) return refused('form');
            if (to.result === 'refused' || n > this.n) return to;
            // One number has one list.
            const same = !to.joined.length && !to.left.length && path === this.path
                && [['keeper', to.keeper], ['next', to.next]].every(([what, one]) => (
                    (this[what] && this[what].name) === (one && one.name)));
            return same ? { result: 'same' } : refused('number');
        }

        /** One change: 'new', 'old', or 'gap' when the whole list is to be read. */
        changing(told) {
            const { n, path, joined, left, keys, keeper, next } = told || {};
            if (isNumber(n) && n <= this.n) return { result: 'old' };
            const came = this.entries(joined, keys);
            if (n !== this.n + 1 || !came || !Array.isArray(left) || !left.every((name) => this.named(name))) {
                return { result: 'gap' };
            }
            const all = this.people.filter((one) => !left.includes(one.name)).concat(came);
            const to = this.stands(n, path, all.map((one) => ({ ...one, key: one.key || given(keys, one.name) })),
                keeper, next);
            // Between browsers everybody's key is needed: who came from another way has not had them all.
            const lacks = path === 'mesh' && to.result === 'new' && to.people.some((one) => !one.key);
            return to.result === 'refused' || lacks ? { result: 'gap' } : to;
        }

        entries(people, keys) {
            if (!Array.isArray(people)) return null;
            const all = [];
            for (const one of people) {
                if (!Array.isArray(one) || !one.every((v) => typeof v === 'string') || !one[0] || !isName(one[2])) {
                    return null;
                }
                const [person, said, name] = one;
                const was = this.of(person);
                const had = this.named(name);
                all.push({ person, shown: was ? was.shown : said, name, key: given(keys, name) || (had && had.key) });
            }
            return all;
        }

        stands(n, path, people, keeper, next) {
            const { me, paths } = this.on;
            if (!paths.includes(path)) return refused('path');
            for (const what of ['person', 'name']) {
                if (new Set(people.map((one) => one[what])).size !== people.length) return refused('twice');
            }
            if (people.length > AT_MOST[path]) return refused('many');
            const mine = people.find((one) => one.name === me.name);
            if (!mine || mine.person !== me.person || (mine.key && mine.key !== me.key)) return refused('not here');
            mine.key = me.key;
            const named = (name) => people.find((one) => one.name === name);
            const [first, second] = [keeper, next].map((name) => (name ? named(name) : null));
            // Between browsers nobody makes a secret for all; else somebody on the list does, whose key is there.
            const fits = path === 'mesh' ? !keeper && !next
                : first && first.key && second !== undefined && second !== first && (!second || second.key);
            if (!fits) return refused('keeper');
            return {
                result: 'new', n, path, people, keeper: first, next: second,
                joined: people.filter((one) => !this.named(one.name)),
                left: this.people.filter((one) => !named(one.name)),
            };
        }
    }

    const given = (keys, name) => (keys && typeof keys[name] === 'string' && keys[name]) || null;

    return Object.freeze({ List, AT_MOST, LISTEN_MS });
})();

if (typeof module === 'object' && module.exports) module.exports = CallList;
