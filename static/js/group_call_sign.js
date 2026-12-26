/*
 * What an encrypted group call says about itself (static/js/group_calls.js shows it): the sign that it is encrypted,
 * whether it was checked and with whom, what is wrong, and the check itself. For a call between two it is
 * static/js/call_sign.js.
 *
 * The sign says "Encrypted" only while a connection has its secret and goes through the frame worker, and "Checked"
 * only after this person said of everybody that they heard the right number. Nothing here says that a call is secure
 * or safe: it says what was done, and by whom.
 *
 * The check: every screen shows a number on each person's tile, another one for each. One after the other everybody
 * reads their own aloud; the others compare what they hear with what stands on that person's tile, and press Same or
 * Different there. Only this person's own ears count: what the others pressed comes through the vault, so it is shown
 * as what they say and changes nothing here. The buttons of a tile wait three seconds after its number changed, so that
 * a press meant for the one before does not count for this one, and the first "Different" asks to have the number read
 * again. While one waits for that, no new numbers are asked for. The rounds are static/js/call_crypto.js's, what counts
 * is decided in static/js/call_keys.js.
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    // How long a tile's two buttons wait after its number was shown, and after the first "Different": a double click
    // there is not two answers.
    const HOLD_MS = 3000;
    // How long the vault's word that a round began may take after a press.
    const WORD_MS = 10000;
    // How many checks are left when the page begins to say so.
    const FEW_LEFT = 5;
    // Nobody reads out numbers to more people than this; the vault begins no check then (app/core/call_list.py).
    const CHECK_PEOPLE = 6;

    const LISTENING = 'Somebody may be listening. Leave this call and do not use it for anything private.';

    // Why a call ended on this device, and what the person can do.
    const ENDED = Object.freeze({
        list: {
            text: 'The list of people in this call does not add up. Nobody hears you. Leave this call and do not use '
                + 'it for anything private.',
        },
        vault: { text: 'No contact with the vault. Nobody hears you. Join again when it is back.', again: true },
        worker: { text: 'The call stopped on this device. Join again.', again: true },
        alarm: {
            text: 'The call ended: something could have left this device without encryption. Join again.', again: true,
        },
        // Of somebody who waited outside and did not come in.
        gone: { text: 'This call has ended.' },
        refused: { title: 'You are not in the call', text: 'The vault did not let you into this call.' },
        late: { title: 'You are not in the call', text: 'Joining took too long. Try again.', again: true },
    });

    // What is wrong between this page and one person, on their tile.
    const WRONG = Object.freeze({
        'cannot-hear': (name) => `Can't hear ${name} yet`,
        'no-keys': (name) => `${name}'s page sent no keys. Ask them to reload it, then try again.`,
        changed: (name) => `The connection to ${name} was changed on the way. Try again.`,
        'out-of-step': (name) => `${name} is out of step`,
    });

    // What is wrong for the whole call, on its way through a media server.
    const WHOLE = Object.freeze({
        paused: 'Paused: waiting for new keys. Nobody hears you.',
        'no-secret': 'New keys do not arrive. The others may not hear you.',
        'out-of-step': 'Your page is out of step. The others may not hear you.',
        'no-sound': 'No sound comes through the media server.',
        'not-sent': 'What you send does not go out. The others may not hear you.',
    });

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function withId(node, id) {
        node.id = id;
        return node;
    }

    function icon(name) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon icon-xs');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    // Written only when it changes, so that a region read out is read once.
    function say(node, text) {
        if (node.textContent !== text) node.textContent = text;
    }

    function polite(node) {
        node.setAttribute('role', 'status');
        node.setAttribute('aria-live', 'polite');
        return node;
    }

    function pushed(cls, label, onClick) {
        const b = el('button', cls, label);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    // "ben", "ben and tom", "ben, tom and lea"
    const listed = (names) => (names.length < 2 ? names.join('')
        : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);

    /** The sign and the check of one call. ``post`` sends a step of the check to the vault, ``again`` joins the call
     *  again. */
    class People {
        constructor(post, again) {
            Object.assign(this, {
                post, rejoin: again || null, trouble: null,
                tab: null, rounds: null, check: null, now: null, over: false, timers: new Set(),
                // Everybody in the call, the others with what stands with them, and the box on each tile.
                people: [], each: [], boxes: new Map(), own: null,
                // Who was here with which key, and who came back with another one.
                keys: new Map(), returned: new Set(),
                asking: false, told: null, blamed: [], refusal: '', open: false, renewed: null, drawn: null,
                holdAll: -Infinity, holdOne: new Map(), answered: new Map(), theirWords: new Map(), busy: false,
                checkedAt: null, wasChecked: false, wasWrong: false, turns: Promise.resolve(),
            });
            this.node = el('div', 'call-seal group-call-seal');
            this.build();
            this.draw();
        }

        // ---- what group_calls.js tells

        /** The keys are there. ``now`` gives everybody in the call, [{ person, shown, name }], once every change of the
         *  list that has come was taken. */
        ready(tab, now) {
            Object.assign(this, { tab, now });
            this.rounds = new window.CallCrypto.Rounds(tab, (step) => this.send(step), () => this.turned());
        }

        /** Somebody came or went. */
        listed(people) {
            if (this.over) return;
            const view = this.rounds && this.rounds.view;
            const names = (list) => list.map((one) => one.name).sort().join();
            if (view && view.is === 'waiting' && names(view.people) !== names(people)) {
                this.rounds.turn(() => { if (this.rounds.view === view) this.rounds.fail('changed'); });
            }
            people.forEach(({ person, name }) => {
                const before = this.keys.get(person);
                if (before && before !== name) this.returned.add(person);
                this.keys.set(person, name);
            });
            this.people = people;
            this.draw();
        }

        /** What stands with each of the others (Mesh.each). */
        stands(each, trouble) {
            Object.assign(this, { each, trouble: trouble || null });
            this.draw();
        }

        /** A message of the check from the vault. */
        hear(data) {
            if (!this.rounds || this.over || !data) return null;
            return this.inTurn(async () => {
                if (data.kind === 'round') await this.begun(data);
                else if (data.kind === 'different') this.theySay(data);
                else {
                    await this.rounds.heard(data.from, data);
                    await this.whose(data.from);
                }
            });
        }

        /** The tile of one of the others, as group_calls.js made it, with what stands with them (Mesh.each). */
        dress(t, one) {
            // Nothing comes from them by a message of theirs, only by what opened: until then it says what is wrong.
            // Where nothing is, the line keeps the words group_calls.js has for it.
            const text = trouble(one.wrong, one.shown);
            const weak = one.wrong === 'cannot-hear' || one.wrong === 'out-of-step';
            if (weak) say(t.weak, text);
            if (one.wrong) t.weak.hidden = !weak;
            const again = one.wrong === 'no-keys' || one.wrong === 'changed';
            say(t.note.firstChild, again ? text
                : `Can't reach ${one.shown}. Try again, or leave the call and join again.`);
            if (again) t.note.hidden = false;
            t.tile.dataset.wrong = one.wrong || '';
            this.boxOn(t.tile, one.person);
        }

        boxOn(tile, person) {
            const known = this.boxes.get(person);
            const box = known || this.buildBox(person);
            if (box.node.parentNode !== tile) tile.appendChild(box.node);
            if (known) return;
            this.boxes.set(person, box);
            this.draw();                // takes it off again while the list does not have them yet
        }

        dressOwn(tile) {
            if (this.own.node.parentNode !== tile) tile.appendChild(this.own.node);
        }

        close() {
            this.over = true;
            this.timers.forEach(clearTimeout);
            if (this.rounds) this.rounds.close();
            this.aloud.remove();
        }

        /** What is wrong for the whole call, in words; empty when nothing is. */
        get warning() { return this.trouble ? WHOLE[this.trouble.is] : ''; }

        // ---- the rounds

        inTurn(step) {
            this.turns = this.turns.then(() => (this.over ? null : step()))
                .catch(() => { /* the round ends by its time */ });
            return this.turns;
        }

        later(fn, ms) {
            const timer = setTimeout(() => { this.timers.delete(timer); if (!this.over) fn(); }, ms);
            this.timers.add(timer);
        }

        send(step) {
            // The first thing of a round: from now on it says who took part.
            if (step.kind === 'promise') this.check = this.rounds.check;
            return this.post({ type: 'check', ...step }).catch(() => { /* the round ends by its time */ });
        }

        get others() { return this.tab ? this.people.filter((one) => one.name !== this.tab.name) : []; }

        shownOf(name) {
            const one = this.people.find((o) => o.name === name);
            return one ? one.shown : null;
        }

        state() {
            const { checks } = this.tab || {};
            return checks ? checks.state()
                : { call: 'not checked', people: [], round: null, earlier: false, roundsLeft: 1 };
        }

        /** The numbers there are now, null when there are none: those of a round before somebody came or went are of
         *  no use any more. */
        numbers(state) {
            const view = this.rounds && this.rounds.view;
            return view && view.is === 'numbers' && state.round === view.round ? view : null;
        }

        /** Whose number this person has not answered yet, while there are any. */
        unanswered() {
            const view = this.numbers(this.state());
            return view ? this.others.filter((one) => this.answered.get(one.name) !== view.round) : [];
        }

        /** Whose number is to be read once more. */
        again() {
            const waits = new Set(this.state().people.filter((one) => one.is === 'again').map((one) => one.name));
            return this.others.filter((one) => waits.has(one.name));
        }

        /** Who is not connected to this page. */
        missing() {
            const connected = new Set(this.each.filter((one) => one.connected).map((one) => one.name));
            return this.others.filter((one) => !connected.has(one.name));
        }

        /** A press that asks for the check. While numbers wait for an answer it only shows them: new ones would come
         *  while somebody still reads the old ones aloud, and what is then different says nothing. */
        async begin() {
            this.open = true;
            if (this.large) { this.draw(); return; }
            if (this.asking || !this.rounds || this.missing().length || this.unanswered().length) {
                this.draw();
                return;
            }
            Object.assign(this, { asking: true, told: null });
            this.draw();
            const before = this.rounds.newest;
            try {
                const { past } = this.rounds;
                const out = await this.post({ type: 'check', kind: 'begin', ...(past ? { after: past } : null) });
                // The press joined a round this page has already: it shows that one.
                if (out && out.round <= before) this.asking = false;
                else this.later(() => { if (this.asking) this.toldNow('no-answer'); }, WORD_MS);
            } catch (e) {
                this.refusal = (e && e.message) || '';
                this.toldNow(e && e.status === 429 ? 'over' : 'no-answer');
            }
            this.draw();
        }

        get large() { return this.others.length + 1 > CHECK_PEOPLE; }

        toldNow(what) {
            Object.assign(this, { asking: false, told: what, blamed: [] });
            this.draw();
        }

        /** The vault's word that a round began. It is over the list this page has, once the changes on their way are
         *  taken: nobody else's names count. */
        async begun({ round }) {
            const people = await this.now();
            if (this.over || !(round > this.rounds.newest)) return;
            // Somebody asked for new numbers while this person was still comparing: that is said with them.
            const waits = this.again().concat(this.unanswered());
            this.renewed = waits.length ? new Set(waits.map((one) => one.name)) : null;
            Object.assign(this, { asking: false, told: null, blamed: [], open: true, check: null });
            this.theirWords.clear();
            await this.rounds.begin(round, people.map((one) => ({ ...one })));
            await this.whose(null);
        }

        /** The view of the round changed. */
        turned() {
            const { view } = this.rounds;
            this.told = view.is === 'failed' ? view.why : view.is !== 'numbers' ? null : this.renewed ? 'new' : 'read';
            if (view.why === 'no-answer' && this.check) {
                // Nobody shows their value before everybody promised: while a promise is missing, that is who.
                const { promises, values } = this.check;
                const without = (got) => this.others.filter((one) => !got.has(one.name));
                this.blamed = without(promises).length ? without(promises) : without(values);
            }
            if (view.is === 'numbers') {
                this.holdAll = view.at;
                this.later(() => this.draw(), HOLD_MS);
            }
            this.draw();
        }

        /** Whose page sent what did not fit: whoever sent something else than they promised over this list, or else
         *  the one whose message broke the round off. */
        async whose(from) {
            const { check } = this;
            if (this.told !== 'did-not-fit' || this.blamed.length || !check) return;
            const wrong = [];
            for (const one of this.others) {
                const [promise, value] = [check.promises.get(one.name), check.values.get(one.name)];
                if (promise && value && await check.promiseOf(one.name, value) !== promise) wrong.push(one);
            }
            this.blamed = wrong.length ? wrong : this.others.filter((one) => one.name === from);
            this.draw();
        }

        /** Somebody pressed "Different" on somebody's tile, says the vault. */
        theySay({ round, from, name }) {
            const view = this.numbers(this.state());
            if (!view || round !== view.round || from === name) return;
            if (!this.shownOf(from) || !this.shownOf(name) || from === this.tab.name) return;
            this.theirWords.set(`${from} ${name}`, { from, name });
            this.draw();
        }

        /** What this person heard of one of the others, about the number that stood on the tile when they pressed. */
        async press(name, fits) {
            const round = this.drawn;
            if (this.busy || !round || this.held(name) || this.answered.get(name) === round) return;
            this.busy = true;
            try {
                const heard = await this.tab.checks.heard(round, name, fits);
                if (this.over || heard.result === 'refused') return;
                if (heard.is === 'again') {
                    this.holdOne.set(name, performance.now());
                    this.later(() => this.draw(), HOLD_MS);
                    return;
                }
                this.answered.set(name, round);
                // A wrong number stays wrong whatever is read later, but what this person said now was "Same".
                if (heard.is === 'wrong' && !fits) this.send({ kind: 'different', round, name });
            } finally {
                this.busy = false;
                if (!this.over) this.draw();
            }
        }

        held(name) {
            const from = Math.max(this.holdAll, this.holdOne.has(name) ? this.holdOne.get(name) : -Infinity);
            return performance.now() - from < HOLD_MS - 20;
        }

        // ---- what is built

        build() {
            const strip = el('div', 'call-strip');
            this.sign = withId(el('span', 'call-top-secure'), 'group-call-sign');
            this.sign.title = 'Your browser encrypts sound, pictures and screens. Check this call to make sure that '
                + 'nobody swapped the keys.';
            this.signText = el('span');
            this.sign.append(icon('lock'), this.signText);
            this.checked = withId(polite(el('span', 'call-checked')), 'group-call-checked');
            this.button = withId(pushed('call-strip-btn', 'Check this call', () => this.begin()), 'group-call-check');
            this.renew = withId(pushed('call-strip-btn', 'New numbers', () => this.begin()), 'group-call-check-again');
            this.hide = withId(pushed('call-strip-btn', '', () => this.shut()), 'group-call-check-close');
            this.waits = withId(el('span', 'call-check-hint'), 'group-call-check-missing');
            strip.append(this.sign, this.checked, this.button, this.renew, this.hide, this.waits);
            this.strip = strip;
            // One place for what the round says, and one for what stays.
            this.note = withId(polite(el('div', 'call-check-note')), 'group-call-check-note');
            this.left = withId(el('div', 'call-check-hint'), 'group-call-check-left');
            this.notes = polite(el('div', 'call-notes'));
            this.earlier = withId(el('div', 'call-note is-bad', 'A number was different earlier in this call.'),
                'group-call-was-wrong');
            this.stop = withId(el('div', 'call-note is-bad'), 'group-call-trouble');
            // Read out from outside the call, from a place that is there from the start: one that only appears as it
            // speaks may not be read out, nor one inside a call that is small (static/js/call_dock.js).
            this.aloud = polite(el('div', 'sr-only group-call-said'));
            document.body.appendChild(this.aloud);
            this.stopText = el('span');
            this.join = withId(pushed('call-strip-btn', 'Join again', () => this.rejoin()), 'group-call-join-again');
            this.stop.append(this.stopText, this.join);
            this.node.append(strip, this.stop, this.notes, this.note, this.left);
            const own = el('div', 'group-call-check is-own');
            const number = withId(el('div', 'call-check-number'), 'group-call-check-own');
            own.append(el('div', 'call-check-whose', 'Read your number aloud'), number,
                el('div', 'call-check-hint', 'Do not send it in the chat.'));
            this.own = { node: own, number };
        }

        buildBox(person) {
            const node = el('div', 'group-call-check');
            const numbers = el('div', 'group-call-check-numbers');
            const whose = el('div', 'call-check-whose');
            const number = el('div', 'call-check-number');
            const pair = el('div', 'call-check-pair');
            const press = (fits) => () => {
                const one = this.others.find((o) => o.person === person);
                if (one) this.press(one.name, fits);
            };
            const same = pushed('call-check-btn group-call-check-same', 'Same', press(true));
            const different = pushed('call-check-btn group-call-check-different', 'Different', press(false));
            pair.append(same, different);
            numbers.append(whose, number, pair);
            const status = polite(el('div', 'group-call-check-status'));
            node.append(numbers, status);
            return { node, numbers, whose, number, same, different, status };
        }

        // ---- what is shown

        words(what, state) {
            const whose = listed(this.blamed.map((one) => `${one.shown}'s`));
            const blamed = whose && `${whose} ${this.blamed.length > 1 ? 'pages' : 'page'}`;
            const waits = this.renewed ? this.others.filter((one) => this.renewed.has(one.name)) : [];
            return {
                read: 'Each of you reads the number on your own picture aloud, one after the other. Compare what you '
                    + 'hear with the number on that person\'s picture.',
                new: `The numbers are new. Ask ${listed(waits.map((one) => one.shown)) || 'everyone'} to read `
                    + 'again from the start.',
                'no-answer': blamed ? `${blamed} did not take part, so nothing was checked.`
                    : 'The check did not begin, so nothing was checked.',
                'did-not-fit': `What ${blamed || "somebody's page"} sent did not fit, so nothing was checked.`,
                changed: 'Somebody came or left during the check, so nothing was checked.',
                over: state.roundsLeft < 1 ? '' : this.refusal || 'This call cannot be checked any more.',
            }[what] || '';
        }

        /** What stands for the whole call: { is, text }. */
        whole(state) {
            if (state.call === 'wrong') return { is: 'wrong', text: LISTENING };
            if (this.tab && this.tab.checks.suspicious) {
                return { is: 'unfinished', text: 'The check does not finish. Treat this call as not private.' };
            }
            if (state.call === 'checked') {
                // The time at which it became so, also when it did because somebody left.
                if (!this.wasChecked) this.checkedAt = clock();
                this.wasChecked = true;
                return { is: 'checked', text: `Checked at ${this.checkedAt}. You heard everyone's number.` };
            }
            this.wasChecked = false;
            const right = new Set(state.people.filter((one) => one.is === 'right').map((one) => one.name));
            const names = (list) => listed(list.map((one) => one.shown));
            const not = names(this.others.filter((one) => !right.has(one.name)));
            const done = this.others.filter((one) => right.has(one.name));
            // Everyone had been heard, and then somebody came.
            const came = !!this.checkedAt && done.length > 0;
            if (!done.length) this.checkedAt = null;
            return { is: 'not-checked', text: !done.length ? 'Not checked' : came ? `Not checked with ${not}.`
                : `Checked with ${names(done)}. Not with ${not}.` };
        }

        draw() {
            if (this.over) return;
            const state = this.state();
            if (state.call === 'wrong' || state.earlier) this.wasWrong = true;
            const { is, text } = this.whole(state);
            const flows = this.each.some((one) => one.flows);
            const alone = !this.others.length;
            const view = this.numbers(state);
            const shows = !!view && this.open && !this.asking;
            const missing = this.missing();
            this.node.dataset.state = is;
            this.strip.hidden = alone;
            this.sign.dataset.state = flows ? 'encrypted' : 'making';
            // Between whom it is encrypted is just what a different number puts in doubt.
            this.sign.hidden = is === 'wrong' || this.wasWrong;
            say(this.signText, flows ? 'Encrypted between the people in this call' : 'Setting up encryption');
            this.checked.hidden = !flows && is !== 'wrong';
            this.checked.dataset.state = is;
            say(this.checked, text);

            const waiting = this.asking || !!(this.rounds && this.rounds.view && this.rounds.view.is === 'waiting');
            const done = state.roundsLeft < 1;
            this.node.dataset.check = waiting ? 'waiting' : shows ? 'numbers' : 'none';
            this.node.dataset.round = String((view && view.round) || '');
            const answers = view ? this.unanswered().length : 0;
            this.button.hidden = !flows || shows || waiting || this.large;
            this.button.disabled = !this.rounds || missing.length > 0 || (done && !answers);
            this.renew.hidden = !shows || answers > 0;
            this.renew.disabled = missing.length > 0 || done;
            const failed = !waiting && !shows && !!this.told && !['read', 'new'].includes(this.told);
            this.hide.hidden = !shows && !failed;
            say(this.hide, shows ? 'Hide the numbers' : 'Close');
            this.waits.hidden = !flows || !missing.length || waiting || (shows && answers > 0) || this.large;
            say(this.waits, `Not connected to ${listed(missing.map((one) => one.shown))} yet.`);
            const told = waiting ? 'waiting' : failed || (shows && answers > 0) ? this.told : '';
            this.note.dataset.say = told;
            say(this.note, told === 'waiting' ? 'Waiting for everyone\'s page.' : this.words(told, state));
            say(this.left, this.large ? (flows ? 'This call is too large to check.' : '')
                : state.roundsLeft > FEW_LEFT ? '' : done ? 'This call cannot be checked any more.'
                : `You can check this call ${state.roundsLeft} more ${state.roundsLeft === 1 ? 'time' : 'times'}.`);
            this.stop.hidden = !this.trouble;
            this.node.toggleAttribute('data-trouble', !!this.trouble);
            say(this.stopText, this.warning);
            say(this.aloud, this.warning);
            this.join.hidden = !this.trouble || !this.trouble.again;
            this.drawNotes(state);
            this.drawTiles(state, view, shows);
        }

        // Added and taken away one by one: a region is read out by what is new in it.
        drawNotes(state) {
            const lines = new Map();
            const said = new Set(state.people.filter((one) => ['right', 'wrong'].includes(one.is))
                .map((one) => one.name));
            if (this.rounds && this.rounds.newest) {
                for (const one of this.others) {
                    if (!this.returned.has(one.person) || said.has(one.name)) continue;
                    lines.set(`back ${one.name}`, `${one.shown} joined again from another window. Not checked.`);
                }
            }
            for (const [key, { from, name }] of this.theirWords) {
                const [who, whose] = [this.shownOf(from), this.shownOf(name)];
                if (!who || !whose) continue;
                const theirs = name === this.tab.name ? 'your' : `${whose}'s`;
                lines.set(key, `${who} says that ${theirs} number is different.`);
            }
            const there = new Map(Array.from(this.notes.children, (n) => [n.dataset.line, n]));
            there.forEach((node, key) => { if (key && !lines.has(key)) node.remove(); });
            lines.forEach((text, key) => {
                let node = there.get(key);
                if (!node) {
                    node = el('div', 'call-note');
                    node.dataset.line = key;
                    node.dataset.what = key.startsWith('back ') ? 'came-back' : 'they-say';
                    this.notes.appendChild(node);
                }
                say(node, text);
            });
            if (this.wasWrong && this.earlier.parentNode !== this.notes) {
                this.notes.insertBefore(this.earlier, this.notes.firstChild);
            }
        }

        drawTiles(state, view, shows) {
            this.drawn = shows ? view.round : null;
            this.own.node.hidden = !shows;
            say(this.own.number, shows ? view.codes[this.tab.name] : '');
            const stands = new Map(state.people.map((one) => [one.name, one.is]));
            this.boxes.forEach((box, person) => {
                const one = this.others.find((o) => o.person === person);
                if (!one) { box.node.remove(); this.boxes.delete(person); return; }
                const { name, shown } = one;
                const is = stands.get(name) || 'not checked';
                const known = is !== 'not checked' || !!(this.rounds && this.rounds.newest);
                const status = {
                    right: 'Checked', wrong: LISTENING, again: `Ask ${shown} to read it again. Still different?`,
                }[is] || 'Not checked';
                box.node.dataset.state = is.replace(' ', '-');
                box.node.hidden = !known;
                box.numbers.hidden = !shows;
                say(box.whose, `Is this the number ${shown} reads?`);
                say(box.number, shows ? view.codes[name] : '');
                const answered = shows && this.answered.get(name) === view.round;
                for (const b of [box.same, box.different]) b.disabled = !shows || answered || this.held(name);
                box.same.setAttribute('aria-label', `Same: ${shown}'s number`);
                box.different.setAttribute('aria-label', `Different: ${shown}'s number`);
                say(box.status, status);
            });
        }

        /** Hides the numbers, or puts away why there are none; false when there was neither. */
        shut() {
            if (this.hide.hidden) return false;
            if (this.node.dataset.check !== 'numbers') this.told = null;
            this.open = false;
            this.draw();
            this.button.focus({ preventScroll: true });
            return true;
        }
    }

    /** The card of a call that ended on this device for a reason: it stays until it is read and closed. ``again``
     *  joins the call again. */
    function ended(why, again, more) {
        const { title, text, again: can } = ENDED[why] || ENDED.worker;
        const root = withId(el('div', 'call-root is-ended'), 'group-call-ended');
        const card = el('div', 'call-ended');
        card.dataset.why = why;
        card.setAttribute('role', 'alert');
        const words = el('div', 'call-ended-words');
        words.append(el('div', 'call-ended-title', title || 'Group call ended'),
            withId(el('div', 'call-ended-why', more || text), 'group-call-ended-why'));
        const acts = el('div', 'call-ended-actions');
        if (can) {
            acts.appendChild(withId(pushed('call-check-btn', 'Join again', () => { root.remove(); again(); }),
                'group-call-ended-again'));
        }
        acts.appendChild(withId(pushed('call-check-btn', 'Close', () => root.remove()), 'group-call-ended-close'));
        words.appendChild(acts);
        card.appendChild(words);
        root.appendChild(card);
        return root;
    }

    const trouble = (why, name) => (WRONG[why] ? WRONG[why](name) : '');

    /** Everybody else on the list as group_calls.js shows people: their connection, or for somebody without one what
     *  there is to show of them. */
    function shownAs(each) {
        const nobody = (one) => ({
            stream: null, state: { mic: true, cam: false, screen: false }, shows: {}, connected: false, quiet: false,
            unreachable: one.late, quality: null,
        });
        return new Map(Array.from(each, ([person, one]) => [person, one.peer || nobody(one)]));
    }

    window.GroupCallSign = Object.freeze({ People, ended, trouble, shownAs });
})();
