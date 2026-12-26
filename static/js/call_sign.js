/*
 * What an encrypted call between two says about itself (static/js/calls.js shows it): the sign that it is encrypted,
 * whether it was checked, what is wrong, and the check itself.
 *
 * The sign says "Encrypted" only while the connection has its secret and everything on it goes through the frame
 * worker, and "Checked" only after this person said that they heard the right number. Nothing here says that a call is
 * secure or safe: it says what was done, and by whom.
 *
 * The check: each page shows two numbers, one for each person. Each reads their own aloud; the other one compares what
 * they hear with what stands there, and presses Same or Different. Only their own ears count: what the other one
 * pressed comes through the vault, so it is shown as what they say and changes nothing here. The two buttons wait three
 * seconds after a number changed, so that a press meant for the one before does not count for this one, and the first
 * "Different" asks to have the number read again. The rounds are static/js/call_crypto.js's, what counts is decided in
 * static/js/call_keys.js.
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    // How long the two buttons wait after a number was shown, and after the first "Different": a double click there
    // is not two answers.
    const HOLD_MS = 3000;
    // How long the vault's word that a round began may take after a press.
    const WORD_MS = 10000;
    // How many checks are left when the page begins to say so.
    const FEW_LEFT = 5;

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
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

    function withId(node, id) {
        node.id = id;
        return node;
    }

    // Written only when it changes, so that a region read out is read once.
    function say(node, text) {
        if (node.textContent !== text) node.textContent = text;
    }

    const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    /** The sign and the check of one call between two. ``name`` is how this page shows the other person. */
    class TwoPeople {
        constructor(name) {
            Object.assign(this, {
                name, made: 'none', connected: false, problem: null, cannot: false, timers: new Set(), over: false,
                tab: null, me: null, peer: null, post: null, rounds: null,
                open: false, asking: false, told: null, checkedAt: null, wasWrong: false, busy: false, renewed: false,
                holdFrom: 0, refusal: '',
            });
            this.node = el('div', 'call-seal');
            this.buildStrip();
            this.buildNotes();
            this.buildPanel();
            // The strip has a line above the picture; what is said and the check lie over it (static/css/calls.css).
            const over = el('div', 'call-seal-over');
            over.append(this.notes, this.panel);
            this.node.appendChild(over);
            this.draw();
        }

        // ---- what calls.js tells

        /** 'none' (nothing to say yet), 'making' (no secret yet) or 'encrypted'. */
        stands(made, connected) {
            Object.assign(this, { made, connected });
            this.draw();
        }

        /** Null, or 'cannot-hear'. */
        has(problem) {
            if (this.problem === problem) return;
            this.problem = problem;
            this.draw();
        }

        /** Every window of the other person that spoke up cannot take an encrypted call. */
        theyCannot(cannot) {
            this.cannot = cannot;
            this.draw();
        }

        /** The keys are there. ``me`` and ``peer``: { person, shown, name }, who, as this page shows them, and the name
         *  of their tab. ``post`` sends a step to the vault. */
        ready({ tab, me, peer, post }) {
            if (this.rounds) return;
            Object.assign(this, { tab, me, peer, post });
            this.rounds = new window.CallCrypto.Rounds(tab, (step) => this.send(step), () => this.turned());
        }

        /** A message of the check from the vault. */
        hear(data) {
            if (!this.rounds || this.over || !data) return;
            if (data.kind === 'round') this.begun(data);
            else if (data.kind === 'different') this.theySay(data);
            else this.rounds.heard(this.peer.name, data);
        }

        close() {
            this.over = true;
            this.timers.forEach(clearTimeout);
            if (this.rounds) this.rounds.close();
        }

        // ---- the rounds

        later(fn, ms) {
            const timer = setTimeout(() => { this.timers.delete(timer); if (!this.over) fn(); }, ms);
            this.timers.add(timer);
        }

        send(step) {
            return this.post(Object.assign({ type: 'check' }, step)).catch(() => { /* the round ends by its time */ });
        }

        /** Whether numbers stand here that this person has not answered yet. */
        unanswered() {
            const view = this.rounds && this.rounds.view;
            return !!view && view.is === 'numbers' && this.pressed !== view.round;
        }

        /** A press that asks for the check. While numbers wait for an answer it only shows them: new ones would come
         *  while somebody still reads the old ones aloud, and what is then different says nothing. */
        async begin() {
            this.open = true;
            if (this.asking || !this.rounds || this.unanswered()) { this.draw(); return; }
            this.asking = true;
            this.told = null;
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

        toldNow(what) {
            this.asking = false;
            this.told = what;
            this.draw();
        }

        /** The vault's word that a round began, with the two people in it. They must be this one and the other one,
         *  under the names this page shows: nobody else can be in a call between two. */
        begun({ round, people }) {
            const list = (Array.isArray(people) ? people : [])
                .map((one) => (Array.isArray(one) ? one.map(String) : []));
            const both = [this.me, this.peer];
            const fits = list.length === 2 && both.every((who) => (
                list.some(([person, shown]) => person === who.person && shown === who.shown)));
            // The other person asked for new numbers while this one was still comparing: that is said with them.
            if (this.unanswered()) this.renewed = true;
            this.asking = false;
            this.told = null;
            this.open = true;
            this.rounds.begin(round, fits ? both.map((one) => ({ ...one })) : []);
        }

        /** The view of the round changed. */
        turned() {
            const { view } = this.rounds;
            this.told = view.is === 'failed' ? view.why : view.is !== 'numbers' ? null : this.renewed ? 'new' : 'read';
            if (view.is === 'numbers') {
                this.renewed = false;
                this.hold(view.at);
            }
            this.draw();
        }

        theySay({ round, name }) {
            const { view } = this.rounds;
            if (!view || round !== view.round || name !== this.tab.name) return;
            this.open = true;
            this.told = 'they-say';
            this.draw();
        }

        /** What this person heard, about the number that stood there when they pressed (``this.drawn``). */
        async press(fits) {
            const round = this.drawn;
            if (this.busy || !round || this.held()) return;
            this.busy = true;
            try {
                const heard = await this.tab.checks.heard(round, this.peer.name, fits);
                if (this.over || heard.result === 'refused') return;
                this.told = { right: 'same', again: 'again', wrong: 'different' }[heard.is];
                if (heard.is === 'again') { this.hold(performance.now()); return; }
                this.pressed = round;
                if (heard.is === 'right') this.checkedAt = clock();
                // A wrong number stays wrong whatever is read later, but what this person said now was "Same".
                else if (!fits) this.send({ kind: 'different', round, name: this.peer.name });
            } finally {
                this.busy = false;
                if (!this.over) this.draw();
            }
        }

        hold(from) {
            this.holdFrom = from;
            this.later(() => this.draw(), HOLD_MS);
        }

        held() { return performance.now() - this.holdFrom < HOLD_MS - 20; }

        // ---- what is shown

        buildStrip() {
            const strip = el('div', 'call-strip');
            this.sign = withId(el('span', 'call-top-secure'), 'call-sign');
            this.sign.title = 'Your browser encrypts sound, pictures and screens. Check this call to make sure that '
                + 'nobody swapped the keys.';
            this.signText = el('span');
            this.sign.append(icon('lock'), this.signText);
            this.checked = withId(el('span', 'call-checked'), 'call-checked');
            this.button = this.pushed('call-check', 'Check this call', () => this.begin(), 'call-strip-btn');
            strip.append(this.sign, this.checked, this.button);
            this.strip = strip;
            this.node.appendChild(strip);
        }

        buildNotes() {
            this.notes = el('div', 'call-notes');
            this.notes.setAttribute('role', 'status');
            this.notes.setAttribute('aria-live', 'polite');
            this.earlier = withId(el('div', 'call-note is-bad'), 'call-was-wrong');
            this.problemNote = withId(el('div', 'call-note'), 'call-problem');
            this.cannotNote = withId(el('div', 'call-note'), 'call-cannot');
        }

        buildPanel() {
            const panel = withId(el('div', 'call-check-panel'), 'call-check-panel');
            panel.setAttribute('role', 'group');
            panel.setAttribute('aria-label', 'Check this call');
            const top = el('div', 'call-check-top');
            const shut = this.pushed('call-check-close', 'Close', () => { this.open = false; this.draw(); });
            top.append(el('div', 'call-check-title', 'Check this call'), shut);
            this.wait = el('p', 'call-check-wait', `Waiting for ${this.name}'s page.`);
            this.numbers = el('div', 'call-check-numbers');
            const own = el('div', 'call-check-one');
            this.own = withId(el('div', 'call-check-number'), 'call-check-own');
            own.append(el('div', 'call-check-whose', 'Read your number aloud'), this.own,
                el('div', 'call-check-hint', 'Do not send it in the chat.'));
            const theirs = el('div', 'call-check-one');
            this.theirs = withId(el('div', 'call-check-number'), 'call-check-theirs');
            this.same = this.pushed('call-check-same', 'Same', () => this.press(true));
            this.different = this.pushed('call-check-different', 'Different', () => this.press(false));
            const pair = el('div', 'call-check-pair');
            pair.append(this.same, this.different);
            theirs.append(el('div', 'call-check-whose', `Is this the number ${this.name} reads?`), this.theirs, pair);
            this.numbers.append(own, theirs);
            this.note = withId(el('div', 'call-check-note'), 'call-check-note');
            this.note.setAttribute('role', 'status');
            this.note.setAttribute('aria-live', 'polite');
            this.left = el('div', 'call-check-hint');
            this.again = this.pushed('call-check-again', 'New numbers', () => this.begin());
            panel.append(top, this.wait, this.numbers, this.note, this.left, this.again);
            panel.hidden = true;
            this.panel = panel;
        }

        // ``data-key`` keeps the focus on the button while the call is drawn again around it (calls.js).
        pushed(id, label, onClick, cls) {
            const b = withId(el('button', cls || 'call-check-btn', label), id);
            b.type = 'button';
            b.dataset.key = id;
            b.addEventListener('click', onClick);
            return b;
        }

        words(what) {
            const { name } = this;
            return {
                read: `Listen to ${name} read their number, and compare it with the one here.`,
                new: `The numbers are new. Ask ${name} to read again from the start.`,
                again: `Ask ${name} to read it again. Still different?`,
                same: `You heard ${name}'s number. ${name} checks yours on their own screen.`,
                different: 'Somebody may be listening. Leave this call and do not use it for anything private.',
                'no-answer': `${name}'s page did not take part, so nothing was checked.`,
                'did-not-fit': `What ${name}'s page sent did not fit, so nothing was checked.`,
                over: this.refusal || 'This call cannot be checked any more.',
                'they-say': `${name} says that your number is different.`,
            }[what] || '';
        }

        state() {
            const { checks } = this.tab || {};
            const state = checks ? checks.state() : { call: 'not checked', roundsLeft: 1 };
            if (state.call === 'wrong' || state.earlier) this.wasWrong = true;
            const is = state.call === 'wrong' ? 'wrong' : checks && checks.suspicious ? 'unfinished'
                : state.call === 'checked' ? 'checked' : 'not-checked';
            return { is, left: state.roundsLeft };
        }

        draw() {
            if (this.over) return;
            const { is, left } = this.state();
            const encrypted = this.made === 'encrypted';
            this.strip.hidden = this.made === 'none';
            this.sign.dataset.state = this.made;
            // Between whom it is encrypted is just what a different number puts in doubt.
            this.sign.hidden = is === 'wrong';
            say(this.signText, encrypted ? 'Encrypted between the people in this call' : 'Setting up encryption');
            this.checked.hidden = !encrypted && is !== 'wrong';
            this.checked.dataset.state = is;
            say(this.checked, {
                'not-checked': 'Not checked',
                checked: `Checked at ${this.checkedAt}. You heard everyone's number.`,
                wrong: 'Somebody may be listening. Leave this call and do not use it for anything private.',
                unfinished: 'The check does not finish. Treat this call as not private.',
            }[is]);
            this.button.hidden = !encrypted || !this.connected || !this.rounds || this.open;

            say(this.earlier, 'A number was different earlier in this call.');
            say(this.problemNote, this.problem === 'cannot-hear' ? `Can't hear ${this.name} yet` : '');
            this.problemNote.dataset.state = this.problem || '';
            say(this.cannotNote, `${this.name}'s browser can't take encrypted calls. Send a message instead.`);
            const notes = [this.wasWrong && this.earlier, this.problem && this.problemNote,
                this.cannot && this.cannotNote].filter(Boolean);
            // Added and taken away one by one: a region is read out by what is new in it.
            Array.from(this.notes.children).forEach((n) => { if (!notes.includes(n)) n.remove(); });
            notes.forEach((n) => { if (n.parentNode !== this.notes) this.notes.appendChild(n); });
            this.drawPanel(left);
        }

        drawPanel(left) {
            const view = this.rounds && this.rounds.view;
            const shown = !this.asking && view && view.is === 'numbers';
            const waits = this.asking || (view && view.is === 'waiting');
            this.panel.hidden = !this.open || this.made === 'none';
            this.panel.dataset.state = waits ? 'waiting' : shown ? 'numbers' : 'failed';
            this.panel.dataset.round = String((view && view.round) || '');
            this.wait.hidden = !waits;
            this.numbers.hidden = !shown;
            say(this.own, shown ? view.codes[this.tab.name] : '');
            say(this.theirs, shown ? view.codes[this.peer.name] : '');
            this.drawn = shown ? view.round : null;
            const pressed = shown && this.pressed === view.round;
            for (const b of [this.same, this.different]) b.disabled = !shown || pressed || this.held();
            const told = waits && this.told !== 'they-say' ? null : this.told;
            this.note.dataset.say = told || '';
            say(this.note, this.words(told));
            say(this.left, left > FEW_LEFT ? '' : left < 1 ? 'This call cannot be checked any more.'
                : `You can check this call ${left} more ${left === 1 ? 'time' : 'times'}.`);
            this.again.hidden = !!waits || (shown && !pressed);
            this.again.disabled = left < 1;
        }

        /** What the small window shows of it: only that somebody may be listening. */
        small() {
            const { is } = this.state();
            return is === 'wrong' || is === 'unfinished' ? this.checked : null;
        }

        /** Everything, for the full window. */
        full() {
            if (this.checked.parentNode !== this.strip) this.strip.insertBefore(this.checked, this.button);
            return this.node;
        }

        /** Closes the panel; false when it was not open. */
        shut() {
            if (!this.open || this.panel.hidden) return false;
            this.open = false;
            this.draw();
            this.button.focus({ preventScroll: true });
            return true;
        }
    }

    window.CallSign = Object.freeze({ TwoPeople });
})();
