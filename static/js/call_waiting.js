/*
 * What a person sees between pressing Start or Join and being in a group call: their own picture with their
 * microphone and camera to turn off, the call's name, who is in it, one line that says how it goes, and Leave.
 * static/js/group_calls.js says which step the joining is at; the line follows from the step and how long it takes.
 *
 *   const view = new CallWaiting.View({ title, initials, mute, camera, leave, again, goIn });
 *   view.to(step, names)        a step begins: 'begins', 'asks' (the browser asks for the microphone), 'connects' (to
 *                               the media server), 'secret' (the call's newest secret is on its way), 'sound'
 *                               (nothing of the others has opened yet), 'people' (these are not reached yet); the
 *                               same step again goes on counting
 *   view.lasts                  how long this step has taken (ms)
 *   view.shows({ local, muted, camOn, picture })    this person's own side
 *   view.people(names)          who is in the call
 *   view.trouble                the line when it says what is wrong, else ''
 *   view.close()
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    const NETWORK = 'This network does not let the call through. Try another network, or tell your administrator.';
    const NO_SECRET = 'The call\'s encryption is not ready yet.';
    const JOINING = 'Joining. You come in as soon as you can hear the others.';
    const STARTING = 'Starting the call.';
    const LOOK_MS = 200;

    // What is said after so long at a step (ms), and whether trying again is offered with it. Before that: that they
    // come in soon.
    const LINES = Object.freeze({
        asks: [{ after: 5000, text: 'Your browser asks for the microphone. Allow it to go on.' }],
        connects: [
            { after: 8000, text: 'Connecting takes longer than usual. Your network may be blocking calls.' },
            { after: 20000, text: NETWORK, again: true },
        ],
        secret: [{ after: 10000, text: NO_SECRET }, { after: 20000, text: NO_SECRET, again: true }],
    });
    const PEOPLE_MS = 8000;

    // "ann", "ann and tom", "ann, tom and lea"
    const listed = (names) => (names.length < 2 ? names.join('')
        : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);

    /** What there is to say at a step after ``ms``: { text, wrong, again, without }. ``wrong``: the text, or '' when
     *  nothing is. ``inside``: how many are in the call; ``names``: at 'people', who is not reached yet; ``without``
     *  offers to go in without them. */
    function line(step, ms, inside, names) {
        if (step === 'people' && names.length && ms >= PEOPLE_MS) {
            const text = `${listed(names)} cannot be reached yet.`;
            return { text, wrong: text, again: false, without: names.length === 1 ? names[0] : 'them' };
        }
        const due = (LINES[step] || []).filter(({ after }) => ms >= after).pop();
        const wrong = due ? due.text : '';
        return { text: wrong || (inside ? JOINING : STARTING), wrong, again: !!due && !!due.again, without: null };
    }

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function icon(name) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function round(cls, onClick) {
        const b = el('button', `call-btn ${cls}`);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    function pushed(id, onClick) {
        const b = el('button', 'call-check-btn');
        b.type = 'button';
        b.id = id;
        b.hidden = true;
        b.addEventListener('click', onClick);
        return b;
    }

    // Written only when it changes, so that a region read out is read once.
    function say(node, text) {
        if (node.textContent !== text) node.textContent = text;
    }

    /** A button that turns something on or off. */
    function turns(button, off, names) {
        const name = off ? names.on : names.off;
        if (button.title === name) return;
        button.classList.toggle('is-off', off);
        button.replaceChildren(icon(off ? `${names.icon}-off` : names.icon));
        button.title = name;
        button.setAttribute('aria-label', name);
        button.setAttribute('aria-pressed', String(off));
    }

    class View {
        constructor(on) {
            Object.assign(this, { on, step: null, since: performance.now(), names: [], inside: [], kept: false });
            this.build();
            this.shows({ local: null, muted: false, camOn: false, picture: false });
            this.to('begins');
            this.timer = setInterval(() => this.draw(), LOOK_MS);
        }

        get lasts() { return performance.now() - this.since; }

        get trouble() { return line(this.step, this.lasts, this.inside.length, this.names).wrong; }

        to(step, names) {
            if (step !== this.step) Object.assign(this, { step, since: performance.now(), kept: false });
            this.names = names || [];
            this.draw();
        }

        people(names) {
            this.inside = names;
            say(this.who, names.length ? `In the call: ${listed(names)}` : '');
            this.draw();
        }

        /** This person's own side. ``picture``: whether their camera was asked for; without ``local`` neither has been
         *  given yet, so there is nothing to turn off. */
        shows({ local, muted, camOn, picture }) {
            if (this.video.srcObject !== local) this.video.srcObject = local;
            this.video.hidden = !camOn;
            this.avatar.hidden = camOn;
            this.crossed.hidden = !muted;
            this.mic.disabled = this.cam.disabled = !local;
            this.cam.hidden = !picture;
            turns(this.mic, muted, { icon: 'mic', on: 'Unmute', off: 'Mute' });
            turns(this.cam, !camOn, { icon: 'video', on: 'Turn the camera on', off: 'Turn the camera off' });
        }

        close() {
            clearInterval(this.timer);
            this.video.srcObject = null;
            this.root.remove();
        }

        draw() {
            // Somebody who chose to go on waiting is not told the same again.
            const ms = this.kept ? 0 : this.lasts;
            const { text, again, without } = line(this.step, ms, this.inside.length, this.names);
            say(this.line, text);
            this.again.hidden = !again;
            this.without.hidden = this.keep.hidden = !without;
            if (without) say(this.without, `Go in without ${without}`);
        }

        build() {
            const { on } = this;
            this.root = el('div', 'call-root');
            this.root.id = 'group-call-waiting';
            const box = el('div', 'call-waiting');
            box.setAttribute('role', 'dialog');
            box.setAttribute('aria-label', 'Joining the group call');
            box.tabIndex = -1;
            box.setAttribute('aria-modal', 'true');
            // It fills the window: the keyboard stays in it (static/js/call_dock.js).
            box.addEventListener('keydown', (e) => { if (window.CallDock) window.CallDock.goesRound(e, box); });
            const head = el('div', 'call-waiting-head');
            this.who = el('div', 'call-waiting-who');
            head.append(el('div', 'call-waiting-title', on.title), this.who);

            const self = el('div', 'call-waiting-self');
            this.video = el('video', 'call-waiting-video');
            Object.assign(this.video, { autoplay: true, playsInline: true, muted: true });
            this.avatar = el('div', 'call-avatar');
            this.avatar.appendChild(el('span', null, on.initials));
            const cap = el('div', 'group-call-cap');
            this.crossed = el('span', 'group-call-mic');
            this.crossed.appendChild(icon('mic-off'));
            cap.append(el('span', 'group-call-name', 'You'), this.crossed);
            self.append(this.video, this.avatar, cap);

            this.line = el('div', 'call-waiting-line');
            this.line.setAttribute('role', 'status');
            this.line.setAttribute('aria-live', 'polite');
            this.again = pushed('call-waiting-again', on.again);
            this.again.textContent = 'Try again';
            this.without = pushed('call-waiting-without', on.goIn);
            this.keep = pushed('call-waiting-keep', () => { this.kept = true; this.draw(); });
            this.keep.textContent = 'Keep waiting';
            const offers = el('div', 'call-waiting-offers');
            offers.append(this.again, this.without, this.keep);

            const buttons = el('div', 'call-waiting-buttons');
            this.mic = round('', on.mute);
            this.cam = round('', on.camera);
            const leave = round('is-danger is-wide', on.leave);
            leave.appendChild(icon('phone-off'));
            leave.title = 'Leave';
            leave.setAttribute('aria-label', 'Leave');
            buttons.append(this.mic, this.cam, leave);

            box.append(head, self, this.line, offers, buttons);
            this.root.appendChild(box);
            document.body.appendChild(this.root);
            box.focus();
        }
    }

    window.CallWaiting = Object.freeze({ View, line, listed, NETWORK });
})();
