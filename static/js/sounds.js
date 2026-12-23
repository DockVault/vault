/*
 * The sounds of the web app, made in the browser with the Web Audio API (no sound files, nothing
 * fetched).
 *
 * cue(name) plays one:
 *   ring       someone calls; again and again until quiet()
 *   outgoing   the other side rings: a soft double tone, again every 4 s until quiet()
 *   message    something new: two short soft notes, once (when it plays: static/js/live.js chime)
 *   lost       a call lost its connection; once
 *   back       it has its connection back; once
 * A sound of CUES with ``every`` goes on until quiet() or the next such sound; one without plays once, over whatever
 * goes on. A sound asked for while the page may not make sound yet is not played late: one that goes on starts when
 * the page may, one that plays once is left out.
 *
 * There are several sets of ring, lost and back. Each is a script of its own (static/js/call-sounds/) that makes its
 * sounds from sine tones and puts itself into window.CallSoundSets. The page loads them all, each with its hash, as
 * every other script: none is added later, and the sound of a lost connection has to be here before the network goes.
 * Each person picks a set under Your account, kept with their account (PUT /users/me/preferences, call_sounds); until
 * they do, the vault's default counts (GET /chat/calls/config, sounds). With no set at hand (its file did not arrive),
 * a plain ring made here plays, so a call is never missed for it.
 *
 * A page may only make sound after the person has pressed something in it: the context is made, or woken, on the first
 * press or key. Nothing plays where the browser or the device is silenced.
 *
 * Nothing here uses markup strings: every node is built with createElement and textContent.
 */
(function () {
    'use strict';

    // How loud the sets play: they are made about as loud as a sound file can be, and half of that is a ring to hear
    // across a room at a device's usual volume.
    const LEVEL = 0.5;
    // How far ahead the next ring is set into the audio clock: a page in the background runs its timers once a second.
    const AHEAD = 1.5;

    const S = {
        ctx: null,             // the AudioContext, made on a first gesture
        loop: null,            // the ring or outgoing tone going on: {stop}, with ring: true where it is the ring
        once: null,            // the lost or back sound playing: {stop}
        fallback: '',          // the vault's default, once known
        chosen: '',            // this person's choice ('' or 'vault': the vault's default)
    };

    function context() {
        if (!S.ctx) {
            const AC = window.AudioContext || window.webkitAudioContext;
            if (!AC) return null;
            try { S.ctx = new AC(); } catch (_) { return null; }
        }
        if (S.ctx.state === 'suspended') S.ctx.resume().catch(() => {});
        return S.ctx;
    }

    // A page may only start sound after a gesture: the context is made (or woken) on the first one.
    ['pointerdown', 'keydown'].forEach((t) => {
        window.addEventListener(t, () => { context(); }, { capture: true, passive: true });
    });

    // ------------------------------------------------------------------ the sets

    // In the page's order.
    function sets() {
        return Object.entries(window.CallSoundSets || {}).map(([key, set]) => ({ key, name: set.name }));
    }

    function current() {
        const known = sets().map((s) => s.key);
        return [S.chosen, S.fallback, known[0]].find((k) => known.includes(k)) || '';
    }

    function currentSet() { return (window.CallSoundSets || {})[current()] || null; }

    // ------------------------------------------------------------------ playing

    function output(ctx, level) {
        const out = ctx.createGain();
        out.gain.value = level;
        out.connect(ctx.destination);
        return out;
    }

    // Ends what was set into the clock: a short fade, so it never clicks.
    function end(ctx, out, tones) {
        const now = ctx.currentTime;
        out.gain.setValueAtTime(out.gain.value, now);
        out.gain.linearRampToValueAtTime(0, now + 0.03);
        tones.forEach((o) => { try { o.stop(now + 0.04); } catch (_) { /* over already */ } });
        setTimeout(() => out.disconnect(), 200);
    }

    // Plays ``set(at)`` every ``period`` seconds until stop(). Only into a clock that runs: one that does not run yet
    // would play all of it late.
    function loop(ctx, level, period, set) {
        const out = output(ctx, level);
        let next = 0;
        let tones = [];
        const ahead = () => {
            if (ctx.state !== 'running') return;
            next = Math.max(next, ctx.currentTime + 0.02);
            while (next < ctx.currentTime + AHEAD) {
                tones = tones.slice(-400).concat(set(next, out));
                next += period;
            }
        };
        ahead();
        const timer = setInterval(ahead, 250);
        return { stop() { clearInterval(timer); end(ctx, out, tones); } };
    }

    // One note: a sine tone from ``at`` (seconds of the context's clock), with a soft start and end.
    function note(ctx, at, freq, length, gain, out) {
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.value = freq;
        g.gain.setValueAtTime(0.0001, at);
        g.gain.exponentialRampToValueAtTime(gain, at + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, at + length);
        osc.connect(g).connect(out || ctx.destination);
        osc.start(at);
        osc.stop(at + length + 0.05);
        return osc;
    }

    // The sounds that are the same in every set, and the plain ring: play(ctx, t, out) sets one playing from ``t`` on
    // and, for one that goes on, returns its oscillators, so quiet() can end them.
    const CUES = {
        // Three rising notes, twice.
        ring: {
            every: 2600,
            play: (ctx, t, out) => [659.3, 830.6, 987.8, 659.3, 830.6, 987.8]
                .map((f, i) => note(ctx, t + i * 0.16 + (i > 2 ? 0.18 : 0), f, 0.22, 0.07, out)),
        },
        outgoing: {
            every: 4000,
            play: (ctx, t, out) => [note(ctx, t, 440, 1.0, 0.035, out), note(ctx, t, 480, 1.0, 0.03, out)],
        },
        message: { play: (ctx, t) => { note(ctx, t, 587.3, 0.14, 0.04); note(ctx, t + 0.1, 880, 0.16, 0.035); } },
    };
    const OF_A_SET = ['ring', 'lost', 'back'];

    // Ends the sound that goes on (answered, declined, over).
    function quiet() {
        if (S.loop) { S.loop.stop(); S.loop = null; }
    }

    function cue(name) {
        const sound = Object.prototype.hasOwnProperty.call(CUES, name) ? CUES[name] : null;
        if (OF_A_SET.includes(name)) return ofTheSet(name);
        if (!sound) return undefined;
        if (sound.every) quiet();
        const ctx = context();
        if (!ctx) return undefined;
        if (sound.every) S.loop = loop(ctx, 1, sound.every / 1000, (t, out) => sound.play(ctx, t, out));
        else if (ctx.state === 'running') sound.play(ctx, ctx.currentTime + 0.02);
        return undefined;
    }

    function ofTheSet(name) {
        const ctx = context();
        if (name === 'ring') quiet();
        else if (S.once) { S.once.stop(); S.once = null; }
        if (!ctx) return;
        const set = currentSet();
        if (name === 'ring') {
            S.loop = set
                ? loop(ctx, LEVEL, set.lengths.ring, (t, out) => set.schedule(ctx, 'ring', t, out))
                : loop(ctx, 1, CUES.ring.every / 1000, (t, out) => CUES.ring.play(ctx, t, out));
            S.loop.ring = true;
            return;
        }
        if (!set || !set.lengths[name] || ctx.state !== 'running') return;
        const out = output(ctx, LEVEL);
        const tones = set.schedule(ctx, name, ctx.currentTime + 0.02, out);
        const mine = { stop() { end(ctx, out, tones); } };
        S.once = mine;
        setTimeout(() => { if (S.once === mine) S.once = null; }, set.lengths[name] * 1000 + 200);
    }

    // ------------------------------------------------------------------ the choice, under Your account

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    // Draws the choice into Your account: the set, and a button that plays each of its sounds. Hidden where calls are
    // not offered to this person.
    function settings(offered) {
        const section = document.getElementById('us-call-sounds');
        const body = document.getElementById('us-call-sounds-body');
        if (!section || !body) return;
        section.hidden = !offered;
        if (!offered) return;
        const all = sets();
        const byDefault = all.find((s) => s.key === S.fallback) || all[0];
        const pick = el('select', 'form-input');
        pick.id = 'us-call-sounds-set';
        const add = (value, text) => { const o = el('option', null, text); o.value = value; pick.appendChild(o); };
        add('vault', `The vault's default (${byDefault ? byDefault.name : 'none'})`);
        all.forEach((s) => add(s.key, s.name));
        pick.value = all.some((s) => s.key === S.chosen) ? S.chosen : 'vault';
        pick.addEventListener('change', () => {
            quiet();
            choose(pick.value);
            if (window.saveUserPreference) window.saveUserPreference({ call_sounds: pick.value });
        });
        const label = el('label', 'form-label', 'Sounds of a call');
        label.htmlFor = pick.id;
        const plays = el('div', 'us-call-sounds-plays');
        plays.setAttribute('role', 'group');
        plays.setAttribute('aria-label', 'Listen');
        [['ring', 'Ring'], ['lost', 'Connection lost'], ['back', 'Connected again']].forEach(([name, text]) => {
            const b = el('button', 'btn btn-sm btn-secondary', text);
            b.type = 'button';
            b.dataset.sound = name;
            b.setAttribute('aria-label', `Play: ${text}`);
            b.addEventListener('click', () => { if (!busy()) preview(name); });
            plays.appendChild(b);
        });
        body.replaceChildren(label, pick, plays);
    }

    // A call going on, or ringing: its own sounds are not played over.
    function busy() {
        const calls = window.Calls;
        const groups = window.GroupCalls;
        return !!((calls && (calls.inCall() || calls._state.incoming.size)) || (groups && groups.inCall()));
    }

    // One playing of a sound of the current set (the ring too, which otherwise repeats).
    function preview(name) {
        cue(name);
        const ring = S.loop;
        const set = currentSet();
        if (name === 'ring' && ring) {
            const length = set ? set.lengths.ring * 1000 : CUES.ring.every;
            setTimeout(() => { if (S.loop === ring) quiet(); }, length - 100);
        }
    }

    function choose(key) {
        const before = current();
        S.chosen = key === 'vault' ? '' : String(key || '');
        // A call can ring before the person's own choice is known (static/js/calls.js askFirst): it rings on with theirs.
        if (S.loop && S.loop.ring && current() !== before) ofTheSet('ring');
    }

    window.Sounds = {
        cue, quiet, context, sets, current, settings, choose,
        vaultDefault: (key) => { S.fallback = String(key || ''); },
        _state: S,
    };
})();
