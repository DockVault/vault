/*
 * The sounds of the web app, made in the browser with the Web Audio API (no sound files, nothing fetched).
 *
 * cue(name) plays one:
 *   ring       someone calls: three rising notes, twice, again every 2.6 s until quiet()
 *   outgoing   the other side rings: a soft double tone, again every 4 s until quiet()
 *   message    something new: two short soft notes, once (when it plays: static/js/live.js chime)
 * A sound with ``every`` in CUES goes on until quiet() or the next such sound; one without plays once, over whatever
 * goes on, and is left out while the page may not make sound yet (it would otherwise play late).
 *
 * A page may only make sound after the person has pressed something in it: the context is made, or woken, on the first
 * press or key. Nothing plays where the browser or the device is silenced.
 */
(function () {
    'use strict';

    let audio = null;              // the AudioContext, made on a first gesture
    let going = null;              // the timer of the sound that goes on

    function context() {
        if (!audio) {
            const AC = window.AudioContext || window.webkitAudioContext;
            if (!AC) return null;
            try { audio = new AC(); } catch (_) { return null; }
        }
        if (audio.state === 'suspended') audio.resume().catch(() => {});
        return audio;
    }

    // A page may only start sound after a gesture: the context is made (or woken) on the first one.
    ['pointerdown', 'keydown'].forEach((t) => {
        window.addEventListener(t, () => { context(); }, { capture: true, passive: true });
    });

    // One note: a sine tone from ``at`` (seconds of the context's clock), with a soft start and end.
    function note(ctx, at, freq, length, gain) {
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.value = freq;
        g.gain.setValueAtTime(0.0001, at);
        g.gain.exponentialRampToValueAtTime(gain, at + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, at + length);
        osc.connect(g).connect(ctx.destination);
        osc.start(at);
        osc.stop(at + length + 0.05);
    }

    const CUES = {
        ring: {
            every: 2600,
            play: (ctx, t) => {
                [659.3, 830.6, 987.8, 659.3, 830.6, 987.8]
                    .forEach((f, i) => note(ctx, t + i * 0.16 + (i > 2 ? 0.18 : 0), f, 0.22, 0.07));
            },
        },
        outgoing: {
            every: 4000,
            play: (ctx, t) => { note(ctx, t, 440, 1.0, 0.035); note(ctx, t, 480, 1.0, 0.03); },
        },
        message: { play: (ctx, t) => { note(ctx, t, 587.3, 0.14, 0.04); note(ctx, t + 0.1, 880, 0.16, 0.035); } },
    };

    function cue(name) {
        const sound = Object.prototype.hasOwnProperty.call(CUES, name) ? CUES[name] : null;
        if (!sound) return;
        if (sound.every) quiet();
        const ctx = context();
        if (!ctx || (!sound.every && ctx.state !== 'running')) return;
        const run = () => sound.play(ctx, ctx.currentTime + 0.02);
        run();
        if (sound.every) going = setInterval(run, sound.every);
    }

    // Ends the sound that goes on (answered, declined, over).
    function quiet() {
        if (going) { clearInterval(going); going = null; }
    }

    window.Sounds = { cue, quiet, context };
})();
