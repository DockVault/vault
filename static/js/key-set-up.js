/*
 * What the window "Set up your encryption key" (static/js/key-window.js) does: which step comes when, what its buttons
 * do, and what it says when something goes another way. The cryptography and what is stored are not here: the account
 * key is zkRegisterNewKeypair() and the recovery file zkExportRecoveryKey() in app.js, the post-quantum key is
 * zk-hybrid-page.js.
 *
 *   KeySetUp.open({ at, back, then, about, says, passphrase })  opens the window, or gives the open one back. It goes
 *                      to the step ``at`` ('post-quantum' or 'file') where there is a key already, else to the first
 *                      that is not done yet. ``back``: what the person was at, the words of the last button.
 *                      ``then()``: goes on with it once that button has closed the window, and not where the window
 *                      is closed in any other way. ``about``: what the passphrase protects where they come from, said
 *                      in the first step instead of what it does for vaults. ``says``: why it opens, where the person
 *                      did not ask for it. ``passphrase``: the one just entered, after a change or a restore that
 *                      gave the post-quantum key up; then nothing opens where the server makes none.
 *   KeySetUp.locked()  at a lock of the key: what is typed and what is remembered goes, and the window says so.
 *   KeySetUp.reset()   at a sign-out: the window goes too.
 *   KeySetUp.busyServer()  the server asked for a wait: the window says so, where the wait is its own.
 *
 * What is stored at the end of a step stays, so there is no way back, and a closed window loses nothing: the next one
 * begins with what is stored. Work that has begun goes on when the window is closed; what came of it is said in the
 * corner of the page then, and only then. The encryption passphrase is held from the first step to the last, for the
 * two between them that need it: not longer than the window, and not over a lock.
 */
(function () {
    'use strict';

    const PATIENCE_MS = 3000;               // for what the server says of a post-quantum key, before a step is drawn
    const SLOW_MS = 400;                    // then the window opens before the server has said how far the person is
    const LOCKED = { kind: 'info', text: 'Your encryption key was locked. Enter your passphrase to go on.' };
    const LOCKED_FILE = { kind: 'info', text: 'Your encryption key was locked. The file is good, but DockVault can no '
        + 'longer note that you saved it. To have that noted, save a new one later: in the account menu at the top '
        + 'right, under Encryption key.' };
    const LOCKED_CHOICE = { kind: 'info', text: 'Your encryption key was locked. To add the key now, you enter your '
        + 'passphrase once more.' };
    const CLEARED = { kind: 'info', text: 'What you had typed was cleared, because nothing happened here for a '
        + 'while.' };
    const NO_CODE = { kind: 'info', text: 'Without the code nothing was changed. You can press the button again.' };
    const TAKES_TIME = { kind: 'info', text: 'This takes a few seconds. You may close this window.' };
    const NEW_ELSEWHERE = { kind: 'warning', text: 'Your encryption passphrase was changed in another tab or on '
        + 'another device. Enter the new one.' };
    const NOT_THE_SAME = 'The two entries are not the same.';
    const NOT_ADDED = 'Your encryption key is ready, but a post-quantum key could not be added to it.';
    const NOT_FINISHED = 'Your post-quantum key is not finished yet.';
    const NOT_YOURS = 'This is not your encryption passphrase. Try again.';
    const SET_UP = 'Your encryption key is set up. You can use zero-knowledge vaults now.';
    const NO_FILE = 'There is no recovery file yet. You can save one in the account menu at the top right, under '
        + 'Encryption key.';

    let run = null;     // the window's work, from its opening until it is closed and nothing of it goes on

    function begin(origin, passphrase) {
        return {
            step: _zkSteps(),       // a sign-out ends whatever goes on, here as everywhere with the account key
            ...origin,              // what the person was at: { back, then, about }
            passphrase,
            passphraseMayStay: false,   // from a press on, until the window is closed or the key is locked
            looks: 0,
            tries: [],              // the key pairs of the first step, see zkRegisterNewKeypair()
            parts: { key: 'later', file: 'later' },
            offer: null,            // of a post-quantum key: 'choice', 'make', 'finish', 'unsure', or null for none now
            holdsIt: false,         // the file given here holds the post-quantum key in use
            note: null,             // notes in the vault that this file is safe, and holds the private key for it
            from: null,
            at: null,
            only: false,            // opened for one step alone, from Your account
            shown: false,
            working: false,
            drawn: null,
            says: null,             // said with the next step
            toldOfTheFile: false,   // that there is none yet, by the file's own step or by ready()
            answer: null,
            idle: null,
        };
    }

    function end(r) {
        clearTimeout(r.idle);
        r.passphrase = null;
        r.note = null;
        r.tries.length = 0;
        r.answer = null;
        if (run === r) run = null;
    }

    // ---- the window ------------------------------------------------------------------------------------------------

    function stepsOf(r) {
        const steps = ['passphrase', 'post-quantum', 'file', 'done'];
        return steps.filter(step => step !== 'post-quantum' || r.offer || r.parts['post-quantum']);
    }

    /** The person closed the window and its work goes on. After a sign-out nothing is said any more, anywhere. */
    const behind = r => run === r && !r.shown;

    /** Draw the step as it is now. Behind a closed window what would be said there goes to the corner of the page. */
    function show(r, more = {}) {
        r.drawn = more;
        if (behind(r) && more.says) showToast(more.says.text, more.says.kind);
        if (!r.shown) return;
        KeyWindow.draw({ steps: stepsOf(r), at: r.at, parts: r.parts, from: r.from, back: r.back, about: r.about,
            why: r.why, ...more }, did => heard(r, did));
        lockWhenIdle(r);
    }

    /** Errors under their fields. Only a passphrase that opened nothing can turn out so behind a closed window. */
    function wrong(r, errors) {
        if (!errors) return;
        if (r.shown) KeyWindow.wrong(errors);
        else if (behind(r)) showWarning('Nothing was changed: what you had entered is not your encryption passphrase.');
    }

    function heard(r, did) {
        if (did.press === 'here') {
            lockWhenIdle(r);
            return;
        }
        if (did.press === 'close') {
            r.shown = false;
            if (run !== r) return;
            forget(r);
            clearTimeout(r.idle);
            if (!r.working) over(r);
            refreshEncryptionKeyStatus();
            return;
        }
        r.passphraseMayStay = true;
        const { answer } = r;
        r.answer = null;
        if (answer) answer(did);
    }

    /** Behind a closed window: what there is now, and once that the file is missing, for no page shows it later. */
    function ready(r, what) {
        if (r.toldOfTheFile) return;
        r.toldOfTheFile = true;
        showSuccess(`${what} ${NO_FILE}`);
    }

    /** The window is closed, and nothing of it goes on. */
    function over(r) {
        const { key, file } = r.parts;
        end(r);
        if (key === 'done' && file === 'later') ready(r, SET_UP);
    }

    /**
     * What the person does next. Where the window was closed while something went on, that was the end of it: nobody
     * answers any more. Each wait is a promise of its own, for one that is kept would keep whoever waits for it, and
     * what they hold: the passphrases and the private key.
     */
    function pressed(r) {
        if (!r.shown) over(r);
        return new Promise((resolve) => { if (r.shown) r.answer = resolve; });
    }

    /** Work that does not end with the window. */
    async function work(r, does) {
        r.working = true;
        try {
            return await r.step(does);
        } finally {
            r.working = false;
        }
    }

    /** Nothing of the passphrase stays, nor does work that goes on now, or a try from before, bring it back. */
    function forget(r) {
        r.passphrase = null;
        r.note = null;
        r.passphraseMayStay = false;
        for (const one of r.tries) one.locked = true;
    }

    // The idle lock (app.js) runs only while a key is held here. Where none is, the window locks itself after the same
    // time in which nobody did anything in it: it may hold the passphrase from the step before.
    function lockWhenIdle(r) {
        clearTimeout(r.idle);
        if (!(_zkIdleLockMinutes > 0)) return;
        r.idle = setTimeout(() => {
            if (run !== r || !r.shown || zkState.privateKey) return;
            if (r.passphrase !== null || r.note) {
                locked();
                return;
            }
            forget(r);
            if (KeyWindow.empty() && !r.working) show(r, { ...r.drawn, says: CLEARED });
        }, _zkIdleLockMinutes * 60 * 1000);
    }

    // ---- what went wrong, in words ---------------------------------------------------------------------------------

    const cancelled = e => /cancelled/i.test((e && e.message) || '');
    /** No answer at all, or one that is not the vault's own. A server that is busy says so itself. */
    const unanswered = e => !!e && !e.isCryptoError && !e.problem && !e.reason
        && (e.name === 'TypeError' || (e.status >= 500 && e.status !== 503));
    /** The flows' own word for a write that could not be looked at afterwards. Their advice is for another flow. */
    const unseen = e => !!e && e.problem === 'unconfirmed';
    /** The passphrase does not open the key. In the flows of the post-quantum key that is the cause of what failed. */
    const wrongPassphrase = e => !!e && (e.code === 'AUTH_FAILED' || (!!e.cause && e.cause.code === 'AUTH_FAILED'));

    function reason(e, flow) {
        if (unanswered(e)) return 'The vault did not answer.';
        if (unseen(e)) return 'DockVault could not check what was saved.';
        if (typeof zkHybridSaid === 'function') return zkHybridSaid(e, flow);
        return isCodedCryptoError(e) ? safeMessageForCode(e.code, flow) : ((e && e.message) || 'Try again later.');
    }

    /** What failed is the step the person looks at; in the corner of the page ``what`` has to say it. */
    function failure(r, what, e, flow) {
        const why = reason(e, flow);
        if (!r.shown) return { kind: 'warning', text: `${what} ${why}` };
        return { kind: 'error', text: unanswered(e) ? `${why} Nothing is lost: press the button again.`
            : unseen(e) ? `${why} Press the button again: it looks first. Your passphrase stays the same.` : why };
    }

    /** The vault gave no answer, and none to the question what it has done either: ``what`` may be so or not. */
    function notKnown(r, what) {
        return { kind: 'warning', text: `The vault did not answer, so DockVault does not know yet whether ${what}. `
            + (r.shown ? 'Press the button again: it looks first.'
                : 'Look in the account menu at the top right, under Encryption key.') };
    }

    // ---- the post-quantum key: whether there is one, or can be ------------------------------------------------------

    const hybridLoaded = () => typeof zkHybrid === 'function' && typeof ZkHybridKeys !== 'undefined';

    /**
     * What the server says of it now, for as long as a person waits for a step. Where it does not answer, what was
     * known before stays; at the first look that is nothing, and then the step is not in the list: a later unlock makes
     * the key. An answer that comes later still counts, until the next look or until more is known here (known).
     * true where it answered in time.
     */
    function look(r) {
        if (!hybridLoaded()) return undefined;
        r.looks += 1;
        return Promise.race([learn(r, r.looks), new Promise((resolve) => { setTimeout(resolve, PATIENCE_MS); })]);
    }

    async function learn(r, mine) {
        const { parts } = r;
        const keyed = parts.key === 'done';
        let mayChoose, active, wait;
        try {
            mayChoose = keyed && await zkHybrid(true).mayChooseEarly();
            if (run !== r) return false;
            // Asked after that: the first look at the stored key is what the days of the wait are counted from.
            ({ active, wait } = await zkHybrid(true).status());
        } catch (e) {
            zkHybridNote('look', e);
            const says = !!e && e.problem === 'cannotMake' && r.looks === mine;
            if (says) cannot(r, e);
            return says;
        }
        if (run !== r || r.looks !== mine) return false;
        r.offer = null;
        delete parts['post-quantum'];
        if (active) {
            there(r, active.kit_acknowledged_at);
            return true;
        }
        if (!wait) return true;
        r.from = wait.wait_ends_at ? zkHybridDay(wait.wait_ends_at) : null;
        if (wait.state === 'converted') r.offer = 'finish';
        else if (wait.state === 'ready') r.offer = 'make';
        // Before the first step nothing is stored, and the server cannot yet say that it is this browser's choice.
        else if (keyed ? mayChoose : wait.web_only_offered === true) r.offer = 'choice';
        if (keyed && r.offer) parts['post-quantum'] = r.offer === 'finish' ? 'begun' : 'later';
        return true;
    }

    /** There is a post-quantum key: a recovery file from before does not hold it. */
    function there(r, savedAt) {
        const { parts } = r;
        parts['post-quantum'] = 'done';
        if (savedAt) parts.file = 'done';
        else if (!r.holdsIt && (parts.file === 'done' || parts.file === 'given')) parts.file = 'old';
    }

    /** Neither the work nor the look after it got an answer. What was known before may be so no longer. */
    function unsure(r) {
        r.offer = 'unsure';
        r.from = null;
        r.parts['post-quantum'] = 'unsure';
    }

    /** A look that is still on its way was asked before this, and must not undo it. */
    function known(r) {
        r.looks += 1;
        r.offer = null;
    }

    function cannot(r, e) {
        known(r);
        r.parts['post-quantum'] = 'cannot';
        r.why = reason(e);
    }

    /** Make it, or finish it. true once it is there. */
    async function make(r, passphrase, early) {
        const flows = zkHybrid();
        zkHybridMakingBegins();
        try {
            const { state, kitSavedAt } = await work(r, async () => {
                if (early) await flows.chooseEarly(passphrase);
                return flows.setUp(passphrase);
            });
            if (state !== 'active') return false;
            known(r);
            there(r, kitSavedAt);
            return true;
        } finally {
            zkHybridMakingEnds();
        }
    }

    // ---- the steps --------------------------------------------------------------------------------------------------

    const STEPS = {
        async passphrase(r) {
            let { says } = r;
            let errors = null;
            r.says = null;
            for (;;) {
                show(r, { says });
                wrong(r, errors);
                says = errors = null;
                const got = await pressed(r);
                if (got.press === 'other') return KeyWindow.close();
                const problem = zkPassphraseProblem(got.new);
                if (problem || got.again !== got.new) {
                    errors = problem ? { new: problem } : { again: NOT_THE_SAME };
                    continue;
                }
                show(r, { busy: 'Creating your key…' });
                try {
                    const theirs = await work(r, () => zkRegisterNewKeypair(got.new, r.tries));
                    if (theirs !== got.new) {
                        r.says = { kind: 'warning', text: 'Your encryption key was made with the passphrase you '
                            + 'entered before this one, so that is the one to use. You can change it in the account '
                            + 'menu at the top right, under Encryption key.' };
                    }
                    // One from before a lock is asked for again.
                    const old = theirs !== got.new && r.tries.some(one => one.locked && one.pass === theirs);
                    if (r.passphraseMayStay && !old) r.passphrase = theirs;
                } catch (e) {
                    if (!e || !e.anotherKey) {
                        says = e && e.notKnown ? notKnown(r, 'your encryption key was set up')
                            : failure(r, 'Your encryption key was not set up.', e);
                        continue;
                    }
                    r.says = { kind: 'info', text: 'Your encryption key was set up in another tab, with the '
                        + 'passphrase you chose there.' };
                    r.parts.file = 'unknown';
                }
                r.tries.length = 0;
                r.parts.key = 'done';
                refreshEncryptionKeyStatus();
                if (behind(r) && !r.says) ready(r, SET_UP);
                await work(r, () => look(r));
                return undefined;
            }
        },

        async 'post-quantum'(r) {
            // The one step that may ask nothing: a key that the server makes for everybody.
            let form = r.offer === 'choice' ? 'choice' : r.passphrase === null ? asking(r) : null;
            let early = false;
            let failed = false;     // then the form shows what stands all the same
            let { says } = r;
            // Not known whether it is there: nothing is asked for and nothing is made before the vault has said so.
            let looksFirst = false;
            const isUnsure = () => {
                unsure(r);
                looksFirst = failed = true;
                form = 'again';
                says = notKnown(r, 'your post-quantum key was added');
            };
            if (r.offer === 'unsure') isUnsure();
            let errors = null;
            r.says = null;
            for (;;) {
                let { passphrase } = r;
                if (form) {
                    show(r, { form, says, failed });
                    wrong(r, errors);
                    says = errors = null;
                    const got = await pressed(r);
                    if (got.press === 'locked') {
                        says = looksFirst ? r.drawn.says : form === 'choice' ? LOCKED_CHOICE : LOCKED;
                        if (form !== 'choice' && !looksFirst) form = asking(r);
                        continue;
                    }
                    if (got.press === 'other' || got.choice === 'later') return leave(r);
                    if (looksFirst) {
                        show(r, { form, busy: 'One moment…' });
                        if (!await work(r, () => look(r))) {
                            isUnsure();
                            continue;
                        }
                        looksFirst = false;
                        if (!r.offer) return undefined;     // it is there, or none is made now
                        early = early && r.offer === 'choice';
                        if (r.offer === 'choice' && !early) form = 'choice';
                        else if (r.passphrase === null) form = asking(r);
                        if (form !== 'again') {
                            failed = false;
                            continue;
                        }
                        passphrase = r.passphrase;
                    }
                    if (form === 'choice') {
                        if (!got.choice) {
                            errors = { choice: 'Choose one of the two.' };
                            continue;
                        }
                        early = true;
                        if (r.passphrase === null) {
                            form = asking(r);
                            continue;
                        }
                        passphrase = r.passphrase;
                    }
                    if (form === 'unlock' || form === 'finish') {
                        if (!got.current) {
                            errors = { current: 'Enter your encryption passphrase.' };
                            continue;
                        }
                        passphrase = got.current;
                    }
                }
                // A form with a field stays while the work goes on: the passphrase may turn out to be wrong.
                const asked = form === 'unlock' || form === 'finish';
                show(r, asked ? { form, failed, busy: 'Adding it…', says: TAKES_TIME } : { form: 'working' });
                try {
                    if (asked) await work(r, () => zkFetchPrivateEnvelope());   // the server may ask for a code first
                    if (!await make(r, passphrase, early)) {
                        await work(r, () => look(r));       // none is made now
                        return undefined;
                    }
                    if (r.passphraseMayStay) r.passphrase = passphrase;     // it was right, and the file needs it
                    if (behind(r) && r.parts.file === 'later') {
                        ready(r, 'Your encryption key and your post-quantum key are ready.');
                    } else if (behind(r)) zkHybridRemindOfTheFile();
                    return undefined;
                } catch (e) {
                    zkHybridNote('set-up', e);
                    if (asked && cancelled(e)) says = NO_CODE;
                    else if (asked && wrongPassphrase(e)) errors = { current: NOT_YOURS };
                    if (says || errors) continue;
                    if (e && e.problem === 'cannotMake') {
                        cannot(r, e);       // the last step says why
                        if (!r.shown) r.says = failure(r, NOT_ADDED, e);
                        return undefined;
                    }
                    // Whatever was answered: how far it came is what the server says now.
                    if (!await work(r, () => look(r))) {
                        isUnsure();
                        continue;
                    }
                    if (r.parts['post-quantum'] === 'done') return undefined;
                    says = failure(r, r.offer === 'finish' ? NOT_FINISHED : NOT_ADDED, e);
                    if (!r.offer) {
                        r.says = says;
                        return undefined;
                    }
                    failed = true;
                    early = early && r.offer === 'choice';
                    if (wrongPassphrase(e)) {
                        r.passphrase = null;
                        says = NEW_ELSEWHERE;
                    }
                    form = asked || r.passphrase === null ? asking(r) : 'again';
                }
            }
        },

        async file(r) {
            if (typeof zkHybridFileAsked === 'function') zkHybridFileAsked();
            if (r.shown) r.toldOfTheFile = true;
            let { says } = r;
            let errors = null;
            r.says = null;
            for (;;) {
                const form = r.passphrase === null ? 'export' : 'new';
                show(r, { form, says });
                wrong(r, errors);
                says = errors = null;
                const got = await pressed(r);
                if (got.press === 'locked') {
                    says = LOCKED;
                    continue;
                }
                if (got.press === 'other') return leave(r);
                const current = form === 'export' ? got.current : r.passphrase;
                const problem = zkPassphraseProblem(got.new);
                const found = {};
                if (!current) found.current = 'Enter your encryption passphrase.';
                if (problem) found.new = problem.replace('The passphrase', 'The recovery passphrase');
                else if (got.new === current) {
                    found.new = 'The recovery passphrase must be different from your encryption passphrase.';
                } else if (got.again !== got.new) found.again = NOT_THE_SAME;
                if (Object.keys(found).length) {
                    errors = found;
                    continue;
                }
                show(r, { form, busy: 'Saving it…' });
                let made;
                try {
                    made = await work(r, () => zkExportRecoveryKey(current, got.new));
                } catch (e) {
                    if (cancelled(e)) says = NO_CODE;
                    else if (!wrongPassphrase(e)) says = failure(r, 'No recovery file was saved.', e, 'export');
                    else if (form === 'export') errors = { current: NOT_YOURS };
                    else {
                        r.passphrase = null;
                        says = NEW_ELSEWHERE;
                    }
                    continue;
                }
                r.passphrase = null;        // nothing after this needs it
                return given(r, made);
            }
        },

        async done(r) {
            r.passphrase = null;
            r.note = null;
            show(r, { says: r.says });
            r.says = null;
            const got = await pressed(r);
            if (got.press === 'main') {
                KeyWindow.close();
                r.then?.();         // not waited for: this window's work ends here
                return undefined;
            }
            if (got.press === 'part') {
                r.next = got.part;
                if (got.part === 'post-quantum') {
                    show(r, { busy: 'One moment…' });
                    await work(r, () => look(r));
                    if (!r.offer) {
                        r.next = 'done';
                        r.says = { kind: 'info', text: 'Nothing needs to be done for a post-quantum key now.' };
                    }
                }
            } else r.next = 'done';
            return undefined;
        },
    };

    /** The form that asks for the passphrase, in the step of the post-quantum key. */
    const asking = r => (r.offer === 'finish' ? 'finish' : 'unlock');

    /** "Later": to the next step, or away where the window was opened for this one alone. */
    function leave(r) {
        if (r.only) KeyWindow.close();
        return undefined;
    }

    function handOver(name, text) {
        const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
    }

    /** The recovery file is made: the browser gets it, and the person says when it is in a safe place. */
    async function given(r, made) {
        const { text, fingerprint, lacksKeyInUse } = made;
        // Held in one place, where a lock takes it.
        r.note = made.saved;
        made.saved = null;
        const name = `dockvault-recovery-key-${fingerprint || 'key'}.json`;
        handOver(name, text);
        r.parts.file = 'given';
        r.holdsIt = !!r.note;
        if (behind(r)) {
            showInfo(`Your browser was given your recovery file, ${name}. Keep it apart from its passphrase.`);
        }
        let safe = false;
        let says = !lacksKeyInUse ? null : { kind: 'warning', text: 'This recovery file does not hold your '
            + 'post-quantum key, because your stored encryption key no longer does. Keep your earlier recovery files '
            + 'too.' };
        for (;;) {
            show(r, { form: 'saved', file: name, says });
            const got = await pressed(r);
            if (got.press === 'locked') {
                says = LOCKED_FILE;
                continue;
            }
            if (got.press === 'other') {
                handOver(name, text);
                says = { kind: 'info', text: 'Your browser was given the file once more.' };
                continue;
            }
            if (got.press === 'later') {
                r.parts.file = safe ? 'done' : 'given';
                return undefined;
            }
            if (got.press !== 'main') continue;
            safe = true;
            if (r.note) {
                show(r, { form: 'saved', file: name, busy: 'One moment…' });
                try {
                    await work(r, r.note);
                } catch (e) {
                    says = { kind: 'warning', text: unanswered(e) ? 'Your recovery file is good. The vault did not '
                        + 'answer, so DockVault does not know yet whether it was noted that you saved it. You can '
                        + 'press the button again.'
                        : `Your recovery file is good, but DockVault could not note that you saved it. ${reason(e)}` };
                    if (r.shown && !r.note) says = LOCKED_FILE;     // the lock came while that was tried
                    continue;
                }
            }
            r.parts.file = lacksKeyInUse ? 'old' : 'done';
            return undefined;
        }
    }

    function after(r) {
        const { parts } = r;
        if (r.next) return r.next;
        if (r.at === 'passphrase' && r.offer) return 'post-quantum';
        if (r.at === 'file' || parts.file === 'done') return 'done';
        // After a step of the last list, on to the file only where that step made it necessary.
        return r.seen.has('done') && parts['post-quantum'] !== 'done' ? 'done' : 'file';
    }

    async function go(r) {
        r.seen = new Set();
        while (run === r) {
            r.next = null;
            await r.step(() => STEPS[r.at](r));
            r.seen.add(r.at);
            r.at = after(r);
        }
    }

    /** The person sees that something was opened, while a slow server is asked. */
    function opening(r) {
        r.shown = true;
        KeyWindow.draw({ at: 'opening', steps: [], parts: {}, busy: 'One moment…' }, did => heard(r, did));
    }

    // ---- from outside -----------------------------------------------------------------------------------------------

    async function open({ at = null, back = null, then = null, about = null, says = null, passphrase = null } = {}) {
        const origin = { back, then, about };
        if (run) {
            // Open already, or still at work behind a closed window: that goes on in it.
            if (back) Object.assign(run, origin);
            if (!run.shown && run.drawn) {
                run.shown = true;
                show(run, run.drawn);
            }
            return;
        }
        try {
            eccLib();
        } catch (e) {
            showError(reason(e));       // a browser that cannot encrypt here is told so before it is asked anything
            return;
        }
        const r = run = begin(origin, passphrase);
        r.says = says;
        // After a change or a restore the person did not ask for the window: then it opens only for a step.
        if (passphrase === null) setTimeout(() => { if (run === r && !r.at) opening(r); }, SLOW_MS);
        try {
            const stored = await r.step(() => apiRequest('/ecc/keys/public', { silent: true }));
            if (!stored || typeof stored.has_keypair !== 'boolean') throw new TypeError('not the vault\'s answer');
            if (stored.has_keypair) {
                window.KeyReminder?.update('set');
                // Whether a file was ever saved is known only of one that holds the post-quantum key.
                r.parts = { key: 'done', file: 'unknown' };
                if (at === null) r.says = { kind: 'info', text: 'Your encryption key is set up already.' };
            }
            await r.step(() => look(r));
        } catch (e) {
            if (run !== r) return;      // closed meanwhile
            if (r.shown) KeyWindow.close();
            end(r);
            showError(`DockVault could not look up your encryption key. ${reason(e)}`);
            return;
        }
        if (run !== r) return;
        if (r.parts.key !== 'done') r.at = 'passphrase';
        else if (at === 'file') r.at = 'file';
        else if (r.offer) r.at = 'post-quantum';
        else r.at = r.parts.file === 'done' ? 'done' : 'file';
        if (passphrase !== null && !r.offer) {
            end(r);
            return;
        }
        r.only = at !== null && passphrase === null && r.at === at;
        r.shown = true;
        try {
            await go(r);
        } catch (e) {
            console.error('key set-up:', errorKind(e));
            KeyWindow.close();
            end(r);
            showError('Something went wrong in this window. What was done before stays done: open it again.');
        }
    }

    function locked() {
        if (!run) return;
        const { note } = run;
        forget(run);
        if (!run.shown) return;
        KeyWindow.empty();
        const { answer } = run;
        // "Is the file in a safe place?" stays, and says so where the lock took something from it.
        const nothingToSay = run.drawn.form === 'saved' && !note;
        if (!answer || run.at === 'passphrase' || run.at === 'done' || nothingToSay) return;
        run.answer = null;
        answer({ press: 'locked' });
    }

    function reset() {
        const r = run;
        if (!r) return;
        r.working = false;
        end(r);
        if (r.shown) KeyWindow.close();
    }

    function busyServer() {
        if (!run || !run.working || !run.shown) return false;
        show(run, { ...run.drawn, says: { kind: 'info',
            text: 'The server is busy. DockVault tries again by itself.' } });
        return true;
    }

    window.KeySetUp = { open, locked, reset, busyServer };
}());
