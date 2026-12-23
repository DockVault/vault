/*
 * What "Your account" sends to be kept. Everything in that window (static/js/account-window.js) goes through
 * AccountSaves.run, so that a slow answer does the same everywhere:
 *
 *   - What is being saved counts as not saved. Its form rests until the answer, Cancel too: what was sent cannot be
 *     taken back.
 *   - Every answer is told. In its tab while that is in front of the person, else in a message that names it; and what
 *     was refused after the window closed is in its form again at the next opening.
 *   - An answer that never came says nothing of what the vault did. The page looks at what is so now, and tells that;
 *     where nobody can tell, it says that it may have been done.
 *   - An answer gives the focus a place only when nothing else has it.
 *   - An answer changes what was sent and nothing else, and an answer that was asked for before a save does not draw
 *     over what the save changed.
 *
 *   AccountSaves.run(job)           -> sends it, once at a time for each form. The job:
 *       form      its name                        tab       the tab it stands on
 *       doing     'Your details are being saved'  failed    'Your details were not saved'
 *       rest      what rests meanwhile, ids or    fields    the account's fields it changes
 *                 elements
 *       send      () => promise of the answer
 *       done      (answer, open) => draws it; open: whether the window is
 *       said      what to say when it is done: a text, or a function of (answer, open)
 *       refused   (error, focus) => says it in the form; focus: whether a field may take it. Without it: a message.
 *                 error.unanswered: no answer came, and error.sentence is what to say of it
 *       look      when no answer came: () => promise of the answer if it was done all the same, of null if not
 *       again     in place of look, true: the request may go once more, for that changes nothing it has done
 *       perhaps   what to say when that cannot be told either. Without it, from failed: 'Your details may have been
 *                 saved.' next: what to do then, said in the form alone
 *       put       () => what was typed goes back into the form, which was emptied as the window closed
 *       home      where the focus goes when it is done: an id, or a function that answers one
 *       later     (answer) => in place of done, at the next opening, when the window was closed meanwhile
 *   AccountSaves.has(form), tabs()  -> whether it is being saved; the tabs on which something is.
 *   AccountSaves.doing()            -> what is being saved, in sentences: '' when nothing is.
 *   AccountSaves.looking()          -> whether the page looks at what became of something, whose answer never came.
 *   AccountSaves.all()              -> a promise that all of it has its answer.
 *   AccountSaves.now(), changedSince(field, then) -> whether a save changed the field, or is about to, since then.
 *   AccountSaves.giveBack(form)     -> as the window opens: what is owed to that form, or is still on its way.
 *   AccountSaves.left()             -> as the window closes.
 *   AccountSaves.place(...ids)      -> the focus, when it has none, goes to the first of them that can take it.
 *   AccountSaves.free()             -> whether the focus has no place, and the window is in front.
 *   AccountSaves.reason(error, or)  -> the sentence of a refusal.
 *   AccountSaves.lost(perhaps)      -> the sentence of an answer that never came, with what may have been done.
 *   AccountSaves.forget()           -> at a sign-out.
 */
(function () {
    'use strict';

    const running = new Map();      // form -> its job, from the press to the answer
    const owed = new Map();         // form -> what its next opening does
    const changed = new Map();      // a field of the account -> when a save last changed it
    let clock = 0;

    // A lost answer: the vault may still be at work on the request, so the page looks twice, so long after it (in
    // milliseconds), and waits so long for what it asks.
    const LOOKS = [0, 2000];
    const LOOK_TAKES = 8000;
    const NO_ANSWER = 'The vault\'s answer did not arrive.';

    const el = (id) => document.getElementById(id);
    const inWindow = (name, fallback, ...rest) => {
        const its = window.AccountWindow && window.AccountWindow[name];
        return its ? its(...rest) : fallback;
    };

    function reason(error, fallback) {
        const message = (error && error.message) || '';
        return (error && error.sentence) || (/^body\./.test(message) ? '' : message) || fallback || 'Try again.';
    }

    // ---- the focus

    // Nothing has it: also after a click on the page of the window itself, which scrolls and is no control.
    function free() {
        const now = document.activeElement;
        return (!now || now === document.body || now.classList.contains('modal-body')) && inWindow('front', true);
    }

    function place(...ids) {
        if (!free()) return;
        const to = ids.map((id) => (typeof id === 'string' ? el(id) : id))
            .find((node) => node && !node.disabled && !node.hidden && node.isConnected !== false
                && !node.closest('[hidden]'));
        if (to) to.focus();
    }

    // ---- one save

    function rest(job, on) {
        if (!on) {
            job.rested.forEach((node) => { node.disabled = false; });
            return;
        }
        job.rested = (job.rest || []).map((one) => (typeof one === 'string' ? el(one) : one))
            .filter((node) => node && !node.disabled);
        // Browsers differ in what keeps the focus once it is off: here nothing does, until the answer.
        if (job.rested.includes(document.activeElement)) document.activeElement.blur();
        job.rested.forEach((node) => { node.disabled = true; });
    }

    // From the press, or from the next opening when nobody could tell what became of it, to the answer.
    function begin(job) {
        job.answered = new Promise((resolve) => { job.settle = resolve; });
        running.set(job.form, job);
        owed.delete(job.form);
        rest(job, true);
        inWindow('mark');
    }

    function tell(job, text) {
        const toast = showToast(text, 'error', 12000);
        if (!toast || !job.refused) return;
        const show = document.createElement('button');
        show.type = 'button';
        show.className = 'btn btn-secondary btn-sm toast-action';
        show.textContent = 'Show';
        show.addEventListener('click', () => { toast.remove(); openUserSettingsModal(job.tab); });
        toast.querySelector('.toast-content').appendChild(show);
    }

    async function ask(send) {
        try { return { answer: await send() }; } catch (err) { return { error: err || {} }; }
    }

    const slept = (ms, then) => new Promise((resolve) => { setTimeout(() => resolve(then), ms); });

    // No answer came to ``job``. What is so now: its answer when it was done all the same, a refusal, or an error that
    // says what is known.
    async function lookFor(job) {
        job.looking = true;
        inWindow('mark');
        let read = false;
        for (const wait of job.look || job.again ? LOOKS : []) {
            if (wait) await slept(wait);
            if (running.get(job.form) !== job) return {};   // signed out meanwhile
            const got = await Promise.race([ask(job.again ? job.send : job.look),
                slept(LOOK_TAKES, { error: { unanswered: true } })]);
            if (job.again ? !got.error || !got.error.unanswered : got.answer) {
                job.looking = false;
                return got;
            }
            read = !got.error;
        }
        job.looking = false;
        const open = inWindow('isOpen', true) && !job.left;
        const perhaps = job.perhaps || job.failed.replace(/ (was|were) not /, ' may have been ') + '.';
        const sentence = read ? job.failed + ' so far: the vault\'s answer did not arrive. Try again.'
            : [NO_ANSWER, perhaps, open && job.next].filter(Boolean).join(' ');
        return { error: Object.assign(new Error(sentence), { sentence, unanswered: true, read }) };
    }

    async function run(job) {
        if (running.has(job.form)) return;
        const pressed = document.activeElement;
        begin(job);
        let got = await ask(job.send);
        if (got.error && got.error.unanswered) got = await lookFor(job);
        told(job, got, pressed);
    }

    // The window was closed when nobody could tell what became of it: at its next opening the page looks again.
    async function lookAgain(job) {
        job.left = false;
        job.put();
        begin(job);
        told(job, await lookFor(job), null);
    }

    function told(job, { answer, error }, pressed) {
        if (running.get(job.form) !== job) return;          // signed out meanwhile
        running.delete(job.form);
        rest(job, false);
        const open = inWindow('isOpen', true);
        const seen = open && inWindow('shows', true, job.tab);
        if (error) {
            // Closed since, and nothing put its form back: where it would be said is gone, also when opened again.
            const here = open && job.refused && (job.put || !job.left);
            if (here) job.refused(error, seen);
            else if (job.put && error.unanswered && !error.read && job.look) owed.set(job.form, () => lookAgain(job));
            else if (job.put) owed.set(job.form, () => { job.put(); job.refused(error, false); });
            if (!seen || !here) tell(job, error.unanswered ? error.sentence : job.failed + ': ' + reason(error));
        } else {
            (job.fields || []).forEach((field) => { clock += 1; changed.set(field, clock); });
            if (job.later && (!open || job.left)) {
                owed.set(job.form, () => job.later(answer));
                if (open && job.asked) giveBack(job.form);
            } else {
                job.done(answer, open);
            }
            const said = typeof job.said === 'function' ? job.said(answer, open) : job.said;
            if (said) showSuccess(said);
        }
        inWindow('mark');                                   // what may be pressed again, before the focus looks for it
        if (seen) {
            const home = typeof job.home === 'function' ? job.home() : job.home;
            place(...(error ? [pressed] : [home, pressed]), 'us-tab-' + job.tab);
        }
        job.settle();
        inWindow('answered', undefined, !error);
    }

    function giveBack(form) {
        const job = running.get(form);
        if (job) job.asked = true;
        if (job && job.put) job.put();
        const its = owed.get(form);
        owed.delete(form);
        if (its) its();
    }

    // The window closed: what is still on its way finds its place there taken away.
    function left() {
        running.forEach((job) => { job.left = true; });
    }

    function forget() {
        running.forEach((job) => rest(job, false));         // the form is the next person's
        running.clear();
        owed.clear();
        changed.clear();
    }

    // What is on its way, in sentences.
    function doing() {
        const said = [...running.values()].map((job) => (job.looking
            ? NO_ANSWER + ' This page looks at what is so now.' : job.doing + '.'));
        return [...new Set(said)].join(' ');
    }

    window.AccountSaves = {
        run, giveBack, left, place, free, reason, forget, doing,
        lost: (perhaps) => NO_ANSWER + ' ' + perhaps,
        has: (form) => running.has(form),
        tabs: () => [...running.values()].map((job) => job.tab),
        looking: () => [...running.values()].some((job) => job.looking),
        all: () => Promise.all([...running.values()].map((job) => job.answered)),
        now: () => clock,
        changedSince: (field, then) => (changed.get(field) || 0) > then
            || [...running.values()].some((job) => (job.fields || []).includes(field)),
    };
})();
