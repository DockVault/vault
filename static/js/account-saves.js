/*
 * What "Your account" sends to be kept. Everything in that window (static/js/account-window.js) goes through
 * AccountSaves.run, so that a slow answer does the same everywhere:
 *
 *   - What is being saved counts as not saved. Its form rests until the answer, Cancel too: what was sent cannot be
 *     taken back. One that waits for the others before it is sent rests and says so, and its Cancel takes it back.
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
 *       before    () => promise of whether to send it: it waits, and asks what is to be asked. waits: what the window
 *                 says meanwhile ('Your new password waits for that'); cancel: the button, one of rest, that takes it
 *                 back until it is sent
 *       send      () => promise of the answer
 *       done      (answer, open) => draws it; open: whether the window is
 *       said      what to say when it is done: a text, or a function of (answer, open)
 *       refused   (error, focus) => says it in the form; focus: whether a field may take it. Without it: a message.
 *                 error.unanswered: no answer came, and error.sentence is what to say of it. An answer that says the
 *                 vault cannot tell whether it was done (error.unsure) counts as none, and its sentence is said
 *       look      when no answer came: () => promise of the answer if it was done all the same, of null if not
 *       again     in place of look, true: the request may go once more, for that changes nothing it has done
 *       perhaps   what to say when that cannot be told either. Without it, from failed: 'Your details may have been
 *                 saved.' next: what to do then, said in the form alone
 *       put       () => what was typed goes back into the form, which was emptied as the window closed. A password does
 *                 not: its form is open for the reason
 *       home      where the focus goes when it is done: an id, or a function that answers one
 *       later     (answer) => in place of done, at the next opening, when the window was closed meanwhile; and unseen:
 *                 what to say until then, in a message that stays
 *   AccountSaves.has(form), tabs()  -> whether it is being saved; the tabs on which something is.
 *   AccountSaves.doing()            -> what is being saved, in sentences: '' when nothing is.
 *   AccountSaves.looking()          -> whether the page looks at what became of something, whose answer never came.
 *   AccountSaves.waits()            -> whether something waits for the others before it is sent.
 *   AccountSaves.all(but)           -> a promise that all of it has its answer, except the form named.
 *   AccountSaves.cancel(form)       -> takes back what was not sent yet.
 *   AccountSaves.now(), changedSince(field, then) -> whether a save changed the field, or is about to, since then.
 *   AccountSaves.giveBack(form)     -> as the window opens: what is owed to that form, or is still on its way.
 *   AccountSaves.unseen()           -> whether such an answer waits for the next opening.
 *   AccountSaves.pending(but)       -> whether anything is without its answer, except the form named.
 *   AccountSaves.left()             -> as the window closes.
 *   AccountSaves.place(...ids)      -> the focus, when it has none, goes to the first of them that can take it.
 *   AccountSaves.free()             -> whether the focus has no place, and the window is in front.
 *   AccountSaves.reason(error, or)  -> the sentence of a refusal.
 *   AccountSaves.lost(perhaps, error) -> the sentence of an answer that never came, with what may have been done:
 *                                      the vault's own, where it said that it cannot tell (error.unsure).
 *   AccountSaves.forget()           -> at a sign-out.
 */
(function () {
    'use strict';

    const running = new Map();      // form -> its job, from the press to the answer
    const owed = new Map();         // form -> what its next opening does
    const unseen = new Map();       // form -> the message about an answer that waits for it
    const changed = new Map();      // a field of the account -> when a save last changed it
    let clock = 0;

    // A lost answer: the vault may still be at work on the request, so the page looks twice, so long after it (in
    // milliseconds), and waits so long for what it asks.
    const LOOKS = [0, 2000];
    const LOOK_TAKES = 8000;
    const NO_ANSWER = 'The vault\'s answer did not arrive.';
    // What is said first of an answer that says nothing of what was done: the vault's sentence, where it answered that
    // it cannot tell (its database went away while it saved), else that no answer came.
    const noAnswer = (error) => (error && error.unsure && typeof error.message === 'string' && error.message)
        || NO_ANSWER;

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
        job.rested = (job.rest || []).filter((one) => !job.waiting || one !== job.cancel)
            .map((one) => (typeof one === 'string' ? el(one) : one)).filter((node) => node && !node.disabled);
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

    // Its end without an answer to tell: it was not sent.
    function drop(job) {
        running.delete(job.form);
        rest(job, false);
        inWindow('mark');
        job.settle();
        inWindow('answered', undefined, false);
    }

    function cancel(form) {
        const job = running.get(form);
        if (job && job.waiting) drop(job);
    }

    // What waits for its turn: whether it may go.
    async function mayGo(job, pressed) {
        const go = await job.before();
        if (running.get(job.form) !== job) return false;    // taken back meanwhile
        job.waiting = false;
        if (!go) {
            drop(job);
            place(pressed, 'us-tab-' + job.tab);
            return false;
        }
        rest(job, false);
        rest(job, true);                                    // Cancel too, from now on
        inWindow('mark');
        return true;
    }

    // A message with a way to where it is about.
    function tell(job, text, type = 'error', stays = 12000) {
        const toast = showToast(text, type, stays);
        if (!toast || !job.refused) return toast;
        const show = document.createElement('button');
        show.type = 'button';
        show.className = 'btn btn-secondary btn-sm toast-action';
        show.textContent = 'Show';
        show.addEventListener('click', () => { toast.remove(); openUserSettingsModal(job.tab); });
        toast.querySelector('.toast-content').appendChild(show);
        return toast;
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
        // Read, and not done. A vault that said it cannot tell had ended the request: not done is then for good.
        const sentence = read ? job.failed + (job.lost && job.lost.unsure ? '. Try again.'
            : ' so far: the vault\'s answer did not arrive. Try again.')
            : [noAnswer(job.lost), perhaps, open && job.next].filter(Boolean).join(' ');
        return { error: Object.assign(new Error(sentence), { sentence, unanswered: true, read }) };
    }

    async function run(job) {
        if (running.has(job.form)) return;
        const pressed = document.activeElement;
        job.waiting = !!job.before;
        begin(job);
        if (job.waiting && !await mayGo(job, pressed)) return;
        let got = await ask(job.send);
        if (got.error && got.error.unanswered) {
            job.lost = got.error;
            got = await lookFor(job);
        }
        told(job, got, pressed);
    }

    // The window was closed when nobody could tell what became of it: at its next opening the page looks again.
    async function lookAgain(job) {
        job.left = false;
        job.put();
        begin(job);
        told(job, await lookFor(job), null);
    }

    // Said at the next opening, in the form as it was.
    function refuse(job, error) {
        owed.set(job.form, () => { job.put(); job.refused(error, false); });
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
            else if (job.put) refuse(job, error);
            if (!seen || !here) tell(job, error.unanswered ? error.sentence : job.failed + ': ' + reason(error));
        } else {
            (job.fields || []).forEach((field) => { clock += 1; changed.set(field, clock); });
            if (job.later && (!open || job.left)) {
                owed.set(job.form, () => job.later(answer));
                unseen.set(job.form, tell(job, job.unseen, 'success', 0));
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
        const message = unseen.get(form);
        unseen.delete(form);
        if (message) message.remove();
        if (its) its();
    }

    // The window closed: what is still on its way finds its place there taken away, and what was not sent yet is not.
    function left() {
        [...running.values()].forEach((job) => {
            if (!job.waiting) { job.left = true; return; }
            drop(job);
            refuse(job, { sentence: 'This window was closed before it was sent.' });
            tell(job, job.failed + ': this window was closed before it was sent.');
        });
    }

    function forget() {
        const jobs = [...running.values()];
        running.clear();
        jobs.forEach((job) => { rest(job, false); job.settle(); });         // the form is the next person's
        unseen.forEach((message) => { if (message) message.remove(); });
        unseen.clear();
        owed.clear();
        changed.clear();
    }

    const others = (but) => [...running.values()].filter((job) => job.form !== but);
    const waits = () => others().some((job) => job.waiting) && others().some((job) => !job.waiting);

    // Also what is begun while this waits.
    async function all(but) {
        while (others(but).length) await Promise.all(others(but).map((job) => job.answered));
    }

    // What is on its way, in sentences.
    function doing() {
        const behind = waits();
        const said = others().map((job) => (job.looking ? NO_ANSWER + ' This page looks at what is so now.'
            : (job.waiting && behind ? job.waits : job.doing) + '.'));
        return [...new Set(said)].join(' ');
    }

    window.AccountSaves = {
        pending: (but) => others(but).length > 0,
        run, cancel, giveBack, left, place, free, reason, forget, doing, waits, all,
        lost: (perhaps, error) => noAnswer(error) + ' ' + perhaps,
        has: (form) => running.has(form),
        unseen: () => unseen.size > 0,
        tabs: () => [...running.values()].map((job) => job.tab),
        looking: () => [...running.values()].some((job) => job.looking),
        now: () => clock,
        changedSince: (field, then) => (changed.get(field) || 0) > then
            || [...running.values()].some((job) => (job.fields || []).includes(field)),
    };
})();
