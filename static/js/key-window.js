/*
 * "Set up your encryption key": one window with steps, from the passphrase to the recovery file. This file is what
 * the person sees; what a button does is static/js/key-set-up.js.
 *
 *   KeyWindow.draw(view, act) -> draws the window as ``view`` says, and opens it where it is closed. While the step and
 *                               its form stay the same, its fields stay too, with what is typed in them. ``act`` is
 *                               called with what the person does: { press: 'main', 'other' or 'later', choice, current,
 *                               new, again }, { press: 'part', part } in the last step, { press: 'here' } where they
 *                               type, press or scroll in it, and { press: 'close' } once the window is closed,
 *                               however that came about.
 *   KeyWindow.wrong(errors)  -> says { field: sentence } under the fields, which keep what is typed, and goes to the
 *                               first of them.
 *   KeyWindow.empty()        -> hides and empties the fields: at the end of a step, a lock and a sign-out. A close
 *                               does it by itself. true where something was typed.
 *   KeyWindow.close()        -> closes it.
 *
 * ``view`` holds everything that is shown and nothing that was typed:
 *   steps     the steps there are: 'passphrase', 'post-quantum' where the server offers one, 'file', 'done'
 *   at        the one the person is in; 'opening', without steps, while the server is asked how far the person is
 *   form      of 'post-quantum': 'choice', 'working', 'again' after a try that failed, or 'unlock' and 'finish',
 *             which ask for the passphrase; of 'file': 'new', 'saved', or 'export', which asks for it too
 *   parts     what became of { key, 'post-quantum', file }: 'done' or 'later'; of the post-quantum key also 'begun',
 *             'cannot', whose reason is ``why``, and 'unsure', where the server did not answer; of the file also
 *             'given' to the browser and not yet said to be in a safe place, 'old', saved before the post-quantum key
 *             was made, and 'unknown'
 *   from      the first day on which the server takes a post-quantum key without being asked, where it has named one
 *   says      { kind, text }: what is about none of the fields
 *   failed    true after a try that failed: what is stored all the same is listed under it (#key-window-stands)
 *   busy      what the main button says while its work goes on; the fields cannot be changed meanwhile, and the window
 *             can only be closed, which does not end the work
 *   file      the name of the file the browser was given
 *   back      what the window was opened from, where the person goes on there: the words of the last button
 *   about     of 'passphrase': what it protects, for whoever comes from something else than a vault
 *
 * For whoever reads the page from outside: #key-window has data-step, data-form ('only' in a step that has one) and
 * aria-busy; its buttons are #key-window-main, #key-window-other and #key-window-later, its fields #key-window-current,
 * -new and -again, each with its error in the same id and "-error". The last step's list has one line for each part:
 * [data-part] with data-state.
 */
(function () {
    'use strict';

    const NAMES = { passphrase: 'Passphrase', 'post-quantum': 'Post-quantum key', file: 'Recovery file', done: 'Done' };
    const PART_OF = { passphrase: 'key', 'post-quantum': 'post-quantum', file: 'file' };
    const WHAT_FOR = 'If you forget your passphrase, this file is the only way back into your zero-knowledge vaults. '
        + 'It has a passphrase of its own.';
    const LATER = 'You can also do this later: in the account menu at the top right, under Encryption key.';

    let dialog = null;

    const el = (id) => document.getElementById(`key-window-${id}`);

    function node(tag, props = {}, ...inside) {
        const n = document.createElement(tag);
        Object.entries(props).forEach(([name, value]) => {
            if (value === null || value === undefined || value === false) return;
            if (name === 'class') n.className = value;
            else if (name === 'text') n.textContent = value;
            else n.setAttribute(name, value === true ? '' : value);
        });
        n.append(...inside.filter(Boolean));
        return n;
    }

    function icon(name) {
        const box = node('span', { class: 'kw-icon', 'aria-hidden': 'true' });
        box.innerHTML = iconSvg(name);
        return box;
    }

    const words = (text) => node('p', { class: 'kw-words', text });
    const heading = (text) => node('h4', { id: 'key-window-heading', class: 'kw-heading', text });

    // ---- the steps -------------------------------------------------------------------------------------------------

    function stepList(view) {
        if (!view.steps.length) return [];
        const at = view.steps.indexOf(view.at);
        const list = node('ol', { id: 'key-window-steps', class: 'kw-steps', 'aria-label': 'Steps' });
        view.steps.forEach((step, i) => {
            const passed = view.parts[PART_OF[step]] === 'done' ? 'done' : 'later';
            const state = i === at ? 'now' : i > at ? 'to-come' : passed;
            const said = { now: '', 'to-come': ', still to come', done: ', done', later: ', not done yet' }[state];
            list.append(node('li',
                { 'data-step': step, 'data-state': state, 'aria-current': state === 'now' && 'step' },
                node('span', { class: 'kw-mark', 'aria-hidden': 'true' },
                    state === 'done' ? icon('check') : document.createTextNode(String(i + 1))),
                node('span', { class: 'kw-name', text: NAMES[step] }), node('span', { class: 'sr-only', text: said })));
        });
        return [list, node('p', { class: 'kw-where', 'aria-hidden': 'true',
            text: `Step ${at + 1} of ${view.steps.length}: ${NAMES[view.at]}` })];
    }

    // ---- fields ----------------------------------------------------------------------------------------------------

    const inputs = () => (dialog ? [...dialog.body.querySelectorAll('.kw-field input')] : []);

    // Show what is typed in the step's fields, or hide it.
    function reveal(on) {
        const show = dialog && dialog.body.querySelector('.kw-show');
        if (show) {
            show.setAttribute('aria-pressed', String(on));
            show.textContent = on ? 'Hide' : 'Show';
        }
        // A browser writes what stands in a field that shows it to the disk, with the tab, and it stays there after a
        // sign-out: "off" for as long as it shows. Hidden, it is a code's: no password manager offers to keep it.
        inputs().forEach((input) => {
            if (!on) input.type = 'password';
            input.autocomplete = on ? 'off' : 'one-time-code';
            if (on) input.type = 'text';
        });
    }

    // Hidden first: a browser may keep for its suggestions what stands in a field that shows it. true where something
    // was typed.
    function empty() {
        reveal(false);
        const held = inputs().filter(input => input.value);
        held.forEach((input) => {
            input.value = '';
            if (input.isConnected) typed(input.id.replace('key-window-', ''));   // not in a window that has closed
        });
        return held.length > 0;
    }

    // ``shows``: this field's line has the button that shows what is typed, in every field of the step. ``reads``: the
    // id of what stands elsewhere in the step and is read out with this field.
    function field(view, name, label, { help = null, shows = false, reads = null } = {}) {
        const id = `key-window-${name}`;
        const input = node('input', { id, type: 'password', class: 'form-control', autocomplete: 'one-time-code',
            autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false',
            'aria-describedby': [help !== null && `${id}-help`, `${id}-error`, reads].filter(Boolean).join(' ') });
        const show = shows && node('button', { type: 'button', id: 'key-window-show', class: 'kw-show',
            'aria-pressed': 'false', text: 'Show' });
        if (show) show.addEventListener('click', () => reveal(show.getAttribute('aria-pressed') !== 'true'));
        return node('div', { class: 'kw-field' },
            node('div', { class: 'kw-label' }, node('label', { for: id, text: label }), show), input,
            help !== null && node('p',
                { id: `${id}-help`, class: 'form-help kw-help', 'data-about': help, text: help }),
            node('p', { id: `${id}-error`, class: 'kw-error', role: 'alert', hidden: true }));
    }

    const RULE = `At least ${ZkPassphrase.MIN_LENGTH} characters, and not a common one.`;

    /** What is wrong with a field, under it, or '' for nothing. */
    function mark(name, text) {
        const line = el(`${name}-error`);
        const input = el(name);
        line.textContent = text;
        line.hidden = !text;
        if (input && text) input.setAttribute('aria-invalid', 'true');
        else if (input) input.removeAttribute('aria-invalid');
    }

    // While the two are typed: what the first still lacks, and whether the second is the same. No error is said before
    // the main button is pressed, and one that was said goes as soon as its field is changed; that the two differ is
    // about both, so it goes with either.
    function typed(name) {
        mark(name, '');
        if (name === 'new') mark('again', '');
        if (el('new')) ['new', 'again'].forEach(follow);
    }

    function follow(name) {
        const line = el(`${name}-help`);
        const text = el(name).value;
        const missing = zkPassphraseProblem(el('new').value);
        const good = !!text && !missing && (name === 'new' || text === el('new').value);
        line.dataset.good = String(good);
        if (name === 'again') {
            line.textContent = good ? 'The same.' : '';
            return;
        }
        const left = ZkPassphrase.MIN_LENGTH - text.length;
        if (!text) line.textContent = line.dataset.about;
        else if (left > 0) line.textContent = `${left} more character${left === 1 ? '' : 's'}.`;
        else line.textContent = missing || `Long enough, and not a common one.${spaces(text)}`;
    }

    // Where the person has left the field: while they type, a space may be the one before the next word.
    function spaces(text) {
        if (document.activeElement === el('new')) return '';
        const at = [text !== text.trimStart() && 'beginning', text !== text.trimEnd() && 'end'].filter(Boolean);
        return at.length ? ` The space at the ${at.join(' and at the ')} counts too.` : '';
    }

    // ---- each step -------------------------------------------------------------------------------------------------

    const CHOSEN = { now: 'Add it now', later: 'Continue without it' };

    // Nothing is chosen beforehand: "now" is something the person says about themselves.
    function choice(value, title, about) {
        const id = `key-window-choose-${value}`;
        const radio = node('input', { type: 'radio', name: 'key-window-choice', id, value,
            'aria-describedby': `${id}-about` });
        radio.addEventListener('change', () => {
            el('main').textContent = CHOSEN[value];
            mark('choice', '');
        });
        return node('label', { class: 'kw-choice', for: id }, node('span', { class: 'kw-dot' }, radio), node('span', {},
            node('strong', { text: title }), node('span', { id: `${id}-about`, class: 'kw-about', text: about })));
    }

    const byItself = (view) => (view.from ? `by itself, on ${view.from} at the earliest.` : 'by itself later.');

    // What there is and what there is not, each open one with the button that does it. ``only``: these parts alone, to
    // look at.
    function partList(view, id, only = null) {
        const lines = {
            key: { done: ['Encryption key', 'Ready. It opens with your passphrase.'] },
            'post-quantum': { done: ['Post-quantum key', 'Ready. It opens with the same passphrase.'],
                later: ['Post-quantum key', `Not added yet. DockVault adds it ${byItself(view)}`, 'Add it now'],
                begun: ['Post-quantum key', 'Not finished yet. DockVault finishes it the next time you unlock your '
                    + 'key.', 'Finish it now'],
                unsure: ['Post-quantum key', 'DockVault does not know yet whether it was added.', 'Look again'],
                cannot: ['Post-quantum key', view.why] },
            file: { done: ['Recovery file', 'Saved. Keep it apart from its passphrase.'],
                later: ['Recovery file', 'Not saved yet. Without it, nobody can help you if you forget your '
                    + 'passphrase.', 'Save it now'],
                given: ['Recovery file', 'You have not confirmed yet that the file is in a safe place.',
                    'Save it again'],
                old: ['Recovery file', 'The file you saved does not hold your post-quantum key.', 'Save a new one'],
                unknown: ['Recovery file', 'DockVault does not know whether you saved one.', 'Save one now'] },
        };
        const shown = (only || Object.keys(lines)).filter(part => view.parts[part]);
        return node('ul', { id, class: 'kw-done' }, ...shown.map((part) => {
            const state = view.parts[part];
            const [name, about, does] = lines[part][state];
            return node('li', { 'data-part': part, 'data-state': state },
                node('span', { class: 'kw-mark', 'aria-hidden': 'true' },
                    state === 'done' ? icon('check') : document.createTextNode('!')),
                node('span', { class: 'kw-part' }, node('strong', { text: name }),
                    node('span', { class: 'kw-about', text: about })),
                !only && does && partButton(part, does));
        }));
    }

    const STEPS = {
        opening: () => ({ body: [heading('Looking up your encryption key'),
            node('div', { class: 'kw-bar', 'aria-hidden': 'true' }, node('span'))] }),

        passphrase: (view) => ({
            main: 'Create my encryption key', other: 'Cancel',
            body: [heading('Choose a passphrase'),
                words(view.about || 'It protects your encryption key, which opens your zero-knowledge vaults. You '
                    + 'enter it again each time you unlock them.'),
                field(view, 'new', 'Passphrase', { help: RULE, shows: true, reads: 'key-window-warning' }),
                field(view, 'again', 'The same passphrase again', { help: '' }),
                node('div', { class: 'alert alert-warning kw-note' }, icon('alert-triangle'), node('p', {
                    id: 'key-window-warning',
                    text: 'Nobody can recover this passphrase, your administrator included. If you forget it, only a '
                        + 'recovery file lets you back in, which you can save in a moment. Keep the passphrase '
                        + 'somewhere safe, such as a password manager.' }))],
        }),

        'post-quantum': (view) => ({
            choice: {
                main: 'Continue',
                body: [heading('Add a post-quantum key'),
                    words('Your vaults will need it to stay protected against a future quantum computer. It stands '
                        + 'beside your encryption key, under the same passphrase.'),
                    words('If you also use the DockVault program on your computer, choose Later: it cannot open your '
                        + 'vaults with this key yet. In the browser everything works.'),
                    node('fieldset', { id: 'key-window-choice', class: 'kw-choices',
                        'aria-describedby': 'key-window-choice-error' },
                    node('legend', { class: 'sr-only', text: 'When to add it' }),
                    choice('now', 'Now', 'I use DockVault only in the browser.'),
                    choice('later', 'Later', 'I also use the program on my computer, or I am not sure. DockVault '
                        + `then adds the key ${byItself(view)}`)),
                    node('p', { id: 'key-window-choice-error', class: 'kw-error', role: 'alert',
                        hidden: true })],
            },
            working: {
                main: 'Adding it…',
                body: [heading('Adding your post-quantum key'),
                    words('This takes a few seconds. You may close this window.'),
                    node('div', { class: 'kw-bar', 'aria-hidden': 'true' }, node('span'))],
            },
            finish: {
                main: 'Finish it now', other: 'Later',
                body: [heading('Finish your post-quantum key'),
                    words('It was begun and is not finished yet. Your encryption key works as before.'),
                    field(view, 'current', 'Your encryption passphrase', { shows: true })],
            },
            unlock: {
                main: 'Add it now', other: 'Later',
                body: [heading('Add a post-quantum key'),
                    words('It is stored under the passphrase of your encryption key, so that is needed once more.'),
                    field(view, 'current', 'Your encryption passphrase', { shows: true })],
            },
            again: {
                main: 'Try again', other: 'Later',
                body: [heading({ begun: 'Your post-quantum key is not finished yet',
                    unsure: 'No answer yet about your post-quantum key' }[view.parts['post-quantum']]
                    || 'Your post-quantum key was not added'),
                words('You can try again now, or go on without it.')],
            },
        }[view.form || 'choice']),

        file: (view) => ({
            new: {
                main: 'Save the file', other: 'Later',
                body: [heading('Save a recovery file'),
                    words(WHAT_FOR),
                    field(view, 'new', 'Recovery passphrase', { shows: true,
                        help: `${RULE} Not the one of your encryption key.` }),
                    field(view, 'again', 'The same recovery passphrase again', { help: '' }),
                    node('p', { class: 'form-help kw-help', text: LATER })],
            },
            export: {
                main: 'Save the file', other: 'Later',
                body: [heading('Save a recovery file'),
                    words(WHAT_FOR),
                    field(view, 'current', 'Your encryption passphrase', { shows: true }),
                    field(view, 'new', 'Recovery passphrase', { help: `${RULE} Not the one of your encryption key.` }),
                    field(view, 'again', 'The same recovery passphrase again', { help: '' })],
            },
            saved: {
                main: 'I have it in a safe place', other: 'Save it again', later: 'Later',
                body: [heading('Is the file in a safe place?'),
                    node('div', { class: 'alert alert-success kw-note' }, icon('check'), node('p', {},
                        'Your browser was given ', node('strong', { class: 'kw-file', text: view.file }),
                        '. Look for it in your downloads.')),
                    words('Move it to where you will find it again, and keep it apart from its passphrase. Whoever has '
                        + 'both can open your vaults.')],
            },
        }[view.form || 'new']),

        done: (view) => {
            const open = Object.values(view.parts).some(state => state !== 'done');
            const still = view.parts.file === 'later' ? 'There is no recovery file yet. You can save one'
                : 'What is still open can be done';
            return {
                main: view.back || 'Close',
                body: [heading(open ? 'Your encryption key is ready' : 'Everything is ready'),
                    words(`You can use zero-knowledge vaults now.${open ? ` ${still} here, or later in the account `
                        + 'menu at the top right, under Encryption key.' : ''}`),
                    partList(view, 'key-window-done')],
            };
        },
    };

    function partButton(part, text) {
        const button = node('button', { type: 'button', class: 'btn btn-secondary btn-sm', 'data-part': part, text });
        button.addEventListener('click', () => act({ press: 'part', part }));
        return button;
    }

    // ---- the window ------------------------------------------------------------------------------------------------

    let act = () => {};

    const isBusy = () => dialog.modal.getAttribute('aria-busy') === 'true';

    function press(name) {
        if (!dialog || isBusy()) return;
        const chosen = dialog.body.querySelector('.kw-choice input:checked');
        const typed = {};
        inputs().forEach((input) => { typed[input.id.replace('key-window-', '')] = input.value; });
        act({ press: name, choice: chosen ? chosen.value : null, ...typed });
    }

    // Escape would lose what is typed: asked first. The X and "Cancel" are pressed on purpose.
    function asksFirst() {
        if (isBusy() || !inputs().some(input => input.value)) return false;
        const asked = dialog;
        showConfirm('What you have typed in this window is cleared. What is done already stays done.',
            'Close this window?', null, 'Close it').then((yes) => { if (yes && dialog === asked) close(); });
        return true;
    }

    // A phone's keyboard lies over the page in some browsers and makes it smaller in others. The window takes the part
    // that can be seen, so its buttons stand above the keyboard in both. A page made bigger with two fingers is not one
    // with a keyboard: then the window stays as it is.
    const seen = window.visualViewport;
    function fit() {
        if (!dialog || !seen) return;
        const covered = seen.scale < 1.01 && window.innerHeight - seen.height > 100;
        const { style } = dialog.modal;
        dialog.modal.classList.toggle('is-over-a-keyboard', covered);
        style.setProperty('--seen-top', `${covered ? Math.round(seen.offsetTop) : 0}px`);
        style.setProperty('--seen-height', covered ? `${Math.round(seen.height)}px` : '100%');
    }
    if (seen) ['resize', 'scroll'].forEach(what => seen.addEventListener(what, fit));
    // The field that is filled in is in view with its label, which not every browser sees to by itself. The keyboard
    // comes after the press on a field: the browser says when the window has its new size, in some just after fit().
    // A step that was just drawn stands at its top until the person does something in it: its heading is read first.
    let atTop = false;
    const goesOn = () => { atTop = false; };
    function inView() {
        const at = document.activeElement;
        if (!atTop && inputs().includes(at)) at.scrollIntoView({ block: 'nearest' });
    }
    const sized = typeof ResizeObserver === 'function' && new ResizeObserver(inView);

    function open() {
        dialog = Dialogs.build({ id: 'key-window', cls: 'key-window', title: 'Set up your encryption key',
            onClose() {
                empty();
                if (sized) sized.disconnect();
                dialog = null;
                act({ press: 'close' });
            } });
        const button = (name, kind) => {
            const made = node('button', { type: 'button', id: `key-window-${name}`, class: `btn btn-${kind}` });
            made.addEventListener('click', () => press(name));
            return made;
        };
        dialog.foot.append(button('later', 'secondary'), button('other', 'secondary'), button('main', 'primary'));
        // The fields stand in no form: a browser offers to save what is sent with one.
        dialog.body.addEventListener('keydown', (e) => {
            if (e.key !== 'Enter' || e.isComposing || !e.target.matches('input')) return;
            e.preventDefault();
            if (!e.repeat) press('main');
        });
        ['pointerdown', 'keydown', 'focusin'].forEach(does => dialog.modal.addEventListener(does, goesOn, true));
        dialog.body.addEventListener('focusin', inView);
        // What the page's own idle lock counts as somebody being there (zkArmIdleLock), and a field that is filled in.
        ['mousedown', 'keydown', 'scroll', 'touchstart', 'input'].forEach(does => dialog.modal.addEventListener(does,
            () => act({ press: 'here' }), { capture: true, passive: true }));
        Dialogs.guard(dialog.modal, asksFirst);
        fit();
        if (sized) [dialog.body, dialog.body.closest('.modal-content')].forEach(box => sized.observe(box));
    }

    const close = () => { if (dialog) dialog.close(null); };

    const ONLY_FORM = { 'post-quantum': 'choice', file: 'new' };

    function draw(view, does) {
        act = does;
        if (!dialog) open();
        const { dataset } = dialog.modal;
        const form = view.form || ONLY_FORM[view.at] || 'only';
        const step = STEPS[view.at](view);
        const busy = !!view.busy || form === 'working';
        // The last step holds no field, and what it lists changes.
        const stays = dataset.step === view.at && dataset.form === form && view.at !== 'done';
        let section = dialog.body.querySelector('.kw-step');
        if (!stays) {
            empty();
            section = node('section', { class: 'kw-step', 'aria-labelledby': 'key-window-heading' }, ...step.body);
        }
        dataset.step = view.at;
        dataset.form = form;
        dialog.modal.setAttribute('aria-busy', String(busy));

        const old = el('says');
        const says = view.says && node('div', { id: 'key-window-says', class: `alert alert-${view.says.kind} kw-note`,
            role: view.says.kind === 'error' ? 'alert' : 'status' }, node('p', { text: view.says.text }));
        // After something failed: the encryption key itself stands, and what does not is named beside it.
        const stands = view.failed && partList(view, 'key-window-stands', ['key', 'post-quantum']);
        if (stays) {
            // The section is not moved: a field that is taken out of the page, even for a moment, loses the focus.
            const [list, where] = stepList(view);
            dialog.body.querySelector('.kw-steps').replaceWith(list);
            dialog.body.querySelector('.kw-where').replaceWith(where);
            if (old) old.remove();
            el('stands')?.remove();
            section.after(...[says, stands].filter(Boolean));
        } else {
            dialog.body.replaceChildren(...[...stepList(view), section, says, stands].filter(Boolean));
            inputs().forEach((input) => {
                input.addEventListener('input', () => typed(input.id.replace('key-window-', '')));
                input.addEventListener('blur', () => { if (input === el('new')) follow('new'); });
            });
        }

        if (busy) reveal(false);
        const show = section.querySelector('.kw-show');
        if (show) show.disabled = busy;
        inputs().forEach((input) => { input.readOnly = busy; });
        const chosen = section.querySelector('.kw-choice input:checked');
        section.querySelectorAll('.kw-choice input, .kw-done .btn').forEach((one) => { one.disabled = busy; });
        const text = { ...step, main: view.busy || (chosen ? CHOSEN[chosen.value] : step.main) };
        ['later', 'other', 'main'].forEach((name) => {
            el(name).textContent = text[name] || '';
            el(name).hidden = !text[name] || (busy && name !== 'main');
        });
        el('main').disabled = busy;

        if (!stays) {
            // To the step's first control; a step that has none is read from its heading.
            const to = inputs()[0] || section.querySelector('.kw-choice input') || el('heading');
            if (to === el('heading')) to.tabIndex = -1;
            // Before the focus and after it: WebKit scrolls to what gets it in spite of preventScroll, or stands a
            // little below the top where it comes from further down.
            const box = dialog.body.closest('.modal-content');
            box.scrollTop = 0;
            to.focus({ preventScroll: true });
            atTop = true;
            box.scrollTop = 0;
        } else if (!busy && !dialog.modal.contains(document.activeElement)) {
            el('main').focus({ preventScroll: true });   // it was pressed, and lost the focus while it worked
        }
        return dialog;
    }

    function wrong(errors) {
        const names = Object.keys(errors);
        names.forEach((name) => mark(name, errors[name]));
        const first = names[0] === 'choice' ? el('choose-now') : el(names[0]);
        first.focus({ preventScroll: true });
        first.scrollIntoView({ block: 'nearest' });
    }

    window.KeyWindow = { draw, wrong, empty, close };
}());
