/*
 * "Set up your encryption key": one window with steps, from the passphrase to the recovery key file.
 *
 *   KeyWindow.draw(view)     -> draws the window as ``view`` says, and opens it where it is closed. While the step and
 *                               its form stay the same, its fields stay too, with what is typed in them.
 *   KeyWindow.wrong(errors)  -> says { field: sentence } under the fields, which keep what is typed, and goes to the
 *                               first of them.
 *   KeyWindow.empty()        -> hides and empties the fields: at the end of a step, a lock and a sign-out. A close
 *                               does it by itself.
 *
 * ``view`` holds everything that is shown and nothing that was typed:
 *   steps     the steps there are: 'passphrase', 'post-quantum' where the server offers one, 'file', 'done'
 *   at        the one the person is in
 *   form      of 'post-quantum': 'choice', 'working', or 'finish', which asks for the passphrase; of 'file': 'new',
 *             'saved', or 'export', which asks for it too
 *   parts     what became of { key, 'post-quantum', file }: 'done' or 'later'; of the post-quantum key also 'begun',
 *             and 'cannot', whose reason is ``why``; of the file also 'old', saved before the post-quantum key was
 *             made, and 'unknown'
 *   from      the first day on which the server takes a post-quantum key without being asked, where it has named one
 *   says      { kind, text }: what is about none of the fields
 *   busy      what the main button says while its work goes on; the fields cannot be changed meanwhile, and the window
 *             can only be closed, which does not end the work
 *   file      the name of the file the browser was given
 *   back      what the window was opened from, where the person goes on there: the words of the last button
 *
 * For whoever reads the page from outside: #key-window has data-step, data-form ('only' in a step that has one) and
 * aria-busy; its buttons are #key-window-main, #key-window-other and #key-window-later, its fields #key-window-current,
 * -new and -again, each with its error in the same id and "-error". The last step's list has one line for each part:
 * [data-part] with data-state.
 */
(function () {
    'use strict';

    const NAMES = { passphrase: 'Passphrase', 'post-quantum': 'Post-quantum key', file: 'Recovery key file',
        done: 'Done' };
    const PART_OF = { passphrase: 'key', 'post-quantum': 'post-quantum', file: 'file' };
    const WHAT_FOR = 'If you forget your passphrase, this file is the only way back into your zero-knowledge vaults. '
        + 'It has a passphrase of its own.';
    const LATER = 'You can also do this later, under Your account, Encryption key.';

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
        inputs().forEach((input) => { input.type = on ? 'text' : 'password'; });
    }

    // Hidden first: a browser may keep for its suggestions what stands in a field that shows it.
    function empty() {
        reveal(false);
        inputs().forEach((input) => { input.value = ''; });
    }

    // ``shows``: this field's line has the button that shows what is typed, in every field of the step.
    function field(view, name, label, { help = null, shows = false } = {}) {
        const id = `key-window-${name}`;
        const input = node('input', { id, type: 'password', class: 'form-control', autocomplete: 'one-time-code',
            autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false',
            'aria-describedby': [help !== null && `${id}-help`, `${id}-error`].filter(Boolean).join(' ') });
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
        else line.textContent = missing || 'Long enough, and not a common one.';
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

    const STEPS = {
        passphrase: (view) => ({
            main: 'Create my encryption key', other: 'Cancel',
            body: [heading('Choose a passphrase'),
                words('It protects your encryption key, which opens your zero-knowledge vaults. You enter it again '
                    + 'each time you unlock them.'),
                field(view, 'new', 'Passphrase', { help: RULE, shows: true }),
                field(view, 'again', 'The same passphrase again', { help: '' }),
                node('div', { class: 'alert alert-warning kw-note' }, icon('alert-triangle'), node('p', {
                    text: 'Nobody can recover this passphrase, your administrator included. If you forget it, only a '
                        + 'recovery key file lets you back in, which you can save in a moment. Keep the passphrase '
                        + 'somewhere safe, such as a password manager.' }))],
        }),

        'post-quantum': (view) => ({
            choice: {
                main: 'Continue',
                body: [heading('Add a post-quantum key'),
                    words('Your vaults will need it to stay protected against a future quantum computer. It stands '
                        + 'beside the key you have just made, under the same passphrase.'),
                    words('The DockVault desktop preview will not unlock your vaults with it until its next version. '
                        + 'The web app will.'),
                    node('fieldset', { id: 'key-window-choice', class: 'kw-choices',
                        'aria-describedby': 'key-window-choice-error' },
                    node('legend', { class: 'sr-only', text: 'When to add it' }),
                    choice('now', 'Now', 'I use DockVault only in the browser.'),
                    choice('later', 'Later', 'I also use the desktop preview, or I am not sure. DockVault then '
                        + `adds the key ${byItself(view)}`)),
                    node('p', { id: 'key-window-choice-error', class: 'kw-error', role: 'alert',
                        hidden: true })],
            },
            working: {
                main: 'Adding it…',
                body: [heading('Adding your post-quantum key'),
                    words('This takes a few seconds, on a slow connection longer. You may close this window: the work '
                        + 'goes on, and nothing is lost.'),
                    node('div', { class: 'kw-bar', 'aria-hidden': 'true' }, node('span'))],
            },
            finish: {
                main: 'Finish it now', other: 'Later',
                body: [heading('Finish your post-quantum key'),
                    words('It was begun and is not finished yet. Your encryption key works as before.'),
                    field(view, 'current', 'Your encryption passphrase', { shows: true })],
            },
        }[view.form || 'choice']),

        file: (view) => ({
            new: {
                main: 'Save the file', other: 'Later',
                body: [heading('Save a recovery key file'),
                    words(WHAT_FOR),
                    field(view, 'new', 'Recovery passphrase', { shows: true,
                        help: `${RULE} Not the one of your encryption key.` }),
                    field(view, 'again', 'The same recovery passphrase again', { help: '' }),
                    node('p', { class: 'form-help kw-help', text: LATER })],
            },
            export: {
                main: 'Save the file', other: 'Later',
                body: [heading('Save a recovery key file'),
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
            const lines = {
                key: { done: ['Encryption key', 'Ready. It opens with your passphrase.'] },
                'post-quantum': { done: ['Post-quantum key', 'Ready. It opens with the same passphrase.'],
                    later: ['Post-quantum key', `Not added yet. DockVault adds it ${byItself(view)}`, 'Add it now'],
                    begun: ['Post-quantum key', 'Not finished yet. DockVault finishes it the next time you unlock your '
                        + 'key.', 'Finish it now'],
                    cannot: ['Post-quantum key', view.why] },
                file: { done: ['Recovery key file', 'Saved. Keep it apart from its passphrase.'],
                    later: ['Recovery key file', 'Not saved yet. Without it, nobody can help you if you forget your '
                        + 'passphrase.', 'Save it now'],
                    old: ['Recovery key file', 'The file you saved does not hold your post-quantum key.',
                        'Save a new one'],
                    unknown: ['Recovery key file', 'DockVault does not know whether you saved one.', 'Save one now'] },
            };
            const open = Object.values(view.parts).some(state => state !== 'done');
            return {
                main: view.back || 'Close',
                body: [heading(open ? 'Your encryption key is ready' : 'Everything is ready'),
                    words(open ? 'You can use zero-knowledge vaults now. What is still open can be done here or later, '
                        + 'under Your account, Encryption key.' : 'You can use zero-knowledge vaults now.'),
                    node('ul', { id: 'key-window-done', class: 'kw-done' }, ...Object.entries(lines)
                        .filter(([part]) => view.parts[part]).map(([part, states]) => {
                            const state = view.parts[part];
                            const [name, about, act] = states[state];
                            return node('li', { 'data-part': part, 'data-state': state },
                                node('span', { class: 'kw-mark', 'aria-hidden': 'true' },
                                    state === 'done' ? icon('check') : document.createTextNode('!')),
                                node('span', { class: 'kw-part' }, node('strong', { text: name }),
                                    node('span', { class: 'kw-about', text: about })),
                                act && node('button', { type: 'button', class: 'btn btn-secondary btn-sm',
                                    'data-part': part, text: act }));
                        }))],
            };
        },
    };

    // ---- the window ------------------------------------------------------------------------------------------------

    function open() {
        dialog = Dialogs.build({ id: 'key-window', cls: 'key-window', title: 'Set up your encryption key',
            onClose() { empty(); dialog = null; } });
        dialog.foot.append(
            node('button', { type: 'button', id: 'key-window-later', class: 'btn btn-secondary' }),
            node('button', { type: 'button', id: 'key-window-other', class: 'btn btn-secondary' }),
            node('button', { type: 'button', id: 'key-window-main', class: 'btn btn-primary' }));
    }

    const ONLY_FORM = { 'post-quantum': 'choice', file: 'new' };

    function draw(view) {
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
        if (stays) {
            // The section is not moved: a field that is taken out of the page, even for a moment, loses the focus.
            const [list, where] = stepList(view);
            dialog.body.querySelector('.kw-steps').replaceWith(list);
            dialog.body.querySelector('.kw-where').replaceWith(where);
            if (old) old.remove();
            if (says) section.after(says);
        } else {
            dialog.body.replaceChildren(...[...stepList(view), section, says].filter(Boolean));
            inputs().forEach((input) => {
                input.addEventListener('input', () => typed(input.id.replace('key-window-', '')));
            });
        }

        if (busy) reveal(false);
        const show = section.querySelector('.kw-show');
        if (show) show.disabled = busy;
        inputs().forEach((input) => { input.readOnly = busy; });
        const chosen = section.querySelector('.kw-choice input:checked');
        section.querySelectorAll('.kw-choice input').forEach((radio) => { radio.disabled = busy; });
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
            to.focus({ preventScroll: true });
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

    window.KeyWindow = { draw, wrong, empty };
}());
