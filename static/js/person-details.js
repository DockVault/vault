// A person's full name and phone number in the forms that edit them: their own in "Your account" (PATCH /users/me),
// and anybody's in the administrators' "Edit User" dialog (static/js/app.js sends that form). Both forms send only
// what was changed, so a form left open never puts back what somebody else changed meanwhile. The browser stores
// neither value (static/js/app.js, _accountToKeep).
(function () {
    'use strict';

    const FIELDS = ['full_name', 'phone'];
    const el = (id) => document.getElementById(id);
    const inputOf = (prefix, field) => el(prefix + field.replace('_', '-'));

    // Put an account's two values in a form, with a line where a sign-in provider gave one. An administrator the vault
    // keeps them back from (details_kept: why) gets both fields empty and off, with why under each.
    function fill(prefix, account, own) {
        FIELDS.forEach((field) => {
            const input = inputOf(prefix, field);
            if (!input) return;
            input.value = (account && account[field]) || '';
            input.dataset.was = input.value;
            const line = el(prefix + field.replace('_', '-') + '-from');
            if (!line) return;
            const kept = (!own && account && account.details_kept) || '';
            if (!own) input.disabled = !!kept;
            const given = !!(account && account[field] && account[field + '_from'] === 'provider');
            line.hidden = !given && !kept;
            line.textContent = kept ? kept : !given ? '' : own
                ? 'From your sign-in provider, renewed when you sign in. What you write here replaces it and stays.'
                : 'From the sign-in provider, renewed at each sign-in. What you write here replaces it and stays.';
        });
    }

    // The values the server gave are not something typed: "Your account" still closes with a press beside it. Only these
    // two fields: a password being typed in the same dialog stays something typed.
    function untouched() {
        const inputs = FIELDS.map((field) => inputOf('us-', field)).filter(Boolean);
        const dialog = inputs.length && inputs[0].closest('.modal');
        if (dialog && window.Dialogs) window.Dialogs.retake(dialog, inputs);
    }

    // What the form changed: {field: text, or null where it was emptied}.
    function changed(prefix) {
        const changes = {};
        FIELDS.forEach((field) => {
            const input = inputOf(prefix, field);
            if (!input || input.dataset.was === undefined) return;
            const now = input.value.trim();
            if (now !== input.dataset.was) changes[field] = now || null;
        });
        return changes;
    }

    // --- the person's own, in "Your account"

    let asked = 0;           // an answer to an earlier opening, or for whoever was signed in before, is left alone

    let loading = false;     // the server is being asked: the form is not the person's to write in yet

    let latest = {};         // what the server answered to the last save: newer than an answer asked for before it

    const IDS = ['us-full-name', 'us-phone'];

    // A field that is off holds what is loading or being saved.
    const unsaved = () => IDS.some((id) => el(id) && !el(id).disabled) && Object.keys(changed('us-')).length > 0;

    // Save rests until something is changed.
    function saves() {
        const save = el('us-details-save');
        if (save) save.disabled = !unsaved();
        if (window.AccountWindow) AccountWindow.mark();
    }

    function able(on) {
        FIELDS.forEach((field) => { const input = inputOf('us-', field); if (input) input.disabled = !on; });
        saves();
    }

    // The window closed: what was typed and not saved goes with it.
    function forget() {
        asked += 1;
        fill('us-', null, true);
        able(false);
    }

    function reset() {
        AccountSaves.forget();             // before the fields are off again: no answer on its way is the next person's
        forget();
        latest = {};
        fill('edit-user-', null, false);
    }

    // Each value the server refused ("body.phone: Value error, ..."), said under its own field: true when it named one.
    function refusedAt(err, focus) {
        const message = String(err.message || '');
        const list = FIELDS.map((field) => {
            const said = message.match(new RegExp(`body\\.${field}: (?:Value error, )?([^]*?)(?=, body\\.|$)`));
            return ['us-' + field.replace('_', '-'), said && said[1]];
        });
        return !!(window.AccountWindow && AccountWindow.allWrong(list, focus && AccountSaves.free()));
    }

    async function open() {
        const mine = ++asked;
        const since = AccountSaves.now();
        loading = true;
        able(false);
        fill('us-', null, true);
        says('');
        try {
            const me = { ...await apiRequest('/users/me', { silent: true }) };
            if (mine !== asked) return;
            FIELDS.filter((field) => field in latest && AccountSaves.changedSince(field, since))
                .forEach((field) => { me[field] = latest[field]; me[field + '_from'] = latest[field + '_from']; });
            loading = false;
            fill('us-', me, true);
            untouched();
            able(!AccountSaves.has('details'));
            AccountSaves.giveBack('details');
            saves();
            return me;
        } catch (_) {
            if (mine === asked) says('Your details could not be loaded. Close this window and open it again.');
        }
    }

    // What is about neither field, under them.
    function says(text) {
        if (window.AccountWindow) AccountWindow.says('us-details-error', text);
    }

    function save(event) {
        event.preventDefault();
        if (AccountSaves.has('details')) return;
        says('');
        const changes = changed('us-');
        if (!Object.keys(changes).length) { showSuccess('No changes'); return; }
        const was = Object.fromEntries(FIELDS.map((field) => [field, inputOf('us-', field).dataset.was]));
        IDS.forEach((id) => { if (window.AccountWindow) AccountWindow.wrong(id, ''); });
        AccountSaves.run({
            form: 'details', tab: 'profile', fields: Object.keys(changes), rest: [...IDS, 'us-details-save'],
            doing: 'Your details are being saved', failed: 'Your details were not saved',
            send: () => apiRequest('/users/me', { method: 'PATCH', body: JSON.stringify(changes) }),
            // The vault keeps a value in its own spelling: what is there now and was not before is the one sent.
            look: async () => {
                const me = await apiRequest('/users/me', { silent: true });
                return Object.keys(changes).every((field) => (me[field] || null) === changes[field]
                    || (me[field] || '') !== was[field]) ? me : null;
            },
            done: (me, open) => {
                latest = me;
                if (window.PersonCard) PersonCard.forget(me.id);
                if (!open) return;
                fill('us-', me, true);
                untouched();
                able(!loading);
            },
            said: 'Details saved',
            refused: (err, focus) => {
                able(!loading);
                if (!refusedAt(err, focus)) says(AccountSaves.reason(err, 'Could not save your details.'));
            },
            put: () => FIELDS.filter((field) => field in changes)
                .forEach((field) => { inputOf('us-', field).value = changes[field] || ''; }),
            home: 'us-tab-profile',            // Save has nothing left to do, and rests
        });
    }

    const form = document.getElementById('us-details-form');
    if (form) {
        form.addEventListener('submit', save);
        form.addEventListener('input', saves);
    }

    window.PersonDetails = {
        open, reset, forget, unsaved,
        fillEdit: (user) => fill('edit-user-', user, false),
        editChanges: () => changed('edit-user-'),
    };
})();
