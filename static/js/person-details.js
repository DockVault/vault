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

    function able(on) {
        FIELDS.forEach((field) => { const input = inputOf('us-', field); if (input) input.disabled = !on; });
        const save = el('us-details-save');
        if (save) save.disabled = !on;
    }

    function reset() {
        asked += 1;
        able(false);
        fill('us-', null, true);
        fill('edit-user-', null, false);
    }

    async function open() {
        const mine = ++asked;
        able(false);
        fill('us-', null, true);
        try {
            const me = await apiRequest('/users/me', { silent: true });
            if (mine !== asked) return;
            fill('us-', me, true);
            untouched();
            able(true);
        } catch (_) {
            if (mine === asked) _usShowError('Your details could not be loaded. Close this window and open it again.');
        }
    }

    async function save(event) {
        event.preventDefault();
        _usHideError();
        const changes = changed('us-');
        if (!Object.keys(changes).length) { showSuccess('No changes'); return; }
        const mine = asked;
        able(false);
        try {
            const me = await apiRequest('/users/me', { method: 'PATCH', body: JSON.stringify(changes) });
            if (window.PersonCard) PersonCard.forget(me.id);
            if (mine !== asked) return;
            fill('us-', me, true);
            untouched();
            showSuccess('Details saved');
        } catch (err) {
            if (mine === asked) _usShowError((err && (err.sentence || err.message)) || 'Could not save your details.');
        }
        if (mine === asked) able(true);
    }

    const form = document.getElementById('us-details-form');
    if (form) form.addEventListener('submit', save);

    window.PersonDetails = {
        open, reset,
        fillEdit: (user) => fill('edit-user-', user, false),
        editChanges: () => changed('edit-user-'),
    };
})();
