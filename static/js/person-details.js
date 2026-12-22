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

    let ready = false;       // the form is the person's to write in: opened, and no save on its way

    const unsaved = () => ready && Object.keys(changed('us-')).length > 0;

    // Save rests until something is changed.
    function saves() {
        const save = el('us-details-save');
        if (save) save.disabled = !unsaved();
        if (window.AccountWindow) AccountWindow.mark();
    }

    function able(on) {
        ready = on;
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
        forget();
        fill('edit-user-', null, false);
    }

    // Each value the server refused ("body.phone: Value error, ..."), said under its own field: true when it named one.
    function refusedAt(err) {
        const message = String(err.message || '');
        const list = FIELDS.map((field) => {
            const said = message.match(new RegExp(`body\\.${field}: (?:Value error, )?([^]*?)(?=, body\\.|$)`));
            return ['us-' + field.replace('_', '-'), said && said[1]];
        });
        return !!(window.AccountWindow && AccountWindow.allWrong(list));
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
            return me;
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
        if (window.AccountWindow) FIELDS.forEach((field) => AccountWindow.wrong('us-' + field.replace('_', '-'), ''));
        const held = document.activeElement === el('us-details-save');
        able(false);
        let refusal = null;
        try {
            const me = await apiRequest('/users/me', { method: 'PATCH', body: JSON.stringify(changes) });
            if (window.PersonCard) PersonCard.forget(me.id);
            if (mine !== asked) return;
            fill('us-', me, true);
            untouched();
            showSuccess('Details saved');
        } catch (err) { refusal = err || {}; }
        if (mine !== asked) return;
        able(true);
        // After the fields are on again: one that is off cannot take the focus, nor can Save with nothing left to save.
        if (!refusal) {
            const tab = el('us-tab-profile');
            if (held && tab) tab.focus();
        } else if (!refusedAt(refusal)) {
            _usShowError(refusal.sentence || refusal.message || 'Could not save your details.');
            if (held) el('us-details-save').focus();
        }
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
