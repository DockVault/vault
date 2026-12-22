/*
 * "Your account": the window (#user-settings-modal in index.html) in which a person changes their own account, in four
 * tabs: Profile, Sign-in, SFTP and Preferences.
 *
 *   openUserSettingsModal(tab)      -> opens it, on the tab named ('profile', 'sign-in', 'sftp', 'preferences'); on the
 *                                      one last chosen when none is, and on Profile for a name it does not know.
 *   AccountWindow.next(tab)         -> the tab of the next opening that names none (null: forgotten again).
 *   AccountWindow.reset()           -> at a sign-out: nothing of this person stays in it.
 *   AccountWindow.wrong(id, text)   -> says ``text`` under the field ``id`` ('' takes it away).
 *   AccountWindow.mark()            -> what is typed and not saved was changed by a script: look again.
 *   AccountWindow.photo()           -> the person's photo changed (static/js/profile-photo.js).
 *
 * The four pages stay in the document, so what is typed in one is still there after a look at another; its tab carries
 * a dot meanwhile. Closing the window asks once when something typed would be lost. Profile and SFTP have a Save in the
 * footer; everything else acts by itself, each with its own button.
 *
 * The parts drawn elsewhere: the full name and the phone number (static/js/person-details.js), two-factor and passkeys
 * (static/js/app.js), single sign-on (static/js/sso.js), the sounds (static/js/sounds.js).
 */
(function () {
    'use strict';

    const TABS = ['profile', 'sign-in', 'sftp', 'preferences'];
    const NAMES = { profile: 'Profile', 'sign-in': 'Sign-in', sftp: 'SFTP' };
    // "Profile", "Profile and SFTP", "Profile, Sign-in and SFTP".
    const inWords = (tabs) => tabs.map((name) => NAMES[name]).join(', ').replace(/, ([^,]*)$/, ' and $1');
    const PASSWORD_FIELDS = ['us-cur-pw', 'us-new-pw', 'us-new-pw2'];
    const EMAIL_FIELDS = ['us-new-email', 'us-email-cur-pw', 'us-email-code'];
    const KEY_FIELDS = ['us-ssh-name', 'us-ssh-public'];
    const SHORTEST_PASSWORD = 8;      // of any vault (SelfUpdate in app/api/api_server.py); its own rules may ask more
    const SWITCHES = [
        ['us-sftp-enabled', 'sftp_enabled', 'sftp_off_by_admin', 'SFTP access'],
        ['us-sftp-pw-auth', 'sftp_password_auth', 'sftp_password_off_by_admin', 'SFTP password sign-in'],
    ];

    const el = (id) => document.getElementById(id);
    const windowOf = () => el('user-settings-modal');
    const isOpen = () => !!(windowOf() && windowOf().classList.contains('active'));

    let chosen = null;         // the tab last looked at, until a reload or a sign-out
    let named = null;          // the tab the next opening goes to, asked for by What's new
    let turn = 0;              // counts openings and sign-outs: an answer to an earlier one draws nothing
    let awaited = null;        // the new address a code was sent to: kept while the page is loaded
    let sftpRuns = true;       // whether this vault runs SFTP at all, as last heard
    let temporary = false;     // opened with a temporary credential: one page, nothing to change

    // ---- what is said ---------------------------------------------------------------------------------------------

    // Over all the tabs: only what is about the whole window.
    function showError(text) {
        const box = el('us-error');
        if (!box) return;
        box.textContent = text;
        box.style.display = '';
        box.scrollIntoView({ block: 'nearest' });
    }

    function hideError() {
        const box = el('us-error');
        if (!box) return;
        box.style.display = 'none';
        box.textContent = '';
    }

    // Under a field, which is marked as wrong until something else is typed in it.
    function wrong(id, text) {
        const input = el(id);
        const line = el(id + '-error');
        if (!input || !line) return false;
        line.textContent = text || '';
        line.hidden = !text;
        if (text) input.setAttribute('aria-invalid', 'true'); else input.removeAttribute('aria-invalid');
        return true;
    }

    // Under several fields at once, the focus on the first: [[id, text], ...] in the order of the page.
    function allWrong(list) {
        const said = list.filter(([, text]) => text);
        said.forEach(([id, text]) => wrong(id, text));
        if (said.length) el(said[0][0]).focus();
        return said.length > 0;
    }

    // Above a form's own buttons: what is about none of its fields.
    function formSays(id, text) {
        const box = el(id);
        if (!box) return;
        box.textContent = text || '';
        box.hidden = !text;
        if (text) box.scrollIntoView({ block: 'nearest' });
    }

    // Where the server's refusal belongs: at the current password when it names that, at the field it judged when it
    // refused what was given (400, 409, 422), and above the buttons for the rest (no connection, too many tries).
    function refused(err, fallback, { password, field, form }) {
        const message = (err && (err.sentence || err.message)) || fallback;
        const malformed = /^body\./.test((err && err.message) || '');
        const at = password && /current password/i.test(message) ? password
            : (malformed || [400, 409].includes(err && err.status)) ? field : null;
        if (at) allWrong([[at, malformed && !err.sentence ? fallback : message]]);
        else formSays(form, message);
    }

    // ---- the tabs -------------------------------------------------------------------------------------------------

    const tabOf = (name) => el('us-tab-' + name);
    const pageOf = (name) => el('us-page-' + name);
    const offered = () => TABS.filter((name) => tabOf(name) && !tabOf(name).hidden);

    function select(name, focus) {
        const tab = offered().includes(name) ? name : 'profile';
        chosen = tab;
        TABS.forEach((other) => {
            const on = other === tab;
            const button = tabOf(other);
            button.setAttribute('aria-selected', String(on));
            button.tabIndex = on ? 0 : -1;       // one stop for Tab; the arrow keys move between the tabs
            button.toggleAttribute('autofocus', on);     // where dialogs.js puts the focus as the window opens
            pageOf(other).hidden = !on;
        });
        el('us-details-save').hidden = tab !== 'profile';
        el('us-sftp-save').hidden = tab !== 'sftp';
        const body = windowOf().querySelector('.modal-body');
        if (body) body.scrollTop = 0;
        if (focus) tabOf(tab).focus();
        tabOf(tab).scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }

    function onTabKey(e) {
        const all = offered();
        const at = all.findIndex((name) => tabOf(name) === e.target);
        const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: all.length - 1 }[e.key];
        if (at < 0 || to === undefined) return;
        e.preventDefault();
        select(all[(to + all.length) % all.length], true);
    }

    // A temporary credential changes nothing here: its lines and the browser's own preferences on one page, no tabs.
    function layOut() {
        windowOf().querySelectorAll('.us-credential').forEach((s) => { s.style.display = temporary ? 'none' : ''; });
        el('us-temp-note').style.display = temporary ? '' : 'none';
        el('us-tabs').hidden = temporary;
        TABS.forEach((name) => {
            const page = pageOf(name);
            if (temporary) {
                page.removeAttribute('role');
                page.removeAttribute('aria-labelledby');
                page.hidden = !(name === 'profile' || name === 'preferences');
            } else {
                page.setAttribute('role', 'tabpanel');
                page.setAttribute('aria-labelledby', 'us-tab-' + name);
            }
        });
        if (!temporary) return;
        ['us-details-save', 'us-sftp-save'].forEach((id) => { el(id).hidden = true; });
        TABS.forEach((name) => tabOf(name).removeAttribute('autofocus'));
    }

    // ---- what is typed and not saved --------------------------------------------------------------------------------

    // Any text a person can type on the page, also in what other scripts draw there (a code, a password).
    function typedOn(page) {
        return Array.from(page.querySelectorAll('input, textarea')).some((input) => !input.readOnly
            && !['checkbox', 'radio', 'hidden', 'button', 'submit'].includes(input.type) && input.value !== '');
    }

    function switched() {
        return SWITCHES.filter(([id, field]) => el(id).checked !== (currentUser[field] !== false));
    }

    // The tabs that hold something typed and not saved, by name.
    function unsaved() {
        if (temporary || !currentUser) return [];
        const details = !!(window.PersonDetails && PersonDetails.unsaved());
        return [
            (details || EMAIL_FIELDS.some((id) => el(id).value !== '')) && 'profile',
            typedOn(pageOf('sign-in')) && 'sign-in',
            (switched().length > 0 || KEY_FIELDS.some((id) => el(id).value !== '')) && 'sftp',
        ].filter(Boolean);
    }

    function mark() {
        const modal = windowOf();
        if (!modal || !isOpen()) return;
        const kept = unsaved();
        TABS.forEach((name) => {
            const dot = tabOf(name).querySelector('.us-tab-dot');
            if (dot) dot.hidden = !kept.includes(name);
        });
        el('us-sftp-save').disabled = temporary || !currentUser || switched().length === 0;
        if (window.Dialogs) Dialogs.unsaved(modal, kept.length > 0);
    }

    // What acts at once, or was just saved, is nothing typed: a press beside the window still closes it.
    function taken(inputs) {
        if (window.Dialogs) Dialogs.retake(windowOf(), inputs);
    }

    let asking = false;

    // Before the window goes: whether something typed would be lost, and then the question. True: it stays for now.
    function stays() {
        const kept = unsaved();
        if (!kept.length) return false;
        if (!asking) ask(kept);
        return true;
    }

    async function ask(kept) {
        asking = true;
        const mine = turn;
        const where = inWords(kept);
        try {
            const go = await showConfirm(`What you changed under ${where} is not saved yet.`, 'Close without saving?',
                null, 'Close without saving');
            if (go && mine === turn && isOpen()) closeModal();
        } finally { asking = false; }
    }

    // ---- the forms that open under their line ----------------------------------------------------------------------

    function empty(ids) {
        ids.forEach((id) => { el(id).value = ''; wrong(id, ''); });
    }

    function showForm(form, change, on) {
        el(form).hidden = !on;
        el(change).setAttribute('aria-expanded', String(on));
        el(change).hidden = on;
        if (on) el(form).scrollIntoView({ block: 'nearest' });      // its buttons too, not only the field in focus
    }

    function closePassword(focus) {
        empty(PASSWORD_FIELDS);
        formSays('us-password-error', '');
        showForm('us-password-form', 'us-password-change', false);
        if (focus) el('us-password-change').focus();
        mark();
    }

    // The address first; in its place the code, while one is awaited.
    function drawEmail(on) {
        el('us-email-step').hidden = !!awaited;
        el('us-email-code-row').hidden = !awaited;
        el('us-email-save').hidden = !!awaited;
        el('us-email-confirm-btn').hidden = !awaited;
        el('us-email-code-hint').textContent = awaited
            ? `Enter the code sent to ${awaited}. Your address changes when you confirm it.` : '';
        formSays('us-email-error', '');
        showForm('us-email-form', 'us-email-change', on);
    }

    function closeEmail(focus) {
        awaited = null;
        empty(EMAIL_FIELDS);
        drawEmail(false);
        if (focus) el('us-email-change').focus();
        mark();
    }

    // One request of a form at a time; its answer is for the window it was sent from.
    async function during(button, work) {
        if (button.disabled) return;
        const mine = turn;
        const held = document.activeElement === button;
        button.disabled = true;
        try { await work(mine); } finally {
            button.disabled = false;
            // A button that rests loses the focus: it has it back, unless the answer put it elsewhere.
            if (held && mine === turn && document.activeElement === document.body && !button.closest('[hidden]')) {
                button.focus();
            }
            mark();
        }
    }

    function savePassword(e) {
        e.preventDefault();
        const [current, fresh, again] = PASSWORD_FIELDS.map((id) => el(id).value);
        PASSWORD_FIELDS.forEach((id) => wrong(id, ''));
        formSays('us-password-error', '');
        if (allWrong([['us-cur-pw', !current && 'Enter your current password.'],
            ['us-new-pw', !fresh ? 'Enter a new password.' : fresh.length < SHORTEST_PASSWORD
                && `A password has at least ${SHORTEST_PASSWORD} characters.`],
            ['us-new-pw2', fresh && fresh !== again && 'The two new passwords are not the same.']])) return;
        during(el('us-password-save'), async (mine) => {
            try {
                await apiRequest('/users/me', { method: 'PATCH',
                    body: JSON.stringify({ current_password: current, new_password: fresh }) });
                showSuccess('Password updated');
                if (mine === turn) closePassword(true);
            } catch (err) {
                if (mine !== turn) return;
                refused(err, 'The vault cannot take this password.',
                    { password: 'us-cur-pw', field: 'us-new-pw', form: 'us-password-error' });
            }
        });
    }

    function addressIs(user) {
        currentUser.email = user.email || null;
        if (window.PersonCard) PersonCard.forget(currentUser.id);
        el('us-email-display').textContent = user.email || 'Not set';
    }

    function saveEmail(e) {
        e.preventDefault();
        EMAIL_FIELDS.forEach((id) => wrong(id, ''));
        formSays('us-email-error', '');
        if (awaited) confirmEmail(); else changeEmail();
    }

    function changeEmail() {
        const field = el('us-new-email');
        const email = field.value.trim();
        const current = el('us-email-cur-pw').value;
        const malformed = !!(field.validity && field.validity.typeMismatch);
        if (allWrong([['us-new-email', malformed && 'This is not an email address.'],
            ['us-email-cur-pw', !current && 'Enter your current password.']])) return;
        const at = { password: 'us-email-cur-pw', field: 'us-new-email', form: 'us-email-error' };
        during(el('us-email-save'), async (mine) => {
            // An empty box CLEARS the address rather than being rejected: an account may have no email. Sent as an
            // explicit null, because the server reads an omitted field as "leave it alone" and "" is not a valid
            // address. The current password required above keeps this deliberate.
            try {
                const user = await apiRequest('/users/me', { method: 'PATCH',
                    body: JSON.stringify({ current_password: current, email: email || null }) });
                if (mine !== turn) return;
                addressIs(user);
                showSuccess(email ? 'Email updated' : 'Email address removed');
                closeEmail(true);
            } catch (err) {
                if (mine !== turn) return;
                // Where the organization requires it, a new address is proved with a code sent to it. Somebody who is
                // no administrator cannot read that policy, so the server refuses the direct change and says so.
                if (!email || !/verification/i.test(err.message || '')) {
                    refused(err, 'The vault cannot take this address.', at);
                    return;
                }
                try {
                    const asked = await apiRequest('/users/me/request-email-change', { method: 'POST',
                        body: JSON.stringify({ new_email: email, current_password: current }) });
                    if (mine !== turn) return;
                    awaited = email;
                    empty(EMAIL_FIELDS);
                    drawEmail(true);
                    el('us-email-code').focus();
                    showSuccess((asked && asked.message) || 'Check the new address for a verification code.');
                } catch (e2) {
                    if (mine === turn) refused(e2, 'Could not send a verification code.', at);
                }
            }
        });
    }

    function confirmEmail() {
        const code = el('us-email-code').value.trim();
        if (allWrong([['us-email-code', !code && 'Enter the verification code.']])) return;
        during(el('us-email-confirm-btn'), async (mine) => {
            try {
                const user = await apiRequest('/users/me/confirm-email-change', { method: 'POST',
                    body: JSON.stringify({ code }) });
                if (mine !== turn) return;
                addressIs(user);
                showSuccess('Email updated');
                closeEmail(true);
            } catch (err) {
                if (mine === turn) {
                    refused(err, 'That code was not accepted.', { field: 'us-email-code', form: 'us-email-error' });
                }
            }
        });
    }

    // ---- SFTP -------------------------------------------------------------------------------------------------------

    // What an administrator turned off, the person cannot turn on: the box says so and takes no click. An administrator
    // may be the only one by now, with nobody left to ask (app/core/sftp_switches.py says the same).
    function drawSwitches() {
        const off = SWITCHES.filter(([id, field, held]) => {
            el(id).checked = currentUser[field] !== false;
            el(id).disabled = !!currentUser[held];
            return currentUser[held];
        }).map((row) => row[3]);
        const note = el('us-sftp-held');
        note.style.display = off.length ? '' : 'none';
        const them = off.length > 1 ? 'them' : 'it';
        note.textContent = off.length ? `An administrator turned off ${off.join(' and ')} for your account. `
            + `Ask them to turn ${them} on.` + ((currentUser.held_role || currentUser.role) === 'admin'
            ? ` If you are the only administrator, the person who runs the server can turn ${them} on `
            + '(python dockvault.py accounts), or you can as another account that you make an administrator.'
            : '') : '';
        sftpSays('');
    }

    function sftpSays(text) {
        const line = el('us-sftp-error');
        line.textContent = text;
        line.hidden = !text;
    }

    function saveSwitches() {
        const changes = {};
        switched().forEach(([id, field]) => { changes[field] = el(id).checked; });
        if (!Object.keys(changes).length) return;
        sftpSays('');
        during(el('us-sftp-save'), async (mine) => {
            try {
                const user = await apiRequest('/users/me', { method: 'PATCH', body: JSON.stringify(changes) });
                if (mine !== turn) return;
                SWITCHES.forEach(([, field]) => { currentUser[field] = user[field]; });
                drawSwitches();
                taken(SWITCHES.map(([id]) => el(id)));
                showSuccess('SFTP options saved');
                tabOf('sftp').focus();           // Save has nothing left to do, and rests
            } catch (err) {
                if (mine === turn) sftpSays(err.message || 'Could not save SFTP options.');
            }
        });
    }

    function addKey(e) {
        e.preventDefault();
        KEY_FIELDS.forEach((id) => wrong(id, ''));
        formSays('us-ssh-error', '');
        const [name, key] = KEY_FIELDS.map((id) => el(id).value.trim());
        if (allWrong([['us-ssh-name', !name && 'Give the key a name, such as the device it is on.'],
            ['us-ssh-public', !key && 'Paste the public key here.']])) return;
        const id = currentUser.id;
        during(el('us-ssh-add'), async (mine) => {
            try {
                const answer = await apiRequest(`/users/${id}/ssh-keys`, { method: 'POST',
                    body: JSON.stringify({ name, public_key: key }) });
                if (answer && answer.held) showHeldChange(answer); else showSuccess('SSH key added');
                if (mine !== turn) return;
                empty(KEY_FIELDS);
                await loadUserSshKeys(id, windowOf());
            } catch (err) {
                if (mine === turn) refused(err, 'This is not a public key the vault can read.',
                    { field: 'us-ssh-public', form: 'us-ssh-error' });
            }
        });
    }

    // ---- the photo -------------------------------------------------------------------------------------------------

    function drawPhoto() {
        const row = el('us-photo-row');
        if (!row) return;
        const has = window.ProfilePhoto && ProfilePhoto.mine ? ProfilePhoto.mine() : null;
        row.hidden = !(has && currentUser && (has.enabled || has.photo));
        if (row.hidden) return;
        const face = el('us-photo');
        face.setAttribute('data-initials', People.initials(currentUser.username));
        face.className = 'person-avatar us-photo person-c' + People.colourIndex(currentUser.id);
        ProfilePhoto.onto(face, has.enabled ? { id: currentUser.id, photo: has.photo } : null);
        face.setAttribute('aria-label', has.enabled && has.photo ? 'Your photo' : 'Your initials');
        el('us-photo-says').textContent = !has.enabled ? 'Your administrator has turned profile photos off. Nobody '
            + 'sees yours.' : has.photo ? 'Photo' : 'No photo yet';
        const change = el('us-photo-change');
        change.hidden = !has.enabled;
        change.textContent = has.photo ? 'Change' : 'Add';
        change.setAttribute('aria-label', has.photo ? 'Change your photo' : 'Add a photo of yourself');
        el('us-photo-remove').hidden = !has.photo;
    }

    function removePhoto() {
        during(el('us-photo-remove'), async (mine) => {
            try {
                await ProfilePhoto.takeAway();
                showSuccess('Your photo is removed.');
                if (mine === turn && isOpen()) {
                    (el('us-photo-row').hidden || el('us-photo-change').hidden ? tabOf('profile')
                        : el('us-photo-change')).focus();
                }
            } catch (err) { showToast(err.message || 'The photo could not be changed.', 'error'); }
        });
    }

    // ---- the person's lines ----------------------------------------------------------------------------------------

    function drawLines() {
        const set = (id, text) => { el(id).textContent = text; };
        set('us-username', currentUser.username || '');
        set('us-email-display', currentUser.email || 'Not set');
        const held = currentUser.held_role || currentUser.role;
        set('us-role', held === 'admin' ? 'Administrator' : (held || 'User'));
        set('us-last-login', formatServerTime(currentUser.last_login));
        // Signs in only through its provider: it has no password, and a new address asks for one.
        const provided = !!currentUser.sso_only;
        set('us-password-says', provided
            ? 'You sign in through your organisation, so this account has no password here.'
            : 'After a change you sign in again on each of your devices.');
        el('us-password-change').hidden = provided || !el('us-password-form').hidden;
        el('us-email-change').hidden = provided || !el('us-email-form').hidden;
        el('us-email-kept').hidden = !provided || temporary;
    }

    // The account as the server holds it now: what the sign-in said of it may have changed since.
    function heard(me, mine) {
        if (!me || mine !== turn || !currentUser || String(me.id) !== String(currentUser.id)) return;
        const kept = switched().length > 0;
        ['email', 'sso_only', 'sftp_enabled', 'sftp_password_auth', 'sftp_off_by_admin', 'sftp_password_off_by_admin']
            .forEach((field) => { if (me[field] !== undefined) currentUser[field] = me[field]; });
        drawLines();
        if (!kept) {
            drawSwitches();
            taken(SWITCHES.map(([id]) => el(id)));
        }
        mark();
    }

    function askWhetherSftpRuns(mine) {
        _tcSftpRuns(true).then((runs) => {
            sftpRuns = runs;
            if (mine !== turn || temporary) return;
            tabOf('sftp').hidden = !runs;
            if (!runs && chosen === 'sftp') select('profile', document.activeElement === tabOf('sftp'));
        });
    }

    function drawPreferences() {
        const tm = window.themeManager;
        if (tm) {
            el('us-theme').value = tm.currentTheme === 'dark' ? 'dark' : 'light';
            el('us-skin').value = tm.currentUi === 'v1' ? 'v1' : 'v2';
        }
        // The person's own choice at once; then the vault's rule for everybody, which holds the box on.
        const never = el('us-never-remember-pw');
        const forcedNote = el('us-never-remember-forced');
        never.checked = !!state.neverRememberVaultPassword;
        never.disabled = false;
        forcedNote.style.display = 'none';
        apiRequest('/temp-passcode-policy', { silent: true }).then((p) => {
            const forced = !!(p && p.force_no_remember_vault_password === true);
            state.forceNoRememberVaultPassword = forced;
            if (!forced) return;
            never.checked = true;
            never.disabled = true;
            forcedNote.style.display = '';
            taken([never]);
        }).catch(() => {});
    }

    function drawSounds(mine) {
        if (!window.Sounds || !window.Calls) return;
        Sounds.settings(false);
        Calls.loadConfig().then((cfg) => { if (mine === turn) Sounds.settings(!!cfg.available); }, () => {});
    }

    // ---- opening and closing ---------------------------------------------------------------------------------------

    function closeMenu() {
        const menu = document.querySelector('.profile-menu');
        if (!menu) return;
        const inside = menu.contains(document.activeElement);
        menu.classList.remove('active');
        // The menu's item is out of sight now: its button keeps the focus, and has it back when the window closes.
        const opener = el('profile-btn');
        if (inside && opener) opener.focus();
    }

    function open(tab) {
        const modal = windowOf();
        if (!modal || !currentUser) return;
        const to = typeof tab === 'string' ? tab : (named || chosen || 'profile');
        named = null;
        closeMenu();
        if (isOpen()) {                          // asked for again from inside it: what is typed in it stays
            if (!temporary) select(to, true);
            return;
        }
        const mine = ++turn;
        temporary = isScopedTemp || !!(sessionAccess && sessionAccess.is_scoped_temp);
        hideError();
        clear();
        layOut();
        drawLines();
        drawPreferences();
        if (!temporary) {
            tabOf('sftp').hidden = !sftpRuns;
            select(to);
            askWhetherSftpRuns(mine);
            drawPhoto();
            drawSwitches();
            drawSounds(mine);
            // The list of SSH keys, for this person, and in this window only: the Users page has rows of its own.
            modal.querySelectorAll('.ssh-keys-list, .ssh-key-name, .ssh-key-public')
                .forEach((node) => node.setAttribute('data-user-id', String(currentUser.id)));
            loadUserSshKeys(currentUser.id, modal);
            if (window.PersonDetails) PersonDetails.open().then((me) => heard(me, mine));
            renderAccount2FA();
            renderAccountPasskeys();
            if (window.Sso) Sso.renderAccount();     // the providers the account is linked to, or could be
        }
        openModal('user-settings-modal');
        mark();
    }

    // Every field empty and every form shut, but for a code still awaited.
    function clear() {
        empty([...PASSWORD_FIELDS, ...EMAIL_FIELDS, ...KEY_FIELDS]);
        ['us-password-error', 'us-ssh-error'].forEach((id) => formSays(id, ''));
        ['us-full-name', 'us-phone'].forEach((id) => wrong(id, ''));
        showForm('us-password-form', 'us-password-change', false);
        drawEmail(!!awaited);
    }

    function closed() {
        turn += 1;
        clear();
        if (window.PersonDetails) PersonDetails.forget();
        TABS.forEach((name) => {
            const dot = tabOf(name).querySelector('.us-tab-dot');
            if (dot) dot.hidden = true;
        });
    }

    function reset() {
        turn += 1;
        chosen = null;
        named = null;
        awaited = null;
        if (!windowOf()) return;
        clear();
        ['us-username', 'us-email-display', 'us-role', 'us-last-login'].forEach((id) => { el(id).textContent = ''; });
        el('us-photo-row').hidden = true;
    }

    function wire() {
        const modal = windowOf();
        if (!modal || modal.dataset.wired) return;
        modal.dataset.wired = 'true';
        const on = (id, type, run) => el(id).addEventListener(type, run);

        // Asked as the menu opens, so that the window opens with the tabs this vault has.
        if (el('profile-btn')) {
            on('profile-btn', 'click', () => { _tcSftpRuns().then((runs) => { sftpRuns = runs; }); });
        }
        TABS.forEach((name) => tabOf(name).addEventListener('click', () => select(name)));
        on('us-tabs', 'keydown', onTabKey);

        // The window's own ways out ask first; the page's handler on the same buttons then has nothing to do.
        modal.addEventListener('click', (e) => {
            if (!e.target.closest('.close-modal-btn') || !stays()) return;
            e.preventDefault();
            e.stopPropagation();
        }, true);
        if (window.Dialogs) Dialogs.guard(modal, stays);
        let was = isOpen();
        new MutationObserver(() => {
            if (was && !isOpen()) closed();
            was = isOpen();
        }).observe(modal, { attributes: true, attributeFilter: ['class'] });

        // What is wrong with a field is said until something else is typed in it.
        modal.addEventListener('input', (e) => {
            if (e.target.id && e.target.getAttribute('aria-invalid')) wrong(e.target.id, '');
            mark();
        });
        modal.addEventListener('change', (e) => {
            if (pageOf('preferences').contains(e.target)) taken([e.target]);
            mark();
        });
        // Two-factor, passkeys and single sign-on draw their fields themselves, and take them away again.
        new MutationObserver(mark).observe(pageOf('sign-in'), { childList: true, subtree: true });

        on('us-password-change', 'click', () => {
            showForm('us-password-form', 'us-password-change', true);
            el('us-cur-pw').focus();
        });
        on('us-password-cancel', 'click', () => closePassword(true));
        document.getElementById('us-password-form').addEventListener('submit', savePassword);
        on('us-email-change', 'click', () => { drawEmail(true); el('us-new-email').focus(); });
        on('us-email-cancel', 'click', () => closeEmail(true));
        document.getElementById('us-email-form').addEventListener('submit', saveEmail);
        on('us-photo-change', 'click', () => ProfilePhoto.openMine({ fromWindow: true }));
        on('us-photo-remove', 'click', removePhoto);
        on('us-sftp-save', 'click', saveSwitches);
        document.getElementById('us-ssh-form').addEventListener('submit', addKey);

        on('us-theme', 'change', (e) => {
            if (window.themeManager) window.themeManager.applyTheme(e.target.value);
            if (window.saveUserPreference) window.saveUserPreference({ theme: e.target.value });
        });
        on('us-skin', 'change', changeSkin);
        on('us-never-remember-pw', 'change', (e) => {
            if (state.forceNoRememberVaultPassword) { e.target.checked = true; return; }
            const never = !!e.target.checked;
            state.neverRememberVaultPassword = never;
            if (never) { state.rememberedVaults = {}; state._persistRemembered(); }   // drop anything already held
            if (window.saveUserPreference) {
                window.saveUserPreference({ never_remember_vault_password: never ? 'on' : 'off' });
            }
        });
    }

    // The other interface comes with a reload (themeManager.setUi saves the choice first), which would take what is
    // typed on the other tabs with it.
    async function changeSkin(e) {
        const pick = e.target;
        const tm = window.themeManager;
        if (!tm || typeof tm.setUi !== 'function') return;
        const wanted = pick.value === 'v1' ? 'v1' : 'v2';
        const kept = unsaved();
        if (kept.length) {
            const where = inWords(kept);
            const go = await showConfirm('The page loads again to change its interface. What you changed under '
                + `${where} is not saved yet.`, 'Change it without saving?', null, 'Change without saving');
            if (!go) {
                pick.value = tm.currentUi === 'v1' ? 'v1' : 'v2';
                taken([pick]);
                return;
            }
        }
        tm.setUi(wanted);
    }

    window.openUserSettingsModal = open;
    window._usShowError = showError;
    window._usHideError = hideError;
    window.AccountWindow = { next: (tab) => { named = tab; }, reset, wrong, allWrong, mark, photo: drawPhoto };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();
})();
