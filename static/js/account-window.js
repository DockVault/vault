/*
 * "Your account": the window (#user-settings-modal in index.html) in which a person changes their own account, in four
 * tabs: Profile, Sign-in, SFTP and Preferences.
 *
 *   openUserSettingsModal(tab)      -> opens it, on the tab named ('profile', 'sign-in', 'sftp', 'preferences'); on the
 *                                      one last chosen when none is, and on Profile for a name it does not know.
 *   AccountWindow.next(tab)         -> the tab of the next opening that names none (null: forgotten again).
 *   AccountWindow.reset()           -> at a sign-out: nothing of this person stays in it.
 *   AccountWindow.wrong(id, text)   -> says ``text`` under the field ``id`` ('' takes it away).
 *   AccountWindow.allWrong(list, focus) -> the same for several, [[id, text], ...]; the first takes the focus, unless
 *                                      ``focus`` is false.
 *   AccountWindow.says(id, text)    -> above a form's buttons: what is about none of its fields.
 *   AccountWindow.mark()            -> what is typed and not saved was changed by a script: look again.
 *   AccountWindow.settle(tab)       -> after something on that tab was drawn anew: the focus, if it went with it, is on
 *                                      the tab.
 *   AccountWindow.mayLeave(why, title, go, how) -> before the page goes elsewhere: waits for what is being saved, asks
 *                                      about what is typed, and answers whether to go.
 *   AccountWindow.photo()           -> the person's photo changed (static/js/profile-photo.js).
 *   AccountWindow.neverRemember()   -> what the person chose about vault passwords is known now (app.js).
 *
 * The four pages stay in the document, so what is typed in one is still there after a look at another; its tab carries
 * a dot meanwhile. Closing the window asks once when something typed would be lost, and waits for what is being saved
 * (static/js/account-saves.js, through which everything here is sent). Loading the page again, or leaving it, lets the
 * browser ask. Profile and SFTP have a Save in the footer; everything else acts by itself, each with its own button.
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
    // The saves that hold something typed, or chosen, with their tab.
    const HELD = { details: 'profile', email: 'profile', password: 'sign-in', sftp: 'sftp', key: 'sftp' };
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
    let keysKept = false;      // whether the person still has SSH keys stored where it does not
    let temporary = false;     // opened with a temporary credential: one page, nothing to change
    let leaving = false;       // closed while something is being saved: it closes once that has its answer
    let reopened = false;      // opened again while something is still being saved
    let codeTries = 0;         // refusals of the code awaited: the server takes three

    // ---- what is said ---------------------------------------------------------------------------------------------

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

    // Under several fields at once, the focus on the first: [[id, text], ...] in the order of the page. The form's
    // buttons stay in sight, which the lines push down.
    function allWrong(list, focus) {
        const said = list.filter(([, text]) => text);
        said.forEach(([id, text]) => wrong(id, text));
        if (!said.length) return false;
        if (focus === false) return true;
        const first = el(said[0][0]);
        first.focus();
        const buttons = first.closest('form') && first.closest('form').querySelector('.us-form-actions');
        if (buttons) {
            buttons.scrollIntoView({ block: 'nearest' });
            first.scrollIntoView({ block: 'nearest' });
        }
        return true;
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
    // ``focus``: whether that field may take it, which it does only when nothing else has it.
    function refused(err, fallback, { password, field, form }, focus) {
        const message = AccountSaves.reason(err, fallback);
        const malformed = /^body\./.test((err && err.message) || '');
        const at = password && /current password/i.test(message) ? password
            : (malformed || [400, 409].includes(err && err.status)) ? field : null;
        if (at) allWrong([[at, message]], focus && AccountSaves.free());
        else formSays(form, message);
    }

    // ---- the tabs -------------------------------------------------------------------------------------------------

    const tabOf = (name) => el('us-tab-' + name);
    const pageOf = (name) => el('us-page-' + name);
    const offered = () => TABS.filter((name) => tabOf(name) && !tabOf(name).hidden);

    function select(name, focus) {
        const tab = offered().includes(name) ? name : 'profile';
        chosen = tab;
        stay();
        TABS.forEach((other) => {
            const on = other === tab;
            const button = tabOf(other);
            button.setAttribute('aria-selected', String(on));
            button.tabIndex = on ? 0 : -1;       // one stop for Tab; the arrow keys move between the tabs
            button.toggleAttribute('autofocus', on);     // where dialogs.js puts the focus as the window opens
            pageOf(other).hidden = !on;
        });
        el('us-details-save').hidden = tab !== 'profile';
        el('us-sftp-save').hidden = tab !== 'sftp' || !sftpRuns;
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

    // A field at rest holds what is being saved, which is no longer the person's to lose.
    const holds = (input) => !input.disabled && input.value !== '';

    // Any text a person can type on the page, also in what other scripts draw there (a code, a password).
    function typedOn(page) {
        return Array.from(page.querySelectorAll('input, textarea')).some((input) => !input.readOnly && holds(input)
            && !['checkbox', 'radio', 'hidden', 'button', 'submit'].includes(input.type));
    }

    function switched() {
        return SWITCHES.filter(([id, field]) => el(id).checked !== (currentUser[field] !== false));
    }

    // The tabs that hold something typed and not saved, by name.
    function typed() {
        if (temporary || !currentUser || !isOpen()) return [];
        const details = !!(window.PersonDetails && PersonDetails.unsaved());
        return [
            (details || EMAIL_FIELDS.some((id) => holds(el(id)))) && 'profile',
            typedOn(pageOf('sign-in')) && 'sign-in',
            ((switched().length > 0 && !AccountSaves.has('sftp')) || KEY_FIELDS.some((id) => holds(el(id)))) && 'sftp',
        ].filter(Boolean);
    }

    // Recovery codes in sight, which are shown once: app.js marks them, with the sentence that says what is lost.
    const codes = () => (temporary ? null : windowOf().querySelector('[data-unkept]'));

    // What would be lost, in sentences: '' for nothing. ``more``: tabs that count too.
    function lost(more = []) {
        const some = [...typed(), ...more];
        const where = TABS.filter((name) => some.includes(name));
        const shown = codes();
        return [where.length && `What you changed under ${inWords(where)} is not saved yet.`,
            shown && shown.dataset.unkept].filter(Boolean).join(' ');
    }

    function mark() {
        const modal = windowOf();
        if (!modal || !isOpen()) return;
        const kept = [...typed(), ...AccountSaves.tabs(), codes() && 'sign-in'];
        TABS.forEach((name) => {
            const dot = tabOf(name).querySelector('.us-tab-dot');
            if (dot) dot.hidden = !kept.includes(name);
        });
        el('us-sftp-save').disabled = temporary || !currentUser || AccountSaves.has('sftp') || switched().length === 0;
        if (window.Dialogs) Dialogs.unsaved(modal, kept.some(Boolean));
        sayWhatIsSaved();
        if (asking) askAgain();
    }

    // What acts at once, or was just saved, is nothing typed: a press beside the window still closes it.
    function taken(inputs) {
        if (window.Dialogs) Dialogs.retake(windowOf(), inputs);
    }

    // ---- closing it ------------------------------------------------------------------------------------------------

    let asking = false;        // the question whether to close it is open
    let moot = false;          // and nothing is left to ask about

    const front = () => isOpen() && (!window.Dialogs || Dialogs.top() === windowOf());

    // In the footer: what is still being saved, to somebody who is waiting for it or while something else waits for it,
    // and that the page looks at what became of something.
    function sayWhatIsSaved() {
        const said = leaving || reopened || follows || AccountSaves.waits() || AccountSaves.looking();
        const text = [said && AccountSaves.doing(), leaving ? 'This window closes then.' : follows]
            .filter(Boolean).join(' ');
        if (el('us-saving').textContent !== text) el('us-saving').textContent = text;       // read out once
    }

    // The person goes on in the window: it does not close under their hands.
    function stay() {
        if (!leaving) return;
        leaving = false;
        sayWhatIsSaved();
    }

    // Before the window goes: something typed would be lost, and then the question; or something is being saved, and
    // the window waits for the answer. Pressed once more it closes, and the answer comes as a message. True: it stays
    // for now.
    function stays() {
        if (lost()) {
            if (!asking) ask();
            return true;
        }
        if (leaving || !AccountSaves.doing()) return false;
        leaving = true;
        sayWhatIsSaved();
        return true;
    }

    const question = () => [lost(), AccountSaves.doing()].filter(Boolean).join(' ');

    async function ask() {
        asking = true;
        moot = false;
        const mine = turn;
        const some = typed().length > 0;
        try {
            const go = await showConfirm(question(), some ? 'Close without saving?' : 'Close without the codes?', null,
                some ? 'Close without saving' : 'Close without them');
            if (mine !== turn || !isOpen()) return;
            if (go) closeModal();
            else if (moot && !stays()) closeModal();
        } finally { asking = false; }
    }

    // While the question is open something was saved, refused or taken away: it says what is so now, and goes when
    // nothing is left to ask, for closing was what the person wanted.
    function askAgain() {
        if (moot) return;
        if (lost()) {
            el('confirm-modal-message').textContent = question();
            return;
        }
        moot = true;
        settleConfirmModal();
    }

    // A save has its answer (static/js/account-saves.js).
    function answered(good) {
        if (leaving && (!good || lost())) leaving = false;
        if (leaving && !AccountSaves.doing() && front()) {
            closeModal();
            return;
        }
        sayWhatIsSaved();
    }

    let follows = '';          // what the page does once everything saved has its answer, said meanwhile
    let presses = 0;           // of the buttons that take the page elsewhere: the last one counts

    // The page is about to go elsewhere, by a press in this window: what is being saved has its answer first, and what
    // is typed is asked about. Closed meanwhile, or another such button pressed, and it does not go. ``form``: what the
    // press itself sends (static/js/account-saves.js), which rests and is nothing typed. ``then``: a sentence for the
    // person who waits. ``now``: it goes without waiting, for one of the saves waits for this very press.
    async function mayLeave(why, title, go, { form, then = '', now } = {}) {
        const mine = turn;
        const press = form ? 0 : ++presses;
        const stands = () => mine === turn && (!!form || press === presses);
        if (!now) {
            if (!form && AccountSaves.doing()) {
                follows = then;
                sayWhatIsSaved();
            }
            await AccountSaves.all(form);
            if (!form && press === presses) follows = '';
            sayWhatIsSaved();
            if (!stands()) return false;
        }
        const what = lost(now ? Object.keys(HELD).filter(AccountSaves.has).map((one) => HELD[one]) : []);
        settled = (!what || await showConfirm(`${why} ${what}`, title, null, go)) && stands();
        return settled;
    }

    let settled = false;       // the page goes by a press that was asked about: the browser does not ask again

    // The page is loaded again, or left for another address, by the browser itself: it asks, in its own words, while
    // something is being saved, recovery codes are only here, or something typed would have to be typed anew. A
    // password or a code from an app or a mail is not worth the question. A sign-out leaves nothing to ask about.
    function onLeaving(e) {
        if (settled) return;
        const here = isOpen() && !temporary && (codes() || switched().length > 0
            || (window.PersonDetails && PersonDetails.unsaved())
            || ['us-new-email', ...KEY_FIELDS].some((id) => holds(el(id))));
        if (!here && !AccountSaves.doing() && !AccountSaves.unseen()) return;
        e.preventDefault();
        e.returnValue = '';                                 // for the browsers that go by this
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

    function closePassword() {
        empty(PASSWORD_FIELDS);
        formSays('us-password-error', '');
        showForm('us-password-form', 'us-password-change', false);
        mark();
    }

    // The address first; in its place the code, while one is awaited.
    function drawEmail(on) {
        el('us-email-step').hidden = !!awaited;
        el('us-email-code-row').hidden = !awaited;
        el('us-email-save').hidden = !!awaited;
        el('us-email-confirm-btn').hidden = !awaited;
        el('us-email-again').hidden = !awaited;
        el('us-email-code-hint').textContent = awaited
            ? `Enter the code sent to ${awaited}. Your address changes when you confirm it.` : '';
        formSays('us-email-error', '');
        showForm('us-email-form', 'us-email-change', on);
    }

    function closeEmail() {
        awaited = null;
        empty(EMAIL_FIELDS);
        drawEmail(false);
        mark();
    }

    function savePassword(e) {
        e.preventDefault();
        const typedNow = () => PASSWORD_FIELDS.map((id) => el(id).value);
        const [current, fresh, again] = typedNow();
        PASSWORD_FIELDS.forEach((id) => wrong(id, ''));
        formSays('us-password-error', '');
        if (allWrong([['us-cur-pw', !current && 'Enter your current password.'],
            ['us-new-pw', !fresh ? 'Enter a new password.' : fresh.length < SHORTEST_PASSWORD
                && `A password has at least ${SHORTEST_PASSWORD} characters.`],
            ['us-new-pw2', fresh && fresh !== again && 'The two new passwords are not the same.']])) return;
        let token = null;
        AccountSaves.run({
            form: 'password', tab: 'sign-in',
            doing: 'Your new password is being saved', failed: 'Your password was not changed',
            rest: [...PASSWORD_FIELDS, 'us-password-save', 'us-password-cancel', 'us-password-change'],
            // It signs out here too, so whatever else is on its way has its answer first. Until then Cancel is live.
            before: () => mayLeave('A new password signs you out here too.',
                'Change your password without saving the rest?', 'Change password', { form: 'password' }),
            waits: 'Your new password waits for that', cancel: 'us-password-cancel',
            send: () => {
                const [old, wanted] = typedNow();
                token = authToken;
                return apiRequest('/users/me', { method: 'PATCH',
                    body: JSON.stringify({ current_password: old, new_password: wanted }) });
            },
            // A password that was changed ended this sign-in too: the vault refuses the question, and the page signs
            // out with the reason. An answer says that it is not changed.
            look: () => account().then(() => null),
            perhaps: 'Your password may have been changed. If you are signed out, try the new one first.',
            // It ended every sign-in of the account, this one too: the way out is the one of a session ended elsewhere,
            // whether or not the live connection tells the page.
            done: (answer, open) => {
                if (open) closePassword();
                ownPasswordChanged(answer);         // what the sign-in screen says of the passkeys that stay
                if (window.SessionWatch) SessionWatch.endedElsewhere(token).catch(() => {});
            },
            said: 'Password updated',
            refused: (err, focus) => refused(err, 'The vault cannot take this password.',
                { password: 'us-cur-pw', field: 'us-new-pw', form: 'us-password-error' }, focus),
            put: () => showForm('us-password-form', 'us-password-change', true),        // empty, for the reason
            home: 'us-password-change',
        });
    }

    // The account as it is now, for a save whose answer never came (static/js/account-saves.js, look).
    const account = () => apiRequest('/users/me', { silent: true });

    function addressIs(user) {
        currentUser.email = user.email || null;
        if (window.PersonCard) PersonCard.forget(currentUser.id);
        el('us-email-display').textContent = user.email || 'Not set';
        if (window.AddressQuestion) AddressQuestion.draw(user);
    }

    function saveEmail(e) {
        e.preventDefault();
        EMAIL_FIELDS.forEach((id) => wrong(id, ''));
        formSays('us-email-error', '');
        if (awaited) confirmEmail(); else changeEmail();
    }

    const EMAIL_RESTS = [...EMAIL_FIELDS, 'us-email-save', 'us-email-confirm-btn', 'us-email-again', 'us-email-cancel'];

    function changeEmail() {
        const field = el('us-new-email');
        const email = field.value.trim();
        const current = el('us-email-cur-pw').value;
        const malformed = !!(field.validity && field.validity.typeMismatch);
        if (allWrong([['us-new-email', malformed && 'This is not an email address.'],
            ['us-email-cur-pw', !current && 'Enter your current password.']])) return;
        let fallback = 'The vault cannot take this address.';
        AccountSaves.run({
            form: 'email', tab: 'profile', fields: ['email'], rest: EMAIL_RESTS,
            doing: email ? 'Your new address is being saved' : 'Your address is being removed',
            failed: email ? 'Your new address was not saved' : 'Your address was not removed',
            // An empty box CLEARS the address rather than being rejected: an account may have no email. Sent as an
            // explicit null, because the server reads an omitted field as "leave it alone" and "" is not a valid
            // address. The current password required above keeps this deliberate.
            send: async () => {
                try {
                    return { user: await apiRequest('/users/me', { method: 'PATCH',
                        body: JSON.stringify({ current_password: current, email: email || null }) }) };
                } catch (err) {
                    // Where the organization requires it, a new address is proved with a code sent to it. Somebody who
                    // is no administrator cannot read that policy, so the server refuses the direct change and says so.
                    if (!email || !/verification/i.test(err.message || '')) throw err;
                }
                fallback = 'Could not send a verification code.';
                try {
                    return { asked: await apiRequest('/users/me/request-email-change', { method: 'POST',
                        body: JSON.stringify({ new_email: email, current_password: current }) }) || {} };
                } catch (err) {
                    if (!err.unanswered) throw err;
                    return { perhaps: AccountSaves.lost(`A code may have been sent to ${email}.`, err)
                        + ' If none comes, send a new one.' };
                }
            },
            look: async () => {
                const user = await account();
                return (user.email || '').toLowerCase() === email.toLowerCase() ? { user } : null;
            },
            done: ({ user, perhaps }, open) => {
                if (user) {
                    addressIs(user);
                    if (open) closeEmail();
                    return;
                }
                awaited = email;
                codeTries = 0;
                if (!open) {
                    if (perhaps) showInfo(perhaps);
                    return;
                }
                empty(EMAIL_FIELDS);
                drawEmail(true);
                formSays('us-email-error', perhaps);
            },
            said: ({ user, asked, perhaps }) => {
                if (perhaps) return '';
                if (!user) return asked.message || 'Check the new address for a verification code.';
                return email ? 'Email updated' : 'Email address removed';
            },
            refused: (err, focus) => refused(err, fallback,
                { password: 'us-email-cur-pw', field: 'us-new-email', form: 'us-email-error' }, focus),
            put: () => { drawEmail(true); el('us-new-email').value = email; },
            home: () => (awaited ? 'us-email-code' : 'us-email-change'),
        });
    }

    function confirmEmail() {
        const code = el('us-email-code').value.trim();
        const email = awaited;
        if (allWrong([['us-email-code', !code && 'Enter the verification code.']])) return;
        AccountSaves.run({
            form: 'email', tab: 'profile', fields: ['email'], rest: EMAIL_RESTS,
            doing: 'Your new address is being confirmed', failed: 'Your new address was not confirmed',
            send: () => apiRequest('/users/me/confirm-email-change', { method: 'POST',
                body: JSON.stringify({ code }) }),
            look: async () => {
                const user = await account();
                return (user.email || '').toLowerCase() === email.toLowerCase() ? user : null;
            },
            done: (user, open) => {
                addressIs(user);
                awaited = null;
                if (open) closeEmail();
            },
            said: 'Email updated',
            refused: (err, focus) => {
                if (err && err.status === 400) codeTries += 1;
                const spent = { status: 400, message: 'A code can be tried three times. Send a new one.' };
                refused(codeTries < 3 ? err : spent,
                    'That code was not accepted.', { field: 'us-email-code', form: 'us-email-error' }, focus);
            },
            put: () => { drawEmail(true); el('us-email-code').value = code; },
            home: 'us-email-change',
        });
    }

    // Another code for the same address: the vault asks for the password again before it sends one.
    function askForAnotherCode() {
        const email = awaited;
        awaited = null;
        empty(EMAIL_FIELDS);
        drawEmail(true);
        el('us-new-email').value = email;
        el('us-email-cur-pw').focus();
        mark();
    }

    // ---- SFTP -------------------------------------------------------------------------------------------------------

    // What an administrator turned off, the person cannot turn on: the box says so and takes no click. An administrator
    // may be the only one by now, with nobody left to ask (app/core/sftp_switches.py says the same).
    function drawSwitches() {
        const off = SWITCHES.filter(([id, field, held]) => {
            el(id).checked = currentUser[field] !== false;
            el(id).disabled = !!currentUser[held] || AccountSaves.has('sftp');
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
        const boxes = SWITCHES.map(([id]) => id);
        sftpSays('');
        AccountSaves.run({
            form: 'sftp', tab: 'sftp', fields: Object.keys(changes), rest: [...boxes, 'us-sftp-save'],
            doing: 'Your SFTP options are being saved', failed: 'Your SFTP options were not saved',
            send: () => apiRequest('/users/me', { method: 'PATCH', body: JSON.stringify(changes) }),
            look: async () => {
                const user = await account();
                return Object.keys(changes).every((field) => user[field] === changes[field]) ? user : null;
            },
            done: (user, open) => {
                Object.keys(changes).forEach((field) => { currentUser[field] = user[field]; });
                if (!open) return;
                drawSwitches();
                taken(boxes.map(el));
            },
            said: 'SFTP options saved',
            refused: (err) => sftpSays(AccountSaves.reason(err, 'Could not save SFTP options.')),
            put: () => SWITCHES.forEach(([id, field]) => { if (field in changes) el(id).checked = changes[field]; }),
            home: 'us-tab-sftp',             // Save has nothing left to do, and rests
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
        const before = new Set(Array.from(pageOf('sftp').querySelectorAll('[data-key-id]'), (b) => b.dataset.keyId));
        AccountSaves.run({
            form: 'key', tab: 'sftp', rest: [...KEY_FIELDS, 'us-ssh-add'],
            doing: 'Your SSH key is being added', failed: 'Your SSH key was not added',
            send: () => apiRequest(`/users/${id}/ssh-keys`, { method: 'POST',
                body: JSON.stringify({ name, public_key: key }) }),
            look: async () => (await apiRequest(`/users/${id}/ssh-keys`, { silent: true, whenFree: true }))
                .find((one) => one.name === name && !before.has(String(one.id))) || null,
            done: (answer, open) => {
                if (answer && answer.held) showHeldChange(answer); else showSuccess('SSH key added');
                if (!open) return;
                empty(KEY_FIELDS);
                loadUserSshKeys(id, windowOf());
            },
            refused: (err, focus) => refused(err, 'This is not a public key the vault can read.',
                { field: 'us-ssh-public', form: 'us-ssh-error' }, focus),
            put: () => { el('us-ssh-name').value = name; el('us-ssh-public').value = key; },
            home: 'us-ssh-add',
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
        AccountSaves.run({
            form: 'photo', tab: 'profile', rest: ['us-photo-remove', 'us-photo-change'],
            doing: 'Your photo is being removed', failed: 'Your photo was not removed',
            send: () => ProfilePhoto.takeAway(),
            look: () => ProfilePhoto.gone(),
            done: () => {},
            said: 'Your photo is removed.',
            home: 'us-photo-change',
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

    // The account as the server holds it now: what the sign-in said of it may have changed since. ``asked``: when it
    // was asked for; what a save changed after that is newer than this answer.
    function heard(me, mine, asked) {
        if (!me || mine !== turn || !currentUser || String(me.id) !== String(currentUser.id)) return;
        const kept = switched().length > 0;
        ['email', 'sso_only', 'sftp_enabled', 'sftp_password_auth', 'sftp_off_by_admin', 'sftp_password_off_by_admin']
            .forEach((field) => {
                if (me[field] !== undefined && !AccountSaves.changedSince(field, asked)) currentUser[field] = me[field];
            });
        drawLines();
        if (window.AddressQuestion && !temporary && !AccountSaves.changedSince('email', asked)) {
            AddressQuestion.draw(me);
        }
        if (!kept) {
            drawSwitches();
            taken(SWITCHES.map(([id]) => el(id)));
        }
        mark();
    }

    const NO_SFTP = 'This vault has SFTP turned off.';

    // The SFTP tab is there where the vault runs SFTP, and where it does not for whoever still has keys stored: they
    // would sign in again the day it is turned on, so they are listed, to be removed, and nothing else is offered.
    // ``wanted``: the tab was asked for by name, by a notice or a link. ``keys``: settles once the list has come.
    async function askWhetherSftpRuns(mine, wanted, keys) {
        const runs = await _tcSftpRuns(true);
        sftpRuns = runs;
        if (mine !== turn || temporary) return;
        drawSftp();
        if (!runs) await keys;
        if (mine !== turn) return;
        keysKept = !runs && !!pageOf('sftp').querySelector('.ssh-key-item');
        const there = runs || keysKept;
        const focused = document.activeElement === tabOf('sftp');      // asked before it is hidden
        tabOf('sftp').hidden = !there;
        if (!there && chosen === 'sftp') select('profile', focused);
        if (there && wanted && chosen === 'profile') select('sftp');
        if (!there && wanted) showInfo(NO_SFTP);
    }

    function drawSftp() {
        ['us-sftp-access', 'us-ssh-form'].forEach((id) => { el(id).hidden = !sftpRuns; });
        el('us-keys-kept').hidden = sftpRuns;
        el('us-sftp-save').hidden = chosen !== 'sftp' || !sftpRuns;
    }

    function drawPreferences() {
        const tm = window.themeManager;
        if (tm) {
            el('us-theme').value = tm.currentTheme === 'dark' ? 'dark' : 'light';
            el('us-skin').value = tm.chosenUi === 'v1' ? 'v1' : 'v2';
        }
        // What the page knows at once; then the vault's rule for everybody, asked anew, which holds the box on. The one
        // known stands until then, and where there is no answer.
        drawNeverRemember();
        apiRequest('/temp-passcode-policy', { silent: true }).then((p) => {
            if (!p) return;
            if (p.force_no_remember_vault_password === true) state.rememberForbidden();
            else state.forceNoRememberVaultPassword = false;
            drawNeverRemember();
        }).catch(() => {});
    }

    // While the page does not know what the person chose, nothing is said and nothing can be chosen over it.
    function drawNeverRemember() {
        const never = el('us-never-remember-pw');
        if (!never) return;
        const forced = state.forceNoRememberVaultPassword;
        const unknown = !forced && state.rememberChoiceUnknown;
        never.checked = forced || (!unknown && !!state.neverRememberVaultPassword);
        never.disabled = forced || unknown;
        el('us-never-remember-forced').style.display = forced ? '' : 'none';
        el('us-never-remember-wait').hidden = !unknown;
        taken([never]);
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
            if (!temporary) select(to, front());
            if (!temporary && to === 'sftp' && tabOf('sftp').hidden) showInfo(NO_SFTP);
            return;
        }
        const mine = ++turn;
        const asked = AccountSaves.now();
        const wanted = to === 'sftp' && to !== chosen;
        leaving = false;
        temporary = isScopedTemp || !!(sessionAccess && sessionAccess.is_temp_session);
        clear();
        layOut();
        drawLines();
        drawPreferences();
        if (!temporary) {
            tabOf('sftp').hidden = !sftpRuns && !keysKept;
            drawSftp();
            select(to);
            drawPhoto();
            drawSwitches();
            ['password', 'email', 'sftp', 'key', 'photo'].forEach(AccountSaves.giveBack);
            drawSounds(mine);
            // The list of SSH keys, for this person, and in this window only: the Users page has rows of its own.
            modal.querySelectorAll('.ssh-keys-list, .ssh-key-name, .ssh-key-public')
                .forEach((node) => node.setAttribute('data-user-id', String(currentUser.id)));
            askWhetherSftpRuns(mine, wanted, loadUserSshKeys(currentUser.id, modal));
            if (window.PersonDetails) PersonDetails.open().then((me) => heard(me, mine, asked));
            renderAccount2FA().then(() => { if (mine === turn) AccountSaves.giveBack('codes'); });
            renderAccountPasskeys();
            if (window.Sso) Sso.renderAccount();     // the providers the account is linked to, or could be
        }
        openModal('user-settings-modal');
        reopened = !!AccountSaves.doing();
        sayWhatIsSaved();
        mark();
    }

    // Every field empty and every form shut, but for a code still awaited.
    function clear() {
        empty([...PASSWORD_FIELDS, ...EMAIL_FIELDS, ...KEY_FIELDS]);
        ['us-password-error', 'us-ssh-error', 'us-details-error'].forEach((id) => formSays(id, ''));
        ['us-full-name', 'us-phone'].forEach((id) => wrong(id, ''));
        showForm('us-password-form', 'us-password-change', false);
        drawEmail(!!awaited);
    }

    function closed() {
        turn += 1;
        leaving = false;
        reopened = false;
        follows = '';
        AccountSaves.left();
        clear();
        el('us-saving').textContent = '';
        el('us-2fa-body').replaceChildren();       // recovery codes, or the key of a two-factor set-up left half-way
        if (window.PersonDetails) PersonDetails.forget();
        TABS.forEach((name) => {
            const dot = tabOf(name).querySelector('.us-tab-dot');
            if (dot) dot.hidden = true;
        });
    }

    function reset() {
        turn += 1;
        chosen = null;
        keysKept = false;
        named = null;
        awaited = null;
        AccountSaves.forget();
        if (!windowOf()) return;
        clear();
        ['us-username', 'us-email-display', 'us-role', 'us-last-login'].forEach((id) => { el(id).textContent = ''; });
        el('us-photo-row').hidden = true;
    }

    function wire() {
        const modal = windowOf();
        if (!modal || modal.dataset.wired) return;
        modal.dataset.wired = 'true';
        window.addEventListener('beforeunload', onLeaving);
        ['pointerdown', 'keydown'].forEach((type) => document.addEventListener(type, () => { settled = false; }, true));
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
            stay();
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
        on('us-password-cancel', 'click', () => {
            AccountSaves.cancel('password');
            closePassword();
            el('us-password-change').focus();
        });
        document.getElementById('us-password-form').addEventListener('submit', savePassword);
        on('us-email-change', 'click', () => { drawEmail(true); el('us-new-email').focus(); });
        on('us-email-cancel', 'click', () => { closeEmail(); el('us-email-change').focus(); });
        on('us-email-again', 'click', askForAnotherCode);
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
            state.chooseNeverRemember(never);         // "never" drops anything already held
            if (window.saveUserPreference) {
                window.saveUserPreference({ never_remember_vault_password: never ? 'on' : 'off' });
            }
        });
    }

    // The other interface comes with a reload (themeManager.setUi saves the choice first), which would take what is
    // typed on the other tabs with it. Where the page stays (in a call, for a message not sent), there is nothing to ask.
    async function changeSkin(e) {
        const pick = e.target;
        const tm = window.themeManager;
        if (!tm || typeof tm.setUi !== 'function') return;
        const wanted = pick.value === 'v1' ? 'v1' : 'v2';
        if (tm.staysFor() !== null) {
            tm.setUi(wanted);
            taken([pick]);
            return;
        }
        pick.disabled = true;
        const go = await mayLeave('The page loads again to change its interface.', 'Change it without saving?',
            'Change without saving', { then: 'The interface changes after that.' });
        pick.disabled = false;
        if (!go) {
            pick.value = tm.chosenUi === 'v1' ? 'v1' : 'v2';
            taken([pick]);
            AccountSaves.place(pick);
            return;
        }
        tm.setUi(wanted);
    }

    window.openUserSettingsModal = open;
    window.AccountWindow = {
        next: (tab) => { named = tab; }, reset, wrong, allWrong, says: formSays, mark, mayLeave, isOpen, front,
        answered,
        shows: (tab) => front() && chosen === tab,
        settle: (tab) => { if (front() && chosen === tab) AccountSaves.place('us-tab-' + tab); },
        photo: drawPhoto,
        neverRemember: drawNeverRemember,
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();
})();
