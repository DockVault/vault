/*
 * The person's own pages from the account menu, each shown only to the account's own session (a temporary credential
 * is shown none; the server refuses it each of them as well):
 * - My plan: what their account may hold and what it holds now (GET /account/plan: storage, vaults, the largest file,
 *   and the extras, zero-knowledge vaults and public links), their own numbers and nobody else's.
 * - Who can find me: their privacy (GET and PUT /account/privacy): whether people may find them by their exact
 *   username, whether their contacts may, and who may share with them.
 * - Contacts: their contacts and contact requests (ask by exact username; accept, decline, withdraw, remove), also
 *   opened by a notice about a request. A request that went nowhere and one delivered are said in the same words.
 * And what the people pickers of the app may offer (pickable): contacts only where people share only with them.
 *
 * Each page is a dialog (role="dialog", named by its heading; static/js/dialogs.js moves focus into it, keeps Tab
 * inside and closes it on Escape), built with createElement and textContent only. The menu items stay hidden until
 * app.js knows the session is the account's own (sessionKnown, from GET /auth/session) and are hidden again at
 * sign-out.
 * Uses app.js's apiRequest when it is there.
 */
(function () {
    'use strict';

    // ---- small builders -------------------------------------------------------------------------------------------

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function add(parent) {
        for (let i = 1; i < arguments.length; i += 1) {
            if (arguments[i]) parent.appendChild(arguments[i]);
        }
        return parent;
    }

    function request(path, options) {
        if (typeof apiRequest !== 'function') return Promise.reject(new Error('not signed in'));
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    // A dialog of the page's kind, made once: { modal, body, footer, close }. Its footer holds Close; a page that saves
    // puts what it says and its own button on either side (footerOf).
    function dialog(id, title) {
        let modal = document.getElementById(id);
        if (!modal) {
            modal = el('div', 'modal account-page');
            modal.id = id;
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', id + '-title');
            const content = el('div', 'modal-content');
            const header = el('div', 'modal-header');
            const heading = el('h3', null, title);
            heading.id = id + '-title';
            const close = el('button', 'modal-close', '×');
            close.type = 'button';
            close.setAttribute('aria-label', 'Close');
            close.addEventListener('click', () => modal.classList.remove('active'));
            add(header, heading, close);
            const body = el('div', 'modal-body');
            body.id = id + '-body';
            const footer = el('div', 'modal-footer');
            footer.id = id + '-footer';
            const done = el('button', 'btn btn-secondary', 'Close');
            done.id = id + '-close';
            done.type = 'button';
            done.addEventListener('click', () => modal.classList.remove('active'));
            footer.appendChild(done);
            add(content, header, body, footer);
            modal.appendChild(content);
            // A press on the backdrop is the page's own rule for every dialog (static/js/dialogs.js).
            document.body.appendChild(modal);
        }
        return partsOf(id);
    }

    function partsOf(id) {
        const part = (name) => document.getElementById(id + name);
        return { modal: part(''), body: part('-body'), footer: part('-footer'), close: part('-close') };
    }

    // The footer as the page needs it now: the words on the left, Close, then the page's own button; or Close alone.
    // Close itself is never taken out, so it keeps the focus it may have.
    function footerOf(page, status, button) {
        Array.from(page.footer.children).forEach((node) => { if (node !== page.close) node.remove(); });
        if (status) page.footer.insertBefore(status, page.close);
        if (button) page.footer.appendChild(button);
    }

    // Close the account menu and give the focus to its button, so a dialog opened from the menu gives it back there
    // when it closes (the menu's own item is hidden by then).
    function closeMenu() {
        const menu = document.querySelector('.profile-menu');
        if (menu) menu.classList.remove('active');
        const opener = document.getElementById('profile-btn');
        if (opener && typeof opener.focus === 'function') opener.focus();
    }

    // ---- the session ----------------------------------------------------------------------------------------------

    let own = false;           // the session is the account's own (not a temporary credential's)
    let turn = 0;              // counts sign-ins and sign-outs: an answer for an earlier one draws nothing

    const MENU_ITEMS = ['my-plan-btn', 'find-me-btn', 'contacts-btn'];

    // From app.js once GET /auth/session has answered (null: not answered, or signed out).
    function sessionKnown(session) {
        turn += 1;
        own = !!(session && typeof session === 'object' && !session.is_temp_session && !session.is_scoped_temp);
        // What a picker may offer is read again for each sign-in, before the first picker opens.
        discovery = null;
        discoveryKnown = null;
        contactsRead = null;
        if (own) discoveryPolicy();
        MENU_ITEMS.forEach((itemId) => AccountMenu.show(itemId, own));
        if (!own) {
            ['my-plan-modal', 'find-me-modal', 'contacts-modal'].forEach((modalId) => {
                const page = partsOf(modalId);
                if (page.modal) {
                    page.modal.classList.remove('active');
                    page.body.replaceChildren();
                    page.body.removeAttribute('aria-busy');
                    footerOf(page);
                }
            });
        }
    }

    // ---- My plan --------------------------------------------------------------------------------------------------

    function bytes(n) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let value = n;
        let i = 0;
        while (value >= 1024 && i < units.length - 1) { value /= 1024; i += 1; }
        const shown = (i === 0 || value >= 100) ? Math.round(value) : Math.round(value * 10) / 10;
        return shown + ' ' + units[i];
    }

    function count(value) {
        return (typeof value === 'number' && isFinite(value) && value >= 0) ? value : null;
    }

    // What an extra is for this person: 'included' (in force), 'not_offered' (their plan has it, the deployment
    // offers it to nobody now) or 'not_included'.
    function extraState(plan, key) {
        const inForce = plan.entitlements && plan.entitlements[key] === true;
        const theirs = plan.entitled && plan.entitled[key] === true;
        if (inForce) return 'included';
        return theirs ? 'not_offered' : 'not_included';
    }

    const EXTRA_WORDS = {
        included: 'Included',
        not_offered: 'Included in your plan, but not offered here at the moment',
        not_included: 'Not included in your plan',
    };

    // What My plan shows, from GET /account/plan: { exempt, note (said above the rows, or ''), rows: [{ key, label,
    // value, detail, meter: { now, most } | null }] }.
    function planRows(plan) {
        if (!plan || typeof plan !== 'object' || !plan.limits || !plan.use) return null;
        const limits = plan.limits;
        const use = plan.use;
        const exempt = plan.exempt === true;
        const rows = [];
        const allocated = count(use.storage_bytes);
        const stored = count(use.stored_bytes);
        const storageLimit = exempt ? null : count(limits.storage_bytes);
        const counted = plan.stored_bytes_counted === true;
        // What the vaults may store, where the answer tells it apart (stored_bytes_limit): an administrator who makes
        // vaults here with no storage limit (an on-demand deployment's administration), while their uploads are held
        // to the account's storage limit. Absent or null: nothing more bounds them than the limit above.
        const storedOnly = storageLimit === null ? count(plan.stored_bytes_limit) : null;
        const storage = { key: 'storage', label: 'Storage', meter: null, detail: '' };
        if (storedOnly !== null) {
            storage.value = (stored !== null ? bytes(stored) + ' of ' : 'Up to ') + bytes(storedOnly);
            storage.detail = (allocated !== null ? bytes(allocated) + ' set aside for your vaults, ' : '')
                + (stored !== null ? bytes(stored) + ' stored in them. ' : '')
                + 'What your vaults store counts toward this limit. At the limit, new uploads stop: delete files to '
                + 'make room. The space you set aside for vaults here has no limit.';
            storage.meter = stored === null ? null : { now: Math.min(stored, storedOnly), most: storedOnly };
        } else if (storageLimit === null) {
            storage.value = 'No limit';
            storage.detail = (allocated !== null ? bytes(allocated) + ' set aside for your vaults' : '')
                + (stored !== null ? (allocated !== null ? ', ' : '') + bytes(stored) + ' stored in them' : '')
                + (allocated !== null || stored !== null ? '.' : '');
        } else if (allocated === null && stored === null) {
            storage.value = 'Up to ' + bytes(storageLimit);
        } else if (counted) {
            // The limit bounds what the vaults store as well as what is set aside for them: the larger counts.
            const used = Math.max(allocated || 0, stored || 0);
            storage.value = bytes(used) + ' of ' + bytes(storageLimit);
            storage.detail = (allocated !== null ? bytes(allocated) + ' set aside for your vaults, ' : '')
                + (stored !== null ? bytes(stored) + ' stored in them. ' : '')
                + 'What your vaults store counts toward the limit too. At the limit, new uploads stop: delete files '
                + 'to make room.';
            storage.meter = { now: Math.min(used, storageLimit), most: storageLimit };
        } else {
            storage.value = bytes(allocated || 0) + ' of ' + bytes(storageLimit);
            storage.detail = 'The space set aside for your vaults (each vault\'s size) counts toward the limit'
                + (stored !== null ? '; they store ' + bytes(stored) + '.' : '.');
            storage.meter = { now: Math.min(allocated || 0, storageLimit), most: storageLimit };
        }
        rows.push(storage);
        const vaults = count(use.vaults);
        const vaultLimit = exempt ? null : count(limits.vaults);
        rows.push({
            key: 'vaults', label: 'Vaults',
            value: vaultLimit === null ? (vaults === null ? 'No limit' : vaults + ', no limit')
                : (vaults === null ? 'Up to ' : vaults + ' of ') + vaultLimit,
            detail: vaultLimit === null ? '' : 'The vaults you own count; vaults shared with you do not.',
            meter: vaultLimit === null || vaults === null ? null
                : { now: Math.min(vaults, vaultLimit), most: vaultLimit },
        });
        const largest = count(limits.file_size_bytes);
        rows.push({ key: 'file-size', label: 'Largest file', value: largest === null ? 'No limit' : bytes(largest),
            detail: largest === null ? '' : 'The largest single file you can upload to a vault of yours.',
            meter: null });
        rows.push({ key: 'zero-knowledge', label: 'Zero-knowledge vaults',
            value: EXTRA_WORDS[extraState(plan, 'zero_knowledge')], detail: '', meter: null });
        rows.push({ key: 'public-links', label: 'Public links',
            value: EXTRA_WORDS[extraState(plan, 'public_links')],
            detail: 'Note, file and upload links for people without an account.', meter: null });
        let note = '';
        if (exempt) {
            note = storedOnly === null ? 'As an administrator, no storage or vault limit applies to you.'
                : 'As an administrator you make vaults here with no storage or vault limit, but what your vaults '
                    + 'store is held to your storage limit.';
        }
        return { exempt, note, rows };
    }

    function drawPlan(body, plan) {
        const shaped = planRows(plan);
        if (!shaped) {
            body.replaceChildren(el('p', 'text-secondary', 'Your plan could not be loaded. Try again in a moment.'));
            return;
        }
        const out = [el('p', 'text-secondary text-sm', 'What your account may hold, and what it holds now.')];
        if (shaped.note) out.push(el('p', 'account-page-note', shaped.note));
        const list = el('dl', 'plan-list');
        shaped.rows.forEach((row) => {
            const item = el('div', 'plan-row');
            item.setAttribute('data-row', row.key);
            const term = el('dt', 'plan-label', row.label);
            const value = el('dd', 'plan-value', row.value);
            add(item, term, value);
            if (row.meter && row.meter.most > 0) {
                const meter = el('progress', 'plan-meter');
                meter.setAttribute('max', String(row.meter.most));
                meter.setAttribute('value', String(row.meter.now));
                meter.setAttribute('aria-label', row.label + ': ' + row.value);
                const holder = el('dd', 'plan-meter-row');
                holder.appendChild(meter);
                item.appendChild(holder);
            }
            if (row.detail) item.appendChild(el('dd', 'plan-detail text-secondary text-sm', row.detail));
            list.appendChild(item);
        });
        out.push(list);
        out.push(el('p', 'text-secondary text-sm',
            'Your limits and extras are set by whoever runs this vault. Ask them if you need more.'));
        body.replaceChildren.apply(body, out);
    }

    async function openMyPlan() {
        closeMenu();
        if (!own) return;
        const asked = turn;
        const page = dialog('my-plan-modal', 'My plan');
        page.body.replaceChildren(el('p', 'text-secondary', 'Loading your plan…'));
        page.body.setAttribute('aria-busy', 'true');
        page.modal.classList.add('active');
        let plan = null;
        try { plan = await request('/account/plan'); } catch (_) { plan = null; }
        if (asked !== turn) return;
        drawPlan(page.body, plan);
        page.body.removeAttribute('aria-busy');
    }

    // ---- Who can find me ------------------------------------------------------------------------------------------
    // GET and PUT /account/privacy: the person's own findable_by (anyone, contacts, nobody) and reachable_by (anyone
    // who may find them, or contacts), each null for the deployment's default. Three plain choices: a switch for
    // strangers who type the exact username (on: anyone), a separate "hide me from my contacts too" (nobody), and
    // who may share with them. A choice saved equal to the deployment's default is saved as the default (null), so
    // the person follows the deployment as they did before; nothing that did not change is sent. Who may add them to
    // a group chat (group_addable_by) is another matter: what they pick is saved as they picked it, also when it is
    // the default today, and stays theirs when the default changes. Until they pick, no choice is shown as theirs.

    const FIND = { ANYONE: 'anyone', CONTACTS: 'contacts', NOBODY: 'nobody' };

    // What the person chose, or the deployment's default where they chose nothing.
    function chosen(privacy, column) {
        const own = privacy[column];
        if (typeof own === 'string') return own;
        return privacy.default && typeof privacy.default[column] === 'string' ? privacy.default[column] : null;
    }

    // The words of the page for an answer of GET /account/privacy: { switchLabel, findable, hidden, reachable, ... }.
    function privacyView(privacy) {
        if (!privacy || typeof privacy !== 'object') return null;
        const mode = privacy.directory_discovery;
        const findable = chosen(privacy, 'findable_by');
        const reachable = chosen(privacy, 'reachable_by');
        return {
            mode,
            off: mode === 'off',
            exact: mode === 'exact_username',
            switchLabel: mode === 'prefix' ? 'Let people find me by my username or email address'
                : 'Let people find me by my exact username',
            switchOn: findable === FIND.ANYONE,
            hidden: findable === FIND.NOBODY,
            reachable: reachable === FIND.CONTACTS ? FIND.CONTACTS : FIND.ANYONE,
            contactsOnly: privacy.share_with_contacts_only === true,
            // Whether there are group chats, and who may add them to one by their own choice (null: never chosen).
            groupChats: privacy.group_chats === true,
            calendar: privacy.calendar === true,
            groups: groupsChosen(privacy),
            defaults: privacy.default || {},
            // Who finds and messages them in the chat whatever they choose here (the chat's own setting), or null.
            chat: privacy.chat_finds_you === 'everyone' || privacy.chat_finds_you === 'department'
                ? privacy.chat_finds_you : null,
            seen: [['full_name', 'full name'], ['email', 'email address'], ['phone', 'phone number']]
                .filter(([field]) => (privacy.others_see || []).includes(field)).map(([, words]) => words),
            // An address and a number go to people who are no contact only where people are found by the start of a
            // name or address, and not where only contacts may share (app/core/person_card.py, _address_goes_to).
            addressToContacts: mode !== 'prefix' || privacy.share_with_contacts_only === true,
        };
    }

    // What the choice shows of the person beside their username and photo: only what this vault shows to others, and
    // null where that is nothing. ``addressToContacts``: their address and number are for their contacts alone here,
    // whatever they choose, and it says so.
    function seenByOthers(seen, addressToContacts) {
        if (!seen.length) return null;
        const list = (words) => words.slice(0, -2).concat(words.slice(-2).join(' and ')).join(', ');
        const others = addressToContacts ? seen.filter((words) => words === 'full name') : seen;
        const contacts = seen.filter((words) => !others.includes(words));
        const administrators = 'hidden from your contacts too, only administrators do.';
        if (!others.length) {
            return `Your contacts see your ${list(contacts)}, and nobody else does; ${administrators}`;
        }
        if (!contacts.length) {
            return `This also decides what others may see of you: your ${list(others)}. With the switch off, only your `
                + `contacts see ${others.length > 1 ? 'them' : 'it'}; ${administrators}`;
        }
        return `This also decides what others may see of you: your ${list(others)}. Your ${list(contacts)} only your `
            + `contacts see on this vault. With the switch off, only they see your ${list(others)} too; `
            + administrators;
    }

    const GROUP_CHOICES = [[FIND.ANYONE, 'Anyone who can message me'], [FIND.CONTACTS, 'Only my contacts'],
        [FIND.NOBODY, 'Nobody: always ask me first']];

    // Who may add the person to a group chat, by their own choice, or null: they never chose (or chose something
    // this page does not know, which the vault takes for no choice).
    function groupsChosen(privacy) {
        const own = privacy.group_addable_by;
        return GROUP_CHOICES.some(([value]) => value === own) ? own : null;
    }

    // findable_by for the choices on the page.
    function findableOf(switchOn, hidden) {
        if (hidden) return FIND.NOBODY;
        return switchOn ? FIND.ANYONE : FIND.CONTACTS;
    }

    // The body of PUT /account/privacy for what changed (null: nothing): a value of the first two equal to the
    // deployment's default is sent as null, the default, and who may add to groups as it was picked.
    function privacyChanges(privacy, wanted) {
        const body = {};
        ['findable_by', 'reachable_by'].forEach((column) => {
            if (!(column in wanted) || wanted[column] === chosen(privacy, column)) return;
            const dflt = privacy.default ? privacy.default[column] : undefined;
            body[column] = wanted[column] === dflt ? null : wanted[column];
        });
        const groups = wanted.group_addable_by;
        if (groups && groups !== groupsChosen(privacy)) body.group_addable_by = groups;
        return Object.keys(body).length ? body : null;
    }

    function choice(type, name, id, labelText, helpText) {
        const row = el('div', 'privacy-choice');
        const input = el('input');
        input.type = type;
        input.id = id;
        if (name) input.name = name;
        const label = el('label', 'privacy-choice-label');
        label.setAttribute('for', id);
        label.appendChild(el('span', 'privacy-choice-title', labelText));
        add(row, input, label);
        if (helpText) {
            const help = el('p', 'privacy-choice-help text-secondary text-sm', helpText);
            help.id = id + '-help';
            input.setAttribute('aria-describedby', help.id);
            row.appendChild(help);
        }
        return { row, input };
    }

    function drawPrivacy(page, privacy, asked) {
        const body = page.body;
        const view = privacyView(privacy);
        if (!view) {
            footerOf(page);
            body.replaceChildren(el('p', 'text-secondary', 'Your privacy choices could not be loaded. Try again in a '
                + 'moment.'));
            return;
        }
        const out = [];
        if (view.chat) {
            out.push(el('p', 'account-page-note privacy-chat-note', view.chat === 'department'
                ? 'In the chat, everyone in your departments can find and message you, whatever you choose here.'
                : 'In the chat, everyone here can find and message you, whatever you choose here.'));
        }
        if (view.off) {
            out.push(el('p', 'account-page-note', (view.chat ? 'Outside the chat, nobody' : 'Nobody')
                + ' can look people up on this vault, so nobody finds you. Your choices '
                + (view.seen.length ? 'still decide what others may see of you, and ' : 'decide ')
                + 'who finds you once that changes.'));
        }
        const findSet = el('fieldset', 'privacy-group');
        findSet.appendChild(el('legend', null, 'Who can find you'));
        const strangers = view.exact
            ? 'On: anyone signed in here who types your username exactly can find you and ask to add you as a contact. '
              + 'Nobody but your contacts finds you by part of your name, and nobody by your email address.'
            : 'On: anyone signed in here can find you by the start of your username or email address, and ask to add '
              + 'you as a contact.';
        const sw = choice('checkbox', null, 'privacy-findable', view.switchLabel,
            strangers + ' Off: only your contacts can find you. While "Hide me from my contacts too" is on, this '
            + 'stays off.');
        sw.input.setAttribute('role', 'switch');
        sw.input.checked = view.switchOn;
        const hide = choice('checkbox', null, 'privacy-hidden', 'Hide me from my contacts too',
            'On: nobody can find you, your contacts included: they no longer see you in a search or when they choose '
            + 'people to share with. They stay your contacts and may still share with you. Turns the switch above '
            + 'off.');
        const seen = seenByOthers(view.seen, view.addressToContacts);
        const details = seen && el('p', 'text-secondary text-sm', seen);
        if (details) details.id = 'privacy-details-note';
        hide.input.checked = view.hidden;
        const syncHidden = () => {
            sw.input.disabled = hide.input.checked;
            if (hide.input.checked) sw.input.checked = false;
        };
        hide.input.addEventListener('change', syncHidden);
        syncHidden();
        add(findSet, sw.row, hide.row, details);
        out.push(findSet);

        const reachSet = el('fieldset', 'privacy-group');
        reachSet.appendChild(el('legend', null, 'Who can share with you'));
        let reachAnyone = null;
        let reachContacts = null;
        if (view.contactsOnly) {
            reachSet.appendChild(el('p', 'text-secondary text-sm',
                'On this vault only your contacts can share with you or add you to a vault.'));
        } else {
            reachAnyone = choice('radio', 'privacy-reachable', 'privacy-reach-anyone', 'Anyone who can find me',
                'They can share files and vaults with you, add you to a vault and send you notes.');
            reachContacts = choice('radio', 'privacy-reachable', 'privacy-reach-contacts', 'Only my contacts',
                'Others who find you can still ask to add you as a contact.');
            reachAnyone.input.value = FIND.ANYONE;
            reachContacts.input.value = FIND.CONTACTS;
            reachAnyone.input.checked = view.reachable === FIND.ANYONE;
            reachContacts.input.checked = view.reachable === FIND.CONTACTS;
            add(reachSet, reachAnyone.row, reachContacts.row);
        }
        reachSet.appendChild(el('p', 'text-secondary text-sm',
            'A department an administrator put you in still reaches you: what is shared with it reaches you too.'));
        out.push(reachSet);

        const groupChoices = {};
        let showGroups = () => {};
        if (view.groupChats) {
            const groupSet = el('fieldset', 'privacy-group');
            groupSet.appendChild(el('legend', null, 'Who can add you to a group chat'));
            groupSet.appendChild(el('p', 'text-secondary text-sm',
                'Everyone in a group sees who is in it. Whoever may message you but may not add you sends you an '
                + 'invitation instead: you see the group\'s name and who asks, and join only if you accept.'));
            if (view.calendar) {
                groupSet.appendChild(el('p', 'text-secondary text-sm',
                    'This is about chats only. Whoever may message you can invite you to an event in the calendar, '
                    + 'and you say there whether you come.'));
            }
            const dflt = privacy.default ? privacy.default.group_addable_by : null;
            GROUP_CHOICES.forEach(([value, words]) => {
                const c = choice('radio', 'privacy-groups', 'privacy-groups-' + value,
                    words + (value === dflt ? ' (default here)' : ''));
                c.input.value = value;
                groupChoices[value] = c;
                groupSet.appendChild(c.row);
            });
            const unchosen = el('p', 'text-secondary text-sm',
                'You have not chosen yet. Until you do, the choice marked as the default counts.');
            unchosen.id = 'privacy-groups-unchosen';
            groupSet.appendChild(unchosen);
            showGroups = (own) => {
                Object.keys(groupChoices).forEach((value) => { groupChoices[value].input.checked = own === value; });
                unchosen.hidden = own !== null;
                if (own === null) groupSet.setAttribute('aria-describedby', unchosen.id);
                else groupSet.removeAttribute('aria-describedby');
            };
            showGroups(view.groups);
            out.push(groupSet);
        }

        // The page stays as it is while it saves: Save keeps the focus (it is marked busy, never disabled, so a
        // keyboard stays where it was); what the server answers is what is kept.
        let current = privacy;
        let busy = false;
        const status = el('p', 'privacy-status modal-footer-status text-sm');
        status.setAttribute('role', 'status');
        const say = (text, failed) => {
            status.textContent = text;
            status.classList.toggle('is-error', !!failed);
        };
        const save = el('button', 'btn btn-primary', 'Save');
        save.type = 'button';
        save.addEventListener('click', async () => {
            if (busy) return;
            const wanted = { findable_by: findableOf(sw.input.checked, hide.input.checked) };
            if (reachAnyone) wanted.reachable_by = reachAnyone.input.checked ? FIND.ANYONE : FIND.CONTACTS;
            const groups = Object.keys(groupChoices).find((value) => groupChoices[value].input.checked);
            if (groups) wanted.group_addable_by = groups;
            const changes = privacyChanges(current, wanted);
            if (!changes) { say('Nothing to save: you changed nothing.'); return; }
            busy = true;
            save.setAttribute('aria-disabled', 'true');
            say('Saving…');
            try {
                const answer = await request('/account/privacy', { method: 'PUT', body: JSON.stringify(changes) });
                if (asked !== turn) return;
                const kept = privacyView(answer);
                if (kept) {
                    current = answer;
                    hide.input.checked = kept.hidden;
                    sw.input.checked = kept.switchOn;
                    syncHidden();
                    if (reachAnyone) reachAnyone.input.checked = kept.reachable === FIND.ANYONE;
                    if (reachContacts) reachContacts.input.checked = kept.reachable === FIND.CONTACTS;
                    showGroups(kept.groups);
                }
                say('Saved.');
            } catch (e) {
                if (asked !== turn) return;
                say('Not saved: ' + (e && e.message ? e.message : 'the vault did not answer.'), true);
            } finally {
                busy = false;
                save.removeAttribute('aria-disabled');
            }
        });
        body.replaceChildren.apply(body, out);
        footerOf(page, status, save);
    }

    let privacyOpens = 0;      // a slower answer for an earlier opening of the page draws nothing over a later one

    async function openPrivacy() {
        closeMenu();
        if (!own) return;
        const asked = turn;
        const opening = ++privacyOpens;
        const page = dialog('find-me-modal', 'Who can find me');
        page.body.replaceChildren(el('p', 'text-secondary', 'Loading…'));
        page.body.setAttribute('aria-busy', 'true');
        footerOf(page);
        page.modal.classList.add('active');
        let privacy = null;
        try { privacy = await request('/account/privacy'); } catch (_) { privacy = null; }
        if (asked !== turn || opening !== privacyOpens) return;
        drawPrivacy(page, privacy, asked);
        page.body.removeAttribute('aria-busy');
    }

    // ---- Contacts -------------------------------------------------------------------------------------------------
    // GET /contacts and GET /contacts/requests; POST /contacts/requests {username}, typed exactly; accept, decline,
    // withdraw, remove. The server answers a request "sent" whatever came of it (nobody has that name, they hide from
    // the sender, they have too many requests waiting, or it was delivered) and lists as the sender's only a request it
    // delivered, which it delivers only to someone the sender may find: the page says the same words in every case.

    // Said after a request, whatever came of it: who it was for is not said to the sender either way.
    const REQUEST_SENT = 'Sent. If someone here has exactly that username and lets you find them, they see your '
        + 'request, unless too many are waiting for them already. If they had asked you first, you are contacts now.';

    function shortDate(iso) {
        if (typeof iso !== 'string' || !iso) return '';
        const d = new Date(/(Z|[+-]\d\d:\d\d)$/.test(iso) ? iso : iso + 'Z');
        if (isNaN(d.getTime())) return '';
        try { return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); }
        catch (_) { return d.toISOString().slice(0, 10); }
    }

    function actionButton(label, cls, name, onClick) {
        const b = el('button', 'btn btn-sm ' + cls, label);
        b.type = 'button';
        b.setAttribute('aria-label', name);
        b.addEventListener('click', () => { onClick(b); });
        return b;
    }

    // ``person`` is named by a card's name (static/js/people.js), one the server is not asked about for a request still
    // waiting: a request sent tells nothing of the person it was sent to.
    function personRow(id, person, detail, buttons, options) {
        const item = el('li', 'contact-row');
        item.setAttribute('data-id', id);
        const who = el('div', 'contact-who');
        const name = el('span', 'contact-name', person.username);
        who.appendChild(window.People ? window.People.card(name, person, options) : name);
        if (detail) who.appendChild(el('span', 'contact-detail text-secondary text-sm', detail));
        const acts = el('div', 'contact-actions');
        buttons.forEach((b) => acts.appendChild(b));
        if (window.People) item.appendChild(window.People.face(person));
        add(item, who, acts);
        return item;
    }

    function listSection(key, title, emptyText, rows) {
        const section = el('section', 'contacts-section');
        section.setAttribute('data-list', key);
        const heading = el('h4', 'contacts-heading', title + (rows.length ? ' (' + rows.length + ')' : ''));
        heading.id = 'contacts-' + key + '-title';
        section.setAttribute('aria-labelledby', heading.id);
        section.appendChild(heading);
        if (!rows.length) {
            section.appendChild(el('p', 'text-secondary text-sm', emptyText));
            return section;
        }
        const list = el('ul', 'contact-list');
        rows.forEach((r) => list.appendChild(r));
        section.appendChild(list);
        return section;
    }

    // The page as opened: `holder` the lists are drawn into, `status` its line, `drawing` how many times it was drawn
    // (an answer for an earlier drawing of the same page draws nothing over a later one), `drawn` the answers it was
    // drawn from (null while they are awaited), `busy` while an answer to Send is awaited, and after Accept, Decline,
    // Withdraw or Remove until the lists are drawn again (a second press then does nothing).
    let contactsPage = null;

    function readContactLists() {
        return Promise.all([request('/contacts', { whenFree: true }), request('/contacts/requests')]);
    }

    // Who is a contact may have changed: the pickers read them again, and so does a card, which shows a contact more.
    function contactsChanged() {
        contactsRead = null;
        if (window.PersonCard) window.PersonCard.forget();
    }

    async function drawContactLists(page) {
        page.drawing += 1;
        const drawing = page.drawing;
        page.drawn = null;
        let answers = [];
        try { answers = await readContactLists(); } catch (_) { answers = []; }
        if (page.asked !== turn || drawing !== page.drawing) return;
        drawLists(page, answers);
    }

    // A notice about this person's contacts came (static/js/follow.js): the pickers read them again, and so does the
    // page when it is open. It is drawn again only when something changed, and says nothing of a read that failed.
    async function followContacts() {
        contactsChanged();
        const page = contactsPage;
        const box = document.getElementById('contacts-modal');
        if (!page || page.asked !== turn || !box || !box.classList.contains('active')) return undefined;
        const drawing = page.drawing;
        if (page.busy || !page.drawn) return window.Follow.LATER;
        const answers = await readContactLists();
        if (page.asked !== turn || page !== contactsPage) return undefined;
        if (page.busy || drawing !== page.drawing) return window.Follow.LATER;      // something was done meanwhile
        if (JSON.stringify(answers) === page.drawn) return undefined;
        const view = { boxes: [page.holder], row: '.contact-row', id: (el) => el.dataset.id };
        window.Follow.redraw(view, window.Follow.equal, () => drawLists(page, answers));
        return undefined;
    }

    function drawLists(page, answers) {
        const lists = answers[0];
        const requests = answers[1];
        page.drawn = JSON.stringify(answers);
        if (!lists || !requests) {
            page.holder.replaceChildren(el('p', 'text-secondary', 'Your contacts could not be loaded. Try again in a '
                + 'moment.'));
            return;
        }
        // Busy until the lists are drawn again, not only until the answer: the button pressed stays in the page while
        // they are read, and a second press would send the same request again.
        const act = async (path, method, done) => {
            if (page.busy) return;
            page.busy = true;
            try {
                try {
                    await request(path, { method });
                    if (page.asked !== turn) return;
                    page.say(done);
                } catch (e) {
                    if (page.asked !== turn) return;
                    page.say((e && e.message) || 'That did not work. Try again in a moment.', true);
                }
                contactsChanged();
                await drawContactLists(page);
            } finally {
                page.busy = false;
            }
            page.line.focus();        // the button pressed is drawn again: the keyboard goes to what was said
        };
        const incoming = (Array.isArray(requests.incoming) ? requests.incoming : []).filter((r) => r && r.from);
        const outgoing = (Array.isArray(requests.outgoing) ? requests.outgoing : []).filter((r) => r && r.to);
        const contacts = Array.isArray(lists.contacts) ? lists.contacts : [];
        page.holder.replaceChildren(
            listSection('incoming', 'Asking to add you', 'Nobody is asking to add you.',
                incoming.reduce((rows, r) => rows.concat([personRow(r.id, r.from,
                    'asked ' + shortDate(r.created_at), [
                    actionButton('Accept', 'btn-primary', 'Accept ' + r.from.username + ' as a contact',
                        () => act('/contacts/requests/' + encodeURIComponent(r.id) + '/accept', 'POST',
                            r.from.username + ' is now your contact.')),
                    actionButton('Decline', 'btn-secondary', 'Decline the request from ' + r.from.username,
                        () => act('/contacts/requests/' + encodeURIComponent(r.id) + '/decline', 'POST',
                            'Declined. ' + r.from.username + ' is not told.')),
                ])]), [])),
            listSection('outgoing', 'Waiting for an answer', 'You are not waiting for anyone to answer.',
                outgoing.reduce((rows, r) => rows.concat([personRow(r.id, r.to,
                    'asked ' + shortDate(r.created_at), [
                        actionButton('Withdraw', 'btn-secondary', 'Withdraw your request to ' + r.to.username,
                            () => act('/contacts/requests/' + encodeURIComponent(r.id), 'DELETE',
                                'Request withdrawn.')),
                    ], { plain: true })]), [])),
            listSection('contacts', 'Your contacts', 'You have no contacts yet.',
                contacts.reduce((rows, c) => rows.concat([personRow(c.id, c,
                    c.since ? 'since ' + shortDate(c.since) : '', [
                        actionButton('Remove', 'btn-secondary', 'Remove ' + c.username + ' from your contacts',
                            async () => {
                                if (page.busy) return;
                                // Nothing is removed without the person saying so.
                                const sure = typeof showConfirm === 'function'
                                    && await showConfirm(c.username + ' stops being your contact, and you stop being '
                                        + 'theirs. What you already share with each other stays.',
                                        'Remove ' + c.username + '?');
                                if (!sure || page.asked !== turn) return;
                                await act('/contacts/' + encodeURIComponent(c.id), 'DELETE',
                                    c.username + ' is no longer your contact.');
                            }),
                    ])]), [])));
    }

    async function openContacts() {
        closeMenu();
        if (!own) return;
        const box = dialog('contacts-modal', 'Contacts');
        const intro = el('p', 'text-secondary text-sm', 'People you add as contacts can find you and share with you, '
            + 'and you with them. To add someone, type their username exactly as they spell it.');
        const row = el('div', 'contact-ask');
        const input = el('input', 'form-control');
        input.id = 'contact-username';
        input.type = 'text';
        input.setAttribute('autocomplete', 'off');
        input.setAttribute('autocapitalize', 'none');
        input.setAttribute('spellcheck', 'false');
        input.setAttribute('maxlength', '255');
        const label = el('label', 'contact-ask-label', 'Their exact username');
        label.setAttribute('for', input.id);
        const send = el('button', 'btn btn-primary', 'Send request');
        send.type = 'button';
        add(row, label, input, send);
        const line = el('p', 'privacy-status text-sm');
        line.setAttribute('role', 'status');
        line.setAttribute('tabindex', '-1');
        const holder = el('div', 'contact-lists');
        holder.appendChild(el('p', 'text-secondary', 'Loading…'));
        const page = {
            asked: turn, holder, line, drawing: 0, drawn: null, busy: false,
            // The line is emptied first, so the same words said again are read out again.
            say(text, failed) {
                line.textContent = '';
                line.textContent = text;
                line.classList.toggle('is-error', !!failed);
            },
        };
        const ask = async () => {
            const name = input.value;
            if (page.busy) return;
            if (!name.trim()) { page.say('Type the username of the person you want to add.', true); return; }
            page.busy = true;
            send.setAttribute('aria-disabled', 'true');
            page.say('Sending…');
            try {
                await request('/contacts/requests', { method: 'POST', body: JSON.stringify({ username: name }) });
                if (page.asked !== turn) return;
                input.value = '';
                page.say(REQUEST_SENT);
            } catch (e) {
                if (page.asked !== turn) return;
                page.say((e && e.message) || 'The request was not sent. Try again in a moment.', true);
            } finally {
                page.busy = false;
                send.removeAttribute('aria-disabled');
            }
            contactsChanged();
            await drawContactLists(page);
        };
        send.addEventListener('click', () => { ask().catch(() => {}); });
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); ask().catch(() => {}); }
        });
        box.body.replaceChildren(intro, row, line, holder);
        box.modal.classList.add('active');
        contactsPage = page;
        await drawContactLists(page);
    }

    // ---- who a picker offers --------------------------------------------------------------------------------------
    // GET /discovery-policy, read once a sign-in (again after an answer that did not come): where people share only
    // with their contacts (share_with_contacts_only), a people picker offers contacts only (the contacts read again
    // after half a minute, and after the Contacts page changed them); where the contacts rule binds this person for
    // what names nobody one by one (one_by_one), no department or anyone-with-the-link audience is offered, and no
    // department is given access to a vault: the server refuses each. An administrator acting as one is bound by
    // neither, and is not narrowed.
    let discovery = null;
    let discoveryKnown = null;
    let contactsRead = null;

    function discoveryPolicy() {
        if (!discovery) {
            const asked = turn;
            const asking = request('/discovery-policy').then((answer) => {
                const known = answer && typeof answer === 'object' ? answer : null;
                if (asked === turn) {
                    discoveryKnown = known;
                    if (!known && discovery === asking) discovery = null;     // asked again next time
                }
                return asked === turn ? known : null;
            }, () => {
                if (asked === turn && discovery === asking) discovery = null;
                return null;
            });
            discovery = asking;
        }
        return discovery;
    }

    function actingAdministrator() {
        try { return typeof currentUser !== 'undefined' && !!currentUser && currentUser.role === 'admin'; }
        catch (_) { return false; }
    }

    // Whether a people picker offers contacts only, as far as the page knows now.
    function contactsOnly() {
        return !actingAdministrator() && !!(discoveryKnown && discoveryKnown.share_with_contacts_only === true);
    }

    // Whether shares and a vault's access name people one by one only (no department, no anyone with the link).
    function oneByOne() {
        return !actingAdministrator() && !!(discoveryKnown && (discoveryKnown.one_by_one === true
            || discoveryKnown.share_with_contacts_only === true));
    }

    function contactIds() {
        const now = Date.now();
        if (!contactsRead || now - contactsRead.at > 30000) {
            contactsRead = { at: now, ids: request('/contacts', { whenFree: true }).then((answer) => {
                const ids = new Set();
                (answer && Array.isArray(answer.contacts) ? answer.contacts : []).forEach((c) => ids.add(String(c.id)));
                return ids;
            }, () => null) };
        }
        return contactsRead.ids;
    }

    // The people of a search a picker may offer: all of them, or, where only contacts may be shared with, the
    // contacts among them (none when the contacts could not be read: the server would refuse the others).
    async function pickable(users) {
        const list = Array.isArray(users) ? users : [];
        await discoveryPolicy();
        if (!contactsOnly()) return list;
        const ids = await contactIds();
        if (!ids) return [];
        return list.filter((u) => u && ids.has(String(u.id)));
    }

    // ---- wiring ---------------------------------------------------------------------------------------------------

    function start() {
        const plan = document.getElementById('my-plan-btn');
        if (plan) plan.addEventListener('click', () => { openMyPlan().catch(() => {}); });
        const findMe = document.getElementById('find-me-btn');
        if (findMe) findMe.addEventListener('click', () => { openPrivacy().catch(() => {}); });
        const contactsItem = document.getElementById('contacts-btn');
        if (contactsItem) contactsItem.addEventListener('click', () => { openContacts().catch(() => {}); });
        // The notices about contact requests open the page (app.js's notice targets: "#contacts").
        try {
            if (typeof _NOTIF_TARGET_OPEN === 'object' && _NOTIF_TARGET_OPEN) {
                _NOTIF_TARGET_OPEN['#contacts'] = () => { openContacts().catch(() => {}); };
            }
        } catch (_) { /* the bell then only marks it read */ }
    }

    window.AccountPages = { sessionKnown, openMyPlan, planRows, bytes, openPrivacy, privacyView, privacyChanges,
        findableOf, openContacts, followContacts, pickable, contactsOnly, oneByOne, discoveryPolicy };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
