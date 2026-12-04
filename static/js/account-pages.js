/*
 * The person's own pages from the account menu: My plan, what their account may hold and what it holds now
 * (GET /account/plan: storage, vaults, the largest file, and the extras, zero-knowledge vaults and public links).
 * It shows the signed-in person's own numbers and nobody else's, and only to the account's own session: a temporary
 * credential is not shown it (the server refuses it the plan as well).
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

    // A dialog of the page's kind, made once: { modal, body }.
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
            const done = el('button', 'btn btn-secondary', 'Close');
            done.type = 'button';
            done.addEventListener('click', () => modal.classList.remove('active'));
            footer.appendChild(done);
            add(content, header, body, footer);
            modal.appendChild(content);
            // A press on the backdrop is the page's own rule for every dialog (static/js/dialogs.js).
            document.body.appendChild(modal);
        }
        return { modal, body: document.getElementById(id + '-body') };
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

    const MENU_ITEMS = ['my-plan-btn'];

    // From app.js once GET /auth/session has answered (null: not answered, or signed out).
    function sessionKnown(session) {
        turn += 1;
        own = !!(session && typeof session === 'object' && !session.is_temp_session && !session.is_scoped_temp);
        MENU_ITEMS.forEach((itemId) => {
            const item = document.getElementById(itemId);
            if (item) item.hidden = !own;
        });
        if (!own) {
            ['my-plan-modal'].forEach((modalId) => {
                const modal = document.getElementById(modalId);
                if (modal) {
                    modal.classList.remove('active');
                    const body = document.getElementById(modalId + '-body');
                    if (body) { body.replaceChildren(); body.removeAttribute('aria-busy'); }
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

    // The rows My plan shows, from GET /account/plan: [{ key, label, value, detail, meter: { now, most } | null }].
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
        const storage = { key: 'storage', label: 'Storage', meter: null, detail: '' };
        if (storageLimit === null) {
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
                + 'What your vaults store counts toward the limit too: past it, new uploads stop, unless other people '
                + 'gave your vaults room of their own. Deleting files makes room.';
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
        return { exempt, rows };
    }

    function drawPlan(body, plan) {
        const shaped = planRows(plan);
        if (!shaped) {
            body.replaceChildren(el('p', 'text-secondary', 'Your plan could not be loaded. Try again in a moment.'));
            return;
        }
        const out = [el('p', 'text-secondary text-sm', 'What your account may hold, and what it holds now.')];
        if (shaped.exempt) {
            out.push(el('p', 'account-page-note', 'As an administrator, no storage or vault limit applies to you.'));
        }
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

    // ---- wiring ---------------------------------------------------------------------------------------------------

    function start() {
        const plan = document.getElementById('my-plan-btn');
        if (plan) plan.addEventListener('click', () => { openMyPlan().catch(() => {}); });
    }

    window.AccountPages = { sessionKnown, openMyPlan, planRows, bytes };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
