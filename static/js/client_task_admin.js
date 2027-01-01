/*
 * The Client tasks page under Activity: what administrators see of the changes people's own apps make to their
 * stored data in the browser (static/js/client_tasks.js), and what they may do about them.
 *
 * GET /admin/client-tasks answers the page in one go; each action (start, mode, deadline, cancel) answers with the
 * page as it then stands, and GET /admin/client-tasks/export is the CSV. Every one of them asks for the step-up
 * "admin.client_task.force" (the password every time): apiRequest proves it and sends the request again; the CSV
 * is fetched here, with the same step-up and retry.
 *
 * The counts are the server's: a unit is done when the stored data says so. What the apps reported is shown beside
 * it, as a hint only.
 *
 * The page's button on the Activity page shows only when this app has a handler for at least one task (a server
 * that lists a task has a handler for it in the app it serves): with none, nothing of the page is shown.
 *
 * Built with DOM methods only (no markup from strings), so it runs under the page's content security policy.
 */
'use strict';

const ClientTaskAdmin = (() => {
    const STATE_WORDS = {
        pending: 'Not started', waiting: 'Waiting', running: 'Running', done: 'Done', failed: 'Failed',
        skipped: 'Skipped', cancelled: 'Cancelled',
    };
    const MODE_WORDS = { blocking: 'Blocking', background: 'Background' };
    const FINISHED = ['done', 'skipped', 'cancelled'];
    // Whom a change is made for: one of them, and more.
    const WHOM = {
        user: ['person', 'people'], vault: ['vault', 'vaults'],
        'user-in-vault': ['member of a vault', 'members of vaults'],
    };
    const BEGINS = {
        product: 'It begins by itself', admin: 'An administrator starts it',
        consent: 'Everybody is asked before it begins',
    };
    const MEANWHILE = {
        background: 'people go on working meanwhile', blocking: 'people wait until it is done',
    };

    let data = null;
    let inactiveDays = 30;
    let people = null;
    const chosen = {};

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function button(text, cls, onClick) {
        const b = el('button', cls || 'btn btn-secondary btn-sm', text);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    function root() { return document.getElementById('client-task-admin'); }
    function entry() { return document.getElementById('act-client-tasks'); }

    function hasHandlers() {
        try {
            return typeof ClientTasks !== 'undefined' && ClientTasks.listed().length > 0;
        } catch (_) {
            return false;
        }
    }

    // The page's button shows only while this app has a handler for at least one task.
    function showEntry() {
        const b = entry();
        if (b) b.hidden = !hasHandlers();
    }

    function say(text, kind) {
        const box = root();
        if (!box) return;
        let line = box.querySelector('.ct-admin-message');
        if (!line) {
            line = el('p', 'ct-admin-message');
            line.setAttribute('role', 'status');
            box.prepend(line);
        }
        line.textContent = text || '';
        line.dataset.kind = kind || 'info';
        line.hidden = !text;
    }

    function stateLine(counts) {
        const parts = [];
        for (const state of Object.keys(STATE_WORDS)) {
            if (counts && counts[state]) parts.push(`${STATE_WORDS[state]} ${counts[state]}`);
        }
        return parts.length ? parts.join(', ') : 'Nothing';
    }

    function header() {
        const head = el('header', 'ct-admin-head');
        head.appendChild(el('h3', 'ct-admin-title', 'Client tasks'));
        head.querySelector('h3').id = 'ct-admin-title';
        const tools = el('div', 'ct-admin-tools');
        const label = el('label', 'ct-admin-days');
        label.appendChild(el('span', null, 'Not signed in for (days) '));
        const days = el('input', 'form-control ct-admin-days-input');
        days.type = 'number';
        days.min = '1';
        days.max = '3650';
        days.value = String(inactiveDays);
        days.id = 'ct-admin-days';
        label.appendChild(days);
        tools.appendChild(label);
        tools.appendChild(button('Show', null, () => {
            const n = Number(days.value);
            if (!Number.isInteger(n) || n < 1 || n > 3650) {
                say('Choose a whole number of days from 1 to 3650.', 'error');
                return;
            }
            inactiveDays = n;
            load();
        }));
        tools.appendChild(button('Export CSV', null, () => exportCsv()));
        tools.appendChild(button('Back to Activity', null, () => close()));
        head.appendChild(tools);
        const note = el('p', 'text-sm text-secondary ct-admin-note', 'Changes to stored data that only people’s '
            + 'own apps can make. The counts are the server’s: a change is done when the stored data says so. '
            + 'What the apps reported is shown beside it, as a hint only.');
        head.appendChild(note);
        return head;
    }

    // In a box of its own, which scrolls where the table is wider than the page.
    function table(caption, columns, rows) {
        const t = el('table', 'data-table ct-admin-table');
        t.appendChild(el('caption', 'sr-only', caption));
        const head = el('thead');
        const tr = el('tr');
        for (const c of columns) {
            const th = el('th', null, c);
            th.scope = 'col';
            tr.appendChild(th);
        }
        head.appendChild(tr);
        t.appendChild(head);
        const body = el('tbody');
        for (const r of rows) {
            const row = el('tr');
            for (const value of r) {
                const td = el('td');
                if (value instanceof Node) td.appendChild(value);
                else td.textContent = value === null || value === undefined ? '' : String(value);
                row.appendChild(td);
            }
            body.appendChild(row);
        }
        t.appendChild(body);
        const box = el('div', 'ct-admin-scroll');
        box.appendChild(t);
        return box;
    }

    function when(iso) {
        const at = new Date(iso);
        return isNaN(at.getTime()) ? iso : at.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    }

    // For how many it runs, how far it is, and what people notice of it, in words.
    function inWords(task) {
        const n = task.units, { done, failed } = task.counts;
        const out = task.counts.skipped + task.counts.cancelled;
        const [one, more] = WHOM[task.scope] || WHOM.user;
        const all = `${n.toLocaleString('en')} ${n === 1 ? one : more}`;
        const says = [];
        if (!n) says.push('Nobody has this change yet.');
        else if (done === n) says.push(`It ran for ${all} and is done${n === 1 ? '' : ' for all of them'}.`);
        else if (!done) says.push(`It runs for ${all} and is not done ${n === 1 ? '' : 'for any of them '}yet.`);
        else says.push(`It runs for ${all} and is done for ${done.toLocaleString('en')} of them.`);
        if (failed) says.push(`It failed for ${failed.toLocaleString('en')}.`);
        if (out) says.push(`It is left out for ${out.toLocaleString('en')}.`);
        says.push(`${BEGINS[task.trigger]}, and ${MEANWHILE[task.mode]}.`);
        if (task.deadline && task.deadline.then_blocking) {
            says.push(`After ${task.deadline.days} days it can no longer be put off.`);
        }
        return says.join(' ');
    }

    function identOf(task) { return `${task.key}@${task.version}`; }

    function unitsOf(task) {
        const out = [];
        for (const u of (data && data.units) || []) {
            if (u.key === task.key && u.version === task.version) out.push(u);
        }
        return out;
    }

    function countsTable(task) {
        const rows = [];
        for (const state of Object.keys(STATE_WORDS)) {
            rows.push([STATE_WORDS[state], task.counts[state] || 0, task.reported[state] || 0]);
        }
        return table('Units by state', ['State', 'Units (the server’s count)', 'Reported by the apps (a hint)'],
            rows);
    }

    function failures(task) {
        const box = el('div', 'ct-admin-failures');
        box.appendChild(el('h5', null, 'Failures by error code'));
        if (!task.failures.length) {
            box.appendChild(el('p', 'text-sm text-secondary', 'None.'));
            return box;
        }
        const list = el('ul');
        for (const f of task.failures) list.appendChild(el('li', null, `${f.code}: ${f.units}`));
        box.appendChild(list);
        return box;
    }

    function modeSelect(task, id) {
        const select = el('select', 'form-control ct-admin-mode');
        if (id) select.id = id;
        for (const mode of task.modes) {
            const option = el('option', null, MODE_WORDS[mode] || mode);
            option.value = mode;
            select.appendChild(option);
        }
        return select;
    }

    function unitsBlock(task) {
        const box = el('div', 'ct-admin-units');
        const units = unitsOf(task);
        const ident = identOf(task);
        chosen[ident] = chosen[ident] || new Set();
        const picked = chosen[ident];
        box.appendChild(el('h5', null, `Units (${units.length})`));
        if (!units.length) {
            box.appendChild(el('p', 'text-sm text-secondary', 'No one has this change yet.'));
            return box;
        }
        const rows = [];
        for (const u of units) {
            const check = el('input');
            check.type = 'checkbox';
            check.className = 'ct-admin-pick';
            check.dataset.unit = u.id;
            check.disabled = FINISHED.includes(u.reported_state) && FINISHED.includes(u.state);
            check.checked = picked.has(u.id);
            const who = (u.person && u.person.username) || (u.vault && u.vault.name) || u.id;
            check.setAttribute('aria-label', `Choose ${who}`);
            check.addEventListener('change', () => { if (check.checked) picked.add(u.id); else picked.delete(u.id); });
            rows.push([check, (u.person && (u.person.username || u.person.id)) || '',
                (u.vault && (u.vault.name || u.vault.id)) || '', STATE_WORDS[u.state] || u.state,
                STATE_WORDS[u.reported_state] || u.reported_state, MODE_WORDS[u.mode] || u.mode,
                u.items_total === null ? String(u.items_done) : `${u.items_done} of ${u.items_total}`,
                u.attempts, u.last_error_code || '', u.updated ? when(u.updated) : '']);
        }
        box.appendChild(table('Units', ['', 'Person', 'Vault', 'State', 'Reported', 'Mode', 'Items', 'Failed tries',
            'Error code', 'Updated'], rows));
        const bar = el('div', 'ct-admin-actions');
        const mode = modeSelect(task);
        mode.setAttribute('aria-label', 'Mode for the chosen units');
        bar.appendChild(mode);
        bar.appendChild(button('Change mode', null, () => act('/admin/client-tasks/mode', task, { mode: mode.value })));
        if (task.trigger === 'consent') {
            bar.appendChild(button('Run without asking', null, () => act('/admin/client-tasks/deadline', task, {})));
        }
        bar.appendChild(button('Cancel the chosen', 'btn btn-danger btn-sm', () => {
            if (typeof window.confirm === 'function'
                    && !window.confirm('Cancel the chosen units? Every item stays in the form it has now.')) return;
            act('/admin/client-tasks/cancel', task, {});
        }));
        box.appendChild(bar);
        return box;
    }

    async function loadPeople() {
        if (people) return people;
        const answer = await apiRequest('/users');
        const list = Array.isArray(answer) ? answer : ((answer && answer.users) || []);
        people = [];
        for (const p of list) if (p && p.id && p.is_active !== false) people.push(p);
        return people;
    }

    function startBlock(task) {
        const box = el('div', 'ct-admin-start');
        box.appendChild(el('h5', null, 'Start'));
        if (task.scope !== 'user') {
            box.appendChild(el('p', 'text-sm text-secondary',
                'This change is made per vault; start it through the API (POST /admin/client-tasks/start).'));
            return box;
        }
        const list = el('div', 'ct-admin-people');
        const mode = modeSelect(task);
        mode.setAttribute('aria-label', 'Mode to start in');
        const go = button('Start for the chosen people', 'btn btn-primary btn-sm', async () => {
            const units = [];
            for (const check of list.querySelectorAll('input:checked')) units.push({ user_id: check.value });
            if (!units.length) { say('Choose at least one person.', 'error'); return; }
            await send('/admin/client-tasks/start', { key: task.key, version: task.version, units, mode: mode.value,
                inactive_days: inactiveDays });
        });
        go.hidden = true;
        mode.hidden = true;
        box.appendChild(button('Choose people…', null, async () => {
            try {
                const found = await loadPeople();
                list.replaceChildren();
                for (const p of found) list.appendChild(window.People.row(p, { box: 'checkbox' }));
                go.hidden = false;
                mode.hidden = false;
            } catch (e) {
                say(e && e.message ? e.message : 'The people could not be listed.', 'error');
            }
        }));
        box.appendChild(list);
        box.appendChild(mode);
        box.appendChild(go);
        return box;
    }

    function taskBlock(task) {
        const section = el('section', 'ct-admin-task');
        section.dataset.task = identOf(task);
        section.appendChild(el('h4', null, task.says || `${task.key} (version ${task.version})`));
        section.appendChild(el('p', 'text-sm text-secondary ct-admin-words', inWords(task)));
        section.appendChild(countsTable(task));
        section.appendChild(failures(task));
        if (task.trigger === 'admin') section.appendChild(startBlock(task));
        section.appendChild(unitsBlock(task));
        return section;
    }

    // The line that says how many units' done checks the server did not reach within its time budget; null for none.
    function uncheckedLine(n) {
        if (!Number.isInteger(n) || n <= 0) return null;
        return n === 1 ? '1 unit was not checked in time: its state is as its app reported it.'
            : `${n} units were not checked in time: their state is as their apps reported it.`;
    }

    function render() {
        const box = root();
        if (!box || !data) return;
        box.replaceChildren(header());
        if (!data.tasks.length) {
            box.appendChild(el('p', 'ct-admin-empty', 'This release has no change of this kind.'));
            return;
        }
        if (data.truncated) {
            box.appendChild(el('p', 'ct-admin-truncated', `More than ${data.max_units} units: this page and the export `
                + `cover the first ${data.max_units}.`));
        }
        const unchecked = uncheckedLine(data.unchecked);
        if (unchecked) box.appendChild(el('p', 'ct-admin-unchecked', unchecked));
        for (const task of data.tasks) box.appendChild(taskBlock(task));
        if (data.unknown_units) {
            box.appendChild(el('p', 'text-sm text-secondary',
                `${data.unknown_units} units belong to changes this server no longer knows; they are not counted.`));
        }
        const vaults = el('section', 'ct-admin-vaults');
        vaults.appendChild(el('h4', null, 'Per vault'));
        const vaultRows = [];
        for (const v of data.by_vault) vaultRows.push([v.name || v.vault_id, stateLine(v.counts)]);
        vaults.appendChild(vaultRows.length ? table('Per vault', ['Vault', 'Units'], vaultRows)
            : el('p', 'text-sm text-secondary', 'No change is made per vault.'));
        box.appendChild(vaults);
        const persons = el('section', 'ct-admin-persons');
        persons.appendChild(el('h4', null, 'Per person'));
        const personRows = [];
        for (const p of data.by_person) personRows.push([p.username || p.user_id, stateLine(p.counts)]);
        persons.appendChild(personRows.length ? table('Per person', ['Person', 'Units'], personRows)
            : el('p', 'text-sm text-secondary', 'No change is made per person.'));
        box.appendChild(persons);
        const blocked = el('section', 'ct-admin-cannot-run');
        blocked.appendChild(el('h4', null, 'Cannot run for them'));
        blocked.appendChild(el('p', 'text-sm text-secondary',
            'They said they cannot meet what the change needs; it waits in the background until they can.'));
        const blockedRows = [];
        for (const u of data.cannot_run || []) {
            blockedRows.push([u.person ? (u.person.username || u.person.id) : '', u.vault ? (u.vault.name || u.vault.id)
                : '', u.need === 'unlocked-key' ? 'Their key unlocked' : u.need]);
        }
        blocked.appendChild(blockedRows.length ? table('Cannot run for them', ['Person', 'Vault', 'Needs'], blockedRows)
            : el('p', 'text-sm text-secondary', 'No one.'));
        box.appendChild(blocked);
        const idle = el('section', 'ct-admin-inactive');
        idle.appendChild(el('h4', null, `Not signed in for ${data.inactive.days} days`));
        idle.appendChild(el('p', 'text-sm text-secondary', 'Their apps cannot make a change until they sign in.'));
        const idleRows = [];
        for (const p of data.inactive.people) {
            idleRows.push([p.username || p.user_id, p.last_sign_in ? when(p.last_sign_in) : 'Never', p.units_waiting]);
        }
        const idleColumns = ['Person', 'Last sign-in', 'Changes waiting'];
        idle.appendChild(idleRows.length ? table('Not signed in', idleColumns, idleRows)
            : el('p', 'text-sm text-secondary', 'No one.'));
        box.appendChild(idle);
    }

    async function load() {
        say('Loading…');
        try {
            data = await apiRequest(`/admin/client-tasks?inactive_days=${encodeURIComponent(inactiveDays)}`);
            render();
            say('');
        } catch (e) {
            say(e && e.message ? e.message : 'The page could not be loaded.', 'error');
        }
    }

    async function send(path, body) {
        try {
            const answer = await apiRequest(path, { method: 'POST', body: JSON.stringify(body) });
            if (answer && answer.overview) data = answer.overview;
            for (const key of Object.keys(chosen)) chosen[key].clear();
            render();
            say('Done.');
        } catch (e) {
            say(e && e.message ? e.message : 'Not done.', 'error');
        }
    }

    function act(path, task, extra) {
        const ids = Array.from(chosen[identOf(task)] || []);
        if (!ids.length) {
            say('Choose at least one unit.', 'error');
            return Promise.resolve();
        }
        return send(path, Object.assign({ key: task.key, version: task.version, unit_ids: ids,
            inactive_days: inactiveDays }, extra));
    }

    async function fetchCsv(receipt) {
        const headers = typeof authToken !== 'undefined' && authToken ? authHeaders(authToken) : {};
        if (receipt) headers['X-Second-Factor'] = receipt;
        return fetch(`${typeof API_BASE !== 'undefined' ? API_BASE : ''}/admin/client-tasks/export`, { headers });
    }

    async function exportCsv() {
        try {
            let resp = await fetchCsv(null);
            if (resp.status === 403) {
                let detail = null;
                try { detail = (await resp.json()).detail; } catch (_) { detail = null; }
                if (detail && typeof detail === 'object' && detail.second_factor_required
                        && detail.reason !== 'enroll_required' && typeof requestStepUpReceipt === 'function') {
                    const receipt = await requestStepUpReceipt(detail.action, detail.methods || []);
                    if (!receipt) { say('Not exported: the export needs your password.', 'error'); return; }
                    resp = await fetchCsv(receipt);
                }
            }
            if (!resp.ok) { say('Not exported.', 'error'); return; }
            const match = (resp.headers.get('Content-Disposition') || '').match(/filename=([^;]+)/);
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = match ? match[1].trim() : 'client-tasks.csv';
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            say('Exported.');
        } catch (e) {
            say('Not exported.', 'error');
        }
    }

    function open() {
        const box = root();
        if (!box || !hasHandlers()) return Promise.resolve();
        box.hidden = false;
        const page = box.closest('#activity-section');
        if (page) page.classList.add('ct-admin-open');
        return load();
    }

    function close() {
        const box = root();
        if (!box) return;
        const page = box.closest('#activity-section');
        if (page) page.classList.remove('ct-admin-open');
        box.hidden = true;
        box.replaceChildren();
        data = null;
        people = null;
        for (const key of Object.keys(chosen)) delete chosen[key];
    }

    function init() {
        showEntry();
        const b = entry();
        if (b && !b.dataset.ready) {
            b.dataset.ready = '1';
            b.addEventListener('click', () => open());
        }
    }

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }

    return Object.freeze({ init, open, close, showEntry, exportCsv, state: () => data });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = ClientTaskAdmin;
}
