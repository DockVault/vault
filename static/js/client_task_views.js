/**
 * What the person sees of the changes their browser makes to their stored data (static/js/client_tasks.js): one
 * standard view that holds them while a blocking task runs, a small indicator in the header, and a progress
 * panel. None of it exists until the runner lists a task: with none listed, the page is exactly what it was.
 *
 * - The standard view: what DockVault is doing in one plain sentence, why, a bar with "n of m", that the tab may be
 *   closed and the change goes on at the next sign-in, and what works meanwhile. A task that needs the person's yes
 *   asks there first: "Do it now" or "Later". It shows only while a task holds the person (the runner's `blocks`),
 *   and in every state it offers the progress panel, account recovery and sign out. A task that failed three times
 *   in a row, that needs a newer app, or whose need this person cannot meet never holds them: it shows in the
 *   indicator and the panel instead.
 * - The indicator: a chip in the header, in both skins, while any task is not finished, with their count. It opens
 *   the panel.
 * - The panel: each task with its state, its items, what it waits for, "Try again" for a failed one, the answer
 *   to a task that asks, and account recovery and sign out at its foot.
 *
 * Built with createElement and textContent only; no inline handler or style. ClientTaskViews.attach(source) shows
 * another runner (the tests' own); ClientTaskViews.present(state) is what is shown, as data.
 */
'use strict';

const ClientTaskViews = (() => {
    const VIEW_ID = 'client-task-view';
    const INDICATOR_ID = 'client-task-indicator';
    const PANEL_ID = 'client-task-panel';
    const FINISHED = ['done', 'skipped', 'cancelled'];
    const ESCAPES = [
        { action: 'panel', label: 'Show progress' },
        { action: 'recovery', label: 'Account recovery' },
        { action: 'sign-out', label: 'Sign out' },
    ];
    const KEEP_OPEN = 'Keep this tab open while it runs. You can also close it: we continue at your next sign-in.';
    const RECOVERY_NOTE = 'Lost your passphrase and your recovery file? The vault\'s owner or your administrator can '
        + 'reset your access.';

    // ------------------------------------------------------------------------------------------------- the words

    function says(t) {
        return t.text.says || 'DockVault is updating how your data is stored.';
    }

    function why(t) {
        if (t.text.why) return t.text.why;
        if (t.trigger === 'admin') return 'Your administrator asked for this update.';
        if (t.trigger === 'consent') return 'It stores your data in a newer form, when you say yes.';
        return 'This version of DockVault stores your data in a newer form.';
    }

    function meanwhile(t) {
        if (t.text.meanwhile) return t.text.meanwhile;
        if (t.accessBeforeDone === 'wait') {
            return 'Items not yet updated stay locked until they are; everything else works.';
        }
        if (t.accessBeforeDone === 'read-only') {
            return 'Items not yet updated can be read, not changed, until they are; everything else works.';
        }
        return 'Everything keeps working while it runs.';
    }

    function needWords(need) {
        if (need === 'unlocked-key') return 'Unlock your encryption key to continue.';
        if (need === 'online') return 'Waiting for a connection to the server.';
        if (typeof need === 'string' && need.startsWith('client-version:')) {
            return `It needs version ${need.slice('client-version:'.length)} of the app or later.`;
        }
        return 'This app cannot do it yet: it needs an update.';
    }

    function countWords(t) {
        if (t.itemsTotal == null) return t.itemsDone ? `${t.itemsDone} done` : 'Starting.';
        return `${t.itemsDone} of ${t.itemsTotal}`;
    }

    function failedWords(t) {
        if (t.dropped === 'failures') return 'This update keeps failing; your administrator has been told.';
        const code = t.lastErrorCode ? ` (${t.lastErrorCode})` : '';
        return `It did not finish this time${code}. Nothing was lost: your data is kept in its old form.`;
    }

    function statusWords(t) {
        switch (t.status) {
        case 'asking': return 'It waits for your yes.';
        case 'later': return 'You chose later: it asks again at your next sign-in.';
        case 'pending': return 'Starting.';
        case 'running': return `Running: ${countWords(t)}.`;
        case 'waiting': return t.dropped === 'needs' ? `It cannot run here. ${needWords(t.waitingFor)}`
            : needWords(t.waitingFor);
        case 'failed': return failedWords(t);
        case 'needs-update': return 'This app needs an update to make this change: reload the page, or update '
            + 'the desktop app.';
        case 'elsewhere': return 'It runs in another tab or app.';
        case 'generation-old': return 'The vault\'s keys changed while it ran: it continues at your next sign-in.';
        case 'stopped': return 'Stopped: it continues at your next sign-in.';
        case 'left': return 'The rest waits for your answer.';
        case 'done': return 'Done.';
        case 'skipped': return 'Skipped.';
        case 'cancelled': return 'Cancelled.';
        default: return '';
        }
    }

    // --------------------------------------------------------------------------------------------- what is shown

    function rowActions(t) {
        const out = [];
        if (t.status === 'asking' || t.status === 'later') out.push({ action: 'now', label: 'Do it now', id: t.id });
        if (t.status === 'asking') out.push({ action: 'later', label: 'Later', id: t.id });
        if (t.status === 'failed') out.push({ action: 'retry', label: 'Try again', id: t.id });
        if (t.status === 'waiting' && t.waitingFor === 'unlocked-key' && t.dropped !== 'needs') {
            out.push({ action: 'unlock', label: 'Unlock', id: t.id });
            out.push({ action: 'cannot-meet', label: 'I cannot unlock it', id: t.id });
        }
        return out;
    }

    function viewOf(t) {
        const model = {
            id: t.id, kind: t.status, says: says(t), why: why(t), meanwhile: meanwhile(t), progress: null,
            note: null, actions: rowActions(t), escapes: ESCAPES.slice(),
        };
        if (t.status === 'pending' || t.status === 'running') {
            model.progress = { done: t.itemsDone, total: t.itemsTotal, words: countWords(t) };
            model.note = KEEP_OPEN;
        } else if (t.status === 'waiting') {
            model.note = needWords(t.waitingFor);
        } else if (t.status === 'failed') {
            model.note = failedWords(t);
        } else if (t.status === 'asking') {
            model.note = 'It starts when you say so. You can also choose later: it asks again at your next sign-in.';
        }
        return model;
    }

    function indicatorOf(open) {
        if (!open.length) return null;
        let tone = 'busy';
        let label = 'Updating';
        if (open.some((t) => t.status === 'failed')) {
            tone = 'error';
            label = open.some((t) => t.dropped === 'failures') ? 'Update keeps failing' : 'Update failed';
        } else if (open.some((t) => t.dropped === 'update' || t.dropped === 'needs')) {
            tone = 'update';
            label = open.some((t) => t.dropped === 'update') ? 'App update needed' : 'Update cannot run here';
        } else if (open.some((t) => t.status === 'asking' || t.status === 'later')) {
            tone = 'asking';
            label = 'Update offered';
        } else if (!open.some((t) => t.status === 'running' || t.status === 'pending')) {
            tone = 'waiting';
            label = 'Update waiting';
        }
        return { tone, label, count: open.length };
    }

    // What the views show for the runner's state: { view, indicator, rows }, each null or empty when there is
    // nothing to show.
    function present(state) {
        const tasks = state && Array.isArray(state.tasks) ? state.tasks : [];
        const holding = tasks.find((t) => t.blocks);
        const open = tasks.filter((t) => !FINISHED.includes(t.status));
        return {
            view: holding ? viewOf(holding) : null,
            indicator: indicatorOf(open),
            rows: Array.from(tasks, (t) => ({
                id: t.id, says: says(t), status: t.status, words: statusWords(t), dropped: t.dropped || null,
                progress: t.itemsTotal == null ? null : { done: t.itemsDone, total: t.itemsTotal },
                actions: rowActions(t),
            })),
        };
    }

    // ------------------------------------------------------------------------------------------------- the page

    let source = null;
    let unsubscribe = null;
    let panelOpen = false;
    let shownKey = null;
    let viewFor = null;

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function actionButton(item, primary) {
        const b = el('button', `btn btn-sm ${primary ? 'btn-primary' : 'btn-secondary'}`, item.label);
        b.type = 'button';
        b.dataset.action = item.action;
        if (item.id) b.dataset.task = item.id;
        return b;
    }

    function progressBar(p) {
        const bar = el('progress', 'ct-progress');
        if (p.total != null) {
            bar.max = Math.max(p.total, 1);
            bar.value = Math.min(p.done, bar.max);
        }
        bar.setAttribute('aria-label', 'Progress');
        return bar;
    }

    function call(name, args) {
        const fn = typeof window !== 'undefined' ? window[name] : undefined;
        if (typeof fn !== 'function') return;
        try {
            const result = fn.apply(window, args || []);
            if (result && typeof result.catch === 'function') result.catch(() => {});
        } catch (_) { /* the app's own dialogs say what went wrong */ }
    }

    function act(action, id) {
        if (!source) return;
        if (action === 'now' || action === 'later') source.answer(id, action);
        else if (action === 'retry') source.retry();
        else if (action === 'cannot-meet') source.cannotMeet(id);
        else if (action === 'unlock') call('zkEnsureUnlocked');
        else if (action === 'panel') openPanel();
        else if (action === 'recovery') call('openEncryptionKeyModal');
        // The person's own Sign out ('asked', app.js's SIGN_OUT_ASKED): it ends the session, its notices and the
        // browser's subscription at once, as the other Sign out buttons do.
        else if (action === 'sign-out') call('logout', ['asked']);
    }

    function onClick(event) {
        const target = event.target && event.target.closest ? event.target.closest('[data-action]') : null;
        if (!target) return;
        if (target.dataset.action === 'close-panel') {
            closePanel();
            return;
        }
        act(target.dataset.action, target.dataset.task);
    }

    // Rebuild a box's children, giving the focus back to the same action of the same task when it was in the box: the
    // panel lists several tasks, and each has its own "Do it now".
    function refill(box, children) {
        const focused = document.activeElement;
        const { action, task } = (focused && box.contains(focused) && focused.dataset) || {};
        while (box.firstChild) box.removeChild(box.firstChild);
        for (const child of children) box.appendChild(child);
        if (action) {
            const found = Array.from(box.querySelectorAll(`[data-action="${action}"]`))
                .find((b) => b.dataset.task === task);
            if (found) found.focus();
        }
    }

    function renderView(model) {
        let box = document.getElementById(VIEW_ID);
        if (!model) {
            if (box) box.remove();
            viewFor = null;
            return;
        }
        if (!box) {
            box = el('div', 'ct-view');
            box.id = VIEW_ID;
            box.setAttribute('role', 'dialog');
            box.setAttribute('aria-modal', 'true');
            box.setAttribute('aria-labelledby', `${VIEW_ID}-title`);
            box.addEventListener('click', onClick);
            document.body.appendChild(box);
        }
        box.dataset.kind = model.kind;
        const card = el('div', 'ct-view-card');
        const title = el('h2', 'ct-view-title', model.says);
        title.id = `${VIEW_ID}-title`;
        title.tabIndex = -1;
        card.appendChild(title);
        card.appendChild(el('p', 'ct-why', model.why));
        if (model.progress) {
            card.appendChild(progressBar(model.progress));
            card.appendChild(el('p', 'ct-count', model.progress.words));
        }
        if (model.note) card.appendChild(el('p', 'ct-note', model.note));
        card.appendChild(el('p', 'ct-meanwhile', model.meanwhile));
        if (model.actions.length) {
            const actions = el('div', 'ct-actions');
            model.actions.forEach((a, i) => actions.appendChild(actionButton(a, i === 0)));
            card.appendChild(actions);
        }
        const escapes = el('div', 'ct-escapes');
        for (const e of model.escapes) escapes.appendChild(actionButton(e, false));
        card.appendChild(escapes);
        card.appendChild(el('p', 'ct-recovery-note', RECOVERY_NOTE));
        refill(box, [card]);
        if (viewFor !== model.id) {
            viewFor = model.id;
            if (!box.contains(document.activeElement)) title.focus();
        }
    }

    function renderIndicator(model) {
        let chip = document.getElementById(INDICATOR_ID);
        const menu = document.querySelector('#dashboard-screen .navbar-menu');
        if (!model || !menu) {
            if (chip) chip.remove();
            return;
        }
        if (!chip) {
            chip = el('button', 'ct-indicator');
            chip.id = INDICATOR_ID;
            chip.type = 'button';
            chip.setAttribute('aria-haspopup', 'dialog');
            chip.setAttribute('aria-controls', PANEL_ID);
            chip.addEventListener('click', () => (panelOpen ? closePanel() : openPanel()));
            const before = document.getElementById('notif-menu');
            if (before && before.parentNode === menu) menu.insertBefore(chip, before);
            else menu.insertBefore(chip, menu.firstChild);
        }
        chip.dataset.tone = model.tone;
        chip.setAttribute('aria-expanded', panelOpen ? 'true' : 'false');
        chip.setAttribute('aria-label', `${model.label}: ${model.count} ${model.count === 1 ? 'update' : 'updates'}`);
        refill(chip, [el('span', 'ct-dot'), el('span', 'ct-label', model.label),
            el('span', 'ct-badge', String(model.count))]);
    }

    function renderPanel(rows) {
        let panel = document.getElementById(PANEL_ID);
        if (!panelOpen || !rows.length) {
            if (panel) panel.remove();
            if (!rows.length) panelOpen = false;
            return;
        }
        const fresh = !panel;
        if (!panel) {
            panel = el('aside', 'ct-panel');
            panel.id = PANEL_ID;
            panel.setAttribute('role', 'dialog');
            panel.setAttribute('aria-labelledby', `${PANEL_ID}-title`);
            panel.addEventListener('click', onClick);
            panel.addEventListener('keydown', (e) => { if (e.key === 'Escape') closePanel(); });
            document.body.appendChild(panel);
        }
        const head = el('div', 'ct-panel-head');
        const title = el('h2', 'ct-panel-title', 'Updates to your stored data');
        title.id = `${PANEL_ID}-title`;
        title.tabIndex = -1;
        head.appendChild(title);
        const close = el('button', 'ct-panel-close', 'Close');
        close.type = 'button';
        close.dataset.action = 'close-panel';
        head.appendChild(close);
        const list = el('ul', 'ct-rows');
        for (const row of rows) {
            const item = el('li', 'ct-row');
            item.dataset.task = row.id;
            item.dataset.status = row.status;
            if (row.dropped) item.dataset.dropped = row.dropped;
            item.appendChild(el('p', 'ct-row-says', row.says));
            item.appendChild(el('p', 'ct-row-status', row.words));
            if (row.progress) item.appendChild(progressBar(row.progress));
            if (row.actions.length) {
                const actions = el('div', 'ct-actions');
                row.actions.forEach((a, i) => actions.appendChild(actionButton(a, i === 0)));
                item.appendChild(actions);
            }
            list.appendChild(item);
        }
        const foot = el('div', 'ct-escapes');
        for (const e of ESCAPES) {
            if (e.action !== 'panel') foot.appendChild(actionButton(e, false));
        }
        refill(panel, [head, list, foot, el('p', 'ct-recovery-note', RECOVERY_NOTE)]);
        if (fresh) title.focus();
    }

    function render() {
        const model = present(source ? source.state() : null);
        const key = JSON.stringify([model, panelOpen]);
        if (key === shownKey) return;
        shownKey = key;
        if (typeof document === 'undefined' || !document.body) return;
        renderView(model.view);
        renderIndicator(model.indicator);
        renderPanel(model.rows);
    }

    function openPanel() {
        panelOpen = true;
        render();
    }

    function closePanel() {
        if (!panelOpen) return;
        panelOpen = false;
        render();
        const chip = document.getElementById(INDICATOR_ID);
        if (chip) chip.focus();
    }

    // Show `next` (a runner: subscribe, state, answer, retry, cannotMeet) instead of the one shown.
    function attach(next) {
        if (unsubscribe) unsubscribe();
        source = next || null;
        unsubscribe = source ? source.subscribe(render) : null;
        panelOpen = false;
        render();
    }

    if (typeof window !== 'undefined' && typeof document !== 'undefined') {
        window.addEventListener('dockvault:client-tasks', render);
        if (typeof ClientTasks !== 'undefined') attach(ClientTasks);
    }

    return Object.freeze({ present, attach, render, openPanel, closePanel });
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = ClientTaskViews;
}
