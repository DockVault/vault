/*
 * Settings -> Activity and records: the decoys (GET /detection/decoys, POST /detection/decoys/{id}/rotate,
 * app/api/tripwire_router.py).
 *
 * A decoy is a made-up secret put where no part of the vault reads it for a response; the response filter looks for
 * each one's value in every response, and a response that holds one is a detection. The card says whether the
 * filter runs and what its detectors do, and for each decoy what it is, whether it is in place, its epoch, the epochs
 * it is looked for at and the last detection that named it. It never shows a value: the server sends none. A decoy
 * the vault puts in place itself can be rotated: a new epoch, with the one before still looked for during the grace
 * period. The server asks for the password every time (apiRequest prompts for it).
 *
 * Uses app.js's helpers (apiRequest, showToast, showConfirm). Builds the card with createElement and textContent.
 */
(function () {
    'use strict';

    const S = { page: null, busy: false };

    const STATUS = {
        'not read': 'Written by setup; nothing reads it',
        'in place': 'In place',
        'absent': 'Not in place',
        'changed': 'Changed; the next start puts it back',
        'no table': 'Its table is missing; the next start makes it',
        'no key': 'No ENCRYPTION_KEY to derive it from',
    };
    const DETECTORS = { response_hit: 'A decoy in a response', decoy_presented: 'A decoy sent in a request' };

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function byId(id) { return document.getElementById(id); }

    function when(text) {
        if (!text) return '';
        const d = new Date(text);
        return isNaN(d.getTime()) ? text : d.toLocaleString();
    }

    function lastHit(hit) {
        if (!hit) return 'None';
        const by = DETECTORS[hit.detector] || hit.detector;
        return `${when(hit.at)} (${by}${hit.expected ? ', marked expected' : ''})`;
    }

    function renderSummary(page) {
        const box = el('p', 'text-secondary mb-md');
        if (page.filter === 'off') {
            box.textContent = 'The response filter is off (RESPONSE_TRIPWIRE=off in .env): no response is read.';
            return box;
        }
        const modes = Object.keys(DETECTORS).map((id) => `${DETECTORS[id]}: ${(page.modes || {})[id] || 'unknown'}`);
        box.textContent = `The response filter reads every response. ${modes.join('; ')}.`;
        return box;
    }

    function renderTable(page) {
        const table = el('table', 'data-table');
        const head = el('tr');
        const titles = ['Decoy', 'Status', 'Epoch', 'Looked for at', 'Last detection', ''];
        titles.forEach((h) => head.appendChild(el('th', null, h)));
        const thead = el('thead');
        thead.appendChild(head);
        table.appendChild(thead);
        const body = el('tbody');
        (page.decoys || []).forEach((d) => {
            const tr = el('tr');
            const name = el('td');
            name.appendChild(el('div', null, d.label));
            name.appendChild(el('div', 'text-secondary', d.id));
            tr.appendChild(name);
            tr.appendChild(el('td', null, STATUS[d.status] || d.status));
            const epoch = el('td', null, String(d.epoch));
            if (d.since) epoch.title = `Since ${when(d.since)}`;
            tr.appendChild(epoch);
            tr.appendChild(el('td', null, (d.armed_epochs || []).join(', ')));
            tr.appendChild(el('td', null, lastHit(d.last_hit)));
            const action = el('td');
            if (d.rotatable) {
                const rotate = el('button', 'btn btn-outline btn-sm', 'Rotate');
                rotate.type = 'button';
                rotate.disabled = S.busy;
                rotate.addEventListener('click', () => rotateDecoy(d));
                action.appendChild(rotate);
            } else {
                action.appendChild(el('span', 'text-secondary', 'Set by the host'));
            }
            tr.appendChild(action);
            body.appendChild(tr);
        });
        table.appendChild(body);
        return table;
    }

    function render() {
        const box = byId('decoys-list');
        if (!box) return;
        box.replaceChildren();
        if (!S.page) {
            box.appendChild(el('p', 'text-secondary', 'The decoys could not be read.'));
            return;
        }
        box.appendChild(renderSummary(S.page));
        box.appendChild(renderTable(S.page));
        box.appendChild(el('p', 'text-secondary mt-md',
            `After a rotation the epoch before is still looked for during ${S.page.grace_days} days. A decoy is `
            + `looked for at ${S.page.max_armed} epochs at most, so a rotation past that waits for the oldest `
            + 'to end.'));
    }

    async function rotateDecoy(d) {
        if (S.busy) return;
        const ok = await showConfirm(
            `Start epoch ${d.epoch + 1} of "${d.label}"? Its new value replaces the one in place; the value of epoch `
            + `${d.epoch} is still looked for during ${S.page.grace_days} days. The rotation is recorded.`,
            'Rotate the decoy?', null, 'Rotate');
        if (!ok) return;
        S.busy = true;
        render();
        try {
            const out = await apiRequest(`/detection/decoys/${encodeURIComponent(d.id)}/rotate`,
                { method: 'POST', silent: true });
            showToast(`The decoy is now at epoch ${out.epoch}`, 'success');
        } catch (e) {
            showToast(e.message || 'The decoy was not rotated', 'error');
        } finally {
            S.busy = false;
            await load();
        }
    }

    async function load() {
        if (!byId('decoys-list')) return;
        // The decoys are the administrators': their reads are refused for anyone else.
        const user = typeof currentUser !== 'undefined' ? currentUser : null;
        if (!user || user.role !== 'admin') return;
        try {
            S.page = await apiRequest('/detection/decoys', { silent: true });
        } catch (e) {
            S.page = null;
        }
        render();
    }

    document.addEventListener('click', (e) => {
        const tab = e.target.closest && e.target.closest('.tab-btn[data-tab="records"]');
        if (tab) load();
    });

    window.DecoySettings = { load };
})();
