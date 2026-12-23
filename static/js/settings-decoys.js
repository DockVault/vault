/*
 * Settings -> Activity and records: the decoys (GET /detection/decoys, POST /detection/decoys/{id}/rotate,
 * app/api/tripwire_router.py).
 *
 * A decoy is a made-up secret put where no part of the vault reads it for a response; the response filter looks for
 * each one's value in every response, and a response that holds one is a detection. The card says whether the
 * filter runs and what its detectors do, and for each decoy what it is, whether it is in place, its epoch, the epochs
 * it is looked for at and the last detection that named it. It never shows a value: the server sends none. A decoy
 * the vault puts in place itself can be rotated: a new epoch, with the one before still looked for during the grace
 * period. The server asks for the password every time (apiRequest prompts for it). Below the decoys, the detections
 * marked expected that are in force (GET /detection/expected): what each matches, who added it and when it expires.
 * Between the two, the detections' alerts not resolved (GET /detection/alerts), each of which can be marked expected
 * with the fields of it to match; an entry can be added by hand and removed too (POST and DELETE /detection/expected,
 * each asking the password, as a rotation does). Those controls show only where GET /detection/alerts answered: it has
 * the same guard as adding and removing, so they follow the API's permission, not the card's. Last, what the leak detector counted since the web server started (GET /detection/counters): what went wrong, and
 * what is not read by design.
 *
 * Uses app.js's helpers (apiRequest, showToast, showConfirm). Builds the card with createElement and textContent.
 */
(function () {
    'use strict';

    const S = { page: null, busy: false, expected: [], counters: null, alerts: null, detectors: [], fields: [],
        maxDays: 90, defaultDays: 90, form: null };

    const STATUS = {
        'not read': 'Written by setup; nothing reads it',
        'in place': 'In place',
        'absent': 'Not in place',
        'changed': 'Changed; the next start puts it back',
        'no table': 'Its table is missing; the next start makes it',
        'no key': 'No ENCRYPTION_KEY to derive it from',
    };
    const DETECTORS = { response_hit: 'A decoy in a response', decoy_presented: 'A decoy sent in a request' };
    // What each count is (GET /detection/counters), and the words for the keys it is counted under.
    const COUNTED = {
        refused: 'Detection fields refused',
        failures: 'Detection outputs that failed',
        unknown: 'Detections that named no detector',
        faults: 'Faults of the response filter',
        dropped: 'Reports dropped while too many waited',
        refresh_failures: 'Readings of the decoys that failed',
        unread: 'Responses not read',
        streamed: 'Responses read as they passed, not held',
    };
    const COUNTED_KEYS = {
        failures: { stderr: 'the error output', audit_row: 'the audit log', alert: 'the security alert',
            signal: 'the live signal', email: 'the email' },
        faults: { start: 'deciding what to read', derive: "deriving the decoys' values", read: 'reading a response',
            release: 'letting a held response out', request: 'reading a request', report: 'sending a detection' },
        dropped: { reports: 'reports', detections: 'detections they held' },
        unread: { exempt: "exempt (a file's bytes, a rendered preview, an export)", encoded: 'compressed',
            other: 'something sent after the body', unfinished: 'ended before its body was whole',
            fault: 'a fault of the filter' },
        streamed: { stream: 'no length given', over_cap: 'larger than the filter holds',
            overflow: 'grew past what the filter holds', together: 'too much was held for others at that moment' },
    };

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
        const alerts = renderAlerts(box);
        renderExpected(alerts || box);
        renderCounters(byId('decoys-expected') || box);
    }

    function matchText(match) {
        const parts = [];
        Object.keys(match || {}).forEach((k) => {
            const v = match[k];
            parts.push(`${k} ${Array.isArray(v) ? v.join(' ') : String(v)}`);
        });
        return parts.join('; ');
    }

    // The detections marked expected that are in force (GET /detection/expected), in a box of their own after the
    // decoys' list: what each matches, who added it and when it ends. Each one silences its detector's alert and email
    // for the detections it matches.
    function renderExpected(after) {
        let box = byId('decoys-expected');
        if (!box) {
            box = el('div', 'mt-md');
            box.id = 'decoys-expected';
            after.after(box);
        }
        box.replaceChildren();
        box.appendChild(el('h4', null, 'Detections marked expected'));
        if (S.expected === null) {
            box.appendChild(el('p', 'text-secondary', 'The detections marked expected could not be read.'));
            return;
        }
        const live = (S.expected || []).filter((e) => !e.expired);
        if (!live.length) {
            box.appendChild(el('p', 'text-secondary', 'No detection is marked expected.'));
            renderWriting(box);
            return;
        }
        const writes = canWrite();
        const table = el('table', 'data-table');
        const head = el('tr');
        ['Detector', 'Matches', 'Added by', 'Added', 'Expires'].concat(writes ? [''] : [])
            .forEach((h) => head.appendChild(el('th', null, h)));
        const thead = el('thead');
        thead.appendChild(head);
        table.appendChild(thead);
        const body = el('tbody');
        live.forEach((e) => {
            const tr = el('tr');
            tr.appendChild(el('td', null, e.label || e.detector));
            tr.appendChild(el('td', null, matchText(e.match)));
            const by = el('td');
            by.appendChild(People.name(e.created_by || 'An account since deleted', e.created_by_id));
            tr.appendChild(by);
            tr.appendChild(el('td', null, when(e.created_at)));
            tr.appendChild(el('td', null, when(e.expires_at)));
            if (writes) {
                const action = el('td');
                const remove = el('button', 'btn btn-outline btn-sm', 'Remove');
                remove.type = 'button';
                remove.disabled = S.busy;
                remove.addEventListener('click', () => removeExpected(e));
                action.appendChild(remove);
                tr.appendChild(action);
            }
            body.appendChild(tr);
        });
        table.appendChild(body);
        box.appendChild(table);
        renderWriting(box);
    }

    // Whether this administrator may add and remove entries: GET /detection/alerts, which has the same guard, answered.
    function canWrite() {
        return S.alerts != null;
    }

    // Below the entries: the form when one is open, else the button that opens it by hand.
    function renderWriting(box) {
        if (!canWrite()) return;
        if (S.form) {
            box.appendChild(renderForm());
            return;
        }
        const add = el('button', 'btn btn-outline btn-sm mt-sm', 'Mark a detection expected');
        add.type = 'button';
        add.disabled = S.busy;
        add.addEventListener('click', () => { S.form = { mode: 'manual' }; render(); });
        box.appendChild(add);
    }

    // A field's value as the server checks it: a status is a number, a process's arguments a list; the rest text.
    function fieldValue(key, text) {
        const t = String(text == null ? '' : text).trim();
        if (key === 'status' && /^\d+$/.test(t)) return Number(t);
        if (key === 'process_args') return t.split(/\s+/).filter(Boolean);
        return t;
    }

    function daysValue(text) {
        const t = String(text == null ? '' : text).trim();
        return /^\d+$/.test(t) ? Number(t) : null;
    }

    // What POST /detection/expected is sent: an alert's id and the fields of it to match ...
    function alertBody(alertId, fields, reason, days) {
        return { alert_id: alertId, fields: fields.slice(), reason: String(reason || '').trim(), days: daysValue(days) };
    }

    // ... or a detector and a match of the fields given a value, by hand.
    function manualBody(detector, pairs, reason, days) {
        const match = {};
        pairs.forEach(([key, text]) => {
            if (key && String(text == null ? '' : text).trim()) match[key] = fieldValue(key, text);
        });
        return { detector, match, reason: String(reason || '').trim(), days: daysValue(days) };
    }

    // The form that marks a detection expected: from an alert, a box for each field it recorded (all ticked: the
    // narrowest match), or by hand, a detector and fields with their values; then the reason and how many days.
    function renderForm() {
        const f = S.form;
        const form = el('form', 'mt-sm');
        form.id = 'decoys-expected-form';
        const picks = [];
        const pairs = [];
        let detector = null;
        if (f.mode === 'alert') {
            const a = f.alert;
            form.appendChild(el('h5', null, `Mark expected: ${a.label || a.detector}, ${when(a.at)}`));
            form.appendChild(el('p', 'text-secondary', 'A later detection of this detector is recorded as expected, '
                + 'with no alert and no email, when it holds every field ticked with the same value.'));
            Object.keys(a.fields || {}).forEach((key) => {
                const row = el('label', 'checkbox-label');
                const box = el('input');
                box.type = 'checkbox';
                box.checked = true;
                row.appendChild(box);
                row.appendChild(el('span', null, matchText({ [key]: a.fields[key] })));
                form.appendChild(row);
                picks.push([key, box]);
            });
        } else {
            form.appendChild(el('h5', null, 'Mark a detection expected'));
            detector = el('select', 'form-control');
            (S.detectors || []).forEach((d) => {
                const opt = el('option', null, d.label || d.id);
                opt.value = d.id;
                detector.appendChild(opt);
            });
            form.appendChild(detector);
            const list = el('div');
            const addPair = () => {
                const row = el('div', 'mt-sm');
                const key = el('select', 'form-control');
                (S.fields || []).forEach((name) => {
                    const opt = el('option', null, name);
                    opt.value = name;
                    key.appendChild(opt);
                });
                const value = el('input', 'form-control');
                value.type = 'text';
                value.placeholder = 'Its value';
                row.appendChild(key);
                row.appendChild(value);
                list.appendChild(row);
                pairs.push([key, value]);
            };
            addPair();
            form.appendChild(list);
            const more = el('button', 'btn btn-outline btn-sm mt-sm', 'Add a field');
            more.type = 'button';
            more.addEventListener('click', addPair);
            form.appendChild(more);
        }
        const reason = el('input', 'form-control mt-sm');
        reason.type = 'text';
        reason.maxLength = 300;
        reason.placeholder = 'Why this detection is expected';
        form.appendChild(reason);
        const days = el('input', 'form-control mt-sm');
        days.type = 'number';
        days.min = '1';
        days.max = String(S.maxDays);
        days.value = String(S.defaultDays);
        days.title = `Days it lasts, at most ${S.maxDays}`;
        form.appendChild(days);
        const submit = el('button', 'btn btn-primary btn-sm mt-sm', 'Mark expected');
        submit.type = 'submit';
        const cancel = el('button', 'btn btn-outline btn-sm mt-sm', 'Cancel');
        cancel.type = 'button';
        cancel.addEventListener('click', () => { S.form = null; render(); });
        form.appendChild(submit);
        form.appendChild(cancel);
        form.addEventListener('submit', (ev) => {
            ev.preventDefault();
            const body = f.mode === 'alert'
                ? alertBody(f.alert.id, picks.filter(([, b]) => b.checked).map(([k]) => k), reason.value, days.value)
                : manualBody(detector.value, pairs.map(([k, v]) => [k.value, v.value]), reason.value, days.value);
            addExpected(body, submit);
        });
        return form;
    }

    async function addExpected(body, submit) {
        if (S.busy) return;
        S.busy = true;
        submit.disabled = true;
        try {
            const out = await apiRequest('/detection/expected',
                { method: 'POST', body: JSON.stringify(body), silent: true });
            showToast(`Marked expected until ${when(out.expires_at)}`, 'success');
            S.form = null;
            S.busy = false;
            await load();
        } catch (e) {
            // The form stays as filled in, for the administrator to put right what the server refused.
            showToast(e.message || 'The detection was not marked expected', 'error');
            S.busy = false;
            submit.disabled = false;
        }
    }

    async function removeExpected(e) {
        if (S.busy) return;
        const ok = await showConfirm(
            `Remove the entry for "${e.label || e.detector}" matching ${matchText(e.match)}? The detections it `
            + 'matches raise alerts and emails again. The removal is recorded.', 'Remove the entry?', null, 'Remove');
        if (!ok) return;
        S.busy = true;
        render();
        try {
            await apiRequest(`/detection/expected/${encodeURIComponent(e.id)}`, { method: 'DELETE', silent: true });
            showToast('The entry was removed', 'success');
        } catch (err) {
            showToast(err.message || 'The entry was not removed', 'error');
        } finally {
            S.busy = false;
            await load();
        }
    }

    // The detections' alerts not resolved (GET /detection/alerts), newest first, in a box of their own after the
    // decoys' list, each with what it recorded and "Mark expected" when the server says a match can be drawn from it
    // (markable: it recorded a decoy, an account, a vault or an address; a missing heartbeat's alert records only its
    // event, which says whose heartbeat, and offers nothing to mark). Absent for an administrator whom the list
    // refuses: they could not mark one either.
    function renderAlerts(after) {
        let box = byId('decoys-alerts');
        if (S.alerts == null) {
            if (box && box.remove) box.remove();
            return null;
        }
        if (!box) {
            box = el('div', 'mt-md');
            box.id = 'decoys-alerts';
            after.after(box);
        }
        box.replaceChildren();
        box.appendChild(el('h4', null, 'Recent detections'));
        const alerts = S.alerts.alerts || [];
        if (!alerts.length) {
            box.appendChild(el('p', 'text-secondary', 'No detection has an alert waiting.'));
            return box;
        }
        const table = el('table', 'data-table');
        const head = el('tr');
        ['Detector', 'When', 'What it recorded', ''].forEach((h) => head.appendChild(el('th', null, h)));
        const thead = el('thead');
        thead.appendChild(head);
        table.appendChild(thead);
        const body = el('tbody');
        alerts.forEach((a) => {
            const tr = el('tr');
            tr.appendChild(el('td', null, a.label || a.detector || 'A detector no longer known'));
            tr.appendChild(el('td', null, when(a.at)));
            tr.appendChild(el('td', null, matchText(a.fields)));
            const action = el('td');
            if (a.markable === true) {
                const mark = el('button', 'btn btn-outline btn-sm', 'Mark expected');
                mark.type = 'button';
                mark.disabled = S.busy;
                mark.addEventListener('click', () => { S.form = { mode: 'alert', alert: a }; render(); });
                action.appendChild(mark);
            } else {
                action.appendChild(el('span', 'text-secondary', 'Nothing to match'));
            }
            tr.appendChild(action);
            body.appendChild(tr);
        });
        table.appendChild(body);
        box.appendChild(table);
        if (S.alerts.more > 0) {
            box.appendChild(el('p', 'text-secondary',
                `and ${S.alerts.more} more (the ${S.alerts.cap} newest are shown; resolve some to see the rest).`));
        }
        return box;
    }

    function counterLine(name, counts) {
        const words = COUNTED_KEYS[name] || {};
        const parts = Object.keys(counts).map((k) => `${words[k] || k} ${counts[k]}`);
        return `${COUNTED[name] || name}: ${parts.join(', ')}`;
    }

    // What the leak detector counted since the web server started (GET /detection/counters), in a box of its own after
    // the detections marked expected: what went wrong, and what is not read by design. A process that is not the web
    // server (the administration on demand) has no count of the web server's to show.
    function renderCounters(after) {
        let box = byId('decoys-counters');
        if (!box) {
            box = el('div', 'mt-md');
            box.id = 'decoys-counters';
            after.after(box);
        }
        box.replaceChildren();
        box.appendChild(el('h4', null, 'Since this server started'));
        const c = S.counters;
        if (!c) {
            box.appendChild(el('p', 'text-secondary', 'The counters could not be read.'));
            return;
        }
        if (!c.watched) {
            box.appendChild(el('p', 'text-secondary', "Not read here: these are the web server's counts. Open this "
                + "page at the vault's web address to see them."));
            return;
        }
        [['went_wrong', 'What went wrong', 'Nothing went wrong.'],
            ['not_read', 'Not read, by design', 'Every response was read whole.']].forEach(([key, title, none]) => {
            box.appendChild(el('h5', null, title));
            const group = c[key] || {};
            const shown = Object.keys(group).filter((name) => Object.keys(group[name] || {}).length);
            if (!shown.length) {
                box.appendChild(el('p', 'text-secondary', none));
                return;
            }
            const list = el('ul');
            shown.forEach((name) => list.appendChild(el('li', null, counterLine(name, group[name]))));
            box.appendChild(list);
        });
        box.appendChild(el('p', 'text-secondary',
            'Counts of this web server since it last started; the SFTP server keeps its own.'));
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
        try {
            const listed = await apiRequest('/detection/expected', { silent: true });
            S.expected = listed.entries || [];
            S.detectors = listed.detectors || [];
            S.fields = listed.fields || [];
            S.maxDays = listed.max_days || S.maxDays;
            S.defaultDays = listed.default_days || S.defaultDays;
        } catch (e) {
            S.expected = null;
        }
        try {
            S.alerts = await apiRequest('/detection/alerts', { silent: true });
        } catch (e) {
            S.alerts = null;
        }
        try {
            S.counters = await apiRequest('/detection/counters', { silent: true });
        } catch (e) {
            S.counters = null;
        }
        render();
    }

    document.addEventListener('click', (e) => {
        const tab = e.target.closest && e.target.closest('.tab-btn[data-tab="records"]');
        if (tab) load();
    });

    window.DecoySettings = { load };
})();
