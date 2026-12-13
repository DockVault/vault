/*
 * The audit log's integrity status on the Activity page (GET /activity/integrity,
 * app/api/audit_integrity_router.py): the chain's head, the line to keep somewhere else, how far the hours
 * are sealed, the last check, every failure and warning not yet acknowledged, and what the archive holds.
 *
 * Shown under the Activity page's header each time the page opens, in one line (the status, the head shortened
 * with its Copy, and Details) so the list still starts near the top of a small window; failures, warnings and a
 * stop are shown in full below it, and Details holds the whole head, the last check, the key note, the archive and
 * what the chain does and does not prove. Uses app.js's apiRequest; builds the strip with createElement and
 * textContent only.
 */
(function () {
    'use strict';

    // What the archive's summary says while the server has not read the chain through (its ``read`` false).
    const UNREAD_ARCHIVE = "Which audit days are archived is not known yet: this server has not read the audit " +
        "log's integrity chain through (it does so as it starts).";

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function when(text) {
        if (!text) return '';
        const d = new Date(text);
        return isNaN(d.getTime()) ? text : d.toLocaleString();
    }

    // The archive (app/core/audit_archive.py summary): when it starts, and the days it holds; not known while the
    // server has not read the audit log's integrity chain through (read false).
    function archiveText(a) {
        if (!a || !a.hot_days) return '';
        if (a.read === false) return UNREAD_ARCHIVE;
        if (a.days) {
            return 'Audit days older than ' + a.hot_days + ' days are kept compressed: ' + a.days + ' days, ' +
                a.oldest_day + ' to ' + a.newest_day + '.';
        }
        if (a.starts_on) {
            return 'From ' + when(a.starts_on) + ', audit days older than ' + a.hot_days + ' days are kept compressed.';
        }
        return '';
    }

    function render(box, s) {
        box.replaceChildren();
        const failed = (s.failures || []).length > 0;
        const warned = (s.warnings || []).length > 0;
        const stopped = s.stopped || null;
        box.dataset.state = (failed || stopped) ? 'failed' : (warned ? 'warning' : (s.head ? 'clean' : 'waiting'));
        const line = el('div', 'act-integrity-line');
        let words;
        if (stopped) words = 'Sealing of the audit log is stopped until the host operator looks at it.';
        else if (!s.head) words = 'The audit log has not been sealed yet. The first seal is written a few minutes after the server starts.';
        else if (failed) words = 'The audit log’s integrity check found a problem.';
        else if (warned) words = 'The audit log is sealed; some events need a look.';
        else words = 'The audit log is sealed' + (s.sealed_through ? ' through ' + when(s.sealed_through) : '') + '.';
        line.appendChild(el('strong', null, words));
        if (s.head) {
            const head = el('span', 'act-integrity-head');
            head.appendChild(el('span', 'text-secondary', 'Head: '));
            const code = el('code', 'act-integrity-code', s.head);
            code.title = s.head;
            head.appendChild(code);
            const copy = el('button', 'btn btn-outline btn-sm act-integrity-copy', 'Copy');
            copy.type = 'button';
            copy.addEventListener('click', () => {
                if (navigator.clipboard) navigator.clipboard.writeText(s.head).catch(() => {});
            });
            head.appendChild(copy);
            line.appendChild(head);
        }
        const notes = [];
        if (s.head) {
            notes.push(['Head: ' + s.head, 'act-integrity-full']);
            notes.push(['Keep this line somewhere else (a ticket, a printout): a later change to the history before it then shows.', '']);
        }
        if (s.checked_at) notes.push(['Last checked ' + when(s.checked_at) + '.', '']);
        if (s.key_shared) {
            notes.push(['The chain’s key is derived from ENCRYPTION_KEY; set AUDIT_CHAIN_KEY to give it a key of its own.', '']);
        }
        const archive = archiveText(s.archive);
        if (archive) notes.push([archive, 'act-integrity-archive']);
        if (s.claim) notes.push([s.claim, '']);
        if (notes.length) {
            const more = el('details', 'act-integrity-more');
            more.appendChild(el('summary', 'text-secondary', 'Details'));
            notes.forEach(([text, cls]) => more.appendChild(el('div', 'text-secondary text-sm ' + cls, text)));
            line.appendChild(more);
        }
        box.appendChild(line);
        if (stopped) box.appendChild(el('div', 'act-integrity-failure', 'stopped: ' + (stopped.kind || '') + ': ' +
            (stopped.message || '')));
        [['failures', 'act-integrity-failure'], ['warnings', 'act-integrity-warning']].forEach(([key, cls]) => {
            (s[key] || []).forEach((f) => {
                box.appendChild(el('div', cls, f.kind + ': ' + (f.message || '') +
                    (f.first_seen ? ' (since ' + when(f.first_seen) + ')' : '')));
            });
        });
        box.hidden = false;
    }

    // While the status is read, the strip holds the room of its one line (the words, and a Copy button's height
    // kept invisible), so the list below it does not move down when the status arrives. A status that cannot be
    // read takes the strip away again.
    function hold(box) {
        box.replaceChildren();
        box.dataset.state = 'loading';
        box.setAttribute('aria-busy', 'true');
        const line = el('div', 'act-integrity-line');
        line.appendChild(el('span', 'text-secondary', 'Reading the audit log’s integrity…'));
        const room = el('span', 'btn btn-outline btn-sm act-integrity-hold', 'Copy');
        room.setAttribute('aria-hidden', 'true');
        line.appendChild(room);
        box.appendChild(line);
        box.hidden = false;
    }

    // Each read of the status is numbered; an answer that arrives after a newer read, or after the strip was taken
    // away (a sign-out, a page that is not this person's), is dropped rather than drawn.
    let reading = 0;

    function clear(box) {
        reading += 1;
        box.replaceChildren();
        box.removeAttribute('aria-busy');
        box.removeAttribute('data-state');
        box.hidden = true;
    }

    async function load() {
        const box = document.getElementById('act-integrity');
        if (!box || typeof apiRequest !== 'function') return;
        hold(box);
        const mine = ++reading;
        let status;
        try {
            status = await apiRequest('/activity/integrity', { silent: true });
        } catch (err) {
            if (mine === reading) clear(box);
            return;
        }
        if (mine !== reading) return;
        box.removeAttribute('aria-busy');
        render(box, status);
    }

    const init = window.initActivity;
    if (typeof init === 'function') {
        window.initActivity = async function () {
            const out = await init.apply(this, arguments);
            const section = document.getElementById('activity-section');
            // A page that is not this person's (a temporary credential, someone who is not an administrator) asks
            // nothing, the strip's status included. Nor does an auditor's: the status is an administrator's
            // (app/api/audit_integrity_router.py), so the strip would show its loading line and go again.
            const user = typeof currentUser !== 'undefined' ? currentUser : null;
            if (section && section.classList.contains('active') && !section.classList.contains('is-blocked')
                && user && user.role === 'admin') load();
            else {
                const box = document.getElementById('act-integrity');
                if (box) clear(box);
            }
            return out;
        };
    }
    const reset = window.resetActivity;
    if (typeof reset === 'function') {
        window.resetActivity = function () {
            const box = document.getElementById('act-integrity');
            if (box) clear(box);
            return reset.apply(this, arguments);
        };
    }
}());
