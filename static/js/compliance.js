/*
 * Compliance access in the web app.
 *
 * The Compliance page (the sidebar's "Compliance", for administrators and holders of the auditor right): cases in one
 * dense table with chips as filters; a case's page (what it asks in plain words, where the auditor's account came
 * from, the justification, its vaults and holds, and the steps the viewer may take: approve, turn down, extend,
 * narrow, close, withdraw); the new-case sheet with a live preview of the owners' notice; legal holds; the auditor
 * right (propose, review with the account's provenance, approve, turn down, revoke; the holder's own page, with
 * reconfirming). A case's workspace for its auditor: the scope tree, the file table, the open file with a watermark,
 * up and down (or j and k) through the files, a password prompt on a password vault, search, export through the
 * app's download sink, the case log; on a phone one screen at a time. The auditor's badge beside the account menu,
 * and a count of what waits for an administrator's approval on the sidebar. The Activity page uses this module for
 * the auditor's Case chip, Reveal and "Add to a new case" (static/js/activity.js).
 *
 * A vault's owner: the banner after sign-in while a notice about access to their vaults is unread (the shared
 * notice banner), and "Access to my vaults" (GET /me/compliance-access), opened from it, from the notification
 * and from the account menu. A vault's members: the neutral banner of a vault under an authorised review.
 *
 * The step-ups no switch of the step-up matrix changes (GET /second-factor/actions, "fixed"): listed read-only
 * below the matrix in Settings -> Security, each with what it always asks for. The compliance steps (proposing
 * or approving an auditor grant, requesting, approving or exporting from a case, placing or releasing a legal
 * hold) always ask for the password and an authenticator or recovery code.
 *
 * Builds the page with createElement and textContent only.
 */
(function () {
    'use strict';

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function renderFixedStepUps(fixed) {
        const table = document.getElementById('mfa-actions-table');
        if (!table) return;
        let box = document.getElementById('mfa-fixed-table');
        if (!box) {
            box = el('div');
            box.id = 'mfa-fixed-table';
            table.insertAdjacentElement('afterend', box);
        }
        box.replaceChildren();
        if (!Array.isArray(fixed) || !fixed.length) return;
        box.appendChild(el('p', 'text-tertiary text-sm mt-md mb-xs',
            'Always required: these steps ask for the same thing every time, whatever the switches above say.'));
        fixed.forEach((a) => {
            const row = el('div', 'flex gap-sm items-center mfa-fixed-row');
            row.dataset.fixedKey = a.key || '';
            row.style.padding = '6px 0';
            row.style.borderTop = '1px solid var(--border, #e5e7eb)';
            row.style.flexWrap = 'wrap';
            const name = el('div', 'text-sm', a.name || a.key || '');
            name.style.flex = '1 1 200px';
            const requires = el('div', 'text-sm text-secondary mfa-fixed-requires', a.requires || '');
            requires.style.flex = '1 1 260px';
            row.appendChild(name);
            row.appendChild(requires);
            box.appendChild(row);
        });
    }

    window.renderFixedStepUps = renderFixedStepUps;

    function sizeText(bytes) {
        if (typeof window.formatBytes === 'function') return window.formatBytes(bytes || 0);
        return String(bytes || 0) + ' B';
    }

    // Settings -> Storage: what legal holds keep after their deletion (GET /storage/stats, kept_for_cases). Those
    // bytes are on the disk and count toward the deployment's storage limit, but in no vault's size, so the line
    // says so beside the totals. Events of calendars as they were are kept in the database and count in no limit.
    function renderKeptForCases(stats) {
        const anchor = document.getElementById('storage-stat-allocated');
        if (!anchor) return;
        let line = document.getElementById('storage-stat-kept');
        const kept = (stats && stats.kept_for_cases) || null;
        if (!kept || !(kept.files || kept.folders || kept.events)) {
            if (line) line.remove();
            return;
        }
        if (!line) {
            line = el('small', 'text-secondary');
            line.id = 'storage-stat-kept';
            line.style.display = 'block';
            anchor.insertAdjacentElement('afterend', line);
        }
        const parts = [];
        if (kept.files || kept.folders) {
            parts.push(kept.files + (kept.files === 1 ? ' file, ' : ' files, ') + sizeText(kept.bytes)
                + ' (deleted under a legal hold; on this disk and counted in the deployment\'s storage limit, '
                + 'in no vault\'s size)');
        }
        if (kept.events) {
            parts.push(kept.events + (kept.events === 1 ? ' event of a calendar as it was, about '
                : ' events of calendars as they were, about ') + sizeText(kept.event_bytes)
                + ' (in the database, counted in no limit)');
        }
        line.textContent = 'Kept for cases: ' + parts.join('; ');
    }

    window.renderKeptForCases = renderKeptForCases;

    // ---- a vault's owner: the banner after sign-in and "Access to my vaults" ---------------------------------
    // GET /me/compliance-access lists the cases that told the signed-in user about one of their vaults, and the
    // notices not read yet. While one is unread, the shared notice banner (static/js/notice-banner.js) says so and
    // opens the page; "I've read it" posts /me/compliance-access/seen. The page names the owner's own vaults from
    // the list the app already holds, and a file's name only as the owner could read it in the vault: a
    // password-protected vault's after its password is given here (a 15-minute receipt, kept in memory only).

    const ACCESS_BANNER = 'compliance-access';
    const receipts = new Map();          // vault id -> receipt, for this page's session only

    const PURPOSES = {
        internal_investigation: 'Internal investigation', litigation_hold: 'Litigation or legal hold',
        regulator_request: 'Regulator or authority request', data_subject_request: 'Data-subject request',
        security_incident: 'Security incident', other: 'Other',
    };
    const BASES = { legal_obligation: 'Legal obligation', public_task: 'Public task',
        legitimate_interests: 'Legitimate interests' };
    const STATUSES = { active: 'Active', suspended: 'Suspended', hold_only: 'Legal hold only', closed: 'Closed',
        pending: 'Waiting for approval', rejected: 'Turned down', withdrawn: 'Withdrawn',
        expired_unapproved: 'Expired before approval' };

    // A sign-out here begins the next person's time on this tab (forgetStanding counts it). The answer to a call made
    // before it is kept from them: its promise never settles, so no page, banner, count or receipt of the person who
    // signed out is drawn or kept after they have gone.
    let signIns = 0;
    function forThisSignIn(promise) {
        const asked = signIns;
        const dropped = () => new Promise(() => {});
        return promise.then((value) => (asked === signIns ? value : dropped()),
            (err) => (asked === signIns ? Promise.reject(err) : dropped()));
    }

    function call(path, options) {
        if (typeof apiRequest === 'function') {
            return forThisSignIn(apiRequest(path, Object.assign({ silent: true }, options || {})));
        }
        return Promise.reject(new Error('not signed in'));
    }

    function when(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        return isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    }

    function unlockHeader() {
        const parts = [];
        receipts.forEach((receipt, vid) => parts.push(vid + '=' + receipt));
        return parts.length ? { 'X-Owner-Unlock': parts.join(',') } : {};
    }

    function vaultName(id) {
        try {
            const all = (typeof state !== 'undefined' && state && state.allVaults) || [];
            const v = all.find((x) => String(x.id) === String(id));
            if (v && typeof vaultDisplayName === 'function') return vaultDisplayName(v);
        } catch (_) { /* the id is shown instead */ }
        return 'Vault ' + String(id).slice(0, 8);
    }

    let accessAsks = 0;                      // how often it was asked, and the question whose answer it shows
    let accessTold = 0;

    async function checkAccessBanner() {
        const nb = window.NoticeBanner;
        if (!nb) return;
        accessAsks += 1;
        const asked = accessAsks;
        let page;
        try { page = await call('/me/compliance-access'); } catch (e) {
            askAgainForSession('access to my vaults', e, checkAccessBanner);
            return;
        }
        if (asked < accessTold) return;          // asked before a change, answered after it
        accessTold = asked;
        const unseen = (page && page.unseen) || [];
        if (!unseen.length) { nb.hide(ACCESS_BANNER); return; }
        const newest = unseen[0].at;
        nb.show({
            id: ACCESS_BANNER,
            text: unseen.length === 1
                ? 'There is news about access to your vaults (an investigation, a legal hold, or a recorded name revealed).'
                : 'There are ' + unseen.length + ' notices about access to your vaults (investigations, legal holds, or recorded names revealed).',
            linkText: 'Access to my vaults', onOpen: () => openMyAccess(),
            onRead: () => call('/me/compliance-access/seen', { method: 'POST', body: JSON.stringify({ through: newest }) }),
        });
    }

    // Laid out to wrap: a label above its value on a phone, beside it on a wider screen.
    function row(label, value) {
        const line = el('div', 'my-access-row');
        line.style.display = 'flex';
        line.style.flexWrap = 'wrap';
        line.style.gap = '0 12px';
        line.style.padding = '2px 0';
        const name = el('span', 'my-access-label text-tertiary', label);
        name.style.flex = '0 0 140px';
        const text = el('span', 'my-access-value', value);
        text.style.flex = '1 1 200px';
        text.style.overflowWrap = 'anywhere';
        line.appendChild(name);
        line.appendChild(text);
        return line;
    }

    async function unlock(vaultId) {
        if (typeof showPrompt !== 'function') return;
        // The prompt is asked from within Access to my vaults: lifted above that dialog while it asks, as the
        // step-up is above any dialog, or it opens behind it and its buttons cannot be reached.
        const prompt = document.getElementById('confirm-modal');
        if (prompt) prompt.style.zIndex = '1100';
        let password;
        try {
            password = await showPrompt('Give this vault\'s password to see the names of the files opened in it.',
                'Unlock ' + vaultName(vaultId), { password: true, placeholder: 'Vault password' });
        } finally {
            if (prompt) prompt.style.zIndex = '';
        }
        if (!password) return;
        try {
            const out = await call('/me/compliance-access/vaults/' + encodeURIComponent(vaultId) + '/unlock',
                { method: 'POST', body: JSON.stringify({ password: password }) });
            if (out && out.receipt) receipts.set(String(vaultId), out.receipt);
        } catch (e) {
            if (typeof showError === 'function') showError((e && e.message) || 'The vault was not unlocked.');
        }
        await renderMyAccess();
    }

    const OWN_CHATS = { own: 'your chats', rooms: 'the channels of the secure rooms you are an admin of',
        both: 'your chats, and the channels of the secure rooms you are an admin of' };

    // The chats of theirs a case covers, and each time the auditor read some: when, how many messages, and with whom
    // while they are still in that conversation.
    function ownChats(c) {
        const box = el('div', 'my-access-chats');
        box.appendChild(el('div', 'text-tertiary text-sm', 'Your chats in it'));
        box.appendChild(el('div', 'my-access-chats-covers', (c.chats_now ? 'It covers ' : 'It covered ') + OWN_CHATS[c.chats]
            + (c.chats_held ? '; a legal hold keeps what is deleted or changed' : '') + '.'));
        if (c.hold_only) return box;
        if (!(c.chats_read || []).length) box.appendChild(el('div', 'text-sm', 'No messages read or exported so far.'));
        (c.chats_read || []).forEach((r) => {
            const line = el('div', 'my-access-chat-read text-sm');
            line.appendChild(el('span', 'my-access-when', when(r.at)));
            line.appendChild(el('span', null, ' ' + plural(r.messages, 'message') + (r.exported ? ' exported' : ' read')
                + (r.with && r.with.length ? ', with ' + r.with.join(', ')
                    : (r.with ? '' : ', in a conversation you are no longer in'))));
            box.appendChild(line);
        });
        return box;
    }

    // That a case covers their calendar, and each time the auditor read some of it: when, and how many events.
    function ownCalendar(c) {
        const box = el('div', 'my-access-calendar');
        box.appendChild(el('div', 'text-tertiary text-sm', 'Your calendar in it'));
        box.appendChild(el('div', 'my-access-calendar-covers', (c.calendar_now ? 'It covers ' : 'It covered ')
            + 'the events you are in, your own and those you are invited to'
            + (c.calendar_held ? '; a legal hold keeps what is deleted or changed' : '') + '.'));
        if (c.hold_only) return box;
        const reads = c.calendar_read || [];
        if (!reads.length) box.appendChild(el('div', 'text-sm', 'No events read or exported so far.'));
        reads.forEach((r) => {
            const line = el('div', 'my-access-calendar-read text-sm');
            const events = r.events + (r.events === 1 ? ' event' : ' events');
            // Under a legal hold: what it kept of an event beside the version shown, or events shown as it kept them.
            const kept = r.kept && !r.earlier ? ', ' + (r.kept === r.events ? (r.kept === 1 ? 'as' : 'all as')
                : r.kept + ' of them as') + ' a legal hold kept them' : '';
            line.append(el('span', 'my-access-when', when(r.at)), el('span', null, ' '
                + (r.earlier && !r.exported ? 'what a legal hold kept of ' + events + ' read'
                    : r.notes && !r.exported ? 'what was written with the answers to ' + events + ' read'
                        : events + (r.exported ? ' exported' : ' read') + kept)));
            box.appendChild(line);
        });
        return box;
    }

    function caseCard(c) {
        const card = el('div', 'card my-access-case');
        card.dataset.caseId = c.id;
        card.style.padding = '12px';
        card.style.margin = '12px 0';
        const head = el('div', 'my-access-head');
        // No number for an admin of a secure room whom no notice of the case reached.
        head.appendChild(el('strong', null, c.number ? 'Case ' + c.number : 'A case from before you ran the room'));
        head.appendChild(el('span', 'badge my-access-status', STATUSES[c.status] || c.status));
        card.appendChild(head);
        card.appendChild(row('Purpose', PURPOSES[c.purpose] || c.purpose || ''));
        card.appendChild(row('Legal basis', BASES[c.legal_basis] || c.legal_basis || ''));
        if (c.hold_only) {
            card.appendChild(row('Placed by', c.placed_by || ''));
        } else {
            card.appendChild(row('Auditor', c.auditor || ''));
            card.appendChild(row('Approved by', (c.approved_by || '') + (c.approved_at ? ', ' + when(c.approved_at) : '')));
            if (c.access_ends_at) card.appendChild(row('Access until', when(c.access_ends_at)));
            card.appendChild(row('Exports', String(c.exports || 0) + (c.can_export ? '' : ' (not allowed)')));
        }
        if (c.closed_at) card.appendChild(row('Closed', when(c.closed_at)));
        if (c.note) {
            const note = el('blockquote', 'my-access-note');
            note.appendChild(el('div', 'text-tertiary text-sm', 'Note to you'));
            note.appendChild(el('div', null, c.note));
            card.appendChild(note);
        }
        if (c.chats) card.appendChild(ownChats(c));
        if (c.calendar) card.appendChild(ownCalendar(c));
        if ((c.chats || c.calendar) && !(c.vaults || []).length) return card;
        const vaults = el('div', 'my-access-vaults');
        vaults.appendChild(el('div', 'text-tertiary text-sm', 'Your vaults in it'));
        (c.vaults || []).forEach((v) => {
            const line = el('div', 'my-access-vault');
            line.dataset.vaultId = v.vault_id;
            const covers = v.covers === 'whole' ? 'the whole vault' : (v.covers === 'folders' ? 'some folders'
                : 'no longer covered');
            line.appendChild(el('span', null, vaultName(v.vault_id) + ': ' + covers
                + (v.type === 'zero_knowledge' ? ' (zero-knowledge: its contents and names cannot be opened)' : '')
                + (v.hold ? '; a legal hold keeps what is deleted' : '')
                + (v.kept_files ? '; ' + v.kept_files + (v.kept_files === 1 ? ' file kept' : ' files kept') : '')));
            vaults.appendChild(line);
        });
        card.appendChild(vaults);
        const opened = el('div', 'my-access-opened');
        opened.appendChild(el('div', 'text-tertiary text-sm', 'Files opened'));
        // Past the case's records' time its audit rows follow the audit log's retention: the list may be short.
        const recordEnded = c.opened_kept_until && !c.hold_only;
        if (recordEnded) {
            opened.appendChild(el('div', 'my-access-opened-ended text-sm',
                'The record of each file opened was kept until ' + when(c.opened_kept_until)
                + '; since then it follows the audit log\'s retention, so this list may not be complete.'));
        }
        if (!(c.opened || []).length && !recordEnded) {
            opened.appendChild(el('div', 'text-sm', c.hold_only ? 'A legal hold opens nothing.' : 'None so far.'));
        }
        const askedUnlock = new Set();
        (c.opened || []).forEach((f) => {
            const line = el('div', 'my-access-file text-sm');
            let name = f.name;
            if (!name) {
                name = f.name_hidden === 'zero_knowledge' ? '(zero-knowledge: the name cannot be shown)'
                    : f.name_hidden === 'password' ? '(name hidden until the vault is unlocked)'
                    : f.name_hidden === 'not_owner' ? '(the vault is no longer yours)' : '(no longer there)';
            }
            line.appendChild(el('span', 'my-access-when', when(f.at)));
            line.appendChild(el('span', null, ' ' + vaultName(f.vault_id) + ': ' + name));
            opened.appendChild(line);
            if (f.name_hidden === 'password' && !askedUnlock.has(f.vault_id)) {
                askedUnlock.add(f.vault_id);
                const btn = el('button', 'btn btn-secondary btn-sm my-access-unlock', 'Unlock ' + vaultName(f.vault_id));
                btn.type = 'button';
                btn.addEventListener('click', () => unlock(f.vault_id));
                opened.appendChild(btn);
            }
        });
        card.appendChild(opened);
        return card;
    }

    function dialog() {
        let modal = document.getElementById('my-access-modal');
        if (modal) return modal;
        modal = el('div', 'modal');
        modal.id = 'my-access-modal';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'my-access-title');
        const content = el('div', 'modal-content modal-lg my-access');
        const header = el('div', 'modal-header');
        const title = el('h3', null, 'Access to my vaults');
        title.id = 'my-access-title';
        header.appendChild(title);
        const close = el('button', 'modal-close', '×');
        close.type = 'button';
        close.setAttribute('aria-label', 'Close');
        close.addEventListener('click', () => modal.classList.remove('active'));
        header.appendChild(close);
        content.appendChild(header);
        const body = el('div', 'modal-body');
        body.id = 'my-access-body';
        content.appendChild(body);
        modal.appendChild(content);
        modal.addEventListener('click', (e) => { if (Dialogs.backdropRelease(e, modal)) modal.classList.remove('active'); });
        document.body.appendChild(modal);
        return modal;
    }

    async function renderMyAccess() {
        const body = document.getElementById('my-access-body');
        if (!body) return;
        let page;
        try {
            page = await call('/me/compliance-access', { headers: unlockHeader() });
        } catch (e) {
            body.replaceChildren(el('p', 'text-secondary', 'This page could not be loaded.'));
            return;
        }
        const out = [el('p', 'text-secondary text-sm',
            'Investigations and legal holds that concern vaults you own, or of secure rooms you are an admin of. '
            + 'They can cover your chats and your calendar too. Every file opened and each time messages or your calendar are read '
            + 'under a case is listed here as it happens.')];
        const list = (page && page.cases) || [];
        if (!list.length) out.push(el('p', 'my-access-empty', 'No investigation or legal hold concerns your vaults.'));
        list.forEach((c) => out.push(caseCard(c)));
        out.push(revealsCard((page && page.reveals) || [], Boolean(page && page.reveals_more)));
        body.replaceChildren(...out);
    }

    // Names an auditor revealed from the activity log's events on the owner's vaults, outside any case: when, by
    // whom, why (the category); never the reason's text or the names themselves.
    function revealsCard(reveals, more) {
        const card = el('div', 'card my-access-reveals');
        card.style.padding = '12px';
        card.style.margin = '12px 0';
        card.appendChild(el('strong', null, 'Recorded names revealed'));
        card.appendChild(el('p', 'text-tertiary text-sm',
            'An auditor can reveal a name the activity log recorded in full about one of your vaults, outside a case, '
            + 'giving a reason. Each time is listed here, newest first.'));
        if (!reveals.length) {
            card.appendChild(el('div', 'text-sm my-access-reveals-empty', 'None so far.'));
            return card;
        }
        reveals.forEach((r) => {
            const line = el('div', 'my-access-reveal text-sm');
            line.dataset.vaultId = r.vault_id;
            line.appendChild(el('span', 'my-access-when', when(r.at)));
            line.appendChild(el('span', null, ' ' + vaultName(r.vault_id) + ': by ' + (r.auditor || '')
                + ', reason: ' + (REVEAL_REASONS[r.reason_category] || r.reason_category || '')));
            card.appendChild(line);
        });
        if (more) card.appendChild(el('div', 'text-tertiary text-sm', 'Older ones are kept in the record, not listed here.'));
        return card;
    }

    async function openMyAccess() {
        dialog().classList.add('active');
        await renderMyAccess();
    }

    window.openMyAccess = openMyAccess;

    // ---- a vault's members: the neutral banner while an authorised review covers it -------------------------
    function renderVaultReview(vault) {
        const title = document.getElementById('vault-view-title');
        let banner = document.getElementById('vault-review-banner');
        const review = vault && vault.compliance_review;
        if (!review || !title) {
            if (banner) banner.remove();
            return;
        }
        if (!banner) {
            banner = el('div', 'notice-banner vault-review-banner');
            banner.id = 'vault-review-banner';
            banner.setAttribute('role', 'status');
            const header = title.parentElement;
            header.insertAdjacentElement('afterend', banner);
        }
        let text = 'This vault is part of an authorised review until ' + when(review.until) + '.';
        if (review.hold) text += ' Files deleted here are kept until it ends.';
        banner.replaceChildren(el('span', 'notice-banner-text', text));
    }

    window.renderVaultReview = renderVaultReview;

    // ---- a vault's owner: a notice that someone else gave a person access to one of their vaults ------------
    // Its target is the vault ("#vault/<id>") when it is about one vault: the bell opens it, where the owner sees
    // who has access. A notice about several vaults has no target (it says how many).
    function openNotifTarget(target) {
        const m = /^#vault\/([0-9a-fA-F-]{36})$/.exec(String(target || ''));
        if (m && typeof openVault === 'function') openVault(m[1]);
    }

    window.openNotifTarget = openNotifTarget;

    // =========================================================================================================
    // The Compliance page: cases, legal holds, the auditor right, and a case's workspace. For administrators and
    // auditors (the sidebar's "Compliance"). Every step that changes something asks the server, which decides; the
    // step-up the compliance steps always ask for (the password and an authenticator or recovery code) is the app's
    // own dialog, opened when the server asks for it (requestStepUpReceipt in app.js).
    // =========================================================================================================

    const GRANT_STATUSES = {
        proposed: 'Waiting for approval', active: 'In force', suspended: 'Suspended', expired: 'Expired',
        revoked: 'Revoked', rejected: 'Turned down', lapsed: 'Lapsed', ended: 'Ended',
    };
    const ART9 = {
        employment: '(b) employment and social security', vital_interests: '(c) vital interests',
        not_for_profit: '(d) a not-for-profit body', made_public: '(e) made public by the person',
        legal_claims: '(f) legal claims', substantial_public_interest: '(g) substantial public interest',
        health_care: '(h) health or social care', public_health: '(i) public health',
        archiving_research: '(j) archiving, research or statistics',
    };
    const FILE_STATUS = { live: 'Live', expired: 'Expired', deleted_kept: 'Deleted, kept', expired_kept: 'Expired, kept' };
    const REVEAL_REASONS = {
        security_incident: 'Security incident', internal_investigation: 'Internal investigation',
        regulator_request: 'Regulator or authority request', data_subject_request: 'Data-subject request',
        litigation_hold: 'Litigation', other: 'Other',
    };
    const BADGE = {
        active: 'badge-success', pending: 'badge-warning', suspended: 'badge-warning', hold_only: 'badge-info',
        closed: 'badge-secondary', rejected: 'badge-secondary', withdrawn: 'badge-secondary',
        expired_unapproved: 'badge-secondary', proposed: 'badge-warning', expired: 'badge-secondary',
        revoked: 'badge-secondary', lapsed: 'badge-secondary', ended: 'badge-secondary',
    };

    const CP = {
        admin: false, me: null, live: false, shownActivity: false,
        tab: 'cases', filter: 'all', screen: 'list',
        cases: null, accessEnabled: true, holds: null, grants: null, grantInfo: null,
        caseId: null, seq: 0, drawn: null,
    };
    // Receipts of password vaults unlocked in a case: case id -> vault id -> {receipt, expires}. In memory only, for
    // this page; sent back in X-Case-Unlock by the workspace and by the Activity page with that case selected.
    const CASE_RECEIPTS = new Map();

    // ---- talking to the server ---------------------------------------------------------------------------------

    function problemText(detail, status) {
        if (typeof detail === 'string' && detail) return detail;
        if (Array.isArray(detail)) return detail.map((d) => (d && d.msg) || '').filter(Boolean).join('; ') || 'Not accepted.';
        if (detail && typeof detail === 'object') {
            if (Array.isArray(detail.reasons) && detail.reasons.length) {
                return detail.reasons.map((r) => r.text || r.reason).filter(Boolean).join(' ');
            }
            if (detail.text) return String(detail.text);
            if (detail.reason) return String(detail.reason).replace(/_/g, ' ');
        }
        return 'The server answered ' + status + '.';
    }

    function problem(status, reason, text) {
        const err = new Error(text);
        err.status = status;
        err.reason = reason;
        return err;
    }

    // A call to the server: JSON in and out (``json``), or the Response itself (``raw``). A step the server guards
    // with the step-up comes back as its 403 (second_factor_required): the app's dialog asks for the password and the
    // code, and the call is made once more with the receipt. Every other refusal is thrown with its status, reason and
    // the server's own words. An answer that comes after a sign-out is kept from the next person (forThisSignIn).
    function cmp(path, opts) {
        return forThisSignIn(cmpNow(path, opts));
    }

    async function cmpNow(path, opts) {
        opts = opts || {};
        const headers = Object.assign({}, opts.headers || {});
        if (opts.json !== undefined) headers['Content-Type'] = 'application/json';
        if (typeof authToken !== 'undefined' && authToken) Object.assign(headers, authHeaders(authToken));
        const init = { method: opts.method || (opts.json !== undefined ? 'POST' : 'GET'), headers };
        if (opts.json !== undefined) init.body = JSON.stringify(opts.json);
        if (opts.signal) init.signal = opts.signal;
        // A calendar's answer waits for its turn at the server: busy, it is asked for again a few times (app.js).
        const send = opts.waits && typeof _fetchWhenFree === 'function' ? _fetchWhenFree : fetch;
        const resp = await ((init.method === 'GET' && takeAhead(path)) || send(API_BASE + path, init));
        if (resp.ok && opts.raw) return resp;
        let data = null;
        try { data = await resp.json(); } catch (_) { data = null; }
        if (resp.ok) return data;
        const detail = data ? data.detail : null;
        if (resp.status === 401) {
            try { if (typeof apiRequest === 'function') await apiRequest('/auth/session', { silent: true }); } catch (_) { /* signs out */ }
            throw problem(401, 'signed_out', 'Your session has ended.');
        }
        if (resp.status === 403 && detail && typeof detail === 'object' && detail.second_factor_required) {
            if (detail.reason === 'enroll_required') {
                throw problem(403, 'enroll_required', 'This step needs an authenticator app on your account: set one up in Your account first.');
            }
            if (!opts._retried && typeof requestStepUpReceipt === 'function') {
                const receipt = await requestStepUpReceipt(detail.action, detail.methods || []);
                if (receipt) {
                    return cmp(path, Object.assign({}, opts, {
                        _retried: true, headers: Object.assign({}, opts.headers || {}, { 'X-Second-Factor': receipt }),
                    }));
                }
            }
            throw problem(403, 'step_up', 'Not done: this step needs your password and a code.');
        }
        const reason = detail && typeof detail === 'object' ? detail.reason : data && data.reason;
        throw problem(resp.status, typeof reason === 'string' && reason ? reason : null,
            problemText(detail, resp.status));
    }

    function caseUnlockHeader(caseId) {
        const map = CASE_RECEIPTS.get(String(caseId));
        if (!map) return {};
        const now = Date.now();
        const parts = [];
        map.forEach((r, vid) => { if (r.expires > now) parts.push(vid + '=' + r.receipt); else map.delete(vid); });
        return parts.length ? { 'X-Case-Unlock': parts.join(',') } : {};
    }

    async function unlockCaseVault(caseId, vaultId, password) {
        const out = await cmp('/compliance/cases/' + encodeURIComponent(caseId) + '/vaults/' + encodeURIComponent(vaultId) + '/unlock',
            { json: { password } });
        if (!CASE_RECEIPTS.has(String(caseId))) CASE_RECEIPTS.set(String(caseId), new Map());
        CASE_RECEIPTS.get(String(caseId)).set(String(vaultId), {
            receipt: out.receipt, expires: Date.parse(out.expires_at) || (Date.now() + 15 * 60000),
        });
        return out;
    }

    window.complianceCaseUnlockHeader = caseUnlockHeader;
    window.complianceUnlockCaseVault = unlockCaseVault;

    // ---- small words -------------------------------------------------------------------------------------------

    function icon(name) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('class', 'icon icon-sm');
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(ns, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }

    function day(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        return isNaN(d.getTime()) ? iso : d.toLocaleDateString(undefined, { dateStyle: 'medium' });
    }

    function untilText(iso) {
        if (!iso) return '';
        const ms = new Date(iso).getTime() - Date.now();
        if (isNaN(ms)) return '';
        if (ms <= 0) return 'ended';
        const minutes = Math.floor(ms / 60000);
        const d = Math.floor(minutes / 1440), h = Math.floor((minutes % 1440) / 60), m = minutes % 60;
        if (d) return 'ends in ' + d + ' d ' + h + ' h';
        if (h) return 'ends in ' + h + ' h ' + m + ' min';
        return 'ends in ' + m + ' min';
    }

    function badge(status, text) {
        const b = el('span', 'badge ' + (BADGE[status] || 'badge-secondary') + ' cmp-status', text || STATUSES[status] || GRANT_STATUSES[status] || status || '');
        b.dataset.status = status || '';
        return b;
    }

    function button(text, cls, onClick, attrs) {
        const b = el('button', 'btn ' + (cls || 'btn-secondary') + ' btn-sm', text);
        b.type = 'button';
        Object.entries(attrs || {}).forEach(([k, v]) => b.setAttribute(k, v));
        if (onClick) b.addEventListener('click', onClick);
        return b;
    }

    function fail(err, where) {
        const text = (err && err.message) || 'That did not work.';
        if (where) {
            where.replaceChildren(el('div', 'alert alert-error', text));
            where.hidden = false;
        } else if (typeof showError === 'function') {
            showError(text);
        }
    }

    function ok(text) { if (typeof showSuccess === 'function') showSuccess(text); }

    function table(heads, cls) {
        const t = el('table', 'data-table cmp-table' + (cls ? ' ' + cls : ''));
        const head = el('thead');
        const tr = el('tr');
        heads.forEach((h) => { const th = el('th', null, h); th.scope = 'col'; tr.appendChild(th); });
        head.appendChild(tr);
        t.appendChild(head);
        const body = el('tbody');
        t.appendChild(body);
        return { table: t, body };
    }

    function cell(row, label, value) {
        const td = el('td');
        td.dataset.label = label;
        if (value instanceof Node) td.appendChild(value);
        else td.textContent = value == null ? '' : String(value);
        row.appendChild(td);
        return td;
    }

    function lines(pairs, cls) {
        const dl = el('dl', 'cmp-facts' + (cls ? ' ' + cls : ''));
        pairs.forEach(([k, v]) => {
            if (v == null || v === '') return;
            dl.appendChild(el('dt', null, k));
            const dd = el('dd');
            if (v instanceof Node) dd.appendChild(v); else dd.textContent = String(v);
            dl.appendChild(dd);
        });
        return dl;
    }

    // A dialog of its own (full screen on a phone): {modal, body, foot, close}.
    function sheet(id, title, opts) {
        let modal = document.getElementById(id);
        if (modal) modal.remove();
        modal = el('div', 'modal cmp-sheet' + ((opts && opts.wide) ? ' cmp-sheet-wide' : ''));
        modal.id = id;
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', id + '-title');
        const content = el('div', 'modal-content cmp-sheet-content');
        const header = el('div', 'modal-header');
        const h = el('h3', null, title);
        h.id = id + '-title';
        const x = el('button', 'modal-close', '×');
        x.type = 'button';
        x.setAttribute('aria-label', 'Close');
        header.append(h, x);
        const body = el('div', 'modal-body cmp-sheet-body');
        const foot = el('div', 'modal-footer cmp-sheet-foot');
        content.append(header, body, foot);
        modal.appendChild(content);
        const close = () => { modal.classList.remove('active'); setTimeout(() => modal.remove(), 0); };
        x.addEventListener('click', close);
        modal.addEventListener('click', (e) => { if (Dialogs.backdropRelease(e, modal)) close(); });
        document.body.appendChild(modal);
        modal.classList.add('active');
        return { modal, body, foot, close };
    }

    function field(labelText, control, hint) {
        const g = el('div', 'form-group cmp-field');
        const named = control.querySelector('input') || control;        // a box around a field: its label is the field's
        const id = named.id || ('cmp-f-' + Math.random().toString(36).slice(2, 9));
        named.id = id;
        const lab = el('label', 'form-label', labelText);
        lab.htmlFor = id;
        g.append(lab, control);
        if (hint) g.appendChild(el('small', 'text-tertiary cmp-hint', hint));
        return g;
    }

    function input(type, attrs) {
        const i = el(type === 'textarea' ? 'textarea' : 'input', 'form-control');
        if (type !== 'textarea') i.type = type;
        // A reason half written, or a word searched for, is not the browser's to keep.
        if (type === 'textarea') DockVaultTab.notKept(i);
        else i.autocomplete = 'off';
        Object.entries(attrs || {}).forEach(([k, v]) => { if (v != null) i.setAttribute(k, v); });
        return i;
    }

    function select(options, value) {
        const s = el('select', 'form-control');
        Object.entries(options).forEach(([k, v]) => {
            const o = el('option', null, v);
            o.value = k;
            if (k === value) o.selected = true;
            s.appendChild(o);
        });
        return s;
    }

    // How an administrator finds an account here, in their own directory. A deactivated one too: what it did can still
    // be looked into. An auditor has no such list, and types the whole username.
    const ACCOUNTS = {
        ask: (q) => _adminUserRows(q, 10, { everyone: true }),
        say: (p) => (p.active ? '' : 'Deactivated account'),
        none: 'No account found.',
    };

    // ``box`` holds a field for one account's username. Under it, for an administrator, the accounts found as they
    // type; ``picked`` runs once one is chosen, its username in the field. Gives a function that puts the list away.
    function findsAccount(box, field, picked) {
        if (!CP.admin) {
            field.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); picked(); } });
            return () => {};
        }
        const list = el('div');
        list.id = 'cmp-found-' + Math.random().toString(36).slice(2, 9);
        box.appendChild(list);
        return People.search(field, list, Object.assign({}, ACCOUNTS, {
            pick: (p) => { field.value = p.username; picked(); }, enter: picked })).clear;
    }

    function check(labelText, checked) {
        const lab = el('label', 'checkbox-label cmp-check');
        const box = el('input');
        box.type = 'checkbox';
        box.checked = !!checked;
        lab.append(box, el('span', null, ' ' + labelText));
        return { label: lab, box };
    }

    // ---- who is signed in: the nav item, the auditor's badge, the count for administrators -------------------------

    function signedInUser() {
        const user = typeof currentUser !== 'undefined' ? currentUser : null;
        const temp = (typeof isScopedTemp !== 'undefined' && isScopedTemp)
            || (typeof sessionAccess !== 'undefined' && sessionAccess && sessionAccess.is_temp_session);
        return user && !temp ? user : null;
    }

    let standingAsks = 0;                    // how often it was asked, and the question whose answer it shows
    let standingTold = 0;

    async function refreshStanding() {
        standingAsks += 1;
        const asked = standingAsks;
        const user = signedInUser();
        CP.admin = !!(user && user.role === 'admin');
        let me = null;
        // Where the page offers no administration (static/js/app.js, administrationOnThisPage) an auditor's right
        // has nowhere to act and the route is not served: nothing is asked, and nothing of it is shown.
        const here = typeof administrationOnThisPage !== 'function' || administrationOnThisPage();
        if (user && here) {
            try { me = await cmp('/compliance/me'); } catch (e) {
                // The vault was busy: what is known of their standing stays, and until there is something the two
                // items stay undecided. An administrator's do not hang on it.
                const again = askAgainForSession('standing', e, refreshStanding);
                if (again && !CP.admin) return;
                me = again && CP.me ? { grant: CP.me } : null;
            }
        }
        if (asked < standingTold) return;        // asked before a change, answered after it
        standingTold = asked;
        CP.me = me && me.grant ? me.grant : null;
        CP.live = !!(CP.me && CP.me.live);
        // The Activity page lets an auditor whose right is in force read the log (app/api/activity_viewer.py).
        window.complianceAuditorLive = CP.live && !CP.admin;
        const holds = CP.me && ['active', 'suspended'].includes(CP.me.status);
        navShow('compliance', user && (CP.admin || holds));
        if (window.complianceAuditorLive) { navShow('activity', true); CP.shownActivity = true; }
        renderAuditorBadge();
        // The two items this answer decides are decided: a page asked for meanwhile opens, or gives way to the
        // dashboard (static/js/app.js, navDeciding).
        if (typeof navDecided === 'function') { navDecided('compliance'); navDecided('activity'); }
        if (CP.admin) refreshCount();
        else setCount(0);
    }

    // On sign-out: nothing of this person stays for the next one on the tab. Their standing and receipts are
    // forgotten, an answer still on its way is dropped (forThisSignIn), and what the pages drew is taken out of the
    // page: the Compliance page (a case, its files and their names), Access to my vaults, an open sheet (a case's
    // justification as typed) and a vault's review banner. Each is drawn again from the server for the next person.
    function forgetStanding() {
        signIns += 1;
        const page = root();
        if (page) page.replaceChildren();
        const mine = document.getElementById('my-access-body');
        if (mine) mine.replaceChildren();
        const dialogBox = document.getElementById('my-access-modal');
        if (dialogBox) dialogBox.classList.remove('active');
        document.querySelectorAll('.cmp-sheet').forEach((s) => s.remove());
        const review = document.getElementById('vault-review-banner');
        if (review) review.remove();
        CP.admin = false; CP.me = null; CP.live = false;
        CP.cases = CP.holds = CP.grants = null; CP.screen = 'list'; CP.caseId = null;
        window.complianceAuditorLive = false;
        CASE_RECEIPTS.clear();
        receipts.clear();
        navShow('compliance', false);
        if (CP.shownActivity) {
            navShow('activity', false);
            CP.shownActivity = false;
        }
        renderAuditorBadge();
        setCount(0);
        stopWorkspace();
        stopExport();
    }

    // The auditor's badge: beside the account menu, and, where the top bar is too narrow for it (a phone), in the
    // account menu's header under the role.
    function renderAuditorBadge() {
        let b = document.getElementById('auditor-badge');
        let inMenu = document.getElementById('auditor-badge-menu');
        if (!CP.me || !['active', 'suspended'].includes(CP.me.status)) {
            if (b) b.remove();
            if (inMenu) inMenu.remove();
            return;
        }
        const role = document.getElementById('profile-role');
        if (!inMenu && role && role.parentElement) {
            inMenu = el('div', 'auditor-badge-menu');
            inMenu.id = 'auditor-badge-menu';
            role.insertAdjacentElement('afterend', inMenu);
        }
        if (inMenu) inMenu.textContent = CP.live ? 'Auditor' : 'Auditor (suspended)';
        if (!b) {
            const menu = document.querySelector('.profile-menu');
            if (!menu || !menu.parentElement) return;
            b = el('button', 'badge auditor-badge');
            b.id = 'auditor-badge';
            b.type = 'button';
            b.addEventListener('click', () => { if (typeof navigateToSection === 'function') navigateToSection('compliance'); });
            menu.parentElement.insertBefore(b, menu);
        }
        b.className = 'badge auditor-badge ' + (CP.live ? 'badge-info' : 'badge-warning');
        b.textContent = CP.live ? 'Auditor' : 'Auditor · suspended';
        b.title = CP.live ? ('You hold the auditor right until ' + day(CP.me.expires_at) + '.')
            : ('Your auditor right is suspended: ' + (CP.me.reason_text || CP.me.suspend_reason || '') + '.');
    }

    function setCount(n) {
        window.Live.setCount('compliance', n, plural(n, 'step waits', 'steps wait') + ' for your approval');
    }

    // `read`: how a list is asked for (followCompliance asks once for what it needs twice).
    async function refreshCount(read = cmp) {
        let n = 0;
        try {
            const [cases, grants] = await Promise.all([read('/compliance/cases'), read('/compliance/auditors')]);
            n += ((cases && cases.cases) || []).filter((c) => c.you_may_approve).length;
            n += ((grants && grants.grants) || []).filter((g) => g.status === 'proposed' && g.you_may_approve).length;
        } catch (_) { return; }        // the number of the last answer stays
        setCount(n);
    }

    // A notice about cases, holds or the auditor right came (static/js/follow.js): the number for administrators, and
    // the list the page shows, which is drawn again when it changed. An open case is left as it is.
    async function followCompliance() {
        const asked = {};
        const read = (path) => asked[path] || (asked[path] = cmp(path));
        const tab = LISTS[CP.tab];
        const page = document.getElementById('compliance-section');
        const body = document.getElementById('cmp-body');
        const listed = !!page && page.classList.contains('active') && !!body;        // not while a case is open
        const seq = CP.seq;
        const shown = CP.drawn;
        await Promise.all([
            CP.admin && signedInUser() ? refreshCount(read) : null,
            listed && shown !== null ? tab.read(read).then((data) => {
                if (seq !== CP.seq || JSON.stringify(data) === shown) return;
                const view = { boxes: [body], row: tab.row, id: (el) => el.dataset.caseId || el.dataset.grantId };
                window.Follow.redraw(view, window.Follow.equal, () => drawList(tab, body, data));
            }) : null,
        ]);
        // Its first read is under way, and may have begun before the notice: asked again a little later. (A list opened
        // since then was read after it.)
        return listed && shown === null ? window.Follow.LATER : undefined;
    }

    window.followCompliance = followCompliance;

    // ---- the page ------------------------------------------------------------------------------------------------

    function root() { return document.getElementById('cmp-root'); }

    async function initCompliance() {
        const r = root();
        if (!r) return;
        if (!signedInUser()) { r.replaceChildren(el('p', 'text-secondary', 'Sign in with your own account to see this page.')); return; }
        // Read again each time the page opens: a right approved, suspended or ended since shows at once. The page
        // opens on its list, whatever was open before.
        await refreshStanding();
        CP.caseId = null;
        renderShell();
    }

    window.initCompliance = initCompliance;

    function tabsFor() {
        const tabs = [['cases', 'Cases'], ['holds', 'Legal holds']];
        if (CP.admin) tabs.push(['auditors', 'Auditors']);
        if (CP.me) tabs.push(['me', 'My auditor right']);
        return tabs;
    }

    function renderShell() {
        stopWorkspace();
        CP.screen = 'list';
        const r = root();
        const head = el('div', 'cmp-head');
        head.appendChild(el('h2', 'cmp-title', 'Compliance'));
        head.appendChild(el('p', 'text-secondary text-sm cmp-sub',
            'Investigations of other people\'s vaults, legal holds and the auditor right. Every step is recorded, and owners are told.'));
        const tabs = el('div', 'tabs cmp-tabs');
        tabs.setAttribute('role', 'tablist');
        if (!tabsFor().some(([k]) => k === CP.tab)) CP.tab = 'cases';
        tabsFor().forEach(([key, text]) => {
            const b = el('button', 'tab-btn' + (CP.tab === key ? ' active' : ''), text);
            b.type = 'button';
            b.dataset.cmpTab = key;
            b.setAttribute('role', 'tab');
            b.setAttribute('aria-selected', CP.tab === key ? 'true' : 'false');
            b.addEventListener('click', () => { CP.tab = key; renderShell(); });
            tabs.appendChild(b);
        });
        const body = el('div', 'cmp-body');
        body.id = 'cmp-body';
        r.replaceChildren(head, tabs, body);
        openList(LISTS[CP.tab], body);
    }

    function offNotice(enabled) {
        return enabled === false ? el('div', 'alert alert-warning cmp-off',
            'Compliance access is turned off on this server: no case gives access, and no new one can be asked for or approved.') : null;
    }

    // ---- cases ---------------------------------------------------------------------------------------------------

    const FILTERS = [['all', 'All'], ['mine', 'Waiting for my approval'], ['active', 'Active'], ['hold_only', 'Hold only'], ['closed', 'Closed']];
    const CLOSED = new Set(['closed', 'rejected', 'withdrawn', 'expired_unapproved']);

    function matches(c, f) {
        const s = c.effective_status || c.status;
        if (f === 'mine') return !!c.you_may_approve;
        if (f === 'active') return s === 'active' || s === 'suspended';
        if (f === 'hold_only') return s === 'hold_only';
        if (f === 'closed') return CLOSED.has(s);
        return true;
    }

    // The tabs of the page: what each is read from (`read`, given how to ask), a row of it, and how it is drawn.
    const LISTS = {
        cases: { loading: 'Loading cases…', row: '.cmp-case-row', read: (ask) => ask('/compliance/cases'),
            draw: (body, data) => {
                CP.cases = data.cases || [];
                CP.accessEnabled = data.access_enabled;
                drawCases(body);
            } },
        holds: { loading: 'Loading legal holds…', row: '.cmp-hold', read: (ask) => ask('/compliance/holds'),
            draw: drawHolds },
        auditors: { loading: 'Loading auditors…', row: '.cmp-grant-row', draw: drawAuditors,
            // With the cases this administrator may see, for how many each auditor has open; null where they did not
            // come, which is not "none".
            read: (ask) => Promise.all([ask('/compliance/auditors'),
                ask('/compliance/cases').then((out) => out.cases || []).catch(() => null)]) },
        me: { loading: 'Loading your auditor right…', row: '.cmp-my-right', read: (ask) => ask('/compliance/me'),
            draw: drawMyRight },
    };

    async function openList(tab, body) {
        const seq = ++CP.seq;
        CP.drawn = null;
        body.replaceChildren(el('p', 'text-secondary', tab.loading));
        let data;
        try { data = await tab.read(cmp); } catch (e) {
            if (seq === CP.seq) { CP.drawn = ''; fail(e, body); }
            return;
        }
        if (seq === CP.seq) drawList(tab, body, data);
    }

    // CP.drawn is what the tab on the page was drawn from: null while it is awaited, '' when it did not come.
    function drawList(tab, body, data) {
        CP.drawn = JSON.stringify(data);
        tab.draw(body, data);
    }

    function drawCases(body) {
        const out = [];
        const off = offNotice(CP.accessEnabled);
        if (off) out.push(off);
        const bar = el('div', 'cmp-toolbar');
        const chips = el('div', 'seg-filter cmp-chips');
        chips.setAttribute('role', 'radiogroup');
        chips.setAttribute('aria-label', 'Show');
        FILTERS.filter(([k]) => k !== 'mine' || CP.admin).forEach(([key, text]) => {
            const n = CP.cases.filter((c) => matches(c, key)).length;
            const b = el('button', 'seg-btn cmp-chip' + (CP.filter === key ? ' active' : ''), text + (key === 'all' ? '' : ' (' + n + ')'));
            b.type = 'button';
            b.dataset.filter = key;
            b.setAttribute('role', 'radio');
            b.setAttribute('aria-checked', CP.filter === key ? 'true' : 'false');
            b.addEventListener('click', () => { CP.filter = key; drawCases(body); });
            chips.appendChild(b);
        });
        bar.appendChild(chips);
        if (CP.live) {
            bar.appendChild(button('New case', 'btn-primary cmp-new-case', () => openNewCase({})));
        }
        out.push(bar);
        const shown = CP.cases.filter((c) => matches(c, CP.filter));
        if (!shown.length) {
            out.push(el('p', 'text-secondary cmp-empty', CP.cases.length ? 'No case matches.' : (CP.live
                ? 'No cases yet. A case is asked for here and approved by an independent administrator.'
                : 'No cases.')));
        } else {
            const t = table(['Case', 'Status', 'Auditor', 'About', 'Vaults', 'Access until', 'Hold', 'Files opened', 'Exports']);
            shown.forEach((c) => {
                const tr = el('tr', 'cmp-case-row');
                tr.dataset.caseId = c.id;
                tr.tabIndex = 0;
                cell(tr, 'Case', c.number || ('Asked ' + day(c.requested_at)));
                const st = cell(tr, 'Status', badge(c.effective_status || c.status));
                if (c.you_may_approve) st.appendChild(el('span', 'badge badge-warning cmp-yours', 'Your approval'));
                cell(tr, 'Auditor', c.auditor || '');
                cell(tr, 'About', aboutText(c));
                cell(tr, 'Vaults', String((c.vaults || []).length));
                cell(tr, 'Access until', c.access_ends_at ? when(c.access_ends_at) : (c.status === 'pending' ? (c.access_days + ' days once approved') : ''));
                cell(tr, 'Hold', c.holds_standing ? 'Standing' : (c.hold ? 'Asked' : ''));
                cell(tr, 'Files opened', String(c.files_opened || 0));
                cell(tr, 'Exports', String(c.exports || 0));
                const open = () => openCase(c.id);
                tr.addEventListener('click', open);
                tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); open(); } });
                t.body.appendChild(tr);
            });
            out.push(el('div', 'cmp-table-wrap'));
            out[out.length - 1].appendChild(t.table);
        }
        body.replaceChildren(...out);
    }

    // ---- one case ------------------------------------------------------------------------------------------------

    function roomLabel(r) { return r.name ? 'the room “' + r.name + '”' : 'the secure room ' + String(r.room_id || r.id).slice(0, 8); }

    const andList = (xs) => (xs.length > 1 ? xs.slice(0, -1).join(', ') + ' and ' : '') + xs[xs.length - 1];

    // Whose calendars a case covers: "the calendars of olga and otto". A hold's view marks each person the case no
    // longer reads (its hold keeps their events all the same).
    function calendarsOfText(of) {
        const whose = (of || []).map((p) => (p.username || 'an account since deleted')
            + (p.no_longer_read ? ' (held, no longer read by the case)' : ''));
        return whose.length ? 'the calendar' + (whose.length > 1 ? 's' : '') + ' of ' + andList(whose) : 'calendars';
    }

    // Whose chats a case covers, in words: "the chats of olga and otto, and the channels of the room “Iris”".
    function chatsOfText(of) {
        // A hold's view marks each person or room the case no longer reads (its hold keeps their chats all the same).
        const gone = (x, text) => text + (x.no_longer_read ? ' (held, no longer read by the case)' : '');
        const people = ((of || {}).people || []).map((p) => gone(p, p.username || 'an account since deleted'));
        const rooms = ((of || {}).rooms || []).map((r) => gone(r, roomLabel(r)));
        const out = [];
        if (people.length) out.push('the chats of ' + andList(people));
        if (rooms.length) out.push('the channels of ' + andList(rooms));
        return out.length ? out.join(', and ') : 'chats';
    }

    const ownersOf = (c) => Array.from(new Set((c.vaults || []).map((v) => v.owner).filter(Boolean)));

    // Whether a case is about files: one of chats or calendars alone names no vault.
    const ofFiles = (c) => (c.vaults || []).length > 0 || !(c.chats || c.calendars);

    const vaultsText = (c) => plural((c.vaults || []).length, 'vault') + (ownersOf(c).length ? ' of ' + ownersOf(c).join(', ') : '');

    // What of a case is read, not opened: "the chats of olga", "the calendar of otto".
    const readsOf = (c) => [c.chats && chatsOfText(c.chats_of), c.calendars && calendarsOfText(c.calendars_of)].filter(Boolean);

    // Whom a case is about, in the list: the owners of its vaults, then whose chats and calendars it covers.
    function aboutText(c) {
        const text = [ownersOf(c).join(', '), ...readsOf(c)].filter(Boolean).join(', and ');
        return ownersOf(c).length ? text : text.slice(0, 1).toUpperCase() + text.slice(1);
    }

    // Who is told of a step: a vault has an owner, chats and calendars have people.
    const toldOnes = (c) => (ofFiles(c) ? 'The owners' : 'The people it is about');

    function approveQuestion(c) {
        const opens = ofFiles(c) ? ['open the files in ' + vaultsText(c)] : [];
        const reads = readsOf(c);
        if (reads.length) opens.push('read ' + reads.join(', and '));
        return 'Approve case access as described? ' + toldOnes(c) + ' are told at once, and the auditor can '
            + opens.join(', and can ') + '.';
    }

    function summaryLine(c) {
        const asks = [];
        if (ofFiles(c)) asks.push('view files' + (c.can_export ? ' and export copies' : '') + ' in ' + vaultsText(c));
        const reads = readsOf(c);
        if (reads.length) asks.push('read ' + (c.can_export ? 'and export ' : '') + reads.join(', and '));
        let text = (c.auditor || 'The auditor') + ' asks to ' + asks.join(', and to ') + ' for ' + plural(c.access_days || 0, 'day');
        if (c.files_from || c.files_to) text += ', ' + andList(['files', c.chats && 'messages', c.calendars && 'events'].filter(Boolean)) + ' from ' + (day(c.files_from) || 'the start') + ' to ' + (day(c.files_to) || 'now') + ' (days in UTC)';
        text += '. Purpose: ' + (PURPOSES[c.purpose] || c.purpose) + '. Legal basis: ' + (BASES[c.legal_basis] || c.legal_basis)
            + (c.lia_reference ? ' (assessment ' + c.lia_reference + ')' : '') + '.';
        if (c.special_category) text += ' Special-category data, Art. 9(2)' + (ART9[c.art9_condition] ? ' ' + ART9[c.art9_condition] : '') + '.';
        if (c.criminal_offence) text += ' Criminal-offence data (Art. 10).';
        if (c.hold) text += ' A legal hold starts with it.';
        if (c.password_override) text += ' Vaults with a password are opened without it.';
        return text;
    }

    function provenanceLines(p) {
        if (!p || !p.username) return null;
        const out = [];
        out.push(['Account', p.username + ' · ' + (p.role || '') + (p.active === false ? ' · inactive' : '')]);
        out.push(['Created', (day(p.created_at) || 'not recorded') + (p.created_by ? ' by ' + p.created_by : ' (who created it is not recorded)')]);
        out.push(['Password', p.password_set_by_other ? ('set by ' + (p.password_set_by || 'someone else') + (p.password_set_at ? ' on ' + day(p.password_set_at) : '') + ', not by them') : 'their own']);
        out.push(['Authenticator', p.authenticator ? ('since ' + day(p.authenticator.since)) : 'none']);
        if (Array.isArray(p.passkeys)) {
            out.push(['Passkeys', p.passkeys.map((k) => (k.label ? '“' + k.label + '”' : 'one without a name')
                + ' since ' + day(k.created_at)).join(', ') || 'none']);
        }
        if (p.administrator_since) out.push(['Administrator', 'since ' + day(p.administrator_since) + (p.made_administrator_by ? ' (made by ' + p.made_administrator_by + ')' : '')]);
        if (p.last_change_by_someone_else) {
            const l = p.last_change_by_someone_else;
            out.push(['Last change by someone else', String(l.kind || '').replace(/_/g, ' ') + ' on ' + day(l.at) + (l.by ? ' by ' + l.by : '')]);
        }
        return out;
    }

    function back(text, onClick) {
        const b = el('button', 'btn btn-secondary btn-sm cmp-back', '← ' + text);
        b.type = 'button';
        b.addEventListener('click', onClick);
        return b;
    }

    async function openCase(caseId) {
        stopWorkspace();
        CP.screen = 'case';
        CP.caseId = caseId;
        const r = root();
        if (!r) return;
        const seq = ++CP.seq;
        r.replaceChildren(back('Compliance', () => { CP.caseId = null; renderShell(); }), el('p', 'text-secondary', 'Loading the case…'));
        let c, holds = null;
        try {
            c = await cmp('/compliance/cases/' + encodeURIComponent(caseId));
            if (c.holds_standing || c.hold) {
                try { holds = ((await cmp('/compliance/holds')).cases || []).find((h) => h.id === c.id) || null; } catch (_) { holds = null; }
            }
        } catch (e) {
            if (seq === CP.seq) { r.replaceChildren(back('Compliance', () => { CP.caseId = null; renderShell(); })); fail(e, r.appendChild(el('div'))); }
            return;
        }
        if (seq !== CP.seq) return;
        drawCase(c, holds);
    }

    const PEOPLE_WHY = { named: 'named in the request', owner: 'owns a vault in it, or is an admin of its room',
        custodian: 'all their vaults or their chats are in it', calendar: 'their calendar is in it' };

    function drawCase(c, holds) {
        const r = root();
        const page = el('div', 'cmp-case');
        page.dataset.caseId = c.id;
        const top = el('div', 'cmp-case-head');
        top.appendChild(back('Compliance', () => { CP.caseId = null; renderShell(); }));
        const title = el('h2', 'cmp-title', c.number ? 'Case ' + c.number : 'Case asked for ' + day(c.requested_at));
        top.appendChild(title);
        top.appendChild(badge(c.effective_status || c.status));
        if (c.access_ends_at && (c.effective_status || c.status) === 'active') top.appendChild(el('span', 'cmp-ends', untilText(c.access_ends_at)));
        if (c.owners_told && c.owners_told.at) {
            top.appendChild(el('span', 'cmp-told text-secondary', (ofFiles(c) ? 'Owners' : 'People') + ' told ' + when(c.owners_told.at) + ' · app ✓ · email '
                + ({ sent: '✓', queued: 'queued', retrying: 'retrying', failed: 'failed', no_email_address: 'no address' }[c.owners_told.email] || '–')));
        }
        page.appendChild(top);
        const msg = el('div', 'cmp-msg');
        msg.hidden = true;
        page.appendChild(msg);

        const sum = el('section', 'card cmp-card cmp-summary');
        sum.appendChild(el('h3', 'cmp-h', 'What it asks'));
        sum.appendChild(el('p', 'cmp-summary-line', summaryLine(c)));
        if (c.status === 'pending' && c.pending_until) sum.appendChild(el('p', 'text-secondary text-sm', 'It expires unapproved on ' + when(c.pending_until) + '.'));
        page.appendChild(sum);

        const prov = provenanceLines(c.auditor_provenance);
        if (prov) {
            const card = el('section', 'card cmp-card cmp-provenance');
            card.appendChild(el('h3', 'cmp-h', 'Where the auditor\'s account came from'));
            card.appendChild(lines(prov));
            if (c.grant) card.appendChild(el('p', 'text-sm text-secondary', 'Auditor right proposed by ' + (c.grant.proposed_by || '–')
                + ', approved by ' + (c.grant.approved_by || 'the server\'s operator') + ' on ' + day(c.grant.approved_at) + '.'));
            if (c.auditor_open_cases != null) card.appendChild(el('p', 'text-sm text-secondary', 'Open cases of this auditor: ' + c.auditor_open_cases + '.'));
            page.appendChild(card);
        }
        if (c.justification) {
            const card = el('section', 'card cmp-card cmp-justification');
            card.appendChild(el('h3', 'cmp-h', 'Justification'));
            card.appendChild(el('p', 'cmp-text', c.justification));
            page.appendChild(card);
        }
        if (Array.isArray(c.people) && c.people.length) {
            const card = el('section', 'card cmp-card cmp-people');
            card.appendChild(el('h3', 'cmp-h', 'People it concerns'));
            card.appendChild(lines(c.people.map((p) => [p.username || 'an account since deleted', PEOPLE_WHY[p.why] || String(p.why || '').replace(/_/g, ' ')])));
            page.appendChild(card);
        }
        if (c.chats) {
            const card = el('section', 'card cmp-card cmp-case-chats');
            card.appendChild(el('h3', 'cmp-h', 'Chats'));
            const of = c.chats_of || {};
            if ((of.people || []).length || (of.rooms || []).length) {
                card.appendChild(lines([
                    ...(of.people || []).map((p) => [p.username || 'an account since deleted',
                        'their direct messages, groups and channels, from when they joined each']),
                    ...(of.rooms || []).map((r) => [roomLabel(r).replace(/^the /, ''), 'the channels of the room']),
                ]));
            } else card.appendChild(el('p', 'text-sm', 'The case covers chats.'));
            card.appendChild(el('p', 'text-secondary text-sm', 'The people whose chats they are, and a room\'s admins, are told as a vault\'s owner is. The others in a conversation are not.'));
            page.appendChild(card);
        }
        if (c.calendars) {
            const card = el('section', 'card cmp-card cmp-case-calendars');
            card.appendChild(el('h3', 'cmp-h', 'Calendars'));
            const whose = c.calendars_of || [];
            if (whose.length) {
                card.appendChild(lines(whose.map((p) => [p.username || 'an account since deleted',
                    'the events they are in, their own and those they are invited to'])));
            } else card.appendChild(el('p', 'text-sm', 'The case covers calendars.'));
            card.appendChild(el('p', 'text-secondary text-sm', 'Whoever\'s calendar is read is told, as a vault\'s owner is. The others in an event are not.'));
            page.appendChild(card);
        }
        const vcard = el('section', 'card cmp-card cmp-vaults');
        vcard.appendChild(el('h3', 'cmp-h', 'Vaults'));
        const vt = table(['Owner', 'Type', 'Covers', 'Files', 'Notes']);
        (c.vaults || []).forEach((v) => {
            const tr = el('tr', 'cmp-vault-row');
            tr.dataset.vaultId = v.vault_id;
            cell(tr, 'Owner', v.owner || (v.room ? 'A secure room' : '–'));
            cell(tr, 'Type', v.type === 'zero_knowledge' ? 'Zero-knowledge' : 'Standard');
            cell(tr, 'Covers', v.covers === 'whole' ? 'the whole vault' : (v.covers === 'folders' ? plural(v.folders, 'folder') : 'nothing now'));
            cell(tr, 'Files', v.file_count != null ? (v.file_count + ' · ' + sizeText(v.bytes)) : '');
            const notes = [];
            if (!v.exists) notes.push('deleted since');
            if (v.has_password) notes.push('has a password');
            if (v.type === 'zero_knowledge') notes.push('cannot be opened');
            if (v.you_are_member) notes.push('you can open it yourself');
            if (v.owner_told_at) notes.push('owner told ' + day(v.owner_told_at));
            cell(tr, 'Notes', notes.join('; '));
            vt.body.appendChild(tr);
        });
        const wrap = el('div', 'cmp-table-wrap');
        wrap.appendChild(vt.table);
        vcard.appendChild(wrap);
        if (ofFiles(c)) page.appendChild(vcard);
        if (c.owner_note) {
            const card = el('section', 'card cmp-card');
            card.appendChild(el('h3', 'cmp-h', 'The auditor\'s note to the owners'));
            card.appendChild(el('p', 'cmp-text', c.owner_note));
            page.appendChild(card);
        }
        const extra = [];
        if (c.reject_reason) extra.push(['Turned down because', c.reject_reason]);
        if (c.close_reason) extra.push(['Closed because', c.close_reason]);
        if (c.closed_at) extra.push(['Closed', when(c.closed_at) + (c.closed_by ? ' by ' + c.closed_by : '')]);
        if (Array.isArray(c.objections) && c.objections.length) {
            c.objections.forEach((o, i) => extra.push(['Objection ' + (i + 1), (o.text || '') + (o.by ? ' (' + o.by + ', ' + day(o.at) + ')' : '')]));
        }
        if (c.status === 'pending' && Array.isArray(c.independent_approvers)) {
            extra.push(['Who may approve', c.independent_approvers.length ? c.independent_approvers.join(', ') : 'only the server\'s operator (no independent administrator)']);
        }
        if (extra.length) {
            const card = el('section', 'card cmp-card');
            card.appendChild(lines(extra));
            page.appendChild(card);
        }
        if (holds) page.appendChild(holdCard(holds, () => openCase(c.id)));
        page.appendChild(caseActions(c, msg));
        r.replaceChildren(page);
    }

    function caseActions(c, msg) {
        const bar = el('div', 'cmp-actions');
        const may = c.you_may || {};
        const run = async (fn, done) => {
            msg.hidden = true;
            bar.querySelectorAll('button').forEach((b) => { b.disabled = true; });
            try { const out = await fn(); if (done) done(out); else openCase(c.id); } catch (e) {
                if (e.status === 412) { fail(problem(412, null, 'The case changed since you read it: read it again before you decide.'), msg); }
                else fail(e, msg);
                bar.querySelectorAll('button').forEach((b) => { b.disabled = false; });
            }
        };
        const version = { 'If-Match': '"' + c.version + '"' };
        const live = (c.effective_status || c.status) === 'active';
        if (live && c.auditor && signedInUser() && signedInUser().username === c.auditor) {
            bar.appendChild(button('Open workspace', 'btn-primary cmp-open-ws', () => openWorkspace(c.id)));
        }
        if (may.approve && may.approve.may) {
            bar.appendChild(button('Approve', 'btn-primary cmp-approve', () => run(async () => {
                const sure = typeof showConfirm === 'function' ? await showConfirm(
                    approveQuestion(c), 'Approve the case', null, 'Approve') : true;
                if (!sure) throw problem(0, null, 'Not approved.');
                await cmp('/compliance/cases/' + c.id + '/approve', { method: 'POST', headers: version });
                ok('Approved. ' + toldOnes(c) + ' have been told.');
            })));
        }
        if (may.reject && may.reject.may) {
            bar.appendChild(button('Turn down', 'btn-danger cmp-reject', () => run(async () => {
                const reason = await askReason('Why do you turn this case down? The auditor reads it.', 'Turn the case down');
                await cmp('/compliance/cases/' + c.id + '/reject', { json: { reason } });
                ok('Turned down.');
            })));
        }
        if (may.withdraw && may.withdraw.may) {
            bar.appendChild(button('Withdraw', 'btn-secondary cmp-withdraw', () => run(async () => {
                await cmp('/compliance/cases/' + c.id + '/withdraw', { method: 'POST' });
                ok('Withdrawn.');
            })));
        }
        if (may.extend && may.extend.may) {
            bar.appendChild(button('Extend', 'btn-secondary cmp-extend', () => run(async () => {
                const days = await askText('How many more days?', 'Extend access', '7', 'number');
                await cmp('/compliance/cases/' + c.id + '/extend', { json: { days: parseInt(days, 10) }, headers: version });
                ok('Extended. ' + toldOnes(c) + ' have been told.');
            })));
        }
        if (may.narrow && may.narrow.may) {
            bar.appendChild(button('Narrow', 'btn-secondary cmp-narrow', () => openNarrow(c)));
        }
        if (may.objection && may.objection.may && CP.admin) {
            bar.appendChild(button('Record an objection', 'btn-secondary cmp-objection', () => run(async () => {
                const text = await askReason('The owner\'s objection, as they gave it:', 'Record an objection');
                await cmp('/compliance/cases/' + c.id + '/objection', { json: { text } });
                ok('Recorded.');
            })));
        }
        if (may.close && may.close.may) {
            bar.appendChild(button('Close the case', 'btn-danger cmp-close', () => run(async () => {
                const reason = await askReason('Why is the case closed? Its legal holds are released with it.', 'Close the case');
                await cmp('/compliance/cases/' + c.id + '/close', { json: { reason } });
                ok('Closed. ' + toldOnes(c) + ' have been told.');
            })));
        }
        const why = c.status === 'pending' ? cannot('approve it', may.approve) : cannot('close it', may.close);
        if (why) bar.appendChild(why);
        return bar;
    }

    // Why an administrator may not take the step that waits, beside the buttons for what they may: nothing where the
    // step does not apply now, or was never this person's to take.
    const NOT_TOLD = ['not_now', 'not_allowed', 'expired_unapproved', 'nothing_to_confirm', 'confirm_too_late',
        'nothing_to_release', 'placer', 'asked', 'own'];
    function cannot(what, step) {
        const why = CP.admin && step && !step.may && step.why_not;
        if (!why || NOT_TOLD.includes(why.reason)) return null;
        return el('p', 'text-secondary text-sm cmp-why', 'You cannot ' + what + ': ' + why.text + '.');
    }

    async function askText(message, title, value, type) {
        if (typeof showPrompt !== 'function') throw problem(0, null, 'Not done.');
        const out = await showPrompt(message, title, { defaultValue: value || '' });
        if (out == null || String(out).trim() === '') throw problem(0, null, 'Not done.');
        if (type === 'number' && !/^[0-9]+$/.test(String(out).trim())) throw problem(0, null, 'Give a whole number of days.');
        return String(out).trim();
    }

    function askReason(message, title) { return askText(message, title, ''); }

    // ---- narrowing a case: fewer vaults, or a shorter time range ------------------------------------------------

    function openNarrow(c) {
        const s = sheet('cmp-narrow-sheet', 'Narrow the case');
        s.body.appendChild(el('p', 'text-secondary text-sm', 'A case can only be narrowed here: anything wider needs a new case.'));
        const boxes = [];
        (c.vaults || []).filter((v) => v.covers !== 'nothing').forEach((v) => {
            const ch = check((v.owner || (v.room ? 'A secure room' : 'Vault')) + ' · ' + (v.type === 'zero_knowledge' ? 'zero-knowledge' : 'standard') + ' · ' + v.vault_id.slice(0, 8), true);
            ch.box.dataset.vaultId = v.vault_id;
            boxes.push(ch.box);
            s.body.appendChild(ch.label);
        });
        const chatBoxes = [];
        const of = c.chats_of || {};
        [...(of.people || []).map((p) => ['person_chats', p.user_id, 'Chats of ' + (p.username || 'an account since deleted')]),
            ...(of.rooms || []).map((r) => ['room_chats', r.room_id, 'Channels of ' + roomLabel(r)])].forEach(([kind, id, label]) => {
            const ch = check(label, true);
            ch.box.dataset.chatKind = kind;
            ch.box.dataset.targetId = id;
            chatBoxes.push(ch.box);
            s.body.appendChild(ch.label);
        });
        const calendarBoxes = [];
        (c.calendars_of || []).forEach((p) => {
            const ch = check('Calendar of ' + (p.username || 'an account since deleted'), true);
            ch.box.dataset.calendarOf = p.user_id;
            calendarBoxes.push(ch.box);
            s.body.appendChild(ch.label);
        });
        const from = input('date', { value: c.files_from ? c.files_from.slice(0, 10) : '' });
        const to = input('date', { value: c.files_to ? c.files_to.slice(0, 10) : '' });
        s.body.append(field('Files from', from), field('Files to', to), el('p', 'text-tertiary text-sm', 'Days in UTC.'));
        const msg = el('div');
        s.body.appendChild(msg);
        const go = button('Narrow', 'btn-primary', async () => {
            const kept = boxes.filter((b) => b.checked).map((b) => ({ kind: 'vault', target_id: b.dataset.vaultId }));
            const chats = chatBoxes.filter((b) => b.checked).map((b) => ({ kind: b.dataset.chatKind, target_id: b.dataset.targetId }));
            const calendars = calendarBoxes.filter((b) => b.checked).map((b) => ({ kind: 'person_events', target_id: b.dataset.calendarOf }));
            if (!kept.length && !chats.length && !calendars.length) {
                fail(problem(0, null, 'Keep at least one vault' + (chatBoxes.length ? ' or chat' : '')
                    + (calendarBoxes.length ? ' or calendar' : '') + ', or close the case.'), msg);
                return;
            }
            const body = {};
            if (boxes.length) body.scope = kept;
            if (chatBoxes.length) body.chats = chats;
            if (calendarBoxes.length) body.calendars = calendars;
            if (from.value) body.files_from = from.value + 'T00:00:00Z';
            if (to.value) body.files_to = to.value + 'T23:59:59Z';
            go.disabled = true;
            try {
                await cmp('/compliance/cases/' + c.id + '/scope', { method: 'PATCH', json: body });
                s.close();
                ok('Narrowed.');
                openCase(c.id);
            } catch (e) { fail(e, msg); go.disabled = false; }
        });
        s.foot.append(button('Cancel', 'btn-secondary', s.close), go);
    }

    // ---- asking for a case -----------------------------------------------------------------------------------------

    // The note to the owners, as their notice will say it (app/core/owner_notices.py, the activation): number,
    // purpose and basis, who and until when, the note.
    function ownerPreview(f) {
        const days = parseInt(f.days, 10) || 14;
        const until = new Date(Date.now() + days * 86400000);
        const who = (signedInUser() && signedInUser().username) || 'the auditor';
        const does = [];
        const read = [f.chats && 'chats', f.calendars && 'calendars'].filter(Boolean);
        const times = [f.chats && 'messages', f.calendars && 'a calendar'].filter(Boolean).join(' or ')
            + (f.calendars ? ' is read' : ' are read');
        if (f.vaults || !read.length) does.push('view files' + (f.export ? ' and export copies' : ''));
        if (read.length) does.push('read ' + (f.export ? 'and export ' : '') + read.join(' and '));
        return 'Case (number given at approval) · Purpose: ' + (PURPOSES[f.purpose] || '-').toLowerCase() + ' · Legal basis: '
            + (BASES[f.legal_basis] || '-').toLowerCase() + '. ' + who + ' (auditor) can ' + does.join(', and ')
            + ' until about ' + until.toLocaleDateString(undefined, { dateStyle: 'medium' }) + '. '
            + (f.hold ? 'A legal hold keeps files deleted from your vaults' + (f.chats ? ', and messages deleted or changed,' : '')
                + ' until the case ends. ' : '')
            + (read.length ? (f.vaults ? 'Every file opened, and each time ' + times + ',' : 'Each time ' + times + ' it') : 'Every file opened')
            + ' is listed on Access to my vaults, as it happens.'
            + (f.note ? ' The auditor\'s note: “' + f.note + '”' : '');
    }

    // What else of the person found may be chosen: their chats; their calendar; of each secure room they are in, its
    // vaults (with ``rooms``: for a case, not for a hold placed on its own) and its channels.
    // ``also`` holds the chosen ones, by 'kind:id'. Where both are offered, a room's
    // channels chosen without its vaults say that a hold keeps the files the channels point at, which the case opens
    // only with the vaults.
    function alsoPicker(out, rooms, also, changed) {
        const notes = [];
        const add = (kind, id, text, label, words, count) => {
            const key = kind + ':' + id;
            const ch = check(text, also.has(key));
            ch.box.dataset.picks = key;
            ch.box.addEventListener('change', () => {
                if (ch.box.checked) also.set(key, { kind, id, label, words, count });
                else also.delete(key);
                notes.forEach((show) => show());
                changed();
            });
            return ch.label;
        };
        const who = out.owner.username;
        const nodes = [];
        if (out.chats) {
            nodes.push(add('person_chats', out.owner.id, 'Their chats · ' + plural(out.chats, 'conversation'),
                'Chats of ' + who, 'the chats of ' + who, out.chats));
        }
        if (out.calendar) {
            nodes.push(add('person_events', out.owner.id, 'Their calendar · ' + plural(out.calendar, 'event'),
                'Calendar of ' + who, 'the calendar of ' + who, out.calendar));
        }
        (out.rooms || []).forEach((r) => {
            if (!r.channels && !(rooms && r.vaults)) return;
            const name = roomLabel(r);
            const head = el('div', 'cmp-pick-room text-sm', name.charAt(0).toUpperCase() + name.slice(1) + ' · '
                + (r.role === 'admin' ? 'admin' : 'member') + ' · ' + plural(r.people, 'person', 'people') + ' · created ' + day(r.created_at));
            head.dataset.roomId = r.id;
            nodes.push(head);
            if (rooms && r.vaults) nodes.push(add('room', r.id, 'Its vaults · ' + r.vaults, 'Vaults of ' + name, '', r.vaults));
            if (r.channels) {
                nodes.push(add('room_chats', r.id, 'Its channels · ' + r.channels, 'Channels of ' + name,
                    'the channels of ' + name, r.channels));
            }
            if (rooms && r.vaults && r.channels) {
                const note = el('p', 'cmp-pick-note text-secondary text-sm',
                    'A hold keeps the files these channels point at, but the case can open them only if it also covers this room\'s vaults.');
                note.dataset.roomNote = r.id;
                const show = () => { note.hidden = !(also.has('room_chats:' + r.id) && !also.has('room:' + r.id)); };
                show();
                notes.push(show);
                nodes.push(note);
            }
        });
        return nodes;
    }

    function openNewCase(prefill) {
        if (typeof navigateToSection === 'function') {
            const sec = document.getElementById('compliance-section');
            if (!sec || !sec.classList.contains('active')) navigateToSection('compliance');
        }
        const s = sheet('cmp-new-case', 'New case', { wide: true });
        s.modal.classList.add('cmp-new-case-sheet');
        const purpose = select(Object.assign({ '': 'Choose…' }, PURPOSES), '');
        const basis = select(Object.assign({ '': 'Choose…' }, BASES), '');
        const lia = input('text', { maxlength: '255', placeholder: 'Your legitimate-interests assessment, by its reference' });
        const liaField = field('Assessment reference', lia, 'Needed with legitimate interests.');
        liaField.hidden = true;
        const art9 = check('It concerns special-category data (GDPR Art. 9)', false);
        const art9cond = select(Object.assign({ '': 'Choose the condition of Art. 9(2)…' }, ART9), '');
        const art9Field = field('Art. 9(2) condition', art9cond);
        art9Field.hidden = true;
        const art10 = check('It concerns criminal-offence data (GDPR Art. 10)', false);
        const just = input('textarea', { rows: '4', maxlength: '4000', placeholder: 'Why this access is needed, and what you look for (at least 30 characters). The approver reads it; the owners do not.' });
        const finds = !CP.admin ? null : People.choice('cmp-case-people',
            Object.assign({ closes: true, changed: () => redraw() }, ACCOUNTS));
        const named = finds ? finds.input
            : input('text', { placeholder: 'Usernames, separated by commas', autocomplete: 'off' });
        const note = input('textarea', { rows: '3', maxlength: '4000', placeholder: 'What the owners read with their notice.' });
        const preview = el('div', 'cmp-preview');
        const pickOwner = input('text', { placeholder: 'An owner\'s username', autocomplete: 'off' });
        const pickBtn = button('Find vaults', 'btn-secondary cmp-pick');
        const picked = el('div', 'cmp-picked');
        const from = input('date');
        const to = input('date');
        const days = input('number', { min: '1', max: '90', value: '14' });
        const exp = check('Allow exports (copies, in an archive)', false);
        const override = check('Open vaults with a password without it (only if this server allows it)', false);
        const hold = check('Place a legal hold with it', false);
        let holdTouched = false;
        hold.box.addEventListener('change', () => { holdTouched = true; });
        const scope = new Map();     // vault id -> {owner, label, custodian}
        (prefill.vaults || []).forEach((v) => scope.set(String(v.id), { owner: v.owner || null, label: v.label || ('Vault ' + String(v.id).slice(0, 8)) }));

        const given = Array.from(scope.keys()).join();
        const also = new Map();      // 'kind:id' -> {kind, id, label, words, count}: a room's vaults, its channels, a person's chats, their calendar
        const readIn = () => Array.from(also.values()).filter((a) => a.kind !== 'room');
        const calendarsIn = () => readIn().filter((a) => a.kind === 'person_events');
        const chatsIn = () => readIn().filter((a) => a.kind !== 'person_events');
        const vaultsIn = () => scope.size + Array.from(also.values()).filter((a) => a.kind === 'room').reduce((n, a) => n + a.count, 0);

        const sumLine = el('p', 'cmp-summary-line cmp-new-summary');
        const msg = el('div');
        function state() {
            return { purpose: purpose.value, legal_basis: basis.value, days: days.value, export: exp.box.checked,
                hold: hold.box.checked, note: note.value.trim(), vaults: vaultsIn() > 0, chats: chatsIn().length > 0,
                calendars: calendarsIn().length > 0 };
        }
        function redraw() {
            liaField.hidden = basis.value !== 'legitimate_interests';
            art9Field.hidden = !art9.box.checked;
            if (!holdTouched) hold.box.checked = ['internal_investigation', 'litigation_hold', 'regulator_request', 'security_incident'].includes(purpose.value)
                && (vaultsIn() > 0 || !readIn().length);        // a hold names a vault: chats on their own are only read
            hold.box.disabled = !vaultsIn() && readIn().length > 0;
            if (hold.box.disabled) hold.box.checked = false;
            preview.replaceChildren(el('div', 'text-tertiary text-sm', 'What the owners will read'), el('div', 'cmp-preview-text', ownerPreview(state())));
            picked.replaceChildren();
            scope.forEach((v, id) => {
                const row = el('div', 'cmp-picked-row');
                row.dataset.vaultId = id;
                row.appendChild(el('span', null, v.label + (v.owner ? ' · ' + v.owner : '')));
                const x = button('Remove', 'btn-secondary', () => { scope.delete(id); redraw(); });
                row.appendChild(x);
                picked.appendChild(row);
            });
            also.forEach((a, key) => {
                const row = el('div', 'cmp-picked-row');
                row.dataset.picked = key;
                row.appendChild(el('span', null, a.label));
                row.appendChild(button('Remove', 'btn-secondary', () => { also.delete(key); redraw(); }));
                picked.appendChild(row);
            });
            pickerBox.querySelectorAll('input[data-vault-id], input[data-picks]').forEach((b) => {
                b.checked = b.dataset.picks ? also.has(b.dataset.picks) : scope.has(b.dataset.vaultId);
            });
            if (!scope.size && !also.size) picked.appendChild(el('p', 'text-secondary text-sm', 'No vault chosen yet.'));
            Dialogs.unsaved(s.modal, also.size > 0 || Array.from(scope.keys()).join() !== given
                || !!(finds && finds.people().length));
            const asks = [];
            if (vaultsIn() || !readIn().length) asks.push('view files' + (exp.box.checked ? ' and export copies' : '') + ' in ' + plural(vaultsIn(), 'vault'));
            if (readIn().length) asks.push('read ' + (exp.box.checked ? 'and export ' : '') + readIn().map((a) => a.words).join(', and '));
            sumLine.textContent = 'The approver will read: ' + ((signedInUser() && signedInUser().username) || 'you') + ' asks to '
                + asks.join(', and to ') + ' for '
                + plural(parseInt(days.value, 10) || 14, 'day') + '. Purpose: ' + (PURPOSES[purpose.value] || '–') + '. Legal basis: '
                + (BASES[basis.value] || '–') + '.' + (hold.box.checked ? ' A legal hold starts with it.' : '');
        }
        [purpose, basis, days, note].forEach((c) => c.addEventListener('input', redraw));
        [purpose, basis].forEach((c) => c.addEventListener('change', redraw));
        [exp.box, hold.box, art9.box].forEach((c) => c.addEventListener('change', redraw));

        async function find() {
            const owner = pickOwner.value.trim();
            if (!owner) return;
            putAway();
            pickBtn.disabled = true;
            const list = el('div', 'cmp-vault-picker');
            try {
                const out = await cmp('/compliance/vault-picker?owner=' + encodeURIComponent(owner));
                if (!out.vaults.length) list.appendChild(el('p', 'text-secondary text-sm', out.owner.username + ' owns no vault.'));
                out.vaults.forEach((v) => {
                    const label = (v.name || ('Vault ' + v.id.slice(0, 8))) + ' · ' + (v.type === 'zero_knowledge' ? 'zero-knowledge' : 'standard')
                        + (v.has_password ? ' · password' : '') + ' · ' + plural(v.file_count, 'file') + ' · created ' + day(v.created_at);
                    const ch = check(label, scope.has(v.id));
                    ch.box.dataset.vaultId = v.id;
                    ch.box.addEventListener('change', () => {
                        if (ch.box.checked) scope.set(v.id, { owner: out.owner.username, label: v.name || ('Vault ' + v.id.slice(0, 8)) });
                        else scope.delete(v.id);
                        redraw();
                    });
                    list.appendChild(ch.label);
                });
                alsoPicker(out, true, also, redraw).forEach((n) => list.appendChild(n));
            } catch (e) { list.appendChild(el('div', 'alert alert-error', e.message)); }
            pickBtn.disabled = false;
            const old = s.body.querySelector('.cmp-vault-picker');
            if (old) old.replaceWith(list); else pickerBox.appendChild(list);
        }
        pickBtn.addEventListener('click', find);
        const pickRow = el('div', 'cmp-pick-row');
        pickRow.append(pickOwner, pickBtn);
        const byOwner = el('div');
        byOwner.append(pickRow);
        const putAway = findsAccount(byOwner, pickOwner, find);
        const pickerBox = el('div', 'cmp-picker-box');
        pickerBox.append(field('Vaults, chats and calendars: find them by their owner', byOwner,
            'Each search is recorded. A name shows only where you can read the vault, or are in the room, already.'));

        const grid = el('div', 'cmp-form-grid');
        grid.append(field('Purpose', purpose), field('Legal basis', basis), liaField);
        s.body.append(grid, art9.label, art9Field, art10.label, field('Justification', just),
            field('People it concerns', finds ? finds.box : named,
                'Named here, they cannot approve it, and the case is kept from them.'),
            field('Note to the owners', note), preview, pickerBox, picked);
        const grid2 = el('div', 'cmp-form-grid');
        grid2.append(field('Files from', from, 'Messages too, and events by when they take place. Days in UTC.'), field('Files to', to, 'Messages and events too. Days in UTC.'), field('Days of access', days));
        s.body.append(grid2, exp.label, override.label, hold.label, sumLine, msg);
        const send = button('Ask for approval', 'btn-primary cmp-send', async () => {
            const body = {
                purpose: purpose.value, legal_basis: basis.value, lia_reference: lia.value.trim() || null,
                special_category: art9.box.checked, art9_condition: art9.box.checked ? (art9cond.value || null) : null,
                criminal_offence: art10.box.checked, justification: just.value.trim(), owner_note: note.value.trim(),
                named_usernames: Array.from(new Set((finds ? finds.people().map((p) => p.username) : [])
                    .concat(named.value.split(',').map((x) => x.trim()).filter(Boolean)))),
                scope: Array.from(scope.keys()).map((id) => ({ kind: 'vault', target_id: id }))
                    .concat(Array.from(also.values()).map((a) => ({ kind: a.kind, target_id: a.id }))),
                access_days: parseInt(days.value, 10) || null, can_export: exp.box.checked,
                password_override: override.box.checked, hold: hold.box.checked,
            };
            if (from.value) body.files_from = from.value + 'T00:00:00Z';
            if (to.value) body.files_to = to.value + 'T23:59:59Z';
            if (!body.purpose || !body.legal_basis) { fail(problem(0, null, 'Choose the purpose and the legal basis.'), msg); return; }
            if (!body.scope.length) { fail(problem(0, null, 'Choose at least one vault, or someone\'s chats or calendar.'), msg); return; }
            send.disabled = true;
            try {
                const out = await cmp('/compliance/cases', { json: body });
                s.close();
                ok('Asked for. An independent administrator approves it; until then nothing is readable and the owners are not told.');
                CP.tab = 'cases';
                openCase(out.id);
            } catch (e) { fail(e, msg); send.disabled = false; }
        });
        s.foot.append(button('Cancel', 'btn-secondary', s.close), send);
        redraw();
        purpose.focus();
    }

    window.openNewCase = openNewCase;

    // ---- legal holds -----------------------------------------------------------------------------------------------

    function holdCard(h, after) {
        const card = el('section', 'card cmp-card cmp-hold');
        card.dataset.caseId = h.id;
        const head = el('div', 'cmp-hold-head');
        head.appendChild(el('h3', 'cmp-h', 'Legal hold' + (h.number ? ' · case ' + h.number : '')));
        head.appendChild(badge(h.status));
        card.appendChild(head);
        const standing = (h.holds || []).filter((x) => x.standing);
        card.appendChild(lines([
            ['Started by', (h.started_by || '–') + ' on ' + day(h.started_at)],
            ['Vaults', plural((h.holds || []).length, 'vault') + (standing.length !== (h.holds || []).length ? ' (' + standing.length + ' standing)' : '')],
            ['Kept so far', plural(h.kept.files, 'file') + ', ' + sizeText(h.kept.bytes) + (h.kept.folders ? ', ' + plural(h.kept.folders, 'folder') : '')
                + (h.kept.messages ? ', ' + plural(h.kept.messages, 'message') : '')
                + (h.kept.events ? ', ' + plural(h.kept.events, 'event') + ' as they were ('
                    + sizeText(h.kept.event_bytes) + ')' : '')],
            ['Chats', h.chats_of ? chatsOfText(h.chats_of) : null],
            ['Calendars', h.calendars_of ? calendarsOfText(h.calendars_of) : null],
            ['Confirm by', standing.filter((x) => x.confirm_by).map((x) => when(x.confirm_by))[0] || null],
            ['Confirmed', standing.filter((x) => x.confirmed_at).map((x) => when(x.confirmed_at) + ' by ' + (x.confirmed_by || '–'))[0] || null],
            ['Released', (h.holds || []).filter((x) => x.released_at).map((x) => when(x.released_at) + (x.purge_after ? ' · kept files deleted after ' + day(x.purge_after) : ''))[0] || null],
        ]));
        const msg = el('div');
        card.appendChild(msg);
        const bar = el('div', 'cmp-actions');
        const may = h.you_may || {};
        const run = async (fn, text) => {
            bar.querySelectorAll('button').forEach((b) => { b.disabled = true; });
            try { await fn(); ok(text); after(); } catch (e) { fail(e, msg); bar.querySelectorAll('button').forEach((b) => { b.disabled = false; }); }
        };
        const base = '/compliance/cases/' + encodeURIComponent(h.id) + '/hold/';
        if (may.confirm && may.confirm.may) bar.appendChild(button('Confirm the hold', 'btn-primary cmp-hold-confirm', () => run(() => cmp(base + 'confirm', { method: 'POST' }), 'Confirmed.')));
        if (may.review && may.review.may) bar.appendChild(button('Still needed', 'btn-secondary cmp-hold-review', () => run(() => cmp(base + 'review', { method: 'POST' }), 'Recorded.')));
        if (may.release && may.release.may) bar.appendChild(button('Release', 'btn-danger cmp-hold-release', () => run(async () => {
            const reason = await askReason('Why is the hold released? What it kept is deleted after a delay, unless the release is undone.', 'Release the hold');
            await cmp(base + 'release', { json: { reason } });
        }, 'Released.')));
        if (may.undo_release && may.undo_release.may) bar.appendChild(button('Undo the release', 'btn-secondary cmp-hold-undo', () => run(() => cmp(base + 'undo-release', { method: 'POST' }), 'The hold stands again.')));
        const why = cannot('confirm it', may.confirm) || cannot('release it', may.release);
        if (why) bar.appendChild(why);
        if (bar.children.length) card.appendChild(bar);
        return card;
    }

    function drawHolds(body, data) {
        CP.holds = data;
        const out = [];
        const off = offNotice(data.access_enabled);
        if (off) out.push(off);
        const bar = el('div', 'cmp-toolbar');
        bar.appendChild(el('p', 'text-secondary text-sm', 'A legal hold keeps what is deleted from a vault, and '
            + 'what is deleted or changed in the chats and calendars it covers, until it is released. A second '
            + 'administrator confirms it, or it lapses.'));
        bar.appendChild(button('Place a hold', 'btn-primary cmp-place-hold', () => openPlaceHold(data)));
        out.push(bar);
        if (!(data.cases || []).length) out.push(el('p', 'text-secondary cmp-empty', 'No legal holds.'));
        (data.cases || []).forEach((h) => out.push(holdCard(h, () => openList(LISTS.holds, body))));
        body.replaceChildren(...out);
    }

    function openPlaceHold(data) {
        const s = sheet('cmp-hold-sheet', 'Place a legal hold', { wide: true });
        const purpose = select(Object.assign({ '': 'Choose…' }, PURPOSES), 'litigation_hold');
        const basis = select(Object.assign({ '': 'Choose…' }, BASES), 'legal_obligation');
        const lia = input('text', { maxlength: '255' });
        const just = input('textarea', { rows: '3', maxlength: '4000', placeholder: 'Why the vaults must be preserved (at least 30 characters).' });
        const note = input('textarea', { rows: '2', maxlength: '4000', placeholder: 'What the owners read with their notice.' });
        const owner = input('text', { placeholder: 'An owner\'s username', autocomplete: 'off' });
        const chosen = new Map();
        const also = new Map();
        // Kept when another owner's vaults are listed, so no box on the screen may show them.
        const picks = () => Dialogs.unsaved(s.modal, chosen.size + also.size > 0);
        const list = el('div', 'cmp-vault-picker');
        const msg = el('div');
        const find = async () => {
            putAway();
            list.replaceChildren();
            try {
                const out = await cmp('/compliance/vault-picker?owner=' + encodeURIComponent(owner.value.trim()));
                out.vaults.forEach((v) => {
                    const ch = check((v.name || ('Vault ' + v.id.slice(0, 8))) + ' · ' + out.owner.username + ' · ' + plural(v.file_count, 'file'), chosen.has(v.id));
                    ch.box.dataset.vaultId = v.id;
                    ch.box.addEventListener('change', () => { if (ch.box.checked) chosen.set(v.id, true); else chosen.delete(v.id); picks(); });
                    list.appendChild(ch.label);
                });
                if (!out.vaults.length) list.appendChild(el('p', 'text-secondary text-sm', out.owner.username + ' owns no vault.'));
                alsoPicker(out, false, also, picks).forEach((n) => list.appendChild(n));
            } catch (e) { list.appendChild(el('div', 'alert alert-error', e.message)); }
        };
        const row = el('div', 'cmp-pick-row');
        row.append(owner, button('Find vaults', 'btn-secondary', find));
        const byOwner = el('div');
        byOwner.append(row);
        const putAway = findsAccount(byOwner, owner, find);
        const grid = el('div', 'cmp-form-grid');
        grid.append(field('Purpose', purpose), field('Legal basis', basis), field('Assessment reference', lia, 'Needed with legitimate interests.'));
        s.body.append(grid, field('Justification', just), field('Note to the owners', note),
            field('Vaults, chats and calendars: find them by their owner', byOwner,
                'A hold names at least one vault. Chats and calendars are kept only when chosen.'), list, msg);
        // The chats and the calendars chosen, each as the request names them.
        const picked = (which) => Array.from(also.values()).filter(which)
            .map((a) => ({ kind: a.kind, target_id: a.id }));
        const go = button('Place the hold', 'btn-primary cmp-hold-go', async () => {
            if (!chosen.size) { fail(problem(0, null, 'Choose at least one vault.'), msg); return; }
            go.disabled = true;
            try {
                await cmp('/compliance/holds', { json: { vault_ids: Array.from(chosen.keys()),
                    chats: picked((a) => a.kind !== 'person_events'),
                    calendars: picked((a) => a.kind === 'person_events'),
                    purpose: purpose.value, legal_basis: basis.value,
                    lia_reference: lia.value.trim() || null, justification: just.value.trim(), owner_note: note.value.trim() } });
                s.close();
                ok('Placed. Another administrator confirms it, or it lapses.');
                CP.tab = 'holds';
                renderShell();
            } catch (e) { fail(e, msg); go.disabled = false; }
        });
        s.foot.append(button('Cancel', 'btn-secondary', s.close), go);
    }

    // ---- the auditor right -------------------------------------------------------------------------------------------

    function drawAuditors(body, [data, cases]) {
        CP.grants = data.grants || [];
        // The open cases of each auditor (by username), from the cases this administrator may see.
        const open = {};
        (cases || []).filter((c) => ['pending', 'active', 'suspended'].includes(c.effective_status || c.status))
            .forEach((c) => { open[c.auditor] = (open[c.auditor] || 0) + 1; });
        const out = [];
        const off = offNotice(data.access_enabled);
        if (off) out.push(off);
        const bar = el('div', 'cmp-toolbar');
        bar.appendChild(el('p', 'text-secondary text-sm', 'The auditor right lets an account read the activity log and ask for cases. One administrator proposes it, '
            + 'a second, independent one approves it; it lasts ' + data.grant_days + ' days.' + (data.admin_may_hold ? '' : ' Administrators cannot hold it on this server.')));
        bar.appendChild(button('Propose an auditor', 'btn-primary cmp-propose', () => openPropose()));
        out.push(bar);
        if (!CP.grants.length) out.push(el('p', 'text-secondary cmp-empty', 'Nobody holds the auditor right.'));
        else {
            const t = table(['Account', 'Status', 'Proposed', 'Approved', 'Until', 'Open cases', 'Actions']);
            CP.grants.forEach((g) => {
                const tr = el('tr', 'cmp-grant-row');
                tr.dataset.grantId = g.id;
                tr.dataset.username = g.username || '';
                cell(tr, 'Account', (g.username || g.username_at_grant || '–') + (g.role ? ' · ' + g.role : ''));
                const st = cell(tr, 'Status', badge(g.status));
                if (g.suspend_reason && g.status === 'suspended') st.appendChild(el('div', 'text-tertiary text-sm', String(g.suspend_reason).replace(/_/g, ' ')));
                cell(tr, 'Proposed', (g.proposed_by || '–') + ' · ' + day(g.proposed_at));
                cell(tr, 'Approved', g.approved_at ? ((g.approved_by_operator ? 'the server\'s operator' : (g.approved_by || '–')) + ' · ' + day(g.approved_at)) : (g.lapses_at ? 'lapses ' + day(g.lapses_at) : ''));
                cell(tr, 'Until', g.expires_at ? day(g.expires_at) + (g.age_days != null ? ' (held ' + plural(g.age_days, 'day') + ')' : '') : '');
                const count = cases ? String(open[g.username] || 0) : 'Not known';
                cell(tr, 'Open cases', g.status === 'proposed' ? '' : count);
                const acts = el('div', 'cmp-row-actions');
                if (g.status === 'proposed') {
                    acts.appendChild(button('Review', g.you_may_approve ? 'btn-primary cmp-grant-review' : 'btn-secondary cmp-grant-review', () => openGrant(g.id)));
                }
                if (['proposed', 'active', 'suspended'].includes(g.status) && g.user_id) {
                    acts.appendChild(button(g.status === 'proposed' ? 'Withdraw' : 'Revoke', 'btn-danger cmp-grant-revoke', async () => {
                        try {
                            const reason = typeof showPrompt === 'function' ? await showPrompt('Why? (optional; the account and the administrators read it)', g.status === 'proposed' ? 'Withdraw the proposal' : 'Revoke the auditor right', {}) : null;
                            if (reason === null) return;
                            await cmp('/users/' + g.user_id + '/auditor', { method: 'DELETE', json: { reason: reason || null } });
                            ok('Done.');
                            openList(LISTS.auditors, body);
                        } catch (e) { fail(e); }
                    }));
                }
                cell(tr, 'Actions', acts);
                t.body.appendChild(tr);
            });
            const wrap = el('div', 'cmp-table-wrap');
            wrap.appendChild(t.table);
            out.push(wrap);
        }
        if (!cases) {
            out.push(listNotLoaded('The open cases could not be loaded.', null, () => openList(LISTS.auditors, body)));
        }
        body.replaceChildren(...out);
    }

    function openPropose() {
        const s = sheet('cmp-propose-sheet', 'Propose an auditor');
        s.body.appendChild(el('p', 'text-secondary text-sm', 'The account needs an authenticator app, a password it set itself, and no change by an administrator to its sign-in details in the last 14 days. A second administrator, independent of you and of the account, approves it.'));
        s.body.appendChild(el('p', 'text-tertiary text-sm cmp-propose-creator', 'No administrator in the line of whoever created the account (made an administrator by them, or who made them one) can approve its right or its cases. Where one administrator made all the others, have another create auditors\' accounts; otherwise only the server\'s operator can approve, on the host.'));
        const who = People.choice('cmp-propose-who', Object.assign({ closes: true, room: 1,
            changed: (count) => Dialogs.unsaved(s.modal, count > 0) }, ACCOUNTS));
        const note = input('textarea', { rows: '2', maxlength: '2000', placeholder: 'Why this account (optional; the approver reads it).' });
        const msg = el('div');
        s.body.append(field('Account', who.box), field('Note', note), msg);
        const go = button('Propose', 'btn-primary cmp-propose-go', async () => {
            go.disabled = true;
            try {
                const [person] = who.people();
                const id = person ? person.id : await accountId(who.input.value.trim());
                await cmp('/compliance/auditor-grants', { json: { user_id: id, note: note.value.trim() || null } });
                s.close();
                ok('Proposed. A second administrator approves it.');
                CP.tab = 'auditors';
                renderShell();
            } catch (e) { fail(e, msg); go.disabled = false; }
        });
        s.foot.append(button('Cancel', 'btn-secondary', s.close), go);
        who.input.focus();
    }

    // An account's id from its username, whatever its case: the administrators' directory is asked for that name
    // alone (never the whole list of accounts); an exact match is preferred when two names differ only in case.
    async function accountId(username) {
        if (!username) throw problem(0, null, 'Give the account\'s username.');
        const users = await cmp('/api/user-management/users?limit=10&username=' + encodeURIComponent(username));
        const list = Array.isArray(users) ? users : (users && (users.users || users.items)) || [];
        const found = list.find((u) => String(u.username) === username)
            || list.find((u) => String(u.username).toLowerCase() === username.toLowerCase());
        if (!found) throw problem(404, null, 'No account is called ' + username + '.');
        return found.id;
    }

    async function openGrant(grantId) {
        const s = sheet('cmp-grant-sheet', 'Proposal of the auditor right', { wide: true });
        const msg = el('div');
        let g;
        try { g = await cmp('/compliance/auditor-grants/' + encodeURIComponent(grantId)); } catch (e) { fail(e, s.body); return; }
        s.modal.dataset.grantId = g.id;
        s.body.appendChild(el('p', 'cmp-summary-line', (g.proposed_by || 'An administrator') + ' proposes the auditor right for ' + (g.username || '–')
            + ' on ' + day(g.proposed_at) + '. If approved, it lasts until about ' + day(new Date(Date.now() + 365 * 86400000).toISOString()) + '.'));
        const prov = provenanceLines(g.provenance);
        if (prov) {
            s.body.appendChild(el('h4', 'cmp-h', 'Where the account came from'));
            s.body.appendChild(lines(prov, 'cmp-provenance'));
        }
        if (g.note) s.body.append(el('h4', 'cmp-h', 'Note'), el('p', 'cmp-text', g.note));
        if (Array.isArray(g.problems) && g.problems.length) {
            s.body.appendChild(el('div', 'alert alert-warning', 'It cannot be approved now: ' + g.problems.map((p) => p.text).join(' ')));
        }
        if (g.why_not && !g.you_may_approve) s.body.appendChild(el('p', 'text-secondary text-sm cmp-why', 'You cannot approve it: ' + g.why_not.text + '.'));
        if (g.host_approval) s.body.appendChild(el('p', 'text-secondary text-sm', 'No independent administrator can approve it: only the server\'s operator can, on the host.'));
        s.body.appendChild(msg);
        const after = () => { s.close(); if (CP.tab === 'auditors' && CP.screen === 'list') renderShell(); };
        if (g.you_may_reject) {
            s.foot.appendChild(button('Turn down', 'btn-danger cmp-grant-reject', async () => {
                try {
                    const reason = await askReason('Why do you turn it down? The account and the administrators read it.', 'Turn the proposal down');
                    await cmp('/compliance/auditor-grants/' + g.id + '/reject', { json: { reason } });
                    ok('Turned down.');
                    after();
                } catch (e) { fail(e, msg); }
            }));
        }
        if (g.you_may_approve) {
            s.foot.appendChild(button('Approve', 'btn-primary cmp-grant-approve', async () => {
                try {
                    await cmp('/compliance/auditor-grants/' + g.id + '/approve', { method: 'POST' });
                    ok('Approved: ' + (g.username || 'the account') + ' holds the auditor right.');
                    after();
                } catch (e) { fail(e, msg); }
            }));
        }
        s.foot.appendChild(button('Close', 'btn-secondary', s.close));
    }

    function drawMyRight(body, me) {
        const g = me && me.grant;
        CP.me = g || null;
        if (!g) { body.replaceChildren(el('p', 'text-secondary', 'You do not hold the auditor right.')); return; }
        const out = [lines([
            ['Status', badge(g.status)],
            ['Proposed by', g.proposed_by],
            ['Approved by', g.approved_by ? g.approved_by + ' on ' + day(g.approved_at) : null],
            ['Until', g.expires_at ? day(g.expires_at) : null],
            ['Now', g.live ? 'In force: you can read the activity log and ask for cases.' : (g.reason_text || 'Not in force.')],
        ], 'cmp-my-right')];
        if (g.may_reconfirm) {
            const msg = el('div');
            out.push(button('Confirm my auditor right again', 'btn-primary cmp-reconfirm', async () => {
                try {
                    await cmp('/compliance/auditor-grants/' + g.id + '/reconfirm', { method: 'POST' });
                    ok('Confirmed: your auditor right is in force again.');
                    await refreshStanding();
                    renderShell();
                } catch (e) { fail(e, msg); }
            }), msg);
        } else if (g.reconfirm_problem) {
            out.push(el('p', 'text-secondary text-sm', g.reconfirm_problem.text));
        }
        body.replaceChildren(...out);
    }

    // ---- a case's workspace ------------------------------------------------------------------------------------------

    let WS = null;

    function stopWorkspace() {
        if (!WS) return;
        if (WS.url) { try { URL.revokeObjectURL(WS.url); } catch (_) { /* gone */ } }
        if (WS.abort) { try { WS.abort.abort(); } catch (_) { /* done */ } }
        document.removeEventListener('keydown', WS.keys);
        window.removeEventListener('resize', WS.resize);
        WS = null;
    }

    async function openWorkspace(caseId) {
        stopWorkspace();
        CP.screen = 'workspace';
        CP.caseId = caseId;
        const r = root();
        if (!r) return;
        r.replaceChildren(el('p', 'text-secondary', 'Opening the case…'));
        let c, vaults;
        try {
            c = await cmp('/compliance/cases/' + encodeURIComponent(caseId));
            vaults = (await cmp('/compliance/cases/' + encodeURIComponent(caseId) + '/tree', { headers: caseUnlockHeader(caseId) })).vaults || [];
        } catch (e) {
            r.replaceChildren(back('The case', () => openCase(caseId)));
            fail(e, r.appendChild(el('div')));
            return;
        }
        WS = { c, vaults, items: [], index: -1, vault: null, folder: null, path: [], tab: 'files', screen: 'list',
            url: null, abort: null, keys: null, resize: null, seq: 0 };
        drawWorkspace();
        WS.keys = (e) => onKeys(e);
        WS.resize = () => layoutWorkspace();
        document.addEventListener('keydown', WS.keys);
        window.addEventListener('resize', WS.resize);
        const first = vaults.find((v) => v.exists && !v.refused) || vaults[0];
        if (first) openFolder(first.vault_id, null);
    }

    window.openCaseWorkspace = openWorkspace;

    function layoutWorkspace() {
        const ws = document.querySelector('.cmp-ws');
        if (!ws || !WS) return;
        const narrow = ws.clientWidth < 760;
        ws.classList.toggle('cmp-ws-phone', narrow);
        ws.dataset.screen = narrow ? WS.screen : 'all';
    }

    function setScreen(screen) {
        if (!WS) return;
        WS.screen = screen;
        layoutWorkspace();
    }

    function drawWorkspace() {
        const r = root();
        const c = WS.c;
        const ws = el('div', 'cmp-ws');
        ws.dataset.caseId = c.id;
        const head = el('div', 'cmp-ws-head');
        head.appendChild(back('The case', () => openCase(c.id)));
        head.appendChild(el('strong', 'cmp-ws-number', 'Case ' + (c.number || '')));
        head.appendChild(badge(c.effective_status || c.status));
        head.appendChild(el('span', 'cmp-ends', untilText(c.access_ends_at)));
        if (c.owners_told && c.owners_told.at) {
            head.appendChild(el('span', 'cmp-told text-secondary', 'Owner notified ' + when(c.owners_told.at) + ' · app ✓ · email '
                + ({ sent: '✓', queued: 'queued', retrying: 'retrying', failed: 'failed', no_email_address: 'no address' }[c.owners_told.email] || '–')));
        }
        const tools = el('div', 'cmp-ws-tools');
        const tabFiles = button('Files', 'btn-secondary cmp-ws-tab', () => switchTab('files'), { 'data-tab': 'files' });
        const tabLog = button('Case log', 'btn-secondary cmp-ws-tab', () => switchTab('log'), { 'data-tab': 'log' });
        if (WS.vaults.length || !(c.chats || c.calendars)) tools.appendChild(tabFiles);
        if (c.chats) tools.appendChild(button('Chats', 'btn-secondary cmp-ws-tab', () => switchTab('chats'), { 'data-tab': 'chats' }));
        if (c.calendars) tools.appendChild(button('Calendars', 'btn-secondary cmp-ws-tab', () => switchTab('calendars'), { 'data-tab': 'calendars' }));
        tools.appendChild(tabLog);
        if (c.can_export) tools.appendChild(button('Export…', 'btn-secondary cmp-ws-export', () => openExport()));
        if (c.you_may && c.you_may.close && c.you_may.close.may) {
            tools.appendChild(button('Close the case', 'btn-danger cmp-ws-close', async () => {
                try {
                    const reason = await askReason('Why is the case closed? Its legal holds are released with it.', 'Close the case');
                    await cmp('/compliance/cases/' + c.id + '/close', { json: { reason } });
                    ok('Closed. ' + toldOnes(c) + ' have been told.');
                    openCase(c.id);
                } catch (e) { fail(e); }
            }));
        }
        head.appendChild(tools);
        ws.appendChild(head);

        const main = el('div', 'cmp-ws-main');
        const tree = el('nav', 'cmp-ws-tree');
        tree.setAttribute('aria-label', 'The case\'s vaults');
        const files = el('section', 'cmp-ws-files');
        files.setAttribute('aria-label', 'Files');
        const viewer = el('section', 'cmp-ws-viewer');
        viewer.setAttribute('aria-label', 'File');
        const log = el('section', 'cmp-ws-log');
        log.hidden = true;
        const chats = el('section', 'cmp-ws-chats');
        chats.setAttribute('aria-label', 'Chats');
        chats.hidden = true;
        const calendars = el('section', 'cmp-ws-calendars');
        calendars.setAttribute('aria-label', 'Calendars');
        calendars.hidden = true;
        main.append(tree, files, viewer, chats, calendars, log);
        ws.appendChild(main);
        r.replaceChildren(ws);
        drawTree();
        drawFiles();
        drawViewer(null);
        layoutWorkspace();
        if ((c.chats || c.calendars) && !WS.vaults.length) switchTab(c.chats ? 'chats' : 'calendars');
    }

    function switchTab(tab) {
        if (!WS) return;
        WS.tab = tab;
        const ws = document.querySelector('.cmp-ws');
        ws.querySelectorAll('.cmp-ws-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
        ws.querySelector('.cmp-ws-log').hidden = tab !== 'log';
        ws.querySelector('.cmp-ws-chats').hidden = tab !== 'chats';
        ws.querySelector('.cmp-ws-calendars').hidden = tab !== 'calendars';
        ['.cmp-ws-tree', '.cmp-ws-files', '.cmp-ws-viewer'].forEach((s) => { ws.querySelector(s).hidden = tab !== 'files'; });
        if (tab === 'log') loadLog();
        if (tab === 'chats' && !WS.chats) loadChats();
        if (tab === 'calendars' && !WS.calendars) loadCalendars();
    }

    function drawTree() {
        const tree = document.querySelector('.cmp-ws-tree');
        if (!tree || !WS) return;
        const out = [];
        WS.vaults.forEach((v) => {
            const node = el('div', 'cmp-tree-vault' + (WS.vault === v.vault_id ? ' active' : ''));
            node.dataset.vaultId = v.vault_id;
            const name = v.name || (v.zero_knowledge ? 'Zero-knowledge vault' : 'Vault ' + v.vault_id.slice(0, 8));
            const b = button(name, 'btn-link cmp-tree-btn', () => openFolder(v.vault_id, null));
            node.appendChild(b);
            const facts = [];
            if (!v.exists) facts.push('deleted');
            if (v.zero_knowledge) facts.push('zero-knowledge: contents and names cannot be opened');
            if (v.locked) facts.push('password needed');
            if (v.password_override) facts.push('opened without its password');
            if (v.file_count != null) facts.push(plural(v.file_count, 'file'));
            node.appendChild(el('div', 'text-tertiary text-sm', facts.join(' · ')));
            if (v.locked && !v.zero_knowledge) node.appendChild(unlockInline(v));
            out.push(node);
        });
        tree.replaceChildren(...out);
    }

    function unlockInline(v) {
        const form = el('form', 'cmp-unlock');
        const pw = input('password', { placeholder: 'Vault password', autocomplete: 'off', 'aria-label': 'Vault password' });
        const go = el('button', 'btn btn-sm btn-primary', 'Unlock');
        go.type = 'submit';
        const msg = el('small', 'text-tertiary', 'For 15 minutes, in this case.');
        form.append(pw, go, msg);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            go.disabled = true;
            try {
                await unlockCaseVault(WS.c.id, v.vault_id, pw.value);
                pw.value = '';
                const out = await cmp('/compliance/cases/' + WS.c.id + '/tree', { headers: caseUnlockHeader(WS.c.id) });
                WS.vaults = out.vaults || WS.vaults;
                drawTree();
                openFolder(v.vault_id, null);
            } catch (err) { msg.textContent = err.message; go.disabled = false; }
        });
        return form;
    }

    async function openFolder(vaultId, folderId) {
        if (!WS) return;
        const seq = ++WS.seq;
        WS.vault = vaultId;
        WS.folder = folderId;
        drawTree();
        const files = document.querySelector('.cmp-ws-files');
        if (files) files.replaceChildren(el('p', 'text-secondary', 'Loading…'));
        let out;
        try {
            out = await cmp('/compliance/cases/' + WS.c.id + '/tree?vault_id=' + encodeURIComponent(vaultId)
                + (folderId ? '&folder_id=' + encodeURIComponent(folderId) : ''), { headers: caseUnlockHeader(WS.c.id) });
        } catch (e) {
            if (WS && seq === WS.seq && files) fail(e, files);
            return;
        }
        if (!WS || seq !== WS.seq) return;
        WS.listing = out;
        WS.items = (out.entries || []).filter((x) => x.kind === 'file');
        WS.folders = (out.entries || []).filter((x) => x.kind === 'folder');
        WS.path = out.path || [];
        WS.index = -1;
        drawFiles();
    }

    function fileLabel(f) {
        if (f.name) return f.name;
        return WS && WS.listing && WS.listing.vault && WS.listing.vault.zero_knowledge ? 'Name sealed (zero-knowledge)' : 'Name hidden until the vault is unlocked';
    }

    function drawFiles() {
        const box = document.querySelector('.cmp-ws-files');
        if (!box || !WS) return;
        const out = [];
        const search = el('form', 'cmp-ws-search');
        const q = input('search', { placeholder: 'Search file names in the case', maxlength: '255', 'aria-label': 'Search file names' });
        search.append(q);
        search.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!q.value.trim()) return;
            try {
                const res = await cmp('/compliance/cases/' + WS.c.id + '/search', { json: { q: q.value.trim() }, headers: caseUnlockHeader(WS.c.id) });
                WS.items = res.results || [];
                WS.folders = [];
                WS.index = -1;
                WS.searched = { q: q.value.trim(), truncated: res.truncated, notSearched: (res.vaults_not_searched || []).length };
                drawFiles();
            } catch (err) { fail(err); }
        });
        out.push(search);
        if (WS.searched && WS.searched.chat) {
            out.push(el('p', 'text-secondary text-sm cmp-ws-searched', 'Sent in a chat.'));
            out.push(button('Back to the chat', 'btn-secondary cmp-back-to-chat', () => {
                WS.searched = null;
                setScreen('list');
                switchTab('chats');
                if (WS.vault) openFolder(WS.vault, WS.folder);
            }));
        } else if (WS.searched) {
            out.push(el('p', 'text-secondary text-sm cmp-ws-searched', plural(WS.items.length, 'file') + ' named “' + WS.searched.q + '…”'
                + (WS.searched.truncated ? ' (only the newest names were read)' : '') + (WS.searched.notSearched ? '; ' + plural(WS.searched.notSearched, 'vault') + ' not searched (names sealed or locked)' : '') + '.'));
            out.push(button('Back to the folders', 'btn-secondary', () => { WS.searched = null; openFolder(WS.vault, WS.folder); }));
        } else {
            const crumbs = el('div', 'cmp-ws-crumbs');
            crumbs.appendChild(button('Root', 'btn-link', () => openFolder(WS.vault, null)));
            (WS.path || []).forEach((p) => {
                crumbs.appendChild(el('span', 'text-tertiary', ' / '));
                crumbs.appendChild(button(p.name || 'Folder', 'btn-link', () => openFolder(WS.vault, p.id)));
            });
            out.push(crumbs);
            (WS.folders || []).forEach((f) => {
                const row = el('div', 'cmp-folder-row');
                row.dataset.folderId = f.id;
                const open = button((f.name || 'Folder') + (f.status === 'deleted_kept' ? ' (deleted, kept)' : ''), 'btn-link', () => openFolder(WS.vault, f.id));
                open.prepend(icon('folder'));
                row.appendChild(open);
                out.push(row);
            });
        }
        const t = table(['Name', 'Size', 'Uploaded', 'By', 'Status'], 'cmp-files-table');
        WS.items.forEach((f, i) => {
            const tr = el('tr', 'cmp-file-row' + (i === WS.index ? ' selected' : ''));
            tr.dataset.fileId = f.id;
            tr.tabIndex = -1;
            cell(tr, 'Name', fileLabel(f));
            cell(tr, 'Size', sizeText(f.size));
            cell(tr, 'Uploaded', day(f.uploaded_at));
            cell(tr, 'By', f.uploaded_by || '–');
            cell(tr, 'Status', FILE_STATUS[f.status] || f.status || '');
            tr.addEventListener('click', () => pickFile(i));
            t.body.appendChild(tr);
        });
        if (!WS.items.length) out.push(el('p', 'text-secondary text-sm cmp-empty', WS.searched ? 'No file matches.' : 'No files here.'));
        else {
            const wrap = el('div', 'cmp-table-wrap');
            wrap.appendChild(t.table);
            out.push(wrap);
            out.push(el('p', 'text-tertiary text-sm cmp-keys', 'Up and down, or j and k, move through the files.'));
        }
        box.replaceChildren(...out);
    }

    function pickFile(i) {
        if (!WS || i < 0 || i >= WS.items.length) return;
        WS.index = i;
        document.querySelectorAll('.cmp-file-row').forEach((tr, n) => tr.classList.toggle('selected', n === i));
        const row = document.querySelectorAll('.cmp-file-row')[i];
        if (row) { row.focus({ preventScroll: true }); row.scrollIntoView({ block: 'nearest' }); }
        setScreen('file');
        drawViewer(WS.items[i]);
    }

    function onKeys(e) {
        if (!WS || WS.tab !== 'files' || CP.screen !== 'workspace') return;
        const t = e.target;
        if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
        if (document.querySelector('.modal.active')) return;
        const sec = document.getElementById('compliance-section');
        if (!sec || !sec.classList.contains('active')) return;
        if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); pickFile(Math.min(WS.items.length - 1, WS.index + 1)); }
        else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); pickFile(Math.max(0, WS.index - 1)); }
        else if (e.key === 'Escape' && WS.screen === 'file') { setScreen('list'); }
    }

    // The type a picture, video or sound is shown under: the answer's type only when it is plainly of that kind and
    // nothing a browser could run as a page (no SVG, XML or HTML), else a type no browser opens as a page. The
    // address of what is shown can be opened in a tab of its own, with the vault's origin.
    function viewerBlobType(kind, type) {
        const t = String(type || '').split(';')[0].trim().toLowerCase();
        return t.startsWith(kind + '/') && /^[a-z]+\/[a-z0-9.+-]+$/.test(t) && !/svg|xml|html/.test(t)
            ? t : 'application/octet-stream';
    }

    const VIEWER_TEXT_EXT = /^(txt|md|json|csv|log|xml|ya?ml|ini|cfg|conf|py|js|ts|css|html?|sh|sql)$/;

    // Whether a file is drawn as text. The server answers every type a browser would run as plain text, so the
    // answer's type says nothing of whether the bytes are text: a WebAssembly module, a web bundle and every
    // multipart type are not, and the file's stored type decides those before the answer's type or its name can.
    function viewerShowsText(stored, type, ext, size) {
        const s = String(stored || '').split(';')[0].trim().toLowerCase();
        if (s === 'application/wasm' || s === 'application/webbundle' || s.startsWith('multipart/')) return false;
        return type.startsWith('text/') || size < 2 * 1024 * 1024 && VIEWER_TEXT_EXT.test(ext);
    }

    function watermark(box) {
        const who = (signedInUser() && signedInUser().username) || '';
        const mark = el('div', 'cmp-watermark');
        mark.setAttribute('aria-hidden', 'true');
        const text = 'Case ' + (WS.c.number || '') + ' · ' + who + ' · ' + new Date().toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' });
        for (let i = 0; i < 12; i++) mark.appendChild(el('span', null, text));
        box.appendChild(mark);
    }

    const PREVIEW_MAX = 256 * 1024 * 1024;

    async function drawViewer(f) {
        const box = document.querySelector('.cmp-ws-viewer');
        if (!box || !WS) return;
        if (WS.url) { try { URL.revokeObjectURL(WS.url); } catch (_) { /* gone */ } WS.url = null; }
        if (WS.abort) { try { WS.abort.abort(); } catch (_) { /* done */ } WS.abort = null; }
        const nav = el('div', 'cmp-viewer-nav');
        nav.append(button('← List', 'btn-secondary cmp-viewer-back', () => setScreen('list')),
            button('Previous', 'btn-secondary cmp-viewer-prev', () => pickFile(Math.max(0, WS.index - 1))),
            button('Next', 'btn-secondary cmp-viewer-next', () => pickFile(Math.min(WS.items.length - 1, WS.index + 1))));
        if (!f) { box.replaceChildren(el('p', 'text-secondary cmp-viewer-empty', 'Choose a file. Opening one is recorded, and its owner sees it on their page.')); return; }
        const meta = lines([
            ['Name', fileLabel(f)], ['Size', sizeText(f.size)], ['Uploaded', when(f.uploaded_at) + (f.uploaded_by ? ' by ' + f.uploaded_by : '')],
            ['Changed', f.changed_at && f.changed_at !== f.uploaded_at ? when(f.changed_at) + (f.changed_by ? ' by ' + f.changed_by : '') : null],
            ['Status', FILE_STATUS[f.status] || f.status], ['Kept since', f.kept_at ? when(f.kept_at) : null],
        ], 'cmp-viewer-meta');
        const stage = el('div', 'cmp-viewer-stage');
        box.replaceChildren(nav, meta, stage);
        box.dataset.fileId = f.id;
        const vault = WS.vaults.find((v) => v.vault_id === f.vault_id) || (WS.listing && WS.listing.vault) || {};
        if (vault.zero_knowledge) { stage.appendChild(el('p', 'cmp-viewer-why', 'This vault is zero-knowledge: the server cannot open its files, so no case can.')); return; }
        if (f.has_password && !(WS.c.password_override)) { stage.appendChild(el('p', 'cmp-viewer-why', 'This file has a password of its own: it cannot be opened in this case.')); return; }
        if ((f.size || 0) > PREVIEW_MAX) { stage.appendChild(el('p', 'cmp-viewer-why', 'Too large to show here. Export it to keep a copy.')); return; }
        const seq = ++WS.seq;
        const ctl = new AbortController();
        WS.abort = ctl;
        stage.appendChild(el('p', 'text-secondary', 'Opening…'));
        let resp;
        try {
            resp = await cmp('/compliance/cases/' + WS.c.id + '/files/' + f.id + '/content', { raw: true, headers: caseUnlockHeader(WS.c.id), signal: ctl.signal });
        } catch (e) {
            if (!WS || seq !== WS.seq || e.name === 'AbortError') return;
            stage.replaceChildren(el('div', 'alert alert-error cmp-viewer-error', e.message));
            return;
        }
        const type = (resp.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
        const ext = String(f.name || '').split('.').pop().toLowerCase();
        let blob;
        try { blob = await previewInMemory(resp); } catch (e) { if (WS && seq === WS.seq && e.name !== 'AbortError') stage.replaceChildren(el('div', 'alert alert-error', 'The file could not be read.')); return; }
        if (!WS || seq !== WS.seq) return;
        stage.replaceChildren();
        const isPdf = type === 'application/pdf' || ext === 'pdf';
        if (type.startsWith('image/') && type !== 'image/svg+xml') {
            WS.url = URL.createObjectURL(new Blob([blob], { type: viewerBlobType('image', type) }));
            const img = el('img', 'cmp-viewer-img');
            img.alt = fileLabel(f);
            img.src = WS.url;
            stage.appendChild(img);
        } else if (isPdf) {
            const ws = WS;
            const shown = () => WS === ws && seq === WS.seq;
            const wait = el('p', 'text-secondary', 'Opening…');
            stage.appendChild(wait);
            // Not to keep: a copy leaves the case through an export, which is recorded.
            const pdf = await pdfPreview(blob, fileLabel(f), 'Export it to keep a copy.', false, { shown });
            if (!shown()) {
                if (pdf.url) URL.revokeObjectURL(pdf.url);
                return;
            }
            wait.remove();
            WS.url = pdf.url;
            pdf.node.classList.add(pdf.node.tagName === 'IFRAME' ? 'cmp-viewer-frame' : 'cmp-viewer-why');
            stage.appendChild(pdf.node);
        } else if (type.startsWith('video/') || type.startsWith('audio/')) {
            WS.url = URL.createObjectURL(new Blob([blob], { type: viewerBlobType(type.startsWith('video/') ? 'video' : 'audio', type) }));
            const media = el(type.startsWith('video/') ? 'video' : 'audio', 'cmp-viewer-media');
            media.controls = true;
            media.src = WS.url;
            stage.appendChild(media);
        } else if (viewerShowsText(f.mime_type, type, ext, blob.size)) {
            const text = await blob.slice(0, 2 * 1024 * 1024).text();
            const pre = el('pre', 'cmp-viewer-text', text);
            stage.appendChild(pre);
            if (blob.size > 2 * 1024 * 1024) stage.appendChild(el('p', 'text-secondary text-sm', 'Showing the first 2 MB.'));
        } else {
            stage.appendChild(el('p', 'cmp-viewer-why', 'No preview for this kind of file. Export it to keep a copy.'));
        }
        watermark(stage);
    }

    // ---- the case's chats --------------------------------------------------------------------------------------------

    const CHAT_SAYS = {
        created: (w, n, t) => w + ' started the group “' + t + '”', renamed: (w, n, t) => w + ' named the group “' + t + '”',
        added: (w, n) => w + ' added ' + n, left: (w) => w + ' left',
        removed: (w, n, t, c, s) => (s.actor ? w + ' removed ' + n : n + ' was taken out'),
        room_closed: (w) => w + ' closed the room', call: (w) => w + ' called',
        group_call: (w, n, t, c) => w + ' started a group ' + (c.kind === 'video' ? 'video ' : '') + 'call, '
            + (c.started_at ? 'from ' + when(c.started_at) + ', ' : '') + Math.round((c.seconds || 0) / 60) + ' min, '
            + (c.people === 1 ? '1 person' : (c.people || 0) + ' people'),
        room_taken_over: (w) => w + ', an administrator, made themselves an admin of the room',
        room_handed_over: (w, n) => w + ', an administrator, handed the room over to ' + n,
    };
    const LATEST = Number.MAX_SAFE_INTEGER;      // before any message there can be: the last page

    function chatName(c) {
        return c.title || c.room || (c.people || []).map((p) => p.username || 'a deleted account').join(', ') || 'Conversation';
    }

    function chatFacts(c) {
        const kind = c.kind === 'channel' ? 'channel' + (c.room && c.title ? ' of ' + c.room : '') : (c.kind === 'group' ? 'group' : 'direct messages');
        return kind + ' · ' + plural(c.messages, 'message') + (c.last ? ' · ' + day(c.first) + ' to ' + day(c.last) : '')
            + (c.deleted ? ' · deleted, kept' : '');
    }

    async function loadChats() {
        const box = document.querySelector('.cmp-ws-chats');
        if (!box || !WS) return;
        const ws = WS;
        box.replaceChildren(el('p', 'text-secondary', 'Loading the conversations…'));
        let out;
        try { out = await cmp('/compliance/cases/' + ws.c.id + '/chats'); } catch (e) { if (WS === ws) fail(e, box); return; }
        if (WS !== ws) return;
        ws.chats = out.chats || [];
        const list = el('nav', 'cmp-chat-list');
        list.setAttribute('aria-label', 'Conversations');
        ws.chats.forEach((c) => {
            const b = button('', 'btn-link cmp-chat-item', () => openChat(c));
            b.dataset.chatId = c.id;
            b.append(el('strong', null, chatName(c)), el('span', 'text-tertiary text-sm', chatFacts(c)));
            list.appendChild(b);
        });
        if (!ws.chats.length) list.appendChild(el('p', 'text-secondary text-sm cmp-empty', 'No conversations.'));
        const pane = el('div', 'cmp-chat-read');
        pane.appendChild(el('p', 'text-secondary', 'Choose a conversation. Reading it is recorded, and the people whose chats they are see it on their page.'));
        box.replaceChildren(list, pane);
        box.dataset.reading = '';
    }

    function openChat(c, latest) {
        const box = document.querySelector('.cmp-ws-chats');
        if (!box || !WS) return;
        const ws = WS;
        const seq = ws.chatSeq = (ws.chatSeq || 0) + 1;
        const base = '/compliance/cases/' + ws.c.id + '/chats/' + encodeURIComponent(c.id);
        box.dataset.reading = c.id;
        box.querySelectorAll('.cmp-chat-item').forEach((b) => b.classList.toggle('active', b.dataset.chatId === c.id));
        const head = el('div', 'cmp-chat-head');
        head.append(button('← Conversations', 'btn-secondary cmp-chat-back', () => { box.dataset.reading = ''; }),
            el('strong', null, chatName(c)), button('From the start', 'btn-secondary cmp-chat-first', () => openChat(c)),
            button('Latest', 'btn-secondary cmp-chat-latest', () => openChat(c, true)));
        const who = el('p', 'text-secondary text-sm cmp-chat-people', 'In it: '
            + (c.people || []).map((p) => (p.username || 'a deleted account') + (p.left ? ' (left)' : '')).join(', '));
        who.hidden = !c.title && !c.room && !(c.people || []).some((p) => p.left);      // its name says who is in it
        const older = button('Earlier messages', 'btn-secondary cmp-chat-older', () => more(true));
        const newer = button('Later messages', 'btn-secondary cmp-chat-newer', () => more(false));
        older.hidden = newer.hidden = true;
        const rows = el('div', 'cmp-chat-rows');
        const stage = el('div', 'cmp-chat-stage');
        const msg = el('div');
        stage.append(older, rows, newer);
        box.querySelector('.cmp-chat-read').replaceChildren(head, who, msg, stage);
        let first = 0, last = 0;
        async function more(back, query) {
            older.disabled = newer.disabled = true;
            let out;
            try { out = await cmp(base + '?' + (query || (back ? 'before=' + first : 'after=' + last))); }
            catch (e) {
                if (WS === ws && ws.chatSeq === seq) { fail(e, msg); older.disabled = newer.disabled = false; }
                return;
            }
            if (WS !== ws || ws.chatSeq !== seq) return;
            msg.replaceChildren();
            older.disabled = newer.disabled = false;
            const got = out.messages || [];
            if (back) rows.prepend(...got.map(chatMessage)); else rows.append(...got.map(chatMessage));
            if (got.length) {
                if (back || !first) first = got[0].seq;
                if (!back || !last) last = got[got.length - 1].seq;
            }
            if (back) older.hidden = !out.more_before; else newer.hidden = !out.more_after;
            if (!rows.children.length) rows.appendChild(el('p', 'text-secondary text-sm', 'No messages the case can read.'));
            if (query) watermark(stage);
            if (query && latest && rows.lastElementChild) rows.lastElementChild.scrollIntoView({ block: 'nearest' });
        }
        more(!!latest, latest ? 'before=' + LATEST : 'after=0');
    }

    function chatMessage(m) {
        const row = el('div', 'cmp-chat-msg' + (m.removed_at || m.deleted_at ? ' is-removed' : ''));
        row.dataset.messageId = m.id;
        const name = (w) => (w && w.username) || 'a deleted account';
        if (m.kind !== 'text') {
            const s = m.system || {};
            const says = Object.prototype.hasOwnProperty.call(CHAT_SAYS, s.event) ? CHAT_SAYS[s.event] : null;
            row.classList.add('is-system');
            row.textContent = when(m.at) + ' · ' + (says
                ? says(s.actor_name || 'Someone', (s.targets || []).map(name).join(', '), s.title || '', s.call || {},
                    s)
                : 'The conversation changed');
            return row;
        }
        const head = el('div', 'cmp-chat-who');
        head.append(el('strong', null, name(m.sender)), el('span', 'text-tertiary text-sm', ' ' + when(m.at)));
        const marks = [];
        if (m.deleted_at) marks.push('deleted for everyone ' + when(m.deleted_at));
        else if (m.removed_at) marks.push('removed ' + when(m.removed_at));
        if (m.edited_at) marks.push('changed ' + when(m.edited_at));
        if (marks.length) head.appendChild(el('span', 'cmp-chat-mark text-sm', marks.join(' · ')));
        row.appendChild(head);
        if (m.text_gone) row.appendChild(el('div', 'text-secondary', 'Deleted before a legal hold: what it said was not kept.'));
        else if (m.text) row.appendChild(el('div', 'cmp-chat-text', m.text));
        (m.earlier || []).forEach((t) => {
            const was = el('div', 'cmp-chat-was text-sm');
            was.append(el('span', 'text-tertiary', 'Until ' + when(t.until) + ': '), el('span', 'cmp-chat-text', t.text || ''));
            row.appendChild(was);
        });
        (m.files || []).forEach((f) => {
            const line = el('div', 'cmp-chat-file text-sm');
            line.appendChild(f.file_id ? button(f.name || 'File', 'btn-link cmp-chat-open-file', () => openChatFile(f, m))
                : el('span', null, f.name || 'File'));
            line.appendChild(el('span', 'text-tertiary', ' ' + sizeText(f.size) + chatFileNote(f)));
            row.appendChild(line);
        });
        return row;
    }

    // Why a file sent in a chat is not opened here, as the server words it (outside the case's dates, outside its
    // folders, not in a vault it covers), or plainly "Not opened" for a file that is no longer there.
    function chatFileNote(f) {
        if (f.file_id) return '';
        return ' · ' + (f.not_opened || 'Not opened');
    }

    // A file sent in a chat whose vault the case covers, in the same viewer as the case's other files.
    function openChatFile(f, m) {
        WS.searched = { chat: true };
        WS.seq++;                      // a folder still loading does not take the file's place
        WS.items = [{ id: f.file_id, vault_id: f.vault_id, name: f.name, size: f.size, mime_type: f.mime, uploaded_at: m.at,
            uploaded_by: m.sender && m.sender.username }];
        WS.folders = [];
        switchTab('files');
        drawFiles();
        pickFile(0);
    }

    // ---- the case's calendars ----------------------------------------------------------------------------------------

    const ANSWERS = { yes: 'yes', no: 'no', maybe: 'maybe' };
    const TAKES_PLACE = 0;                       // a time of an event; any other is left out, or an event of its own
    const TIMES_SHOWN = 10;

    const monthStart = (m) => Date.UTC(Math.floor(m / 100), m % 100 - 1, 1);
    const monthName = (m) => new Date(monthStart(m)).toLocaleDateString(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' });

    // A time, [first second, last, …], in words. Whole days are kept as days of UTC, whoever reads them.
    function timeText(time, allDay) {
        const from = new Date(time[0] * 1000), to = new Date((allDay ? time[1] - 1 : time[1]) * 1000);
        if (allDay) {
            const d = (x) => x.toLocaleDateString(undefined, { dateStyle: 'medium', timeZone: 'UTC' });
            return d(from) + (d(to) === d(from) ? '' : ' to ' + d(to)) + ', all day';
        }
        const same = from.toDateString() === to.toDateString();
        return when(from.toISOString()) + ' to '
            + (same ? to.toLocaleTimeString(undefined, { timeStyle: 'short' }) : when(to.toISOString()));
    }

    function calendarFacts(p) {
        return [plural(p.events, 'event'), p.moved && p.moved + ' moved since', p.changed && p.changed + ' changed since',
            p.deleted && p.deleted + ' deleted since', p.unknown && p.unknown + ' changed or deleted, not known when they were']
            .filter(Boolean).join(' · ');
    }

    async function loadCalendars() {
        const box = document.querySelector('.cmp-ws-calendars');
        if (!box || !WS) return;
        const ws = WS;
        box.replaceChildren(el('p', 'text-secondary', 'Loading the calendars…'));
        let out;
        try { out = await cmp('/compliance/cases/' + ws.c.id + '/calendars', { waits: true }); } catch (e) { if (WS === ws) fail(e, box); return; }
        if (WS !== ws) return;
        ws.calendars = out.calendars || [];
        const list = el('nav', 'cmp-chat-list');
        list.setAttribute('aria-label', 'Whose calendar');
        ws.calendars.forEach((p) => {
            const b = button('', 'btn-link cmp-chat-item cmp-calendar-item', () => openCalendar(p));
            b.dataset.personId = p.id;
            b.append(el('strong', null, p.username || 'a deleted account'), el('span', 'text-tertiary text-sm', calendarFacts(p)));
            list.appendChild(b);
        });
        if (!ws.calendars.length) list.appendChild(el('p', 'text-secondary text-sm cmp-empty', 'No calendars.'));
        const pane = el('div', 'cmp-chat-read cmp-calendar-read');
        pane.appendChild(el('p', 'text-secondary', 'Choose a calendar. Reading it is recorded, and the person whose calendar it is sees it on their page.'));
        box.replaceChildren(list, pane);
        box.dataset.reading = '';
    }

    // One person's calendar, a month at a time: this month where something is in it, else the last one before it.
    function openCalendar(p) {
        const box = document.querySelector('.cmp-ws-calendars');
        if (!box || !WS) return;
        box.dataset.reading = p.id;
        box.querySelectorAll('.cmp-calendar-item').forEach((b) => b.classList.toggle('active', b.dataset.personId === p.id));
        const head = el('div', 'cmp-chat-head');
        head.append(button('← Calendars', 'btn-secondary cmp-chat-back', () => { box.dataset.reading = ''; }),
            el('strong', null, p.username || 'a deleted account'));
        const pane = box.querySelector('.cmp-calendar-read');
        const missing = [];
        const were = (n) => (n === 1 ? 'One event was' : n + ' events were');
        if (p.changed) missing.push(were(p.changed) + ' changed after they left it, or as they were taken out: what it says now they never saw, so it is not shown.');
        if (p.deleted) missing.push(were(p.deleted) + ' deleted.');
        if (p.unknown) missing.push(were(p.unknown) + ' changed or deleted, and it is not known whether ' + (p.unknown === 1 ? 'it' : 'they') + ' took place within the case\'s dates.');
        const note = missing.length ? [el('p', 'text-secondary text-sm cmp-calendar-missing', missing.join(' '))] : [];
        if (!p.months.length) {
            pane.replaceChildren(head, ...note, el('p', 'text-secondary cmp-empty', 'No events that the case can show.'));
            return;
        }
        const pick = select({}, '');
        pick.setAttribute('aria-label', 'Month');
        pick.classList.add('cmp-calendar-month');
        p.months.forEach(([m, n]) => {
            const o = el('option', null, monthName(m) + ' · ' + plural(n, 'event'));
            o.value = String(m);
            pick.appendChild(o);
        });
        const step = (by) => { pick.selectedIndex += by; show(); };
        const before = button('Earlier month', 'btn-secondary cmp-calendar-before', () => step(-1));
        const after = button('Later month', 'btn-secondary cmp-calendar-after', () => step(1));
        head.append(before, pick, after);
        const msg = el('div');
        const stage = el('div', 'cmp-chat-stage');
        pane.replaceChildren(head, ...note, el('p', 'text-tertiary text-sm', 'Times are in your time zone. The months are those of UTC, so an event close to midnight may stand in the month beside.'), msg, stage);
        function show() {
            before.disabled = pick.selectedIndex <= 0;
            after.disabled = pick.selectedIndex >= pick.options.length - 1;
            showMonth(p, Number(pick.value), stage, msg);
        }
        pick.addEventListener('change', show);
        const now = new Date();
        const today = now.getUTCFullYear() * 100 + now.getUTCMonth() + 1;
        pick.selectedIndex = Math.max(0, p.months.filter(([m]) => m <= today).length - 1);
        show();
    }

    async function showMonth(p, month, stage, msg) {
        const ws = WS;
        const seq = ws.calendarSeq = (ws.calendarSeq || 0) + 1;
        const base = '/compliance/cases/' + ws.c.id + '/calendars/' + encodeURIComponent(p.id);
        const rows = el('div', 'cmp-calendar-rows');
        const more = button('More events', 'btn-secondary cmp-calendar-more', () => load());
        more.hidden = true;
        const left = el('p', 'text-secondary text-sm cmp-calendar-left');
        left.hidden = true;
        stage.replaceChildren(rows, left, more);
        let next = null, gone = 0, outside = 0;
        async function load() {
            more.disabled = true;
            let out;
            try { out = await cmp(base + '?month=' + month + (next ? '&after=' + encodeURIComponent(next) : ''), { waits: true }); }
            catch (e) { if (WS === ws && ws.calendarSeq === seq) { fail(e, msg); more.disabled = false; } return; }
            if (WS !== ws || ws.calendarSeq !== seq) return;
            msg.replaceChildren();
            const first = !next;
            rows.append(...(out.events || []).map((e) => calendarEvent(p, e, month, base)));
            gone += out.gone || 0;
            outside += out.outside || 0;
            left.textContent = [gone && plural(gone, 'event') + ' changed or went while this was read: open the calendar again to see what is there now.',
                outside && plural(outside, 'event') + ' in this month ' + (outside === 1 ? 'takes' : 'take') + ' place outside the case\'s dates, and ' + (outside === 1 ? 'is' : 'are') + ' not shown.'].filter(Boolean).join(' ');
            left.hidden = !left.textContent;
            if (!rows.children.length && !out.more) rows.appendChild(el('p', 'text-secondary text-sm', 'No events in this month.'));
            next = out.more || null;
            more.disabled = false;
            more.hidden = !out.more;
            if (first) watermark(stage);
        }
        await load();
    }

    const NO_WORDS = {
        people_only: 'Only the people in it can read what it says. Shown is what the vault itself knows: when it is, and who is in it.',
        moved_out: 'It took place within the case\'s dates, and was moved. What it says now is outside the case, so it is not shown.',
        outside: 'It took place outside the case\'s dates, so what it says is not shown.',
        cannot_open: 'What it says could not be opened. Shown is what the vault itself knows: when it is, and who is in it.',
        cannot_read: 'What it says could not be read: it is not in the form that this vault writes. Shown is what the vault itself knows: when it is, and who is in it.',
    };
    const NOTE_NO_WORDS = { people_only: 'only its people can read this', cannot_read: 'could not be read' };
    const noteText = (n, e) => (n.why ? (NOTE_NO_WORDS[n.why] || 'could not be opened') + (n.why === 'cannot_read' ? ' (note ' + n.id + ')' : '')
        : [n.text, n.proposes && 'suggests ' + timeText(n.proposes, e.all_day)].filter(Boolean).join(' · '));

    // When and why a note that a legal hold kept went, and when its writer left the event or was taken out of it.
    const noteGone = (n) => (n.removed_why === 'replaced' ? 'written over ' : 'deleted ') + when(n.removed_at)
        + (n.left_at ? ', was in it until ' + when(n.left_at) : '');

    // An answer to the whole event, or to one of its times: "yes", "no for 3 May 2027, 09:00 to 10:00".
    function answersText(answers, e) {
        if (!answers.length) return 'no answer';
        const said = answers.map((a) => {
            const time = a.time < 0 ? null : (e.times || []).find((t) => t[0] === a.time) || [a.time, a.time];
            return (ANSWERS[a.answer] || a.answer) + (time ? ' for ' + (time[1] > time[0] ? timeText(time, e.all_day) : when(new Date(time[0] * 1000).toISOString())) : '')
                + (a.suggests ? ', suggested another time' : '');
        });
        return said.slice(0, TIMES_SHOWN).join('; ') + (said.length > TIMES_SHOWN ? '; and ' + (said.length - TIMES_SHOWN) + ' more' : '');
    }

    // Where an event that was moved out of the case's dates takes place now.
    function whereNow(moved) {
        const now = moved.times.filter((t) => t[2] === TAKES_PLACE), its = now.length ? now : moved.times;
        return its.length ? timeText(its[0], moved.all_day) + (its.length > 1 ? ', and ' + plural(its.length - 1, 'other time') : '')
            : 'between ' + monthName(moved.months[0]) + ' and ' + monthName(moved.months[1]) + ', the vault was not told when';
    }

    // What became of an event shown by a version a legal hold kept, and that this is what is shown: the last the hold
    // kept, which need not be the last there was. Of one that was found outside the case's dates once it was open: that,
    // and how many earlier versions were kept, which may lie within them or not. As the export's text says it.
    function asKept(p, e) {
        const within = e.moved_since ? ' within them' : '';
        const deleted = e.removed_why && 'Deleted ' + (e.removed_at ? when(e.removed_at) : 'at a time not known') + '.';
        if (e.why === 'outside') {
            const one = e.earlier_count === 1;
            return [deleted, (e.left_at && e.kept_version ? 'The last version that ' + (p.username || 'they') + ' saw and a legal hold kept took'
                : e.removed_why ? 'The last version that a legal hold kept took' : 'It now takes')
                + ' place outside the case\'s dates, so what it says, who is in it and what was written with the answers are not shown.',
                'A legal hold kept ' + (one ? 'one earlier version' : e.earlier_count + ' earlier versions')
                + ' of it that may lie within the dates'
                + (e.kept_notes ? ', and ' + plural(e.kept_notes, 'note') + ' written to ' + (one ? 'it' : 'them') : '')
                + ': open ' + (one && !e.kept_notes ? 'it' : 'them') + ' to see.'].filter(Boolean).join(' ');
        }
        return [deleted,
            e.moved_since && 'Moved out of the case\'s dates ' + when(e.moved_since.at) + ', to '
                + (e.moved_since.times.length ? '' : 'a time ') + whereNow(e.moved_since) + '.',
            e.left_at ? 'Shown as the last version' + within + ' that ' + (p.username || 'they') + ' saw and the legal hold kept.'
                : 'Shown as the legal hold last kept it' + within + '.'].filter(Boolean).join(' ');
    }

    function calendarEvent(p, e, month, base) {
        const row = el('div', 'cmp-chat-msg cmp-calendar-event');
        row.dataset.eventId = e.id;
        const head = el('div', 'cmp-chat-who');
        head.appendChild(el('strong', null, e.title || (e.why === 'people_only' ? 'An event that only its people can read'
            : e.why === 'moved_out' ? 'An event that was moved out of the case\'s dates'
            : e.why === 'outside' ? 'An event outside the case\'s dates'
            : e.why === 'cannot_read' ? 'An event that could not be read'
            : (e.why ? 'An event that could not be opened' : 'No title'))));
        const marks = [];
        if (e.state === 'cancelled') marks.push('cancelled');
        else if (e.cancelled_from) marks.push('cancelled from ' + when(new Date(e.cancelled_from * 1000).toISOString()));
        if (e.state === 'vote') marks.push('a vote on the time');
        if (e.changed_since) marks.push('changed on ' + when(e.changed_since) + ', after the case began');
        if (e.closed_since) marks.push('closed to administrators on ' + when(e.closed_since) + ', after the case began');
        if (e.left_at) marks.push((p.username || 'they') + ' was in it until ' + when(e.left_at));
        if (e.changed_after) marks.push('changed since: ' + (when(e.changed_after.at) || 'at a time not known'));
        if (e.removed_why) marks.push('deleted');
        if (e.moved_since) marks.push('moved out of the case\'s dates');
        if (marks.length) head.appendChild(el('span', 'cmp-chat-mark text-sm', marks.join(' · ')));
        row.appendChild(head);
        const outside = e.why === 'outside';
        if (e.kept_version || outside) row.appendChild(el('p', 'text-secondary text-sm cmp-calendar-kept', asKept(p, e)));
        const taking = (e.times || []).filter((t) => t[2] === TAKES_PLACE);
        const times = taking.length ? taking : (e.times || []);
        const from = monthStart(month) / 1000, to = monthStart(month % 100 < 12 ? month + 1 : month + 89) / 1000;
        const here = times.filter((t) => t[0] < to && Math.max(t[0], t[1] - 1) >= from);
        here.slice(0, TIMES_SHOWN).forEach((t) => row.appendChild(el('div', 'cmp-calendar-time text-sm', timeText(t, e.all_day))));
        const rest = times.length - Math.min(here.length, TIMES_SHOWN);
        if (rest) row.appendChild(el('div', 'text-tertiary text-sm', 'And ' + plural(rest, 'other time') + '.'));
        if (!times.length) {
            row.appendChild(el('div', 'text-sm cmp-calendar-months', (e.months[0] === e.months[1] ? 'In ' + monthName(e.months[0])
                : 'Between ' + monthName(e.months[0]) + ' and ' + monthName(e.months[1])) + (outside ? '.' : '. The vault was not told when.')));
        }
        const facts = [];
        if (e.moved) facts.push(['Moved', 'on ' + when(e.moved.at)], ['Now', whereNow(e.moved)]);
        if (e.place) facts.push(['Where', e.place]);
        if (e.organiser) facts.push(['Organised by', e.organiser.username || 'a deleted account']);
        if (e.people) {
            facts.push(['In it', e.people.map((x) => (x.username || 'a deleted account')
                + (x.id === e.organiser.id || !x.answers ? '' : ' (' + answersText(x.answers, e) + ')')).join(', ')]);
        }
        else if (e.answers) facts.push(['Their answer', answersText(e.answers, e)]);
        if (e.had_left) {
            facts.push(['Had left it', e.had_left.map((x) => (x.username || 'a deleted account')
                + ' (' + (x.taken_out ? 'taken out ' : '') + when(x.at) + ')').join(', ')]);
        }
        row.appendChild(lines(facts));
        if (e.people_why === 'hidden') row.appendChild(el('p', 'text-tertiary text-sm', 'Who else is invited is shown to the organiser only, and so not here.'));
        if (e.text) row.appendChild(el('div', 'cmp-chat-text', e.text));
        if (e.why && !outside) row.appendChild(el('p', 'text-secondary text-sm cmp-calendar-why', (NO_WORDS[e.why] || NO_WORDS.cannot_open)
            + (e.why === 'cannot_read' ? ' Its number: ' + e.id + '.' : '')));
        const own = !!e.organiser && e.organiser.id === p.id;
        // Notes are today's answers: none for an event moved out, nor for one shown as a legal hold kept it (what the
        // hold kept of its notes comes with its earlier versions).
        const mine = ((e.people || []).find((x) => x.id === p.id) || {}).answers;
        if (!e.moved && !e.kept_version && (own ? (e.people || []).some((x) => (x.answers || []).length)
            : (e.answers || mine || []).length)) row.appendChild(eventNotes(p, e, base, own));
        if (e.earlier_count || e.kept_notes) row.appendChild(eventEarlier(p, e, base));
        return row;
    }

    // What a legal hold kept of an event beside the version shown: its earlier versions and the notes written over or
    // deleted. Asked for event by event, as the notes are, since each is a read of its own.
    function eventEarlier(p, e, base) {
        const box = el('div', 'cmp-calendar-earlier');
        const msg = el('div');
        const count = [e.earlier_count && plural(e.earlier_count, 'earlier version'),
            e.kept_notes && plural(e.kept_notes, 'note')];
        const open = button('What a legal hold kept of it (' + count.filter(Boolean).join(', ') + ')',
            'btn-link cmp-calendar-earlier-open', () => load(0));
        const rows = el('div');
        async function load(offset) {
            open.disabled = true;
            let out;
            const at = base + '/events/' + encodeURIComponent(e.id) + '/earlier';
            try { out = await cmp(at + (offset ? '?offset=' + offset : '')); }
            catch (err) { fail(err, msg); open.disabled = false; return; }
            msg.replaceChildren();
            rows.append(...(out.earlier || []).map((v) => {
                const one = el('div', 'cmp-calendar-version text-sm');
                one.dataset.revision = v.revision;
                const name = v.title || (v.why ? 'An earlier version, not shown' : 'No title');
                one.appendChild(el('strong', null, name));
                one.appendChild(el('span', 'cmp-chat-mark text-sm',
                    (v.why && !v.title ? ' · it stood until ' : ' as it stood until ') + when(v.until)
                    + (v.state === 'cancelled' ? ' · cancelled' : '')));
                const taking = (v.times || []).filter((t) => t[2] === TAKES_PLACE);
                (taking.length ? taking : v.times || []).slice(0, TIMES_SHOWN)
                    .forEach((t) => one.appendChild(el('div', 'cmp-calendar-time', timeText(t, v.all_day))));
                const facts = [];
                if (v.place) facts.push(['Where', v.place]);
                if (!e.organiser && v.organiser) facts.push(['Organised by', v.organiser.username || 'a deleted account']);
                if (v.people) facts.push(['In it', v.people.map((x) => x.username || 'a deleted account').join(', ')]);
                one.appendChild(lines(facts));
                if (v.text) one.appendChild(el('div', 'cmp-chat-text', v.text));
                if (v.why) one.appendChild(el('p', 'text-secondary text-sm', NO_WORDS[v.why] || NO_WORDS.cannot_open));
                return one;
            }), ...(out.notes || []).map((n) => {
                const line = el('div', 'cmp-calendar-note cmp-calendar-kept-note text-sm');
                const gone = noteGone(n);
                if (n.why === 'outside') {
                    line.appendChild(el('strong', null, 'A note, not shown'));
                    line.appendChild(el('span', null, ' (' + gone
                        + '): it was written to a version that took place outside the case\'s dates.'));
                    return line;
                }
                line.appendChild(el('strong', null, n.username || 'a deleted account'));
                line.appendChild(el('span', 'cmp-chat-text', ' (' + answersText([n], e) + ', ' + gone + '): '
                    + noteText(n, e)));
                return line;
            }));
            if (out.more) {
                const next = button('More', 'btn-link', () => { next.remove(); load(out.more); });
                rows.appendChild(next);
            } else if (!rows.children.length) {
                rows.appendChild(el('p', 'text-secondary text-sm', 'Nothing more was kept.'));
            }
            open.hidden = true;
        }
        box.append(open, msg, rows);
        return box;
    }

    // What was written with the answers: asked for event by event, since each is a read of its own.
    function eventNotes(p, e, base, own) {
        const box = el('div', 'cmp-calendar-notes');
        const msg = el('div');
        const open = button(own ? 'What was written with the answers' : 'What they wrote with their answer', 'btn-link cmp-calendar-notes-open', () => load(null));
        const rows = el('div');
        async function load(after) {
            open.disabled = true;
            let out;
            try { out = await cmp(base + '/events/' + encodeURIComponent(e.id) + '/notes' + (after ? '?after=' + after : ''), { waits: true }); }
            catch (err) { fail(err, msg); open.disabled = false; return; }
            msg.replaceChildren();
            rows.append(...(out.notes || []).map((n) => {
                const line = el('div', 'cmp-calendar-note text-sm');
                line.appendChild(el('strong', null, n.username || 'a deleted account'));
                line.appendChild(el('span', 'cmp-chat-text', ' (' + answersText([n], e) + '): '
                    + noteText(n, e)));
                return line;
            }));
            if (out.more) {
                const next = button('More', 'btn-link', () => { next.remove(); load(out.more); });
                rows.appendChild(next);
            } else if (!rows.children.length) rows.appendChild(el('p', 'text-secondary text-sm', 'Nothing was written.'));
            open.hidden = true;
        }
        box.append(open, msg, rows);
        return box;
    }

    // ---- export ----------------------------------------------------------------------------------------------------

    function openExport() {
        if (!WS) return;
        const s = sheet('cmp-export-sheet', 'Export from case ' + (WS.c.number || ''));
        const all = check('Every file of the case (what it can open)', !WS.items.length);
        const shown = check('The files listed now (' + WS.items.length + ')', !!WS.items.length);
        all.box.name = shown.box.name = 'cmp-export-what';
        all.box.type = shown.box.type = 'radio';
        s.body.append(el('p', 'text-secondary text-sm', 'An archive with what you choose, a manifest, checksums and the case\'s facts. Exporting asks for your password and a code; each owner, and each person whose chats or calendar are in it, is told. It can be fetched once, now.'),
            all.label, shown.label);
        const noFiles = check('No files', false);
        noFiles.box.name = 'cmp-export-what';
        noFiles.box.type = 'radio';
        // Beside files: the conversations and the calendars, all of the case's or the one open now.
        const beside = [
            { tab: 'chats', there: WS.c.chats, every: 'Every conversation of the case, as text', one: 'The conversation open now, as text',
                body: (id) => (id ? { chat_ids: [id] } : { all_chats: true }) },
            { tab: 'calendars', there: WS.c.calendars, every: 'Every calendar of the case, as text and as a calendar file',
                one: 'The calendar open now, as text and as a calendar file', body: (id) => (id ? { calendar_ids: [id] } : { all_calendars: true }) },
        ].filter((x) => x.there);
        if (beside.length) s.body.appendChild(noFiles.label);
        beside.forEach((x) => {
            x.open = document.querySelector('.cmp-ws-' + x.tab).dataset.reading || '';
            x.all = check(x.every, WS.tab === x.tab && !x.open);
            x.now = check(x.one, WS.tab === x.tab && !!x.open);
            [x.all, x.now].forEach((b) => b.box.addEventListener('change', () => {
                if (b.box.checked) (b === x.all ? x.now : x.all).box.checked = false;
            }));
            s.body.appendChild(x.all.label);
            if (x.open) s.body.appendChild(x.now.label);
            if (WS.tab === x.tab) noFiles.box.checked = true;
        });
        if (beside.length && !WS.vaults.length) {
            noFiles.box.checked = true;
            [all, shown, noFiles].forEach((x) => { x.label.hidden = true; });
        }
        const msg = el('div');
        s.body.appendChild(msg);
        const go = button('Export', 'btn-primary cmp-export-go', async () => {
            const chosen = beside.filter((x) => x.all.box.checked || x.now.box.checked);
            if (noFiles.box.checked && !chosen.length) {
                fail(problem(0, null, 'Choose what to export.'), msg);
                return;
            }
            go.disabled = true;
            const asked = signIns;
            const body = all.box.checked ? { all: true } : (noFiles.box.checked ? {} : { file_ids: WS.items.map((f) => f.id) });
            chosen.forEach((x) => Object.assign(body, x.body(x.now.box.checked ? x.open : '')));
            // The size of the files listed, when they are the ones chosen (every file of the case is counted by the
            // server only).
            const listed = all.box.checked || noFiles.box.checked ? null : WS.items.reduce((n, f) => n + (Number(f.size) || 0), 0);
            let closed = false;
            try {
                // Too large to read whole, and no download to write it into: refused before it is prepared, so no
                // code is asked for.
                if (listed !== null && listed > readWholeMost() && !(await canStreamDownloads())) {
                    throw problem(0, 'no_download_service', tooLargeToSave(listed));
                }
                const prepared = await cmp('/compliance/cases/' + WS.c.id + '/exports', { json: body, headers: caseUnlockHeader(WS.c.id) });
                s.close();
                closed = true;
                await fetchExport(prepared);
            } catch (e) {
                if (asked !== signIns) return;      // signed out meanwhile: nothing of it for the next person
                if (closed) fail(e);
                else { fail(e, msg); go.disabled = false; }
            }
        });
        s.foot.append(button('Cancel', 'btn-secondary', s.close), go);
    }

    // The most an export may be when it is read whole before it is saved (no download service in this browser): the
    // app's own limit for a download read whole.
    function readWholeMost() {
        return typeof MAX_BUFFERED_DOWNLOAD_BYTES === 'number' ? MAX_BUFFERED_DOWNLOAD_BYTES : 256 * 1024 * 1024;
    }

    async function canStreamDownloads() {
        return typeof dvSinkWorker === 'function' && !!(await dvSinkWorker());
    }

    function tooLargeToSave(bytes) {
        const size = typeof formatBytes === 'function' ? formatBytes(bytes) : bytes + ' bytes';
        return 'This export is ' + size + ', too large to save without the download service of this browser (a '
            + 'private window, or a page not served over https, has none). It was not fetched: nothing was exported '
            + 'and no owner was told. Export it from a browser window that has the service.';
    }

    // The export on its way: a sign-out stops it (forgetStanding), its request and the download it writes into, so
    // the archive of the person who signed out never lands in the browser's downloads after they have gone. The
    // server records an export stopped part-way as stopped.
    let EXPORTING = null;     // { ctl, sink }

    function stopExport() {
        const x = EXPORTING;
        EXPORTING = null;
        if (!x) return;
        try { x.ctl.abort(); } catch (_) { /* done */ }
        if (x.sink) { try { x.sink.abort('signed-out'); } catch (_) { /* done */ } }
    }

    // The archive, once: through the app's download sink when it has one (the bytes go to the browser's download as
    // they arrive), otherwise read whole and handed over. The server spends the export and tells each owner as soon
    // as it is asked for, so an export too large to read whole is asked for only once a download to write it into
    // is open: one this browser could not save is never asked for.
    async function fetchExport(prepared) {
        const asked = signIns;
        const caseId = WS.c.id;
        const name = 'case-' + (WS.c.number || 'export') + '-' + String(prepared.export_id).slice(0, 8) + '.zip';
        const ctl = new AbortController();
        const mine = { ctl, sink: null };
        stopExport();
        EXPORTING = mine;
        try {
            await fetchInto(prepared, caseId, name, mine, asked);
        } finally {
            if (EXPORTING === mine) EXPORTING = null;
        }
    }

    const STOPPED = 'The export stopped before it was complete; it was recorded as stopped.';

    async function fetchInto(prepared, caseId, name, mine, asked) {
        const ctl = mine.ctl;
        const what = andList([(prepared.files || !(prepared.chats || prepared.calendars)) && plural(prepared.files, 'file'),
            prepared.chats && plural(prepared.chats, 'conversation'), prepared.calendars && plural(prepared.calendars, 'calendar')].filter(Boolean));
        const large = !(Number(prepared.bytes) <= readWholeMost());
        if (large) {
            mine.sink = typeof dvOpenDownloadSink === 'function'
                ? await dvOpenDownloadSink({ filename: name, size: null, mime: 'application/zip' }) : null;
            if (asked !== signIns) { if (mine.sink) mine.sink.abort('signed-out'); return; }
            if (!mine.sink) throw problem(0, 'no_download_service', tooLargeToSave(prepared.bytes));
        }
        const sink = mine.sink;
        let resp;
        try {
            resp = await cmp('/compliance/cases/' + caseId + '/exports/' + prepared.export_id, { raw: true, headers: caseUnlockHeader(caseId), signal: ctl.signal });
        } catch (e) {
            if (sink) sink.abort('refused');
            throw e;
        }
        if (typeof dvTryStandardStreamedDownload === 'function') {
            const streamed = await dvTryStandardStreamedDownload(resp, name, null, 'application/zip', ctl, sink);
            if (streamed === true) { ok('Exporting ' + what + ' into ' + name + '.'); return; }
            if (streamed === 'failed') throw problem(0, null, STOPPED);
        }
        if (large) {
            if (sink) sink.abort('failed');
            ctl.abort();
            throw problem(0, null, 'The export could not be written into the download; it was recorded as stopped.');
        }
        const blob = await resp.blob().catch(e => { throw ctl.signal.aborted ? e : problem(0, null, STOPPED); });
        if (asked !== signIns) return;
        const url = URL.createObjectURL(new Blob([blob], { type: 'application/zip' }));
        const a = el('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        ok('Exported ' + what + ' into ' + name + '.');
    }

    // ---- the case log -------------------------------------------------------------------------------------------------

    async function loadLog() {
        const box = document.querySelector('.cmp-ws-log');
        if (!box || !WS) return;
        box.replaceChildren(el('p', 'text-secondary', 'Loading the case log…'));
        let out;
        try { out = await cmp('/activity/events?case=' + encodeURIComponent(WS.c.id) + '&limit=100', { headers: caseUnlockHeader(WS.c.id) }); }
        catch (e) { fail(e, box); return; }
        const events = out.events || out.items || [];
        const t = table(['When', 'Who', 'What', 'Status'], 'cmp-log-table');
        events.forEach((ev) => {
            const tr = el('tr', 'cmp-log-row');
            tr.dataset.eventId = ev.id;
            cell(tr, 'When', when(ev.timestamp));
            cell(tr, 'Who', ev.username || '–');
            cell(tr, 'What', ev.label || ev.action);
            cell(tr, 'Status', ev.status || '');
            t.body.appendChild(tr);
        });
        const wrap = el('div', 'cmp-table-wrap');
        wrap.appendChild(t.table);
        const go = button('Open in Activity', 'btn-secondary cmp-log-activity', () => {
            window.complianceActivityCase = WS.c.id;
            if (typeof navigateToSection === 'function') navigateToSection('activity');
        });
        box.replaceChildren(el('p', 'text-secondary text-sm', 'Everything recorded under this case, newest first.'), go,
            events.length ? wrap : el('p', 'text-secondary', 'Nothing recorded yet.'));
    }

    // ---- the Activity page: the auditor's case chip, Reveal, and Add to a new case -------------------------------------------

    // The auditor's cases that give access now (the Activity page's Case chip).
    async function activeCases() {
        try {
            const out = await cmp('/compliance/cases');
            const me = signedInUser();
            return (out.cases || []).filter((c) => (c.effective_status || c.status) === 'active' && me && c.auditor === me.username)
                .map((c) => ({ id: c.id, number: c.number }));
        } catch (_) { return []; }
    }

    window.complianceActiveCases = activeCases;

    function openRevealDialog(ev, onDone) {
        const s = sheet('cmp-reveal-sheet', 'Reveal the recorded names');
        s.body.appendChild(el('p', 'text-secondary text-sm', 'You see the names this event recorded in full, never names read from the vault now. '
            + 'The reveal is recorded with your reason, and the vault\'s owner is told (once a day per vault). Never for a vault with a password or a zero-knowledge one.'));
        const cat = select(Object.assign({ '': 'Choose…' }, REVEAL_REASONS), '');
        const text = input('textarea', { rows: '3', maxlength: '2000', placeholder: 'Why you need these names.' });
        const msg = el('div');
        const result = el('div', 'cmp-reveal-result');
        s.body.append(field('Reason', cat), field('Why', text), msg, result);
        const go = button('Reveal', 'btn-primary cmp-reveal-go', async () => {
            if (!cat.value || !text.value.trim()) { fail(problem(0, null, 'Choose the reason and say why.'), msg); return; }
            go.disabled = true;
            msg.hidden = true;
            try {
                // The event's time goes with it: an event of a day the archive keeps is looked for in the hour it names.
                const body = { reason_category: cat.value, reason_text: text.value.trim(), at: ev.timestamp || null };
                const out = await cmp('/activity/events/' + encodeURIComponent(ev.id) + '/reveal', { json: body });
                const names = out.names || {};
                const keys = Object.keys(names);
                result.replaceChildren(keys.length ? lines(keys.map((k) => [k.replace(/_/g, ' '), names[k]]), 'cmp-revealed')
                    : el('p', 'text-secondary', 'This event recorded no name in full.'));
                if ((out.not_in_full || []).length) result.appendChild(el('p', 'text-tertiary text-sm', 'Recorded only as a fingerprint: ' + out.not_in_full.join(', ').replace(/_/g, ' ') + '.'));
                go.remove();
                if (onDone) onDone(out);
            } catch (e) { fail(e, msg); go.disabled = false; }
        });
        s.foot.append(button('Close', 'btn-secondary', s.close), go);
    }

    window.openRevealDialog = openRevealDialog;

    window.openNewCaseFor = function openNewCaseFor(vaultId, label) {
        openNewCase({ vaults: vaultId ? [{ id: vaultId, label: label || null }] : [] });
    };

    function watchSignIn() {
        const screen = document.getElementById('dashboard-screen');
        if (!screen) return;
        let active = screen.classList.contains('active');
        if (active) { checkAccessBanner(); refreshStanding(); }
        new MutationObserver(() => {
            const now = screen.classList.contains('active');
            if (now && !active) { checkAccessBanner(); refreshStanding(); }
            if (!now) {
                if (window.NoticeBanner) window.NoticeBanner.hide(ACCESS_BANNER);
                forgetStanding();
            }
            active = now;
        }).observe(screen, { attributes: true, attributeFilter: ['class'] });
    }

    function wire() {
        watchSignIn();
        window.addEventListener('dockvault:compliance-access', checkAccessBanner);
        const btn = document.getElementById('my-access-btn');
        if (btn) {
            btn.addEventListener('click', () => {
                if (window.AccountMenu) AccountMenu.close();
                openMyAccess();
            });
        }
        try {
            if (typeof _NOTIF_TARGET_OPEN === 'object' && _NOTIF_TARGET_OPEN) {
                _NOTIF_TARGET_OPEN['#my-access'] = () => openMyAccess();
            }
            // The notices of cases, holds and the auditor right open the Compliance page.
            if (typeof _NOTIF_TARGET_SECTION === 'object' && _NOTIF_TARGET_SECTION) {
                _NOTIF_TARGET_SECTION['#compliance'] = 'compliance';
            }
        } catch (_) { /* the bell then only marks it read */ }
        // A notice about the auditor right may change what this account may do: read its standing again.
        window.addEventListener('dockvault:auditor-right', () => refreshStanding());
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
    else wire();
})();
