/*
 * The chat's file picker: a dialog that lists the person's Standard vaults, asks a vault's password when it has
 * one (or uses the one this browser remembers for it), lets the person move through its folders and tick files,
 * across folders and vaults, up to the most a message may carry. It keeps its own state: the vault open on the
 * page (app.js state.currentVault) is never touched.
 *
 *   ChatPicker.open({max, already, passwords}) -> Promise of {files: [{vault_id, file_id, name, size, mime}],
 *                                                 passwords: {vault id: password}} or null when cancelled.
 *
 * Zero-knowledge vaults are listed but cannot be opened here: their files are encrypted in the browser under keys
 * the recipients do not hold, so they cannot be sent in a chat yet. A file with a password of its own cannot be
 * sent either. The passwords typed here go only to the vault's own listing and with the message that sends the
 * files; they are never stored by the chat.
 *
 * Built with createElement and textContent only. Uses app.js's helpers (apiRequest, showPrompt, showToast, state).
 */
(function () {
    'use strict';

    let P = null;

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function icon(name, cls) {
        const NS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('class', 'icon ' + (cls || 'icon-sm'));
        svg.setAttribute('aria-hidden', 'true');
        const use = document.createElementNS(NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function bytes(n) {
        if (!n && n !== 0) return '';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = n;
        let i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
        return (i === 0 ? String(v) : v.toFixed(v < 10 ? 1 : 0)) + ' ' + units[i];
    }

    function open(opts) {
        if (P) return Promise.resolve(null);
        const o = opts || {};
        return new Promise((resolve) => {
            P = {
                resolve,
                max: Math.max(1, o.max || 10),
                picked: new Map((o.already || []).map((f) => [f.file_id, f])),
                passwords: Object.assign({}, o.passwords || {}),
                vaults: [],
                vault: null,
                path: [],
                items: [],
                seq: 0,
            };
            build();
            showVaults();
        });
    }

    function build() {
        const modal = el('div', 'modal chat-picker');
        modal.id = 'chat-picker-modal';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'chat-picker-title');
        const box = el('div', 'modal-content modal-lg');
        const head = el('div', 'modal-header');
        const title = el('h3', null, 'Attach files');
        title.id = 'chat-picker-title';
        const x = el('button', 'modal-close');
        x.type = 'button';
        x.setAttribute('aria-label', 'Close');
        x.appendChild(icon('x'));
        x.addEventListener('click', () => finish(null));
        head.append(title, x);
        const crumbs = el('nav', 'chat-picker-crumbs');
        crumbs.setAttribute('aria-label', 'Where you are');
        const body = el('div', 'modal-body chat-picker-body');
        const list = el('div', 'chat-picker-list');
        list.setAttribute('role', 'list');
        body.appendChild(list);
        const foot = el('div', 'modal-footer chat-picker-foot');
        const count = el('span', 'chat-picker-count');
        count.setAttribute('aria-live', 'polite');
        const cancel = el('button', 'btn btn-outline', 'Cancel');
        cancel.type = 'button';
        cancel.addEventListener('click', () => finish(null));
        const ok = el('button', 'btn btn-primary', 'Attach');
        ok.type = 'button';
        ok.addEventListener('click', () => finish({ files: Array.from(P.picked.values()), passwords: usedPasswords() }));
        foot.append(count, cancel, ok);
        box.append(head, crumbs, body, foot);
        modal.appendChild(box);
        modal.addEventListener('click', (e) => { if (e.target === modal) finish(null); });
        modal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') { e.stopPropagation(); finish(null); }
        });
        document.body.appendChild(modal);
        P.el = { modal, crumbs, list, count, ok, title };
        modal.classList.add('active');
        setTimeout(() => { try { x.focus(); } catch (_) {} }, 0);
        updateCount();
    }

    function usedPasswords() {
        const out = {};
        P.picked.forEach((f) => { if (P.passwords[f.vault_id]) out[f.vault_id] = P.passwords[f.vault_id]; });
        return out;
    }

    function finish(value) {
        if (!P) return;
        const done = P.resolve;
        const modal = P.el && P.el.modal;
        P = null;
        if (modal) { modal.classList.remove('active'); setTimeout(() => modal.remove(), 0); }
        done(value);
    }

    function updateCount() {
        if (!P) return;
        const n = P.picked.size;
        P.el.count.textContent = n ? `${n} of ${P.max} files picked` : `Pick up to ${P.max} files`;
        P.el.ok.disabled = !n;
        P.el.list.querySelectorAll('.chat-picker-check').forEach((c) => {
            if (!c.checked) c.disabled = n >= P.max || c.dataset.blocked === '1';
        });
    }

    function crumbs() {
        const nav = P.el.crumbs;
        nav.replaceChildren();
        const home = el('button', 'chat-crumb', 'Vaults');
        home.type = 'button';
        home.addEventListener('click', () => showVaults());
        nav.appendChild(home);
        if (!P.vault) return;
        nav.appendChild(el('span', 'chat-crumb-sep', '/'));
        const v = el('button', 'chat-crumb', P.vault.name || 'Vault');
        v.type = 'button';
        v.addEventListener('click', () => { P.path = []; showFolder(); });
        nav.appendChild(v);
        P.path.forEach((f, i) => {
            nav.appendChild(el('span', 'chat-crumb-sep', '/'));
            const b = el('button', 'chat-crumb', f.name);
            b.type = 'button';
            b.addEventListener('click', () => { P.path = P.path.slice(0, i + 1); showFolder(); });
            nav.appendChild(b);
        });
    }

    function message(text, sub) {
        const box = el('div', 'chat-picker-empty');
        box.appendChild(el('p', null, text));
        if (sub) box.appendChild(el('p', 'text-secondary text-sm', sub));
        P.el.list.replaceChildren(box);
    }

    async function showVaults() {
        P.vault = null;
        P.path = [];
        crumbs();
        P.el.title.textContent = 'Attach files';
        const mine = ++P.seq;
        message('Loading your vaults…');
        let vaults = [];
        try {
            vaults = await apiRequest('/vaults', { silent: true });
        } catch (e) {
            if (!P || mine !== P.seq) return;
            message('Your vaults could not be read.', e && e.message);
            return;
        }
        if (!P || mine !== P.seq) return;
        vaults = (vaults || []).filter((v) => !v.is_receiver && v.is_active !== false);
        vaults.sort((a, b) => (b.is_default ? 1 : 0) - (a.is_default ? 1 : 0) || String(a.name || '').localeCompare(String(b.name || '')));
        P.vaults = vaults;
        if (!vaults.length) { message('You have no vaults to send files from.'); return; }
        const list = P.el.list;
        list.replaceChildren();
        vaults.forEach((v) => {
            const zk = v.type === 'zero_knowledge';
            const row = el('button', 'chat-picker-row chat-picker-vault' + (zk ? ' is-blocked' : ''));
            row.type = 'button';
            row.setAttribute('role', 'listitem');
            row.appendChild(icon(zk ? 'shield' : 'vault'));
            const text = el('span', 'chat-picker-text');
            text.appendChild(el('span', 'chat-picker-name', zk ? (v.name || 'Zero-knowledge vault') : (v.name || 'Vault')));
            const bits = [];
            if (v.is_default) bits.push('Your main vault');
            if (zk) bits.push('Zero-knowledge vaults cannot send files in a chat yet');
            else if (v.has_password) bits.push('Asks for its password');
            if (Number.isInteger(v.file_count) && !zk) bits.push(v.file_count === 1 ? '1 file' : `${v.file_count} files`);
            text.appendChild(el('span', 'chat-picker-sub', bits.join(' · ')));
            row.appendChild(text);
            if (zk) row.disabled = true;
            else {
                if (v.has_password) row.appendChild(icon('lock', 'icon-sm chat-picker-lock'));
                row.addEventListener('click', () => enterVault(v));
            }
            list.appendChild(row);
        });
        updateCount();
    }

    async function enterVault(v) {
        if (v.has_password && !P.passwords[v.id]) {
            const remembered = (typeof state !== 'undefined' && state.getRememberedVaultPassword)
                ? state.getRememberedVaultPassword(v.id) : null;
            const pw = remembered || await showPrompt('This vault is password-protected. Enter its password to pick files from it.',
                `Unlock "${v.name || 'vault'}"`, { password: true, placeholder: 'Vault password' });
            if (!P) return;
            if (!pw) return;
            P.passwords[v.id] = pw;
        }
        P.vault = v;
        P.path = [];
        await showFolder();
    }

    async function showFolder() {
        const v = P.vault;
        crumbs();
        const folder = P.path.length ? P.path[P.path.length - 1].id : null;
        const mine = ++P.seq;
        message('Loading…');
        const headers = {};
        if (v.has_password && P.passwords[v.id]) headers['X-Vault-Password'] = P.passwords[v.id];
        let out;
        try {
            out = await apiRequest(`/vaults/${encodeURIComponent(v.id)}/files` + (folder ? `?folder_id=${encodeURIComponent(folder)}` : ''),
                { headers, silent: true });
        } catch (e) {
            if (!P || mine !== P.seq) return;
            if (v.has_password && /password/i.test((e && e.message) || '')) {
                delete P.passwords[v.id];
                showToast('That password is not right.', 'error');
                return showVaults();
            }
            message('This folder could not be read.', e && e.message);
            return;
        }
        if (!P || mine !== P.seq) return;
        const items = ((out && out.items) || []).filter((i) => !i.in_progress);
        items.sort((a, b) => (a.type === 'folder' ? 0 : 1) - (b.type === 'folder' ? 0 : 1) || String(a.name).localeCompare(String(b.name)));
        if (!items.length) { message('This folder is empty.'); return; }
        const list = P.el.list;
        list.replaceChildren();
        items.forEach((item) => list.appendChild(item.type === 'folder' ? folderRow(item) : fileRow(v, item)));
        updateCount();
    }

    function folderRow(item) {
        const row = el('button', 'chat-picker-row chat-picker-folder');
        row.type = 'button';
        row.setAttribute('role', 'listitem');
        row.appendChild(icon('folder'));
        const text = el('span', 'chat-picker-text');
        text.appendChild(el('span', 'chat-picker-name', item.name));
        if (item.system_role) text.appendChild(el('span', 'chat-picker-sub', item.system_role === 'shared' ? 'Files people sent you' : 'Files you kept'));
        row.appendChild(text);
        row.appendChild(icon('chevron-right', 'icon-sm chat-picker-go'));
        row.addEventListener('click', () => { P.path.push({ id: item.id, name: item.name }); showFolder(); });
        return row;
    }

    function fileRow(v, item) {
        const blocked = !!item.has_password;
        const row = el('label', 'chat-picker-row chat-picker-file' + (blocked ? ' is-blocked' : ''));
        row.setAttribute('role', 'listitem');
        const box = el('input', 'chat-picker-check');
        box.type = 'checkbox';
        box.checked = P.picked.has(item.id);
        if (blocked) { box.dataset.blocked = '1'; box.disabled = true; }
        box.setAttribute('aria-label', `Pick ${item.name}`);
        box.addEventListener('change', () => {
            if (box.checked) {
                if (P.picked.size >= P.max) { box.checked = false; return; }
                P.picked.set(item.id, { vault_id: v.id, file_id: item.id, name: item.name, size: item.size, mime: item.mime_type });
            } else P.picked.delete(item.id);
            row.classList.toggle('is-picked', box.checked);
            updateCount();
        });
        row.classList.toggle('is-picked', box.checked);
        row.appendChild(box);
        row.appendChild(icon('file'));
        const text = el('span', 'chat-picker-text');
        text.appendChild(el('span', 'chat-picker-name', item.name));
        const sub = [bytes(item.size)];
        if (blocked) sub.push('Has a password of its own, so it cannot be sent');
        if (item.shared_from && item.shared_from.sender_name) sub.push('Sent by ' + item.shared_from.sender_name);
        text.appendChild(el('span', 'chat-picker-sub', sub.filter(Boolean).join(' · ')));
        row.appendChild(text);
        return row;
    }

    window.ChatPicker = { open, close: () => finish(null) };
})();
