/*
 * The chat's vault browser: it lists the person's Standard vaults, asks a vault's password when it has one (or uses
 * what this tab keeps of an earlier opening), and moves through its folders. It keeps its own state: the vault open on
 * the page (app.js state.currentVault) is never touched. One browser, in three shells:
 *
 *   ChatPicker.open({max, already, keys}) -> Promise of {files: [{vault_id, file_id, name, size, mime}],
 *                                            keys: {vault id: key}} or null when cancelled. A key is what a
 *       vault gave for its password (static/js/vault-receipts.js).
 *       A dialog: tick files, across folders and vaults, up to the most a message may carry (the paperclip's
 *       "From your vaults").
 *
 *   ChatPicker.mount(el, {onAdd, onClose, title, sources, homeLabel}) -> {open(), refresh(), forget()}
 *       A panel beside the conversation: each file has an Add button, and its row can be dragged into the message.
 *       ``sources()``: in place of the person's vaults, a promise of sections [{title, empty, vaults}] (a room's
 *       channel: its own vault and the room's vaults; static/js/chat.js).
 *       ``onAdd({vault_id, file_id, name, size, mime, key})`` adds it. A dragged row carries only a random token
 *       of type ChatPicker.TYPE; ChatPicker.dragged(token) gives the file back while the drag lasts, in this page
 *       only. Nothing else (no name, no id) goes with the drag, so a row dropped on another page or program gives it
 *       nothing, and a token from anywhere else is unknown here.
 *
 *   ChatPicker.chooseFolder({vault_id, vault_name, key, title, action}) -> Promise of {folder_id, name} or null
 *       A dialog that lists one vault's folders only, to choose where a file goes.
 *
 * Zero-knowledge vaults are listed but cannot be opened here: their files are encrypted in the browser under keys
 * the recipients do not hold, so they cannot be sent in a chat yet. A file with a password of its own cannot be
 * sent either. The browser draws no pictures of files and opens no previews (a preview is a recorded access of the
 * file, and a vault reached through a share counts them). A password typed here is given to its vault once, and what
 * the vault gives for it goes with its listings and with the message that sends the files; none of it is ever stored.
 *
 * Built with createElement and textContent only. Uses app.js's helpers (apiRequest, showPrompt, showToast, state).
 */
(function () {
    'use strict';

    const TYPE = 'application/x-dockvault-file';

    let P = null;                    // the dialog open now
    const tokens = new Map();        // drag token -> the file a panel row carries, while its drag lasts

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

    function newToken() {
        const a = new Uint8Array(16);
        crypto.getRandomValues(a);
        return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('');
    }

    // ------------------------------------------------------------------ the browser

    // Draws into ``ui.list`` (and the path into ``ui.crumbs``). ``o.mode``: 'pick' (a checkbox per file), 'add' (an
    // Add button per file, rows that can be dragged) or 'folder' (folders only). ``o.keys``: of the
    // vaults opened so far ({vault id: key}), kept in that object. ``o.home === false``: one vault only, no
    // way back to the list of vaults.
    function browser(ui, o) {
        const B = { vault: null, path: [], seq: 0, alive: true, keys: o.keys || {}, moved: false };

        function live() { return B.alive && ui.list.isConnected; }

        // A list this picker reads: the one before it is given up (and so is the last one when the picker closes), and
        // while the server is busy the place of the list says that it is still coming.
        function read(path, how) {
            const q = listQuestion(B);
            return apiRequest(path, Object.assign({ silent: true, list: q,
                onBusy: () => { if (live() && !q.gone) message(LIST_STILL_COMING); } }, how)).finally(() => q.over());
        }

        function placed() { if (o.onPlace) o.onPlace(); }

        // After the person moved (into a vault or folder, or back along the path), the focus goes on with them:
        // to the first thing in the new place, else to where they are in the path. Not when the list first loads.
        function settle() {
            if (!B.moved) return;
            B.moved = false;
            const next = ui.list.querySelector('button:not(:disabled):not([aria-disabled="true"]), input:not(:disabled)')
                || ui.crumbs.querySelector('.chat-crumb:last-of-type');
            if (next) { try { next.focus({ preventScroll: false }); } catch (_) {} }
        }

        function go(fn) { return () => { B.moved = true; fn(); }; }

        function message(text, sub) {
            const box = el('div', 'chat-picker-empty');
            box.appendChild(el('p', null, text));
            if (sub) box.appendChild(el('p', 'text-secondary text-sm', sub));
            ui.list.replaceChildren(box);
        }

        function crumbs() {
            const nav = ui.crumbs;
            nav.replaceChildren();
            if (o.home !== false) {
                const home = el('button', 'chat-crumb', o.homeLabel || 'Vaults');
                home.type = 'button';
                home.addEventListener('click', go(() => showVaults()));
                nav.appendChild(home);
            }
            if (!B.vault) return;
            if (o.home !== false) nav.appendChild(el('span', 'chat-crumb-sep', '/'));
            const v = el('button', 'chat-crumb', B.vault.name || 'Vault');
            v.type = 'button';
            v.addEventListener('click', go(() => { B.path = []; showFolder(); }));
            nav.appendChild(v);
            B.path.forEach((f, i) => {
                nav.appendChild(el('span', 'chat-crumb-sep', '/'));
                const b = el('button', 'chat-crumb', f.name);
                b.type = 'button';
                b.addEventListener('click', go(() => { B.path = B.path.slice(0, i + 1); showFolder(); }));
                nav.appendChild(b);
            });
        }

        async function showVaults() {
            B.vault = null;
            B.path = [];
            crumbs();
            placed();
            const mine = ++B.seq;
            if (o.sources) return showSources(mine);
            message('Loading your vaults…');
            let vaults = [];
            try {
                vaults = await read('/vaults', { whenFree: true });
                if (!Array.isArray(vaults)) throw listNotWhole();
            } catch (e) {
                if (!live() || mine !== B.seq) return;
                message('Your vaults could not be read.', serverWords(e) || 'Try again in a moment.');
                return;
            }
            if (!live() || mine !== B.seq) return;
            vaults = (vaults || []).filter((v) => !v.is_receiver && v.is_active !== false);
            vaults.sort((a, b) => (b.is_default ? 1 : 0) - (a.is_default ? 1 : 0) || String(a.name || '').localeCompare(String(b.name || '')));
            if (!vaults.length) { message('You have no vaults to send files from.'); settle(); return; }
            ui.list.replaceChildren();
            vaults.forEach((v) => ui.list.appendChild(vaultRow(v)));
            placed();
            settle();
        }

        // The vaults ``o.sources`` gives, in their sections, each under its title; a section with none says so
        // (its ``empty``), or is left out when it has no such words.
        async function showSources(mine) {
            message('Loading…');
            let sections = [];
            try {
                sections = await o.sources();
            } catch (e) {
                if (!live() || mine !== B.seq) return;
                message('These files could not be read.', serverWords(e) || 'Try again in a moment.');
                settle();
                return;
            }
            if (!live() || mine !== B.seq) return;
            const shown = (sections || []).filter((sec) => (sec.vaults && sec.vaults.length) || sec.empty);
            if (!shown.length) { message('No files here yet.'); settle(); return; }
            // Each section is a group of its own list: the panel's list holds the groups, not rows.
            ui.list.replaceChildren();
            asSections();
            shown.forEach((sec) => {
                const group = el('div', 'chat-picker-group');
                group.setAttribute('role', 'group');
                group.setAttribute('aria-label', sec.title);
                const head = el('div', 'chat-picker-section', sec.title);
                head.setAttribute('aria-hidden', 'true');
                const rows = el('div', 'chat-picker-rows');
                if (sec.vaults && sec.vaults.length) {
                    rows.setAttribute('role', 'list');
                    sec.vaults.forEach((v) => rows.appendChild(vaultRow(v)));
                } else rows.appendChild(el('p', 'chat-picker-none', sec.empty));   // no list: a list holds items only
                group.append(head, rows);
                ui.list.appendChild(group);
            });
            placed();
            settle();
        }

        // The panel's list, holding sections, is only their frame: role presentation and no name, which would undo the
        // role (a named frame is read out as a container of its own). A folder's list gets its role and name back.
        let listName = null;

        function asSections() {
            if (ui.list.hasAttribute('aria-label')) listName = ui.list.getAttribute('aria-label');
            ui.list.setAttribute('role', 'presentation');
            ui.list.removeAttribute('aria-label');
        }

        function asList() {
            ui.list.setAttribute('role', 'list');
            if (listName) ui.list.setAttribute('aria-label', listName);
        }

        // A row of a list: an item that holds the row's button, which stays a button to a screen reader.
        function listItem(row) {
            const item = el('div', 'chat-picker-item');
            item.setAttribute('role', 'listitem');
            item.appendChild(row);
            return item;
        }

        function vaultRow(v) {
            const zk = v.type === 'zero_knowledge';
            const row = el('button', 'chat-picker-row chat-picker-vault' + (zk ? ' is-blocked' : ''));
            row.type = 'button';
            row.appendChild(icon(zk ? 'shield' : 'vault'));
            const text = el('span', 'chat-picker-text');
            text.appendChild(el('span', 'chat-picker-name', zk ? (v.name || 'Zero-knowledge vault') : (v.name || 'Vault')));
            const bits = [];
            if (v.is_default) bits.push('Your main vault');
            if (zk) bits.push('Zero-knowledge vault: its files can be sent only after downloading them');
            else if (v.has_password) bits.push('Asks for its password');
            if (Number.isInteger(v.file_count) && !zk) bits.push(v.file_count === 1 ? '1 file' : `${v.file_count} files`);
            if (v.note) bits.push(v.note);
            text.appendChild(el('span', 'chat-picker-sub', bits.join(' · ')));
            row.appendChild(text);
            // A zero-knowledge vault cannot be opened here, but its row still takes the focus, so the keyboard and a
            // screen reader reach the reason.
            if (zk) row.setAttribute('aria-disabled', 'true');
            else {
                if (v.has_password) row.appendChild(icon('lock', 'icon-sm chat-picker-lock'));
                row.addEventListener('click', go(() => enterVault(v)));
            }
            return listItem(row);
        }

        async function enterVault(v) {
            if (v.has_password && !(B.keys[v.id] && B.keys[v.id].good)) {
                delete B.keys[v.id];
                let key = null;
                try {
                    key = await askVaultKey(v.id,
                        'This vault is password-protected. Enter its password to pick files from it.',
                        `Unlock "${v.name || 'vault'}"`);
                } catch (e) {
                    if (!live()) return;
                    showToast(/password/i.test((e && e.message) || '') ? 'That password is not right.'
                        : (e && e.message) || 'This vault could not be opened.', 'error');
                }
                if (!live()) return;
                if (!key) { settle(); return; }
                B.keys[v.id] = key;
            }
            B.vault = v;
            B.path = [];
            await showFolder();
        }

        async function showFolder() {
            const v = B.vault;
            crumbs();
            placed();
            const folder = B.path.length ? B.path[B.path.length - 1].id : null;
            const mine = ++B.seq;
            message('Loading…');
            const headers = B.keys[v.id] ? B.keys[v.id].headers() : {};
            let out;
            try {
                const where = folder ? `?folder_id=${encodeURIComponent(folder)}` : '';
                out = await read(`/vaults/${encodeURIComponent(v.id)}/files` + where, { headers, whenFree: true });
                if (!out || !Array.isArray(out.items)) throw listNotWhole();
            } catch (e) {
                if (!live() || mine !== B.seq) return;
                if (v.has_password && /password/i.test((e && e.message) || '')) {
                    delete B.keys[v.id];
                    showToast('This vault asks for its password again.', 'info');
                    if (o.home === false) { message('This vault could not be opened.', serverWords(e)); return; }
                    return showVaults();
                }
                message('This folder could not be read.', serverWords(e) || 'Try again in a moment.');
                settle();
                return;
            }
            if (!live() || mine !== B.seq) return;
            asList();
            let items = ((out && out.items) || []).filter((i) => !i.in_progress);
            if (o.mode === 'folder') items = items.filter((i) => i.type === 'folder');
            items.sort((a, b) => (a.type === 'folder' ? 0 : 1) - (b.type === 'folder' ? 0 : 1) || String(a.name).localeCompare(String(b.name)));
            if (!items.length) {
                message(o.mode === 'folder' ? 'No folders in here.' : 'This folder is empty.');
                placed();
                settle();
                return;
            }
            ui.list.replaceChildren();
            items.forEach((item) => ui.list.appendChild(item.type === 'folder' ? folderRow(item)
                : (o.mode === 'add' ? addRow(v, item) : pickRow(v, item))));
            placed();
            settle();
        }

        function folderRow(item) {
            const row = el('button', 'chat-picker-row chat-picker-folder');
            row.type = 'button';
            row.appendChild(icon('folder'));
            const text = el('span', 'chat-picker-text');
            text.appendChild(el('span', 'chat-picker-name', item.name));
            if (item.system_role) text.appendChild(el('span', 'chat-picker-sub', item.system_role === 'shared' ? 'Files people sent you' : 'Files you kept'));
            row.appendChild(text);
            row.appendChild(icon('chevron-right', 'icon-sm chat-picker-go'));
            row.addEventListener('click', go(() => { B.path.push({ id: item.id, name: item.name }); showFolder(); }));
            return listItem(row);
        }

        function fileOf(v, item) {
            return { vault_id: v.id, file_id: item.id, name: item.name, size: item.size, mime: item.mime_type };
        }

        function fileText(item, blocked) {
            const text = el('span', 'chat-picker-text');
            text.appendChild(el('span', 'chat-picker-name', item.name));
            const sub = [bytes(item.size)];
            if (blocked) sub.push('Has a password of its own, so it cannot be sent');
            const line = el('span', 'chat-picker-sub', sub.filter(Boolean).join(' · '));
            const from = item.shared_from;
            if (from && from.sender_name) {
                line.append((line.textContent ? ' · ' : '') + 'Sent by ', People.name(from.sender_name, from.sender_id));
            }
            text.appendChild(line);
            return text;
        }

        // The dialog's row: a checkbox.
        function pickRow(v, item) {
            const blocked = !!item.has_password;
            const row = el('label', 'chat-picker-row chat-picker-file' + (blocked ? ' is-blocked' : ''));
            row.setAttribute('role', 'listitem');
            const box = el('input', 'chat-picker-check');
            box.type = 'checkbox';
            box.checked = o.picked.has(item.id);
            if (blocked) { box.dataset.blocked = '1'; box.disabled = true; }
            box.setAttribute('aria-label', `Pick ${item.name}`);
            box.addEventListener('change', () => {
                if (!o.onPick(fileOf(v, item), box.checked)) box.checked = false;
                row.classList.toggle('is-picked', box.checked);
            });
            row.classList.toggle('is-picked', box.checked);
            row.appendChild(box);
            row.appendChild(icon('file'));
            row.appendChild(fileText(item, blocked));
            return row;
        }

        // The panel's row: an Add button, and the row itself dragged into the message (not on a phone's sheet).
        function addRow(v, item) {
            const blocked = !!item.has_password;
            const row = el('div', 'chat-picker-row chat-picker-file chat-vault-file' + (blocked ? ' is-blocked' : ''));
            row.setAttribute('role', 'listitem');
            row.appendChild(icon('file'));
            row.appendChild(fileText(item, blocked));
            const add = el('button', 'btn btn-outline btn-sm chat-vault-add', 'Add');
            add.type = 'button';
            add.setAttribute('aria-label', blocked ? `${item.name} cannot be added` : `Add ${item.name} to your message`);
            if (blocked) add.disabled = true;
            else add.addEventListener('click', () => o.onAdd(withKey(fileOf(v, item))));
            row.appendChild(add);
            if (!blocked) {
                row.draggable = true;
                row.addEventListener('dragstart', (e) => {
                    if (!o.draggable() || !e.dataTransfer) { e.preventDefault(); return; }
                    // One drag at a time: a token left by a drag that never ended goes now.
                    tokens.clear();
                    const token = newToken();
                    tokens.set(token, withKey(fileOf(v, item)));
                    row.dataset.dragToken = token;
                    e.dataTransfer.setData(TYPE, token);
                    e.dataTransfer.effectAllowed = 'copy';
                    row.classList.add('is-dragging');
                });
                row.addEventListener('dragend', () => {
                    tokens.delete(row.dataset.dragToken);
                    delete row.dataset.dragToken;
                    row.classList.remove('is-dragging');
                });
            }
            return row;
        }

        function withKey(f) {
            return Object.assign(f, { key: B.keys[f.vault_id] || null });
        }

        return {
            showVaults, enterVault, showFolder,
            get vault() { return B.vault; },
            get folder() { return B.path.length ? B.path[B.path.length - 1] : null; },
            keys: B.keys,
            stop() {
                B.alive = false; B.seq += 1;
                const asking = _listQuestions.get(B);
                if (asking) asking.giveUp();
            },
        };
    }

    // ------------------------------------------------------------------ the dialogs

    function build(titleText) {
        const modal = el('div', 'modal chat-picker');
        modal.id = 'chat-picker-modal';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'chat-picker-title');
        const box = el('div', 'modal-content modal-lg');
        const head = el('div', 'modal-header');
        const title = el('h3', null, titleText);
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
        const ok = el('button', 'btn btn-primary');
        ok.type = 'button';
        foot.append(count, cancel, ok);
        box.append(head, crumbs, body, foot);
        modal.appendChild(box);
        modal.addEventListener('click', (e) => { if (Dialogs.backdropRelease(e, modal)) finish(null); });
        modal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') { e.stopPropagation(); finish(null); }
        });
        Dialogs.own(modal, () => { if (P && P.el && P.el.modal === modal) finish(null); });
        document.body.appendChild(modal);
        P.el = { modal, crumbs, list, count, ok, title };
        modal.classList.add('active');
        setTimeout(() => { try { x.focus(); } catch (_) {} }, 0);
    }

    function finish(value) {
        if (!P) return;
        const done = P.resolve;
        const modal = P.el && P.el.modal;
        if (P.browser) P.browser.stop();
        P = null;
        if (modal) { modal.classList.remove('active'); setTimeout(() => modal.remove(), 0); }
        done(value);
    }

    // Tick files.
    function open(opts) {
        if (P) return Promise.resolve(null);
        const o = opts || {};
        return new Promise((resolve) => {
            P = {
                resolve,
                max: Math.max(1, o.max || 10),
                picked: new Map((o.already || []).map((f) => [f.file_id, f])),
                already: (o.already || []).map((f) => f.file_id).join(),
            };
            build('Attach files');
            P.el.ok.textContent = 'Attach';
            P.browser = browser(P.el, {
                mode: 'pick',
                keys: Object.assign({}, o.keys || {}),
                picked: P.picked,
                onPlace: updateCount,
                onPick: (f, on) => {
                    if (!on) { P.picked.delete(f.file_id); updateCount(); return true; }
                    if (P.picked.size >= P.max) return false;
                    P.picked.set(f.file_id, f);
                    updateCount();
                    return true;
                },
            });
            P.el.ok.addEventListener('click', () => finish({ files: Array.from(P.picked.values()), keys: usedKeys() }));
            updateCount();
            P.browser.showVaults();
        });
    }

    function usedKeys() {
        const out = {}, { keys } = P.browser;
        P.picked.forEach((f) => { if (keys[f.vault_id]) out[f.vault_id] = keys[f.vault_id]; });
        return out;
    }

    function updateCount() {
        if (!P || !P.picked) return;
        const n = P.picked.size;
        P.el.count.textContent = n ? `${n} of ${P.max} files picked` : `Pick up to ${P.max} files`;
        P.el.ok.disabled = !n;
        Dialogs.unsaved(P.el.modal, Array.from(P.picked.keys()).join() !== P.already);
        P.el.list.querySelectorAll('.chat-picker-check').forEach((c) => {
            if (!c.checked) c.disabled = n >= P.max || c.dataset.blocked === '1';
        });
    }

    // Choose a folder of one vault.
    function chooseFolder(opts) {
        if (P) return Promise.resolve(null);
        const o = opts || {};
        return new Promise((resolve) => {
            P = { resolve };
            build(o.title || 'Choose a folder');
            P.el.ok.textContent = o.action || 'Move here';
            P.browser = browser(P.el, {
                mode: 'folder', home: false, keys: o.key ? { [o.vault_id]: o.key } : {},
                onPlace: () => {
                    if (!P || !P.browser) return;
                    const at = P.browser.folder;
                    P.el.count.textContent = at ? `Into ${at.name}` : `Into the top of ${o.vault_name || 'the vault'}`;
                    Dialogs.unsaved(P.el.modal, !!at);
                },
            });
            P.el.ok.addEventListener('click', () => {
                const at = P.browser.folder;
                finish({ folder_id: at ? at.id : null, name: at ? at.name : (o.vault_name || '') });
            });
            P.browser.enterVault({ id: o.vault_id, name: o.vault_name || 'Vault', has_password: !!o.key });
        });
    }

    // ------------------------------------------------------------------ the panel beside a conversation

    function narrow() {
        return !!(window.matchMedia && window.matchMedia('(max-width: 760px)').matches);
    }

    function mount(host, opts) {
        const o = opts || {};
        host.replaceChildren();
        host.classList.add('chat-vault-panel');
        host.setAttribute('role', 'complementary');
        host.tabIndex = -1;          // a click on a row keeps the focus in the panel, so Escape reaches it
        const head = el('div', 'chat-vault-head');
        const title = el('h3', 'chat-vault-title', o.title || 'Your vaults');
        title.id = (host.id || 'chat-vault') + '-title';
        host.setAttribute('aria-labelledby', title.id);
        const close = el('button', 'chat-tool chat-vault-close');
        close.type = 'button';
        close.title = 'Close the vault';
        close.setAttribute('aria-label', 'Close the vault');
        close.appendChild(icon('x'));
        close.addEventListener('click', () => { if (o.onClose) o.onClose(); });
        head.append(title, close);
        const crumbs = el('nav', 'chat-picker-crumbs chat-vault-crumbs');
        crumbs.setAttribute('aria-label', o.sources ? 'Where you are in these files' : 'Where you are in your vaults');
        const body = el('div', 'chat-vault-body');
        const list = el('div', 'chat-picker-list');
        list.setAttribute('role', 'list');
        list.setAttribute('aria-label', 'Files and folders');
        body.appendChild(list);
        const hint = el('p', 'chat-vault-hint', 'Drag a file into your message, or press Add.');
        host.append(head, crumbs, body, hint);
        // On the page now: a panel left open in a section the person left is still not hidden, but has no box.
        const shown = () => !host.hidden && host.isConnected && host.getClientRects().length > 0;
        // The overlay and the phone's sheet close with Escape, wherever the focus is (after a drop it is in the
        // message box), unless something else took the key: a dialog, a message being edited. The docked panel stays.
        const onKey = (e) => {
            if (e.key === 'Tab') { keepFocusIn(e); return; }
            if (e.key !== 'Escape' || e.defaultPrevented || !shown() || !o.onClose) return;
            if (!(window.matchMedia && window.matchMedia('(max-width: 1099px)').matches)) return;
            const at = e.target instanceof Element ? e.target : null;
            if (at && !host.contains(at) && at.closest('.modal, [role="dialog"], [role="menu"]')) return;
            if (document.querySelector('.modal.active')) return;
            e.stopPropagation();
            o.onClose();
        };
        // On a phone the sheet covers the conversation: Tab goes round the sheet and never behind it. (The message
        // box under it stays readable, so "Added … to your message" is still read out.)
        function keepFocusIn(e) {
            if (!shown() || !host.contains(document.activeElement)) return;
            if (!(window.matchMedia && window.matchMedia('(max-width: 760px)').matches)) return;
            const can = Array.from(host.querySelectorAll('button, input, [tabindex]:not([tabindex="-1"])'))
                .filter((x) => !x.disabled && x.offsetParent !== null);
            if (!can.length) return;
            const first = can[0], last = can[can.length - 1];
            if (e.shiftKey && (document.activeElement === first || document.activeElement === host)) { e.preventDefault(); last.focus(); }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
        document.addEventListener('keydown', onKey);
        const b = browser({ list, crumbs }, {
            mode: 'add',
            keys: {},
            draggable: () => !narrow(),
            onAdd: (f) => { if (o.onAdd) o.onAdd(f); },
            sources: o.sources || null,
            homeLabel: o.homeLabel || null,
        });
        let started = false;
        return {
            open() { if (!started) { started = true; b.showVaults(); } },
            refresh() { started = true; if (b.vault) b.showFolder(); else b.showVaults(); },
            forget() {
                b.stop();
                Object.keys(b.keys).forEach((k) => { delete b.keys[k]; });
                tokens.clear();
                document.removeEventListener('keydown', onKey);
                host.replaceChildren();
            },
        };
    }

    // The file a panel row's drag carries, while the drag lasts; null for a token this page did not make.
    function dragged(token) {
        return (token && tokens.get(String(token))) || null;
    }

    window.ChatPicker = { open, close: () => finish(null), chooseFolder, mount, dragged, TYPE };
})();
