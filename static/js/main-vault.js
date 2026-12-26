/*
 * Each person's main vault (GET /vaults/default, app/api/default_vault_router.py): made at the first sign-in (or when a
 * file is sent to the person), named after the person, holding the fixed Shared folder, where files people send in a
 * chat arrive.
 *
 * - The Vaults item of the side menu opens the list of vaults, or the main vault itself, as the person chose on the
 *   Vaults page ("Vaults opens"); the choice is kept with the account (PUT /users/me/preferences, vaults_open).
 * - reveal(file): opens the vault and folder a file is in now, scrolls to it and lights it twice, with a pause
 *   between, so the eye finds it; with {preview: true} it then opens the file's preview.
 *
 * Uses app.js's helpers (apiRequest, openVault, openFolder, openFilePreview, loadVaults, showToast, state).
 */
(function () {
    'use strict';

    const M = { main: null, asking: null };

    function opensByDefault() {
        return typeof state !== 'undefined' && state.vaultsOpen === 'default';
    }

    async function main(force) {
        if (M.main && !force) return M.main;
        if (M.asking) return M.asking;
        // Refused is an answer: there is none for this person. Null is "not known".
        M.asking = apiRequest('/vaults/default', { silent: true }).then((out) => {
            M.main = out;
            return out;
        }).catch((e) => (e && (e.status === 403 || e.status === 404) ? { available: false } : null))
            .finally(() => { M.asking = null; });
        return M.asking;
    }

    // Opens the main vault; with {fallback} the list of vaults when there is none to open.
    async function openMain(opts) {
        const o = opts || {};
        const out = await main();
        if (!out || !out.available) {
            if (o.fallback && typeof loadVaults === 'function') loadVaults().catch(() => {});
            if (out && out.detail && !o.quiet) showToast(out.detail, 'info');
            return false;
        }
        await openVault(out.vault_id, { from: 'vaults' });
        return state.currentVaultId === out.vault_id;
    }

    function waitFor(test, tries) {
        return new Promise((resolve) => {
            let left = tries || 60;
            const tick = () => {
                const v = test();
                if (v) { resolve(v); return; }
                if (--left <= 0) { resolve(null); return; }
                setTimeout(tick, 100);
            };
            tick();
        });
    }

    // Light a row twice, then let it fade (the animation: .is-revealed in chat.css; with reduced motion, a still tint
    // for the same time).
    function pulse(row) {
        if (!row) return;
        try { row.scrollIntoView({ block: 'center', behavior: 'smooth' }); } catch (_) { row.scrollIntoView(); }
        clearTimeout(row._revealTimer);
        row.classList.remove('is-revealed');
        void row.offsetWidth;
        row.classList.add('is-revealed');
        row._revealTimer = setTimeout(() => row.classList.remove('is-revealed'), 2900);
    }

    function rowOf(fileId) {
        const id = String(fileId).replace(/[^0-9a-f-]/gi, '');
        const far = LongFolder.row(id);         // of a long folder only the rows on the screen are on the page
        if (far) return far;
        const name = document.querySelector('.file-name[data-file-id="' + id + '"]');
        return name ? name.closest('tr, .file-tile') : null;
    }

    // file: {vault_id, folder_id, folder_name, file_id, name, mime} as GET /chat/attachments/{id} gives it.
    async function reveal(file, opts) {
        const o = opts || {};
        if (!file || !file.vault_id || !file.file_id) return false;
        if (state.currentVaultId !== file.vault_id) {
            await openVault(file.vault_id, { from: o.from || 'vaults', again: () => reveal(file, opts) });
            if (state.currentVaultId !== file.vault_id) return false;   // the unlock was cancelled
        }
        const here = state.currentFolderId ? String(state.currentFolderId) : null;
        const there = file.folder_id ? String(file.folder_id) : null;
        if (here !== there) {
            if (!there) {
                if (typeof navigateToFolder === 'function') await navigateToFolder(null);
            } else {
                // From the vault's root: a file sent in a chat sits in a folder at the root (Shared),
                // and any other folder is reached from the root by its own path, which the listing does not
                // give here; the breadcrumb then shows the folder alone.
                state.currentPath = [];
                state.currentFolderId = null;
                await openFolder(there, file.folder_name || 'Folder');
            }
        }
        if (typeof state.filesFilter === 'string' && state.filesFilter) {
            state.filesFilter = '';
            const box = document.getElementById('files-filter');
            if (box) box.value = '';
            if (typeof renderVaultFiles === 'function') renderVaultFiles();
        }
        const row = await waitFor(() => rowOf(file.file_id));
        if (!row) {
            showToast('The file is not in this folder any more.', 'info');
            return false;
        }
        pulse(row);
        if (o.preview && typeof openFilePreview === 'function') {
            setTimeout(() => openFilePreview(file.file_id, file.name, file.mime || ''), 1500);
        }
        return true;
    }

    function setupToggle() {
        const sel = document.getElementById('vaults-open-mode');
        if (!sel || sel.dataset.wired) return;
        sel.dataset.wired = '1';
        sel.addEventListener('change', () => {
            state.vaultsOpen = sel.value === 'default' ? 'default' : 'all';
            try { localStorage.setItem('vaultsOpen', state.vaultsOpen); } catch (_) { /* storage blocked */ }
            // Saved with every other preference, in the order they were made (app.js, saveUserPreference); the
            // local copy keeps this browser's choice if the save fails.
            if (window.saveUserPreference) window.saveUserPreference({ vaults_open: state.vaultsOpen });
            if (state.vaultsOpen === 'default') {
                main().then((out) => {
                    if (out && !out.available) showToast(out.detail || 'You have no main vault, so Vaults keeps opening the list.', 'info');
                });
            }
        });
    }

    function syncToggle() {
        const sel = document.getElementById('vaults-open-mode');
        if (sel) sel.value = opensByDefault() ? 'default' : 'all';
        setupToggle();
    }

    function reset() { M.main = null; M.asking = null; }

    document.addEventListener('click', (e) => {
        if (e.target.closest && e.target.closest('.sidebar-item[data-section="vaults"]')) setTimeout(syncToggle, 0);
    });
    // Everybody has a main vault: made at the first sign-in after this release (the server makes it once; later
    // sign-ins only read it). A Vaults page that came without it is loaded again. One still on its way is waited for,
    // as it mostly has the vault: drawn twice, a card would go from under a finger, or with the focus.
    window.addEventListener('dockvault:signed-in', () => {
        reset();
        setTimeout(syncToggle, 0);
        if (typeof isScopedTemp !== 'undefined' && isScopedTemp) return;
        main().then(async (out) => {
            if (!out || !out.available) return;
            for (let load = null; load !== state.vaultsLoading;) {
                load = state.vaultsLoading;
                try { await load; } catch (_) { /* the list says so itself */ }
            }
            const list = document.getElementById('vaults-section');
            const without = list && list.classList.contains('active') &&
                !(state.allVaults || []).some((v) => v.id === out.vault_id);
            if (without && typeof loadVaults === 'function') loadVaults().catch(() => {});
        });
    });

    window.MainVault = { opensByDefault, openMain, reveal, main, reset, syncToggle };
})();
