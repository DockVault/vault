/**
 * A person's own groups on the Vaults page (app/api/vault_groups_router.py; static/css/vault-groups.css).
 *
 * GET /vaults says which group each vault is in for the caller, and nobody else is told the word. app.js draws the
 * cards in the order chosen; arrange() then puts them under their groups: the main vault first, each group with its
 * name and the number of its vaults, folded or open, by name, and the vaults in no group last. A group without a card
 * to show is left out. A group is there while a vault is in it.
 *
 * - The "..." button of a card opens "Move to group": the person's groups, "No group" and "New group...".
 * - Rename and Delete stand at a group's heading. Deleting a group leaves its vaults where they are.
 * - The switch "Show groups" is kept with the account (PUT /users/me/preferences, vault_show_groups) and shown once
 *   there is a group.
 * - Which groups are folded is kept in this browser, as marks made from the names, never the names; where the browser
 *   keeps nothing, until the page is loaded again.
 *
 * The list may be drawn again at any moment without the person asking (static/js/follow.js), some of its cards new and
 * some the very same as before: an open menu, an open dialog and the focus are kept through that.
 *
 * A temporary credential is told no groups and may change none, so it has none of this. Built with createElement and
 * textContent only. Uses app.js's apiRequest, loadVaults, renderVaults, saveUserPreference, showConfirm and showToast,
 * and Dialogs.build (static/js/dialogs.js).
 */
window.VaultGroups = (function () {
    'use strict';

    const MAX_NAME = 40;
    const FOLDED_KEY = 'dv_vault_groups_folded';
    const MOST_FOLDED = 200;                      // marks kept in a browser several people use
    const byName = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true }).compare;
    let unkept = null;                            // the marks that the browser would not keep
    let menu = null;                              // the open menu
    let made = 0;                                 // ids for the headings' aria-controls

    // ---- small builders -------------------------------------------------------------------------------------------

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function icon(name, cls) {
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
        svg.setAttribute('class', 'icon' + (cls ? ' ' + cls : ''));
        svg.setAttribute('aria-hidden', 'true');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function iconButton(cls, name, label, run) {
        const b = el('button', cls);
        b.type = 'button';
        b.title = label;
        b.setAttribute('aria-label', label);
        b.appendChild(icon(name, 'icon-sm'));
        b.addEventListener('click', (e) => { e.stopPropagation(); run(b); });
        return b;
    }

    // ---- what the page knows --------------------------------------------------------------------------------------

    const vaults = () => (state && Array.isArray(state.allVaults) ? state.allVaults : []);
    // The main vault stands above the groups, whatever was said about it before it became the main vault.
    const groupOf = (vault) => (vault.is_default ? null : vault.group || null);
    const names = () => Array.from(new Set(vaults().map(groupOf).filter(Boolean))).sort(byName);
    const shown = () => state.vaultShowGroups !== false;

    function temporary() {
        return isScopedTemp || !!(sessionAccess && sessionAccess.is_temp_session);
    }

    // ---- folded or open -------------------------------------------------------------------------------------------

    // A mark for a person's group: enough to know it again, and not the word itself.
    function mark(name) {
        const text = `${(currentUser && currentUser.id) || ''}\n${name.toLowerCase()}`;
        let a = 0x811c9dc5, b = 0x1b873593;
        for (let i = 0; i < text.length; i += 1) {
            a = Math.imul(a ^ text.charCodeAt(i), 0x01000193);
            b = Math.imul(b ^ text.charCodeAt(i), 0x85ebca6b) + i;
        }
        return (a >>> 0).toString(36) + (b >>> 0).toString(36);
    }

    function folded() {
        if (unkept) return unkept;
        try {
            const kept = JSON.parse(localStorage.getItem(FOLDED_KEY) || '[]');
            return Array.isArray(kept) ? kept.filter((m) => typeof m === 'string') : [];
        } catch (_) { return []; }
    }

    function keepFolded(name, on) {
        const kept = folded().filter((m) => m !== mark(name));
        if (on) kept.push(mark(name));
        const marks = kept.slice(-MOST_FOLDED);
        try {
            localStorage.setItem(FOLDED_KEY, JSON.stringify(marks));
            unkept = null;
        } catch (_) { unkept = marks; }
    }

    // The group `name` (null: the vaults in no group) is open when the list is next drawn.
    function unfold(name) { keepFolded(name || '', false); }

    // ---- the page -------------------------------------------------------------------------------------------------

    // Called by renderVaults once the cards stand in `container`, in the order chosen; `drawn` is that order.
    function arrange(container, drawn) {
        draw(container, drawn);
        follow();
    }

    function draw(container, drawn) {
        const all = names();
        drawSwitch(all.length > 0);
        if (!drawn.length || temporary()) return;
        const cards = new Map(Array.from(container.querySelectorAll('.vault-card'), (c) => [c.dataset.vaultId, c]));
        drawn.forEach((vault) => { if (!vault.is_default) addMenuButton(cards.get(vault.id), vault); });
        if (!all.length || !shown()) return;
        const marks = new Set(folded());
        all.concat(null).forEach((name) => {
            const here = drawn.filter((v) => !v.is_default && groupOf(v) === name);
            if (here.length) container.appendChild(section(name, here.map((v) => cards.get(v.id)), marks));
        });
    }

    function section(name, cards, marks) {
        const label = name || 'No group';
        const box = el('section', 'vault-group' + (name ? '' : ' is-none'));
        const head = el('div', 'vault-group-head');
        const heading = el('h3', 'vault-group-name');
        const toggle = el('button', 'vault-group-toggle');
        const grid = el('div', 'vault-group-cards');
        made += 1;
        heading.id = `vault-group-${made}`;
        grid.id = `vault-group-cards-${made}`;
        toggle.type = 'button';
        toggle.setAttribute('aria-controls', grid.id);
        const count = el('span', 'vault-group-count', String(cards.length));
        count.setAttribute('aria-label', cards.length === 1 ? '1 vault' : `${cards.length} vaults`);
        count.setAttribute('role', 'img');
        toggle.append(icon('chevron-right', 'icon-sm'), el('span', 'vault-group-word', label), count);
        if (name) toggle.title = name;
        const fold = (on) => {
            grid.hidden = on;
            box.classList.toggle('is-folded', on);
            toggle.setAttribute('aria-expanded', String(!on));
        };
        fold(marks.has(mark(name || '')));
        toggle.addEventListener('click', () => { fold(!grid.hidden); keepFolded(name || '', grid.hidden); });
        heading.appendChild(toggle);
        head.appendChild(heading);
        if (name) {
            head.append(iconButton('vault-group-act', 'edit', `Rename the group ${name}`, () => askName(name)),
                iconButton('vault-group-act is-danger', 'trash', `Delete the group ${name}`, () => remove(name)));
            box.dataset.group = name;
        }
        box.setAttribute('aria-labelledby', heading.id);
        // A card's own heading is one below its group's.
        cards.forEach((card) => {
            const own = card.querySelector('h3');
            if (own) own.setAttribute('aria-level', '4');
            grid.appendChild(card);
        });
        box.append(head, grid);
        return box;
    }

    function drawSwitch(any) {
        const label = document.getElementById('vault-groups-switch');
        const input = document.getElementById('vault-show-groups');
        if (!label || !input) return;
        label.hidden = !any || temporary();
        input.checked = shown();
        if (label.dataset.wired) return;
        label.dataset.wired = '1';
        input.addEventListener('change', () => {
            state.vaultShowGroups = input.checked;
            saveUserPreference({ vault_show_groups: input.checked ? 'on' : 'off' });
            renderVaults();
        });
    }

    // ---- a card's menu -------------------------------------------------------------------------------------------

    function nameOf(vault) {
        return typeof vaultDisplayName === 'function' ? vaultDisplayName(vault) : vault.name;
    }

    function addMenuButton(card, vault) {
        if (!card) return;
        const b = iconButton('vault-more', 'more-h', `Move ${nameOf(vault)} to a group`, () => openMenu(b, vault.id));
        b.dataset.vaultId = vault.id;
        b.title = 'Move to group';
        b.setAttribute('aria-haspopup', 'menu');
        b.setAttribute('aria-expanded', 'false');
        card.querySelector('.vault-fav').after(b);
    }

    // The button of the open menu: where the list was drawn again, the one that stands on the vault's card now.
    function menuButton() {
        if (!menu.opener.isConnected) {
            const now = Array.from(document.querySelectorAll('#vaults-list .vault-more'))
                .find((b) => b.dataset.vaultId === menu.vaultId);
            if (now) { menu.opener = now; now.setAttribute('aria-expanded', 'true'); }
        }
        return menu.opener;
    }

    function closeMenu(restore) {
        if (!menu) return;
        const opener = menuButton();
        const { node, away } = menu;
        menu = null;
        document.removeEventListener('pointerdown', away, true);
        document.removeEventListener('scroll', follow, true);
        window.removeEventListener('resize', follow);
        node.remove();
        opener.setAttribute('aria-expanded', 'false');
        if (restore && opener.isConnected) opener.focus({ preventScroll: true });
    }

    // Under its button, its right edge on the button's; over it where there is no room below.
    function place() {
        const { node } = menu;
        const at = menuButton().getBoundingClientRect();
        const room = 8;
        const most = window.innerHeight - node.offsetHeight - room;
        const top = at.bottom + 4 > most ? at.top - node.offsetHeight - 4 : at.bottom + 4;
        const left = Math.min(at.right - node.offsetWidth, window.innerWidth - node.offsetWidth - room);
        node.style.top = Math.max(room, Math.min(top, most)) + 'px';
        node.style.left = Math.max(room, left) + 'px';
        return at;
    }

    // The menu stays at its button while the page moves or the list is loaded and drawn again under it, and goes with
    // the button: `event` is the page's move, and without one the list has just been drawn. A new card may push the
    // button out of the window then, before the list is scrolled back to where it was: that alone closes nothing.
    function follow(event) {
        if (!menu) return;
        if (!menuButton().isConnected) {
            if (!event) closeMenu(false);
            return;
        }
        const at = place();
        if (!at.width || (event && (at.bottom <= 0 || at.top >= window.innerHeight))) closeMenu(false);
    }

    function openMenu(opener, vaultId) {
        const again = menu && menu.vaultId === vaultId;
        closeMenu(false);
        const vault = vaults().find((v) => v.id === vaultId);
        if (again || !vault) return;
        const now = groupOf(vault);
        const all = names();
        const node = el('div', 'context-menu vault-group-menu');
        node.setAttribute('role', 'menu');
        node.setAttribute('aria-label', 'Move to group');
        const title = el('div', 'vault-group-menu-title', 'Move to group');
        title.setAttribute('aria-hidden', 'true');
        node.appendChild(title);
        const item = (role, label, run) => {
            const b = el('button', 'context-menu-item');
            b.type = 'button';
            b.tabIndex = -1;
            b.setAttribute('role', role);
            b.addEventListener('click', () => { closeMenu(true); run(); });
            b.append(el('span', 'vault-group-menu-mark'), el('span', 'vault-group-menu-word', label));
            node.appendChild(b);
            return b;
        };
        if (all.length) {
            all.concat(null).forEach((name) => {
                const b = item('menuitemradio', name || 'No group', () => { if (name !== now) move(vaultId, name); });
                b.setAttribute('aria-checked', String(name === now));
                if (name) b.title = name;
                if (name === now) b.firstChild.appendChild(icon('check', 'icon-sm'));
            });
            node.appendChild(el('div', 'vault-group-menu-line')).setAttribute('role', 'separator');
        }
        const fresh = item('menuitem', 'New group\u2026', () => askName(null, vaultId));
        fresh.firstChild.appendChild(icon('plus', 'icon-sm'));
        document.body.appendChild(node);

        const items = Array.from(node.querySelectorAll('.context-menu-item'));
        node.addEventListener('keydown', (e) => {
            const i = items.indexOf(document.activeElement);
            const to = { ArrowDown: (i + 1) % items.length, ArrowUp: (i - 1 + items.length) % items.length,
                Home: 0, End: items.length - 1 }[e.key];
            if (to !== undefined) items[to].focus();
            else if (e.key === 'Escape' || e.key === 'Tab') closeMenu(true);
            else return;
            e.preventDefault();
            e.stopPropagation();
        });
        const away = (e) => { if (!node.contains(e.target) && !menuButton().contains(e.target)) closeMenu(false); };
        document.addEventListener('pointerdown', away, true);
        document.addEventListener('scroll', follow, true);
        window.addEventListener('resize', follow);
        opener.setAttribute('aria-expanded', 'true');
        menu = { node, opener, vaultId, away };
        place();
        const first = items.find((b) => b.getAttribute('aria-checked') === 'true') || items[0];
        first.focus({ preventScroll: true });
        first.scrollIntoView({ block: 'nearest' });          // with many groups the menu scrolls
    }

    // ---- the changes ---------------------------------------------------------------------------------------------

    function send(path, method, body) {
        return apiRequest(path, { method, body: JSON.stringify(body), silent: true });
    }

    function failed(error) {
        showToast((error && error.message) || 'That did not work. Try again.', 'error');
    }

    // The focus goes to what was changed: a card's button, or its group's heading where the group is folded.
    function land(vaultId, name) {
        const find = (cls, test) => Array.from(document.querySelectorAll('#vaults-list ' + cls)).find(test);
        const card = vaultId && find('.vault-card', (c) => c.dataset.vaultId === vaultId);
        const inside = card && card.closest('.vault-group');
        const group = inside || (name && find('.vault-group', (g) => g.dataset.group === name));
        const to = (card && !(inside && inside.classList.contains('is-folded')) && card.querySelector('.vault-more'))
            || (group && group.querySelector('.vault-group-toggle'))
            || find('.vault-group-toggle, .vault-more', () => true);
        if (to) to.focus();
    }

    // The same after a question that changed nothing, where the list was drawn again meanwhile and what had the focus
    // before the question is gone. The question's own button may still count as focused, out of sight as it is.
    function landIfLost(vaultId, name) {
        const at = document.activeElement;
        if (!at || at === document.body || !at.getClientRects().length) land(vaultId, name);
    }

    async function putInto(vaultId, name) {
        const answer = await send(`/vaults/${vaultId}/group`, 'PUT', { group: name });
        const vault = vaults().find((v) => v.id === vaultId);
        if (vault) vault.group = answer.group;
        renderVaults();
        const said = answer.group ? `Moved to ${answer.group}` : 'Moved out of its group';
        showToast(shown() ? said : `${said}. Turn on Show groups to see your groups.`, 'success');
        return answer.group;
    }

    async function move(vaultId, name) {
        try {
            await putInto(vaultId, name);
            land(vaultId);
        } catch (error) { failed(error); }
    }

    // The person has no such group any more, though this page still shows it: their groups are read again.
    async function goneElsewhere(name) {
        await loadVaults();
        landIfLost(null, name);
        showToast(`The group ${name} was changed or deleted on another device.`, 'info');
    }

    async function rename(name, to) {
        const word = (await send('/vault-groups/rename', 'POST', { group: name, to })).group;
        const wasFolded = folded().includes(mark(name));
        keepFolded(name, false);
        keepFolded(word, wasFolded);
        vaults().forEach((v) => { if (v.group === name) v.group = word; });
        renderVaults();
        return word;
    }

    async function remove(name) {
        const n = vaults().filter((v) => groupOf(v) === name).length;
        const stay = n === 1 ? 'Its vault stays, in no group.' : `Its ${n} vaults stay, in no group.`;
        if (!await showConfirm(`Delete the group "${name}"? ${stay}`, 'Delete group', null, 'Delete group')) {
            setTimeout(() => landIfLost(null, name), 0);     // once the question has given the focus back
            return;
        }
        try {
            await send('/vault-groups/delete', 'POST', { group: name });
            keepFolded(name, false);
            vaults().forEach((v) => { if (v.group === name) v.group = null; });
            renderVaults();
            land(null, null);
            showToast(`The group ${name} is deleted`, 'success');
        } catch (error) {
            if (error && error.status === 404) await goneElsewhere(name);
            else failed(error);
        }
    }

    // ---- the name of a group: a new one for a vault, or another one for a group ----------------------------------

    let asking = null;                            // the open dialog

    function askName(name, vaultId) {
        const label = el('label', null, 'Name');
        const input = el('input', 'form-control');
        input.id = 'vault-group-name';
        label.htmlFor = input.id;
        Object.assign(input, { type: 'text', maxLength: MAX_NAME, autocomplete: 'off', placeholder: 'Finance',
            value: name || '' });
        input.setAttribute('aria-describedby', 'vault-group-note vault-group-error');
        const note = el('p', 'text-sm text-secondary vault-group-note', 'Only you see this group and its name. '
            + 'The name is stored as plain text, so administrators of the server could read it.');
        note.id = 'vault-group-note';
        const error = el('p', 'alert alert-error');
        error.id = 'vault-group-error';
        error.setAttribute('role', 'alert');
        error.hidden = true;
        const dialog = Dialogs.build({
            id: 'vault-group-modal', title: name ? 'Rename group' : 'New group', body: [label, input, note, error],
            size: 'sm', form: true, focus: input,
            actions: [{ label: 'Cancel' },
                { label: name ? 'Rename' : 'Create group', primary: true, run: () => { save(); } }],
        });
        asking = dialog;
        if (name) input.select();
        const say = (text) => { error.textContent = text; error.hidden = false; input.focus(); };

        // The dialog stays open, with what was typed, until the change is made. Closing it before that stops nothing
        // that was sent, so the page then says what became of the group.
        async function save() {
            const typed = input.value.trim();
            const button = dialog.buttons[1];
            if (button.disabled) return;
            if (!typed) { say('Type a name for the group.'); return; }
            button.disabled = true;
            error.hidden = true;
            try {
                const word = name ? await rename(name, typed) : await putInto(vaultId, typed);
                if (name && !dialog.modal.isConnected) {
                    landIfLost(null, word);
                    showToast(`The group ${name} was renamed to ${word}`, 'success');
                }
                dialog.close(word);
            } catch (failure) {
                if (name && failure && failure.status === 404) {
                    await goneElsewhere(name);
                    dialog.close(null);
                } else if (dialog.modal.isConnected) {
                    say((failure && failure.message) || 'That did not work. Try again.');
                }
            } finally { button.disabled = false; }
        }

        dialog.result.then((word) => {
            asking = null;
            if (word) land(vaultId, word);
            else landIfLost(vaultId, name);
        });
    }

    // The session ended: no name of this person's is left on the page.
    function reset() {
        closeMenu(false);
        if (asking) asking.close(null);
        drawSwitch(false);
    }

    return { arrange, unfold, reset };
})();
