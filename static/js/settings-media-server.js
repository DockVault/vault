/*
 * Settings -> Chats and rooms: the media server for group calls (app/api/media_server_router.py). Which one there is,
 * one entered here that runs elsewhere, and a test of it, whose steps are shown as the server says them.
 *
 * The secret is only ever typed: the server never sends it, and the field is emptied once it is saved. Saving asks for
 * the password or second factor (apiRequest runs the step-up). Uses app.js's apiRequest, showToast and showConfirm;
 * builds everything with createElement and textContent only.
 */
(function () {
    'use strict';

    const PATH = '/admin/calls/media-server';
    const S = { now: null, busy: '', editing: false, found: null, typed: null, refused: '' };

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function byId(id) { return document.getElementById(id); }

    function button(cls, text, run) {
        const b = el('button', 'btn ' + cls, text);
        b.type = 'button';
        b.disabled = !!S.busy;
        b.addEventListener('click', run);
        return b;
    }

    function field(id, label, value, hint, options) {
        const group = el('div', 'form-group');
        const l = el('label', null, label);
        l.htmlFor = id;
        const input = el('input', 'form-control');
        input.id = id;
        input.type = 'text';
        input.value = value || '';
        input.spellcheck = false;
        input.autocomplete = 'off';
        Object.assign(input, options || {});
        group.append(l, input);
        if (hint) {
            const small = el('small', 'text-secondary', hint);
            small.id = id + '-hint';
            input.setAttribute('aria-describedby', small.id);
            group.appendChild(small);
        }
        return group;
    }

    // What the card says there is.
    function what(now) {
        if (now.from === 'deployment' && !now.ready) {
            return 'This deployment names a media server, but its settings (.env) are not complete, so group calls go '
                + 'between the browsers.';
        }
        if (now.from === 'deployment') {
            return (now.beside ? 'A media server runs beside this server.'
                : 'Group calls go through ' + now.address + '.')
                + ' It is set by this deployment (.env) and cannot be changed here.';
        }
        if (now.from === 'page' && !now.ready) {
            return 'The secret saved for ' + now.address + ' cannot be opened on this server. Enter it again.';
        }
        if (now.from === 'page') return 'Group calls go through ' + now.address + ' (API key ' + now.key + ').';
        return 'None. Group calls go between the browsers and hold six people.';
    }

    function form(now) {
        const box = el('form');
        box.id = 'media-server-form';
        box.noValidate = true;
        const typed = S.typed || {};
        const saved = now.from === 'page' && now.ready;
        box.append(
            field('media-server-url', 'Address', typed.url != null ? typed.url : now.address,
                'A public name, such as wss://media.example.com. It needs a valid certificate.', { maxLength: 300 }),
            field('media-server-key', 'API key', typed.key != null ? typed.key : now.key, null, { maxLength: 200 }),
            field('media-server-secret', 'API secret', typed.secret, saved
                ? 'Leave empty to keep the saved one. Another address or key needs its secret again.'
                : 'At least 32 characters. It is stored encrypted and never shown again.',
            { type: 'password', maxLength: 500, autocomplete: 'new-password' }));
        if (S.refused) {
            const why = el('p', 'alert alert-error', S.refused);
            why.id = 'media-server-refused';
            box.appendChild(why);
        }
        const row = el('div', 'flex gap-sm');
        const save = button('btn-primary', S.busy === 'save' ? 'Saving…' : 'Save', null);
        save.type = 'submit';
        row.append(save, button('btn-secondary', 'Cancel', () => {
            S.editing = false;
            S.typed = null;
            S.refused = '';
            render('media-server-change');
        }));
        box.appendChild(row);
        box.addEventListener('submit', (e) => { e.preventDefault(); save_(); });
        return box;
    }

    function verdict(found) {
        if (!found.ok) return 'The test failed.';
        return (found.steps || []).some((s) => s.ok === null) ? 'The test passed, but read the note.' : 'The test passed.';
    }

    function result(found) {
        const box = el('div', 'mt-md');
        box.id = 'media-server-result';
        box.appendChild(el('p', null, verdict(found) + (found.version ? ' Media server version ' + found.version + '.' : '')));
        const list = el('ul', 'media-server-steps');
        (found.steps || []).forEach((step) => {
            const item = el('li');
            const [cls, word] = step.ok === true ? ['badge-success', 'OK']
                : step.ok === false ? ['badge-danger', 'Failed'] : ['badge-warning', 'Note'];
            item.append(el('span', 'badge ' + cls, word), document.createTextNode(' ' + step.text));
            list.appendChild(item);
        });
        box.appendChild(list);
        return box;
    }

    // Draws the card; `focus` names what gets the keyboard afterwards, as the button pressed may be gone.
    function render(focus) {
        const box = byId('media-server-box');
        if (!box || !S.now) return;
        const now = S.now;
        const at = document.activeElement;
        const inside = at && box.contains(at) ? at.id : '';
        box.replaceChildren(el('p', 'mb-md', what(now)));
        if (S.editing) box.appendChild(form(now));
        const row = el('div', 'flex gap-sm');
        if (now.from !== 'deployment' && !S.editing) {
            const change = button('btn-secondary', now.from ? 'Change' : 'Add a media server', () => {
                S.editing = true;
                S.found = null;
                say('');
                render('media-server-url');
            });
            change.id = 'media-server-change';
            row.appendChild(change);
        }
        if (now.ready && !S.editing) {
            const test = button('btn-secondary', S.busy === 'test' ? 'Testing…' : 'Test', test_);
            test.id = 'media-server-test';
            row.appendChild(test);
        }
        if (now.from === 'page' && !S.editing) {
            const remove = button('btn-danger', 'Remove', remove_);
            remove.id = 'media-server-remove';
            row.appendChild(remove);
        }
        if (row.childNodes.length) box.appendChild(row);
        if (S.found && !S.editing) box.appendChild(result(S.found));
        const next = byId(focus || inside);
        if (next && (focus || inside)) next.focus();
    }

    // One polite line for screen readers; the card itself is redrawn, which they do not follow.
    function say(text) {
        const line = byId('media-server-said');
        if (line) line.textContent = text;
    }

    async function run(name, work, focus) {
        if (S.busy) return;
        S.busy = name;
        S.refused = '';
        render();
        let next = focus;
        try {
            next = await work() || focus;
        } catch (e) {
            const why = e.message || 'Not done';
            say(why);
            if (S.editing) S.refused = why; else showToast(why, 'error');
        } finally {
            S.busy = '';
            render(next);
        }
    }

    function save_() {
        const typed = {
            url: byId('media-server-url').value.trim(), key: byId('media-server-key').value.trim(),
            secret: byId('media-server-secret').value,
        };
        S.typed = typed;
        return run('save', async () => {
            S.now = await apiRequest(PATH, {
                method: 'PUT', silent: true,
                body: JSON.stringify({ url: typed.url, key: typed.key, secret: typed.secret || null }),
            });
            S.editing = false;
            S.typed = null;
            S.found = null;
            say('Saved.');
            showToast('Saved. Test it before the next group call.', 'success');
            return 'media-server-test';
        }, 'media-server-url');
    }

    async function remove_() {
        const sure = await showConfirm('Group calls then go between the browsers and hold six people. '
            + 'A call that is on now moves over by itself.', 'Remove the media server?', null, 'Remove');
        if (!sure) return;
        await run('remove', async () => {
            S.now = await apiRequest(PATH, { method: 'DELETE', silent: true });
            S.found = null;
            say('Removed.');
            return 'media-server-change';
        }, 'media-server-remove');
    }

    function test_() {
        S.found = null;
        return run('test', async () => {
            S.found = await apiRequest(PATH + '/test', { method: 'POST', silent: true });
            say(verdict(S.found) + ' ' + (S.found.steps || []).map((s) => s.text).join(' '));
        }, 'media-server-test');
    }

    async function load() {
        const box = byId('media-server-box');
        if (!box || S.busy || S.editing) return;     // never over what somebody types
        try {
            S.now = await apiRequest(PATH, { silent: true });
            render();
        } catch (e) {
            if (S.now) return;
            box.replaceChildren(el('p', 'text-secondary', 'Which media server there is could not be read.'));
        }
    }

    document.addEventListener('click', (e) => {
        if (e.target.closest && e.target.closest('.tab-btn[data-tab="chat"]')) load();
    });

    window.MediaServerSettings = { load };
})();
