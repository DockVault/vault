/*
 * Profile photos (app/core/profile_photos.py): everything the page does with them.
 *
 *   ProfilePhoto.onto(node, person)  -> draws the photo of ``person`` ({id, photo}) over the initials in ``node``. A
 *                                       photo is known only by ``photo``, its version, which the server gives beside
 *                                       the person's name in the lists where a photo belongs: a person given without
 *                                       one keeps their initials, and nothing is asked. The initials also stay until
 *                                       the photo has come, and when it does not.
 *   ProfilePhoto.sessionKnown(session) -> from app.js, once the session is known (null: signed out): the person's own
 *                                       photo in the account menu, and "My photo" beside it, for the account's own
 *                                       session only (the server refuses a temporary credential all of it).
 *   ProfilePhoto.reset()             -> at a sign-out: every photo held here goes.
 *   ProfilePhoto.redraw()            -> the account menu's avatars were written anew.
 *   ProfilePhoto.mine(), takeAway()  -> for Your account: whether there is a photo and may be one, and its removal.
 *
 * The picture is asked for with the session the page is in named (static/js/app.js: authHeaders), which an <img> cannot
 * do: it is fetched here and drawn from memory (a blob: address, which the page's own policy allows). ``picture`` is
 * the one place that fetches it.
 *
 * "My photo" is a dialog: choose a picture from the device, move and enlarge it in its square, save. The square is
 * drawn at 256 by 256 in the browser and only that is sent, so the picture chosen, its size, and what a camera wrote
 * into it never leave the device. The server writes its own file from the pixels (app/core/photo_png.py).
 */
(function () {
    'use strict';

    const VERSION = /^[0-9a-f]{32}$/;
    const ABREAST = 4;                    // photos fetched at once
    const HELD = 300;                     // photos kept in memory; the oldest go first
    const AGAIN_MS = 60 * 1000;           // a photo that did not come is not asked for again before this

    // ---- drawing ----------------------------------------------------------------------------------------------------

    let turn = 0;                         // counts sign-outs: a picture fetched for an earlier session is dropped
    const held = new Map();               // "<id>/<version>" -> its blob: address
    const missed = new Map();             // "<id>/<version>" -> when it did not come
    const wanted = new Map();             // "<id>/<version>" -> the nodes waiting for it
    const queue = [];
    let running = 0;

    function keyOf(person) {
        if (!person || !person.id || person.deleted || !VERSION.test(String(person.photo || ''))) return null;
        return `${person.id}/${person.photo}`;
    }

    async function picture(key) {
        const [id, version] = key.split('/');
        const resp = await fetch(`${API_BASE}/people/${encodeURIComponent(id)}/photo/${version}`,
            { headers: authHeaders(authToken) });
        if (!resp.ok) return null;
        const blob = await resp.blob();
        // The server sends a PNG it wrote itself. Anything else is not drawn, and what is drawn has a fixed type, so
        // the address can never open as a page of this origin.
        if (String(blob.type || '').split(';')[0].trim().toLowerCase() !== 'image/png') return null;
        return new Blob([blob], { type: 'image/png' });
    }

    function pump() {
        while (running < ABREAST && queue.length) {
            const key = queue.shift();
            const mine = turn;
            running += 1;
            picture(key).catch(() => null).then((blob) => {
                if (mine !== turn) return;
                running -= 1;
                const nodes = wanted.get(key) || new Set();
                wanted.delete(key);
                if (blob) {
                    hold(key, URL.createObjectURL(blob));
                    nodes.forEach((node) => { if (node.dataset.photo === key) draw(node, held.get(key)); });
                } else {
                    missed.set(key, Date.now());
                }
                pump();
            });
        }
    }

    function hold(key, address) {
        held.set(key, address);
        while (held.size > HELD) {
            const [oldest, old] = held.entries().next().value;
            held.delete(oldest);
            URL.revokeObjectURL(old);
        }
    }

    function draw(node, address) {
        bare(node);
        const img = document.createElement('img');
        img.className = 'person-photo';
        img.alt = '';                     // the name stands beside it, or labels the element around it
        img.draggable = false;
        img.decoding = 'async';
        img.addEventListener('error', () => { if (img.parentNode === node) bare(node); });
        img.src = address;
        node.appendChild(img);
        node.classList.add('has-photo');
    }

    function bare(node) {
        node.querySelectorAll('.person-photo').forEach((img) => img.remove());
        node.classList.remove('has-photo');
    }

    function onto(node, person) {
        const key = keyOf(person);
        if (!node) return node;
        if (!key) {
            node.removeAttribute('data-photo');
            bare(node);
            return node;
        }
        node.dataset.photo = key;
        if (held.has(key)) { draw(node, held.get(key)); return node; }
        bare(node);
        const when = missed.get(key);
        if (when !== undefined && Date.now() - when < AGAIN_MS) return node;
        missed.delete(key);
        if (wanted.has(key)) { wanted.get(key).add(node); return node; }
        wanted.set(key, new Set([node]));
        queue.push(key);
        pump();
        return node;
    }

    // ---- the person's own -------------------------------------------------------------------------------------------

    let own = false;                      // the session is the account's own
    let mine = null;                      // GET /account/photo, once it has answered

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text != null) node.textContent = text;
        return node;
    }

    function button(cls, text, press) {
        const b = el('button', cls, text);
        b.type = 'button';
        b.addEventListener('click', press);
        return b;
    }

    function request(path, options) {
        if (typeof apiRequest !== 'function') return Promise.reject(new Error('not signed in'));
        return apiRequest(path, Object.assign({ silent: true }, options || {}));
    }

    function me() {
        try { return (typeof currentUser !== 'undefined' && currentUser) || null; } catch (_) { return null; }
    }

    // The account menu's two avatars, and whether the menu offers "My photo": while photos are turned on, and while
    // the person still has one to take away.
    function showMine(state) {
        mine = state && typeof state === 'object' ? state : null;
        const user = me();
        const person = mine && mine.enabled && user ? { id: user.id, photo: mine.photo } : null;
        ['profile-avatar', 'profile-avatar-large'].forEach((id) => {
            const node = document.getElementById(id);
            if (node) onto(node, person);
        });
        const item = document.getElementById('my-photo-btn');
        if (item) item.hidden = !(own && mine && (mine.enabled || mine.photo));
        if (window.AccountWindow) window.AccountWindow.photo();
    }

    function reset() {
        turn += 1;
        running = 0;
        queue.length = 0;
        wanted.clear();
        missed.clear();
        held.forEach((address) => URL.revokeObjectURL(address));
        held.clear();
        own = false;
        letGo();
        const modal = document.getElementById(MODAL);
        if (modal) modal.classList.remove('active');
        showMine(null);
    }

    // The session's own answer: whether the photo is the person's to change. A page drawn before it came keeps its
    // photos, and those still on their way: only a sign-out forgets them (reset).
    function sessionKnown(session) {
        own = !!(session && typeof session === 'object' && !session.is_temp_session && !session.is_scoped_temp);
        if (!own) { showMine(null); return Promise.resolve(); }
        return askMine();
    }

    function askMine() {
        const asked = turn;
        return request('/account/photo').then((state) => { if (asked === turn) showMine(state); },
            (e) => { if (asked === turn) askAgainForSession('photo', e, askMine); });
    }

    // ---- the picture chosen, in its square --------------------------------------------------------------------------

    const MODAL = 'my-photo-modal';
    const VIEW = 256;                     // the square on the page, in its own pixels
    const MOST_ZOOM = 5;
    const STEP = 0.04;                    // an arrow key moves the picture by this much of the square
    const LARGEST_FILE = 60 * 1024 * 1024;
    const NOT_READ = 'This file could not be read as a picture. Choose a photo, such as a JPEG or a PNG.';
    const TOO_LARGE = 'This file is too large for a photo. Choose one under 60 MB.';

    let chosen = null;                    // {bitmap, x, y, zoom}: the square's middle in the picture, and how close
    let working = false;

    function letGo() {
        if (chosen && chosen.bitmap && typeof chosen.bitmap.close === 'function') chosen.bitmap.close();
        chosen = null;
        working = false;
    }

    // The part of the picture in the square: always whole pixels of the picture, never past its edge.
    function square(c) {
        const side = Math.min(c.bitmap.width, c.bitmap.height) / c.zoom;
        const x = Math.min(Math.max(c.x, side / 2), c.bitmap.width - side / 2);
        const y = Math.min(Math.max(c.y, side / 2), c.bitmap.height - side / 2);
        return { x, y, side, left: x - side / 2, top: y - side / 2 };
    }

    function paint(canvas, c) {
        const ctx = canvas.getContext('2d', { alpha: false });
        const s = square(c);
        ctx.fillStyle = '#ffffff';        // a picture with a transparent background gets a white one
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(c.bitmap, s.left, s.top, s.side, s.side, 0, 0, canvas.width, canvas.height);
        return ctx;
    }

    function encoded(canvas) {
        return new Promise((resolve, reject) => {
            canvas.toBlob((blob) => (blob && blob.type === 'image/png' ? resolve(blob)
                : reject(new Error('The photo could not be made in this browser.'))), 'image/png');
        });
    }

    // The square as the PNG that is sent. A picture full of fine detail can come out larger than a photo may be: its
    // colours are then rounded, a little more each time, until it fits.
    async function photoOf(c, most, size) {
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = paint(canvas, c);
        const whole = ctx.getImageData(0, 0, size, size);
        const room = most * 0.92;         // the server's own file may come out a little larger
        for (let bits = 8; bits >= 3; bits -= 1) {
            if (bits < 8) {
                const levels = (1 << bits) - 1;
                const near = new Uint8ClampedArray(256);
                for (let v = 0; v < 256; v += 1) near[v] = Math.round(Math.round(v * levels / 255) * 255 / levels);
                const less = ctx.createImageData(size, size);
                for (let i = 0; i < whole.data.length; i += 4) {
                    less.data[i] = near[whole.data[i]];
                    less.data[i + 1] = near[whole.data[i + 1]];
                    less.data[i + 2] = near[whole.data[i + 2]];
                    less.data[i + 3] = 255;
                }
                ctx.putImageData(less, 0, 0);
            }
            const blob = await encoded(canvas);
            if (blob.size <= room) return blob;
        }
        throw new Error('This picture has too much detail for a photo. Choose another one.');
    }

    async function open(file) {
        if (file.size > LARGEST_FILE) throw new Error(TOO_LARGE);
        let bitmap;
        try { bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' }); } catch (_) {
            throw new Error(NOT_READ);
        }
        if (!bitmap.width || !bitmap.height) throw new Error(NOT_READ);
        return { bitmap, x: bitmap.width / 2, y: bitmap.height / 2, zoom: 1 };
    }

    // ---- the dialog -------------------------------------------------------------------------------------------------

    function dialog() {
        let modal = document.getElementById(MODAL);
        if (modal) return modal;
        modal = el('div', 'modal my-photo-modal');
        modal.id = MODAL;
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', MODAL + '-title');
        const content = el('div', 'modal-content');
        const header = el('div', 'modal-header');
        const heading = el('h3', null, 'My photo');
        heading.id = MODAL + '-title';
        const close = button('modal-close', '×', () => modal.classList.remove('active'));
        close.setAttribute('aria-label', 'Close');
        header.append(heading, close);
        const body = el('div', 'modal-body');
        body.id = MODAL + '-body';
        // What became of a change is said in one element that stays, so that a screen reader hears it change.
        const word = el('p', 'my-photo-said text-sm');
        word.id = 'my-photo-said';
        word.setAttribute('role', 'status');
        content.append(header, body, word);
        modal.appendChild(content);
        document.body.appendChild(modal);
        return modal;
    }

    function closeMenu() {
        const menu = document.querySelector('.profile-menu');
        if (menu) menu.classList.remove('active');
        const opener = document.getElementById('profile-btn');
        if (opener && typeof opener.focus === 'function') opener.focus();
    }

    // Opened again while a change is on its way, the dialog is as it was left: the change goes on. ``fromWindow``: over
    // Your account, whose button has the focus back afterwards.
    function openMine({ fromWindow = false } = {}) {
        if (!fromWindow) closeMenu();
        const modal = dialog();
        if (!working) { letGo(); render(); }
        modal.classList.add('active');
    }

    function say(text) {
        const node = document.getElementById('my-photo-said');
        if (node) node.textContent = text || '';
    }

    function render() {
        const body = document.getElementById(MODAL + '-body');
        if (!body) return;
        const nodes = [];
        const file = el('input', 'my-photo-file');
        file.type = 'file';
        file.accept = 'image/*';
        file.id = 'my-photo-file';
        file.hidden = true;
        file.addEventListener('change', () => { if (file.files && file.files[0]) take(file.files[0]); });
        nodes.push(file);
        const actions = el('div', 'my-photo-actions');
        const has = !!(mine && mine.photo);
        const on = !!(mine && mine.enabled);
        if (chosen) {
            nodes.push(cropper());
            actions.append(
                button('btn btn-secondary', 'Choose another', () => file.click()),
                button('btn btn-primary my-photo-save', 'Save', save));
        } else {
            const shown = el('span', 'person-avatar my-photo-now');
            const user = me();
            if (user) {
                shown.setAttribute('data-initials', People.initials(user.username));
                shown.classList.add('person-c' + People.colourIndex(user.id));
                onto(shown, on ? { id: user.id, photo: mine.photo } : null);
            }
            shown.setAttribute('role', 'img');
            shown.setAttribute('aria-label', !has ? 'Your initials: you have no photo'
                : on ? 'Your photo' : 'Your initials: profile photos are turned off');
            nodes.push(shown);
            nodes.push(el('p', 'text-secondary text-sm', on
                ? 'Shown beside your name to the people who may see your name here: in chats, calls, rooms and the '
                    + 'people search. An administrator can remove it.'
                : 'Your administrator has turned profile photos off.'
                    + (has ? ' Nobody sees yours. You can still remove it.' : '')));
            if (has) actions.append(button('btn btn-secondary my-photo-remove', 'Remove', remove));
            if (on) {
                actions.append(button('btn btn-primary my-photo-choose', has ? 'Choose another' : 'Choose a photo',
                    () => file.click()));
            }
        }
        nodes.push(actions);
        body.replaceChildren(...nodes);
        Dialogs.unsaved(document.getElementById(MODAL), !!chosen);
        say('');
    }

    function cropper() {
        const box = el('div', 'my-photo-crop');
        const canvas = el('canvas', 'my-photo-square');
        canvas.width = VIEW;
        canvas.height = VIEW;
        canvas.tabIndex = 0;
        canvas.setAttribute('role', 'application');    // the arrow keys are the square's own, in a screen reader too
        canvas.setAttribute('aria-label',
            'Your photo as it will be shown. Drag it, or use the arrow keys, to move it.');
        const redraw = () => paint(canvas, chosen);
        const move = (dx, dy) => {
            const s = square(chosen);
            chosen.x = s.x + dx * s.side;
            chosen.y = s.y + dy * s.side;
            const now = square(chosen);
            chosen.x = now.x;
            chosen.y = now.y;
            redraw();
        };
        let from = null;
        canvas.addEventListener('pointerdown', (e) => {
            from = { x: e.clientX, y: e.clientY };
            if (canvas.setPointerCapture) canvas.setPointerCapture(e.pointerId);
        });
        canvas.addEventListener('pointermove', (e) => {
            if (!from || !chosen) return;
            const wide = canvas.getBoundingClientRect().width || VIEW;
            move((from.x - e.clientX) / wide, (from.y - e.clientY) / wide);
            from = { x: e.clientX, y: e.clientY };
        });
        ['pointerup', 'pointercancel'].forEach((kind) => canvas.addEventListener(kind, () => { from = null; }));
        canvas.addEventListener('keydown', (e) => {
            const by = {
                // As a drag does: the picture goes the way of the arrow, so the square goes the other way over it.
                ArrowLeft: [STEP, 0], ArrowRight: [-STEP, 0], ArrowUp: [0, STEP], ArrowDown: [0, -STEP],
            }[e.key];
            if (!by) return;
            e.preventDefault();
            move(by[0], by[1]);
        });
        const label = el('label', 'my-photo-zoom');
        label.appendChild(el('span', null, 'Zoom'));
        const zoom = el('input');
        zoom.type = 'range';
        zoom.id = 'my-photo-zoom';
        zoom.min = '1';
        zoom.max = String(MOST_ZOOM);
        zoom.step = '0.05';
        zoom.value = String(chosen.zoom);
        zoom.addEventListener('input', () => { chosen.zoom = Number(zoom.value) || 1; move(0, 0); });
        label.appendChild(zoom);
        redraw();
        box.append(canvas, label);
        return box;
    }

    let choice = 0;                       // the newest file chosen: an earlier one read later is let go

    async function take(file) {
        const asked = turn;
        const which = choice += 1;
        try {
            const got = await open(file);
            if (asked !== turn || which !== choice || working) { if (got.bitmap.close) got.bitmap.close(); return; }
            letGo();
            chosen = got;
            render();
            const canvas = document.querySelector('.my-photo-square');
            if (canvas) canvas.focus();
        } catch (e) {
            if (asked === turn && which === choice) say(e.message || NOT_READ);
        }
    }

    // One change at a time: the buttons rest while it is on its way.
    async function change(work, done) {
        if (working) return;
        working = true;
        const asked = turn;
        const buttons = document.querySelectorAll('.my-photo-actions button');
        buttons.forEach((b) => { b.disabled = true; });
        try {
            const state = await work();
            if (asked !== turn) return;
            if (window.PersonCard && me()) window.PersonCard.forget(me().id);
            letGo();
            showMine(state);
            render();
            say(done);
            // The button pressed is gone with the picture: the keyboard goes on from the dialog's first one, or from
            // Close when photos are off and none is left.
            const next = document.querySelector('.my-photo-actions button')
                || document.querySelector('.my-photo-modal .modal-close');
            if (next) next.focus();
        } catch (e) {
            if (asked !== turn) return;
            working = false;
            buttons.forEach((b) => { b.disabled = false; });
            say(e.message || 'The photo could not be changed.');
        }
    }

    function save() {
        if (!chosen || !mine) return;
        change(async () => request('/account/photo', { method: 'PUT', headers: { 'Content-Type': 'image/png' },
            body: await photoOf(chosen, mine.max_bytes, mine.size) }), 'Your photo is saved.');
    }

    function remove() {
        change(() => request('/account/photo', { method: 'DELETE' }), 'Your photo is removed.');
    }

    // The same from Your account, which says itself what came of it.
    async function takeAway() {
        const asked = turn;
        const state = await request('/account/photo', { method: 'DELETE' });
        if (asked !== turn) return;
        if (window.PersonCard && me()) window.PersonCard.forget(me().id);
        showMine(state);
    }

    // For a removal whose answer never came: draws what is so now, and answers whether the photo is gone.
    async function gone() {
        const asked = turn;
        const state = await request('/account/photo');
        if (asked !== turn) return false;
        if (window.PersonCard && me()) window.PersonCard.forget(me().id);
        showMine(state);
        return !state.photo;
    }

    function start() {
        const item = document.getElementById('my-photo-btn');
        if (item) item.addEventListener('click', () => openMine());
    }

    // The account menu's avatars were written anew (app.js updateProfileUI).
    function redraw() { showMine(mine); }

    window.ProfilePhoto = { onto, sessionKnown, redraw, reset, openMine, takeAway, gone, square,
                            photoOf,
                            mine: () => (own ? mine : null) };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
