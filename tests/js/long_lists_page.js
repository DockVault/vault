'use strict';
// The page's own scripts (tests/js/whole_page.js) asking for lists that may be long, with a server stood in for and a
// clock the scenario moves. Run from the root of the tree: node tests/js/long_lists_page.js <scenario>; it prints what
// the scenario saw as JSON (tests/test_long_lists_on_the_page.py).
const path = require('path');
const { document, print } = require(path.resolve('tests/js/whole_page.js')).load(
    { scripts: ['people.js', 'person-card.js', 'tables.js', 'live.js', 'follow.js', 'dashboard-actions.js',
                'chat-picker.js'] });
const realImmediate = setImmediate;

// ---- the clock: timers run when the scenario moves it
let now = 0, serial = 0;
const timers = new Map();
global.setTimeout = (fn, ms) => { serial += 1; timers.set(serial, { at: now + (ms || 0), fn }); return serial; };
global.clearTimeout = (id) => { timers.delete(id); };
global.setInterval = (fn, ms) => { serial += 1; timers.set(serial, { at: now + ms, fn, every: ms }); return serial; };
global.clearInterval = (id) => { timers.delete(id); };
const started = Date.now();
Date.now = () => started + now;
Object.defineProperty(globalThis, 'performance', { value: { now: () => now }, configurable: true });
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((done) => realImmediate(done)); };
async function pass(ms) {
    const end = now + ms;
    await settle();
    for (;;) {
        const next = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
        if (!next) break;
        now = Math.max(now, next[1].at);
        if (next[1].every) next[1].at = now + next[1].every; else timers.delete(next[0]);
        next[1].fn();
        await settle();
    }
    now = end;
}

// ---- the server: routes[path] is an answer, or (n) => the answer to the n-th request of that path.
// An answer: { status, json | raw, takes (ms), fails (no answer), breaks (cut on its way), headers }. A request whose
// signal aborts while it takes is cut off as in a browser, and noted; one marked `late` comes all the same, as an
// answer that was on its way when the request was given up.
const asked = [];
const aborted = [];
const routes = {};
const counts = {};
const BUSY = { status: 503,
    json: { detail: 'The vault is busy with this right now. Try again in a moment.', reason: 'busy' },
    headers: { 'retry-after': '5' }, takes: 20000 };
function response(how) {
    const raw = how.raw !== undefined ? how.raw : JSON.stringify(how.json === undefined ? {} : how.json);
    const headers = Object.assign({ 'content-type': 'application/json' }, how.headers || {});
    const text = async () => { if (how.breaks) throw new TypeError('network error'); return raw; };
    return { ok: how.status < 400, status: how.status, statusText: '',
        headers: { get: (h) => headers[h.toLowerCase()] || null },
        text, json: async () => JSON.parse(await text()), clone() { return response(how); } };
}
const cut = () => Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' });
global.fetch = async (url, opts) => {
    const at = String(url).replace(API_BASE, '');
    const signal = opts && opts.signal;
    if (signal && signal.aborted) throw cut();
    const n = counts[at] = (counts[at] || 0) + 1;
    asked.push([now, at]);
    let how = routes[at];
    if (typeof how === 'function') how = how(n, (opts && opts.headers) || {});
    if (how === undefined) how = { status: 200, json: {} };
    if (how.status === undefined && !how.fails) how = { status: 200, json: how };
    if (how.takes) {
        await new Promise((done, fail) => {
            const timer = global.setTimeout(done, how.takes);
            if (signal && !how.late) {
                signal.addEventListener('abort', () => { clearTimeout(timer); aborted.push([now, at]); fail(cut()); });
            }
        });
    }
    if (how.fails) throw new TypeError('Failed to fetch');
    return response(how);
};
const ask = (at) => asked.filter(([, p]) => p === at).map(([t]) => t);

// ---- the page
const el = (tag, id, parent, cls) => {
    const made = document.createElement(tag);
    if (id) made.id = id;
    if (cls) made.className = cls;
    (parent || document.body).appendChild(made);
    return made;
};
const LISTS = { shared: ['shared-list'], notes: ['notes-list', 'notes-received-list', 'notes-shared-list'],
    dashboard: ['lane-waiting', 'lane-favourites', 'lane-recent', 'lane-attention'], vaults: [], settings: [] };
Object.entries(LISTS).forEach(([name, boxes]) => {
    const section = el('div', name + '-section', null, 'content-section');
    boxes.forEach((id) => el('div', id, section));
});
const byMe = el('div', 'shared-tab-by-me', document.getElementById('shared-section'));
byMe.style.display = 'none';
el('div', 'shared-by-me-list', byMe);
el('div', 'notif-list');
const view = el('div', 'vault-view-section', null, 'content-section');
el('div', 'vault-files-tab', view, 'vault-tab-content active');
const table = el('table', null, view);
el('tbody', 'vault-files-table-body', table);
el('div', 'vault-files-grid', view);
const open = (name) => document.querySelectorAll('.content-section').forEach((s) => {
    s.classList.toggle('active', s.id === name + '-section');
});
const box = (id) => document.getElementById(id);
const words = (id) => box(id).textContent.replace(/\s+/g, ' ').trim();
global.getComputedStyle = ({ style }) => ({ overflowY: style.overflowY || '', position: style.position || '' });
window.scrollTo = () => {}; globalThis.scrollTo = () => {};
document.scrollingElement = document.documentElement;
document.documentElement.scrollTop = 0;
require(path.resolve('tests/js/mini_dom.js')).Element.prototype.getBoundingClientRect =
    () => ({ left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 });
const frame = (target) => handleSocketFrame(
    { type: 'monitor', event: { type: 'notification', owner_user_id: 'me', target } });
const share = (id, name, more) => Object.assign({ id, share_id: id, vault_id: 'v-' + id, target_type: 'vault',
    vault_name: name, status: 'active' }, more || {});

const said = [];
const VAULT = '11111111-2222-3333-4444-555555555555';
const FILES = `/vaults/${VAULT}/files`;
const file = (id, name) => ({ id, type: 'file', name, size: 1, modified: '2026-12-24T10:00:00' });
function signIn() {
    authToken = 'made-up'; currentUser = { id: 'me', username: 'ada', role: 'user' };
    isScopedTemp = false; sessionAccess = {};
    ['showError', 'showWarning', 'showInfo', 'showSuccess'].forEach((n) => {
        globalThis[n] = (m) => { said.push([Math.round(now / 1000), n, m]); };
    });
    globalThis.showToast = (m, t) => { said.push([Math.round(now / 1000), 'toast ' + t, m]); };
    routes['/features'] = { temp_credentials: true };
    routes['/notifications?limit=20'] = { notifications: [], unread_count: 0 };
    routes['/notifications/unread-count'] = { count: 0 };
    routes['/shares'] = []; routes['/shares/shared-with-me'] = [];
}
function openVaultPage(folder) {
    open('vault-view');
    state.currentVault = { id: VAULT, name: 'Plans', type: 'standard', has_password: false };
    state.currentVaultId = VAULT; state.currentFolderId = folder || null; state.currentPath = [];
    state.unlockedVaultId = VAULT;
    uploadManager.refreshResumable = () => {};
}
const MINE = '/api/dashboard/mine';
const drawn = () => (state.currentFiles || []).map((f) => f.name);
async function watching(items) {
    openVaultPage(); routes[FILES] = { items };
    await loadVaultFiles(); startVaultFileWatch(); asked.length = 0; counts[FILES] = 0;
}

const S = {
    // The open folder's watch rests ten times as long as its last answer took, at most two minutes.
    async watch_rest_is_bounded() {
        await watching([file('a', 'a.txt')]);
        routes[FILES] = () => ({ status: 200, json: { items: [file('a', 'a.txt')] }, takes: 60000 });
        await pass(6000 + 60000);
        const answered = now;
        await pass(400000);
        return { next_after_s: (ask(FILES)[1] - answered) / 1000 };
    },
    // What the rest after a slow answer leaves as it was: one question at a time, what the person does shows at once,
    // a busy answer keeps the list on the screen, and another folder is watched at once.
    async watch_keeps_its_promises() {
        await watching([file('a', 'a.txt')]);
        routes[FILES] = () => ({ status: 200, json: { items: [file('a', 'a.txt')] }, takes: 60000 });
        await pass(6000 + 60000);
        const while_one_waits = ask(FILES).length;
        routes[FILES] = { items: [file('a', 'a.txt'), file('c', 'c.txt')] };
        loadVaultFiles(); await pass(1000);
        const own_change = drawn();
        let once = true;
        routes[FILES] = () => (once ? (once = false, BUSY) : { items: [file('a', 'a.txt'), file('c', 'c.txt')] });
        loadVaultFiles(); await pass(22000);
        const while_busy = drawn();
        await pass(20000);
        const other = `${FILES}?folder_id=f2`;
        routes[other] = { items: [file('d', 'd.txt')] };
        state.currentFolderId = 'f2'; await loadVaultFiles();
        routes[other] = { items: [file('d', 'd.txt'), file('e', 'e.txt')] };
        const opened = now;
        for (let m = 0; m < 40 && !drawn().includes('e.txt'); m += 1) await pass(1000);
        return { while_one_waits, own_change, while_busy, other_folder_seen_after_s: (now - opened) / 1000 };
    },
    // Three lanes send small files, half a second each, for a minute, into a folder whose list takes `takes` ms. Each
    // finished upload asks for the list (filesAfterUpload); no list is given up for one, and the last upload is shown.
    async uploads(takes) {
        openVaultPage(); let there = 1;
        routes[FILES] = () => ({ status: 200, takes,
            json: { items: Array.from({ length: there }, (_, i) => file('f' + i, i + '.txt')) } });
        const first = loadVaultFiles(); await pass(takes + 100); await first;
        asked.length = 0; aborted.length = 0;
        let last = state.listed, stop = false;
        const drawings = [], from = now;
        const lane = async () => {
            while (!stop) {
                await new Promise((done) => setTimeout(done, 500));
                there += 1; filesAfterUpload(VAULT);
            }
        };
        lane(); lane(); lane();
        for (let t = 0; t < 60000; t += 100) {
            await pass(100);
            if (state.listed !== last) { last = state.listed; drawings.push((now - from) / 1000); }
        }
        stop = true;
        await pass(2 * takes + 12000);
        const thereAtEnd = there;               // the lanes' last files too, sent as they stopped
        const gaps = drawings.concat([60]).map((d, i, a) => d - (i ? a[i - 1] : 0));
        return { requests: ask(FILES).length, given_up: aborted.length, drawn_times: drawings.length,
            longest_gap_s: Math.max(...gaps), there: thereAtEnd, shown_afterwards: (state.currentFiles || []).length };
    },
    uploads_fast() { return S.uploads(40); },
    uploads_1s() { return S.uploads(1000); },
    uploads_3s() { return S.uploads(3000); },
    // The new password is given over a covered vault; while its list is on the way an upload of before ends.
    async uncover_and_upload() {
        openVaultPage(); state.currentVault.has_password = true; state.vaultKey = VaultReceipts.keyOf(VAULT);
        routes[FILES] = (n, h) => (h['X-Vault-Receipt'] === 'new'
            ? { status: 200, takes: 2000, json: { items: [file('a', 'a.txt')] } }
            : { status: 401, takes: 30, json: { detail: 'Vault password is required' } });
        state.vaultCovered = true;
        VaultReceipts.take(VAULT, { open: 'new', open_seconds: 3600, hours: 12 });
        let took = null;
        loadVaultFiles({ uncovering: true, typed: true, refused: () => true }).then((v) => { took = v; });
        // An upload of before ends, and something asks for the plain list (as an upload did before).
        await pass(1000); filesAfterUpload(VAULT); loadVaultFiles().catch(() => {}); await pass(10000);
        return { took, shows: drawn(), still_open: state.vaultKey.value === 'new', cut_off: aborted.length };
    },
    // A vault with a password is being listed after it was given just now; a plain list does not give that up.
    async typed_password_and_upload() {
        openVaultPage(); state.currentVault.has_password = true;
        state.vaultKey = VaultReceipts.take(VAULT, { open: 'right', open_seconds: 3600, hours: 12 });
        routes[FILES] = (n, h) => (h['X-Vault-Receipt'] === 'right'
            ? { status: 200, takes: 2000, json: { items: [file('a', 'a.txt')] } }
            : { status: 401, takes: 30, json: { detail: 'Vault password is required' } });
        let took = null;
        loadVaultFiles({ typed: true }).then((v) => { took = v; });
        await pass(1000); loadVaultFiles().catch(() => {}); await pass(10000);
        return { took, shows: drawn(), still_open: state.vaultKey.value === 'right', cut_off: aborted.length, said };
    },
    // A folder longer than the vault can ever list at once (413, too_long, no Retry-After): its sentence is shown as it
    // came, and nothing asks again but the person. A whole list so refused is not asked for a second time either.
    async too_long() {
        await watching([file('a', 'a.txt')]);
        const SAID = 'This folder holds more files than this vault can list at once.';
        const REFUSED = { status: 413, takes: 2600, json: { detail: SAID, reason: 'too_long' } };
        const tbody = document.getElementById('vault-files-table-body');
        const place = () => tbody.textContent + (tbody.innerHTML ? '|' + tbody.innerHTML : '');
        routes[FILES] = REFUSED; delete tbody.innerHTML;      // the small DOM keeps what was set, as a string
        await pass(6000 + 2600 + 100);
        const by_the_watch = { asked: ask(FILES).length, says: place() };
        const lane = setInterval(() => filesAfterUpload(VAULT), 500);
        window.dispatchEvent(new Event('focus'));
        await pass(120000);
        clearInterval(lane);
        const unasked = ask(FILES).length - by_the_watch.asked;
        delete tbody.innerHTML; state.filesFilter = 'a'; renderVaultFiles();
        const while_finding = place(); state.filesFilter = '';
        const before = ask(FILES).length;
        loadVaultFiles(); await pass(3000);
        const opened_again = { asked: ask(FILES).length - before, says: place() };
        await pass(60000);
        const after_opening = ask(FILES).length - before - 1;
        routes[FILES] = { items: [file('a', 'a.txt'), file('b', 'b.txt')] };
        await loadVaultFiles();
        const fits = drawn();
        const watched = ask(FILES).length;
        await pass(30000);
        routes['/shares'] = REFUSED;
        let whole = null;
        wholeList('/shares', 'shares').catch((e) => { whole = e; });
        await pass(10000);
        // A folder the person opens for the first time, and a 413 of another kind (what was sent was too large).
        routes[FILES + '?folder_id=big'] = REFUSED;
        state.currentFolderId = 'big'; delete tbody.innerHTML;
        let big = null;
        loadVaultFiles().then((v) => { big = v; }); await pass(3000);
        const opened = { took: big, says: place(), path: state.currentFolderId };
        const watchedBig = ask(FILES + '?folder_id=big').length;
        filesAfterUpload(VAULT); await pass(60000);
        const big_unasked = ask(FILES + '?folder_id=big').length - watchedBig;
        return { by_the_watch, unasked, while_finding, opened_again, after_opening, fits,
            watch_again: ask(FILES).length > watched, whole_asked: ask('/shares').length,
            whole_says: whole && serverWords(whole), whole_too_long: listTooLong(whole), opened, big_unasked,
            other_413: listTooLong(Object.assign(new Error('Too large'), { status: 413 })), said };
    },
    // The person opens a folder; while its list is on the way, an upload into the vault ends.
    async folder_and_upload() {
        openVaultPage(); routes[FILES] = { items: [file('a', 'a.txt')] }; await loadVaultFiles();
        routes[FILES + '?folder_id=F'] = { status: 200, takes: 3000, json: { items: [file('b', 'b.txt')] } };
        const t = now; state.currentFolderId = 'F'; let ok = null, at = null;
        loadVaultFiles().then((v) => { ok = v; at = now - t; });
        await pass(2500); filesAfterUpload(VAULT); await pass(10000);
        return { ok, after_ms: at, shows: drawn() };
    },
    // A question that failed after a minute does not make the watch rest ten minutes.
    async watch_failure_does_not_count() {
        await watching([file('a', 'a.txt')]);
        const dies = now + 1000;
        routes[FILES] = () => (now < dies + 5500 ? { fails: true, takes: 60000 }
            : { items: [file('a', 'a.txt'), file('b', 'b.txt')] });
        await pass(6000); await pass(61000);
        const back = now;
        for (let m = 0; m < 200 && !drawn().includes('b.txt'); m += 1) await pass(6000);
        return { seen_after_s: (now - back) / 1000 };
    },
    // The list read after a change, told busy for a while, is not part of the rest.
    async watch_reload_does_not_count() {
        await watching([file('a', 'a.txt')]);
        const many = { status: 200, json: { items: [file('b', 'b.txt')] }, takes: 7000 };
        routes[FILES] = (n) => (n === 1 ? many : n < 4 ? BUSY : many);
        await pass(6000 + 7000);
        const answered = now;
        await pass(900000);
        // Its next own question, after the list read for the change (its 2nd to 4th requests).
        return { next_after_s: (ask(FILES)[4] - answered) / 1000, shows: drawn() };
    },
    // Back to the tab: asked at once, unless an answer came a moment ago.
    async watch_focus() {
        await watching([file('a', 'a.txt')]);
        routes[FILES] = () => ({ status: 200, json: { items: [file('a', 'a.txt')] }, takes: 7000 });
        await pass(6000 + 7000);
        let before = ask(FILES).length;
        refreshFilesIfChanged(); await pass(1000);
        const at_once = ask(FILES).length - before;
        await pass(9000); before = ask(FILES).length;
        refreshFilesIfChanged(); await pass(100);
        return { a_moment_after_an_answer: at_once, ten_seconds_after: ask(FILES).length - before };
    },
    // A change the watch saw, whose list was told busy until the waits ran out, is read again on a later turn.
    async watch_change_kept_until_read() {
        await watching([file('a', 'a.txt')]);
        const whole = { items: [file('a', 'a.txt'), file('b', 'b.txt')] };
        routes[FILES] = (n) => (n >= 2 && n <= 6 ? BUSY : whole);
        await pass(6000); await pass(200000);
        return { shows: drawn() };
    },
    // Folders opened and left while the server is busy: nothing more is asked of them, and the one on its way is cut
    // off.
    async abandoned_folders() {
        openVaultPage(); routes[FILES] = { items: [file('a', 'a.txt')] };
        await loadVaultFiles(); asked.length = 0;
        const F = (f) => `${FILES}?folder_id=${f}`;
        ['one', 'two'].forEach((f) => { routes[F(f)] = () => BUSY; });
        for (const f of ['one', 'two']) { state.currentFolderId = f; loadVaultFiles(); await pass(2000); }
        state.currentFolderId = null; await loadVaultFiles();
        const left = now;
        await pass(300000);
        return { shows: drawn(), asked_after_leaving: asked.filter(([t, p]) => t > left && p !== FILES).length,
            cut_off: aborted.filter(([, p]) => p !== FILES).length, said };
    },
    // The page left: what it asked for is given up.
    async page_left() {
        open('notes'); ['/notes', '/notes/received', '/note-links'].forEach((p) => { routes[p] = () => BUSY; });
        loadNotes(); await pass(3000);
        cleanupPreviousView('dashboard');
        const left = now; await pass(300000);
        return { asked_after_leaving: asked.filter(([t]) => t > left).length, cut_off: aborted.length };
    },
    async notes_opened_again() {
        open('notes'); ['/notes', '/notes/received', '/note-links'].forEach((p) => { routes[p] = () => BUSY; });
        for (let i = 0; i < 5; i += 1) { loadNotes(); await pass(3000); }
        await pass(400000);
        const key = ask('/ecc/keys/public').length;
        return { asked: ['/notes', '/notes/received', '/note-links'].flatMap(ask).length, key, said };
    },
    async dashboard_opened_again() {
        open('dashboard'); routes[MINE] = () => BUSY;
        for (let i = 0; i < 5; i += 1) { loadDashboardStats(); await pass(3000); }
        await pass(400000);
        return { asked: ask(MINE).length };
    },
    // The dashboard, with the server busy for as long as it is asked, and one whose answer lacks some of its parts.
    async dashboard_busy() {
        open('dashboard'); routes[MINE] = () => BUSY;
        const lanes = () => ['lane-waiting', 'lane-attention', 'lane-favourites', 'lane-recent'].map(words);
        loadDashboardStats();
        await pass(30000); const meanwhile = lanes();
        await pass(400000); const in_the_end = lanes();
        routes[MINE] = { vaults: null, shared_with_me: null, expiring_shares: null, expiring_note_links: null };
        loadDashboardStats(); await pass(30000);
        return { meanwhile, in_the_end, some: lanes() };
    },
    // A folder of the open vault, opened while the server is busy: its place says the list is still coming.
    async folder_still_coming() {
        openVaultPage(); routes[FILES] = { items: [file('a', 'a.txt')] }; await loadVaultFiles();
        const F = `${FILES}?folder_id=one`;
        routes[F] = (n) => (n < 3 ? BUSY : { items: [file('o', 'one.txt')] });
        state.currentFolderId = 'one'; loadVaultFiles();
        await pass(25000); const meanwhile = words('vault-files-table-body');
        await pass(60000);
        return { meanwhile, shows: drawn() };
    },
    // A vault opened while the server is busy: it is said at the first busy answer.
    async vault_opened_busy() {
        open('vaults');
        routes[`/vaults/${VAULT}`] = { id: VAULT, name: 'Plans', type: 'standard', has_password: false,
            my_permission: 'owner', owner_id: 'me' };
        uploadManager.refreshResumable = () => {};
        routes[FILES] = () => BUSY;
        openVault(VAULT);
        await pass(30000);
        return { said };
    },
    // follow.js reads the shares as the page does: it waits its turn, and a body that is no list is no answer.
    async follow_shares() {
        const got = {};
        for (const [name, how] of [['busy once', (n) => (n === 1 ? BUSY : [share('a', 'Atlas'), share('b', 'Birch')])],
                                   ['empty body', () => ({ status: 200, raw: '' })]]) {
            open('shared'); state.sharedWithMe = [share('a', 'Atlas')]; renderShared();
            const at = '/shares/shared-with-me'; asked.length = 0; counts[at] = 0; routes[at] = how;
            frame('#shared'); await pass(600000);
            got[name] = { asked: ask(at).length, shows: words('shared-list'),
                kept: Array.isArray(state.sharedWithMe) ? state.sharedWithMe.length : null };
        }
        return got;
    },
    // The links were missing; read again by follow.js, there are none: the page says so, and not that they are missing.
    async follow_notes_links_come() {
        open('notes'); state.notesTab = 'shared';
        routes['/notes'] = { notes: [] }; routes['/notes/received'] = { notes: [] };
        routes['/note-links'] = { status: 500, json: { detail: 'no' } };
        await loadNotes(); await settle(); const first = words('notes-shared-list');
        routes['/note-links'] = { links: [] };
        frame('#notes'); await pass(20000);
        return { first, then: words('notes-shared-list') };
    },
    // Notes opened for the first time, and its tab "Sent to me" pressed while the answers come: each list takes a
    // second, whether the account has a key three, or the server is busy at first, or the lists do not come.
    async notes_tab_pressed_early() {
        const got = {}, seen = () => words('notes-received-list');
        const press = () => { state.notesTab = 'received'; renderNotes(); };
        const opened = () => { open('notes'); state.noteLinks = undefined; state.notes = undefined;
            state.notesReceived = undefined; state.notesTab = 'mine'; };
        const slow = (json, takes) => ({ status: 200, json, takes });
        const card = () => box('notes-received-list').querySelector('.note-card');
        opened();
        routes['/notes'] = slow({ notes: [] }, 1000); routes['/note-links'] = slow({ links: [] }, 1000);
        routes['/notes/received'] = slow({ notes: [{ id: 'n', title: 'For you', sent_from: 'bob' }] }, 1000);
        routes['/ecc/keys/public'] = slow({ has_keypair: false }, 3000);
        loadNotes(); await pass(500); press();
        got.before = seen();
        await pass(1500); press();
        const first = card(); got.lists_there = seen();
        await pass(5000);
        got.shows = seen().startsWith('For you'); got.drawn_again = !!first && first !== card();
        opened(); routes['/notes/received'] = () => BUSY;
        loadNotes(); await pass(21000); press();
        got.busy = seen();
        opened(); routes['/notes/received'] = { status: 500, json: { detail: 'Not now.' } };
        loadNotes(); await pass(9000); press();
        got.failed = seen();
        return got;
    },
    // The links' list does not come again: the ones shown are said to be the earlier ones.
    async notes_links_kept() {
        open('notes'); state.notesTab = 'shared';
        const l = (id) => ({ id, title: 'Link ' + id, status: 'active' });
        routes['/notes'] = { notes: [] }; routes['/notes/received'] = { notes: [] };
        routes['/note-links'] = { links: [l('1')] };
        await loadNotes();
        routes['/note-links'] = { status: 500, json: { detail: 'no' } }; await loadNotes();
        return { shows: words('notes-shared-list') };
    },
    // What a person reads when a list did not come: never the words of the browser or of a parser.
    async words_of_a_failure() {
        const got = {};
        open('notes');
        routes['/notes/received'] = { notes: [] }; routes['/note-links'] = { links: [] };
        const whole = JSON.stringify({ notes: [{ id: 'n', title: 'Salary', body: 'x'.repeat(50) }] });
        const answers = [['cut', { status: 200, raw: whole.slice(0, 60) }], ['empty', { status: 200, raw: '' }],
            ['breaks', { status: 200, breaks: true }], ['offline', { fails: true }],
            ['proxy 502', { status: 502, raw: '<html>', headers: { 'content-type': 'text/html' } }]];
        for (const [name, how] of answers) {
            state.noteLinks = undefined; state.notes = undefined; routes['/notes'] = how; asked.length = 0;
            const t = now; loadNotes(); await pass(30000);
            got['notes ' + name] = { shows: words('notes-list'), asked_s: ask('/notes').map((x) => (x - t) / 1000) };
        }
        open('shared');
        for (const [name, how] of answers) {
            routes['/shares'] = how; routes['/shares/shared-with-me'] = how;
            let a = loadShared(); await pass(30000); await a;
            a = loadSharedByMe(); await pass(30000); await a;
            got['shares ' + name] = { shows: [words('shared-list'), words('shared-by-me-list')] };
        }
        return got;
    },
    // An answer of the folder with no list in it leaves the list on screen.
    async empty_folder_body() {
        openVaultPage(); routes[FILES] = { items: [file('a', 'a.txt'), file('b', 'b.txt')] };
        await loadVaultFiles();
        routes[FILES] = { status: 200, raw: '' }; await loadVaultFiles();
        return { shows: drawn() };
    },
    // An older answer never stands over a newer one.
    async older_answers() {
        open('shared'); byMe.style.display = '';
        routes['/shares'] = (n) => (n === 1 ? { status: 200, json: [share('a', 'Old')], takes: 9000, late: true }
            : { status: 200, json: [share('a', 'Old'), share('b', 'New')], takes: 1000 });
        loadSharedByMe(); await pass(500); loadSharedByMe(); await pass(20000);
        const share_shown = words('shared-by-me-list').includes('New');
        open('notes'); routes['/notes/received'] = { notes: [] }; routes['/note-links'] = { links: [] };
        const kept = { notes: [{ id: 'n', title: 'Kept note' }] };
        routes['/notes'] = (n) => (n === 1 ? { status: 500, json: { detail: 'Internal' }, takes: 9000, late: true }
            : { status: 200, json: kept, takes: 1000 });
        loadNotes(); await pass(500); loadNotes(); await pass(20000);
        // The list of vaults: the first answer comes late, after the newer one was drawn.
        open('vaults');
        routes['/vaults'] = (n) => (n === 1
            ? { status: 200, json: [{ id: 'a', name: 'Atlas' }], takes: 9000, late: true }
            : { status: 200, json: [{ id: 'a', name: 'Atlas' }, { id: 'b', name: 'Birch' }], takes: 1000 });
        loadVaults(); await pass(500); loadVaults(); await pass(20000);
        const late = state.allVaults.map((v) => v.name);
        // And while the names of the first answer are still being opened.
        routes['/vaults'] = (n) => (n === 3 ? [{ id: 'a', name: 'Atlas' }]
            : [{ id: 'a', name: 'Atlas' }, { id: 'b', name: 'Birch' }, { id: 'c', name: 'Cedar' }]);
        const opens = zkDecryptVaultNames;
        let first = true;
        zkDecryptVaultNames = (all) => (first ? (first = false, new Promise((done) => setTimeout(done, 5000)))
            : opens(all));
        loadVaults(); await pass(1000); loadVaults(); await pass(20000);
        zkDecryptVaultNames = opens;
        return { share_shown, notes: words('notes-list'), vaults: late,
            opening: state.allVaults.map((v) => v.name) };
    },
    // The lists of shares wait while the server is busy, and say meanwhile that they are still coming.
    async shares_wait() {
        open('shared'); byMe.style.display = '';
        const once = (list) => (n) => (n === 1 ? BUSY : list);
        routes['/shares/shared-with-me'] = once([share('a', 'Atlas')]);
        routes['/shares'] = once([share('b', 'Birch')]);
        loadShared(); loadSharedByMe();
        await pass(22000); const meanwhile = [words('shared-list'), words('shared-by-me-list')];
        await pass(30000);
        return { meanwhile, then: [words('shared-list'), words('shared-by-me-list')] };
    },
    // The dashboard waits, and is drawn once its answer is there: what the answer says ends soon is shown as that,
    // also on a computer whose clock is weeks off.
    async dashboard_waits() {
        open('dashboard');
        const long_ago = new Date(Date.now() - 20 * 86400e3).toISOString();
        const soon = new Date(Date.now() + 86400e3).toISOString();
        routes[MINE] = (n) => (n === 1 ? BUSY : {
            vaults: { count: 9, bytes: 5, favourites: [{ id: 'a', name: 'Atlas' }],
                recent: [{ id: 'b', name: 'Birch' }] },
            shared_with_me: [share('s', 'Cedar', { status: 'available' })],
            expiring_note_links: [{ id: 'l', title: 'Plan', expires_at: soon },
                { id: 'e', title: '', encrypted: true, expires_at: soon }],
            expiring_shares: [{ id: 'x', vault_name: 'Dogwood', target_name: null, expires_at: long_ago }] });
        loadDashboardStats(); await pass(60000);
        return Object.fromEntries(['attention', 'waiting', 'favourites', 'recent'].map((n) => [n, words('lane-' + n)]));
    },
    // The chat's picker waits for the list of vaults, and says meanwhile that it is still coming.
    async picker_waits() {
        const panel = el('div', 'picker-here');
        routes['/vaults'] = (n) => (n === 1 ? BUSY : [{ id: 'v1', name: 'Atlas', type: 'standard' }]);
        ChatPicker.mount(panel, { onAdd: () => {}, onClose: () => {} }).open();
        await pass(22000); const meanwhile = panel.textContent.replace(/\s+/g, ' ').trim();
        await pass(30000);
        return { meanwhile, then: panel.textContent.replace(/\s+/g, ' ').trim() };
    },
    // The list of vaults waits while the server is busy, and says meanwhile that it is still coming.
    async vaults_wait() {
        open('vaults');
        routes['/vaults'] = (n) => (n === 1 ? BUSY : [{ id: 'a', name: 'Atlas' }]);
        loadVaults(); await pass(22000);
        const meanwhile = words('vaults-list');
        routes['/vaults'] = (n) => (n <= 2 ? BUSY : [{ id: 'a', name: 'Atlas' }, { id: 'b', name: 'Birch' }]);
        await pass(60000);
        return { meanwhile, then: (state.allVaults || []).map((v) => v.name) };
    },
    // The picker waits for a vault's list of files, and says meanwhile that it is still coming.
    async picker_files_wait() {
        const panel = el('div', 'picker-files');
        const at = '/vaults/v1/files';
        routes['/vaults'] = [{ id: 'v1', name: 'Atlas', type: 'standard' }];
        routes[at] = (n) => (n === 1 ? BUSY : { items: [file('f', 'paper.pdf')] });
        ChatPicker.mount(panel, { onAdd: () => {}, onClose: () => {} }).open();
        await pass(1000);
        panel.querySelector('.chat-picker-vault').click();
        await pass(22000); const meanwhile = panel.textContent.replace(/\s+/g, ' ').trim();
        await pass(30000);
        return { meanwhile, then: panel.textContent.replace(/\s+/g, ' ').trim() };
    },
    // After a sign-out nothing more is asked.
    async signed_out() {
        openVaultPage(); routes[FILES] = { items: [file('a', 'a.txt')] }; await loadVaultFiles(); asked.length = 0;
        routes[`${FILES}?folder_id=one`] = () => BUSY; routes['/shares'] = () => BUSY; routes['/notes'] = () => BUSY;
        routes['/notes/received'] = { notes: [] }; routes['/note-links'] = { links: [] };
        state.currentFolderId = 'one';
        loadVaultFiles(); loadSharedByMe(); loadNotes();
        await pass(21000); const before = asked.length; said.length = 0;
        _sessionsEnded += 1; await pass(300000);
        return { asked_after: asked.length - before, said };
    },
};

(async () => {
    signIn();
    const got = await S[process.argv[2]]();
    print(JSON.stringify(got));
    process.exit(0);
})().catch((e) => { print('FAILED ' + e.stack); process.exit(1); });
