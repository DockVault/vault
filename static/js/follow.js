// Pages that follow their notices (plain <script>, after app.js).
//
// A notice names the page it is about (its target). When one comes (app.js, handleSocketFrame) while that page shows,
// the page is read again; after a connection that was lost (app.js, appSocketCatchUp) the page that shows is, whatever
// it is. It is done quietly:
//
// - nothing opens, no tab, filter, search or "Show more" changes, and no spinner is drawn;
// - what did not change stays the very same element, so an open part of it stays open, and the keyboard and the scroll
//   stay where they are;
// - while someone is writing in the list, it waits until they are done;
// - a read that fails leaves the page as it is, and every number shown is one the server gave.
//
// Notices that keep coming read a page at once and then ever more seldom, down to every eight seconds, never once for
// each. The last of them is always followed.
//
//   Follow.notice(target)        a notice with this target came: the bell, and its page when it shows
//   Follow.signedIn()            an administrator's requests are read, for the number on the menu's Users
//   Follow.all()                 notices may have been lost: the bell, and the page that shows
//   Follow.bell(draw)            the bell's list is drawn (draw), and the dashboard's "What's waiting for you" with it
//   Follow.redraw(view, same, draw)   draws a list again and puts back what stayed the same (see below)
//   Follow.equal(id, was, now)   a `same` for a list whose rows say all there is to them: they look the same
//   Follow.again(all, at)        remembers which of some controls has the keyboard, to find it among those drawn anew
//   Follow.hold(box, draw)       true while someone is pressing something in the box: it is drawn as the press ends
//   Follow.words(node, said)     writes what a button (or a part of one) says: not again where it says so already, and
//                                not under a press, but as that ends
//   Follow.requests(kind, shown, mine)   the Users page drew its requests (what it drew them from, how many of them
//                                wait for this administrator): the number on the menu's Users
//   Follow.reset()               signed out: nothing read for the account that left stays
(function () {
    'use strict';

    const byId = (id) => document.getElementById(id);
    const shows = (section) => { const s = byId(section + '-section'); return !!s && s.classList.contains('active'); };
    const ask = (path) => apiRequest(path, { silent: true, whenFree: true });
    const text = (value) => JSON.stringify(value === undefined ? null : value);
    const list = (value) => (Array.isArray(value) ? value : []);
    // A list that may be long, as the page itself asks for it: its turn is waited for while the server is busy, and
    // a newer read of it (or leaving its page) gives it up. What is not a list is no answer: never taken for none.
    async function whole(path, key, section) {
        const q = listQuestion('follow ' + key, section);
        try {
            const got = await apiRequest(path, { silent: true, whenFree: true, list: q });
            if (!Array.isArray(got)) throw listNotWhole();
            return got;
        } finally {
            q.over();
        }
    }

    function administrator() {
        return !!currentUser && currentUser.role === 'admin' && !isScopedTemp
            && !(sessionAccess && sessionAccess.is_temp_session);
    }

    // What a page answers when it cannot be drawn now: it is asked again a little later.
    const LATER = 'later';

    // ---- drawing a list again ---------------------------------------------------------------------------------
    // A view says where a list is: `boxes` (the elements it is drawn in, or their ids), `row` (a selector of its rows)
    // and `id` (a row's own id, from the element). A list whose rows stand under headings also says `part` (a selector
    // of a heading with its rows) and `partId`.

    const CONTROLS = 'button, a[href], input, select, textarea, summary, [tabindex]';
    const FIELD = 'input:not([type="checkbox"]):not([type="radio"]):not([type="button"]), textarea, select';
    // A table's own search and filters (static/js/tables.js), which are drawn with it.
    const NARROWED = 'input[type="search"][id], select.table-facet[id]';

    const boxesOf = (view) => view.boxes.map((b) => (typeof b === 'string' ? byId(b) : b)).filter(Boolean);
    // Without what the cards of the names put on a row (static/js/person-card.js): one that stands has it, and an open
    // card marks its name.
    const bare = (row) => (window.PersonCard ? window.PersonCard.bare(row) : row);
    const equal = (id, was, now) => bare(was).isEqualNode(bare(now));

    // What a control is: its id, the name a screen reader says, what is written and what is drawn on it, and its name
    // and writing without their numbers, which count something and move ("Recipients (3)").
    function marksOf(control) {
        const words = [control.id, control.getAttribute('aria-label'), control.textContent, control.innerHTML]
            .map((said) => (said || '').replace(/\s+/g, ' ').trim());
        return words.concat(words.slice(1, 3).map((said) => said.replace(/\d+/g, '').trim()))
            .map((said) => said && control.tagName + ' ' + said);
    }

    // Remembers which of `all`, the controls of a row, is `at`. What it returns finds that one among the controls of
    // the row drawn again, or says null. Someone may be about to press Enter, so no other control may stand in its
    // place: it is known by what it is, where no other one is the same, and by its number in the row only where the
    // row has the very same controls.
    function again(all, at) {
        const nth = all.indexOf(at);
        const was = all.map(marksOf);
        return (all_now) => {
            if (nth < 0) return null;
            const now = all_now.map(marksOf);
            const known = was[nth].findIndex((mark, i) => mark
                && [was, now].every((rows) => rows.filter((marks) => marks[i] === mark).length === 1));
            if (known >= 0) return all_now[now.findIndex((marks) => marks[known] === was[nth][known])];
            return text(was) === text(now) ? all_now[nth] : null;
        };
    }

    // ---- a press under way ------------------------------------------------------------------------------------
    // A press is a click only where it ends on the element it began on. A list drawn anew in between swallowed it: a
    // person pressed "Try again" and nothing happened. So a page that draws a list for a reason of its own (a message
    // came) asks first: `if (Follow.hold(box, draw)) return;`. While something in the box is pressed, by a finger, a
    // mouse or the space bar, the answer is true, and `draw` is called as soon as the press is over. What the press
    // itself does is drawn at once. Enter presses a button as the key goes down, so it needs none of this.
    // A field that is left by that very press ("change", "blur") is one more such reason. In Safari it is enough that
    // the words under the pointer are written again, the same ones too: they are another text then, and no click comes.
    const PRESSED = 'button, a[href], label, summary, [role="button"], .exp-row';
    const PRESS_AT_MOST_MS = 4000;       // one whose end never came (the window was left meanwhile) is given up
    const TAP_CLICKS_WITHIN_MS = 400;    // the click of a tap comes a moment after the finger left
    let pressed = null;
    let pressEnds = 0;
    const held = new Map();              // what is drawn -> where it is, and how

    function hold(box, draw, what = box) {
        held.delete(what);               // drawn now, or waiting with this drawing
        if (!pressed || !box.contains(pressed)) return false;
        held.set(what, { box, draw });
        return true;
    }

    function words(node, said) {
        const write = () => { if (node.textContent !== said) node.textContent = said; };
        if (!hold(node.closest(PRESSED) || node, write, node)) write();
    }

    function pressBegins(e) {
        if (!e.isTrusted || (e.type === 'keydown' ? e.key !== ' ' || e.repeat : e.button !== 0)) return;
        pressed = e.target;
        clearTimeout(pressEnds);
        pressEnds = setTimeout(pressOver, PRESS_AT_MOST_MS);
    }

    // The key or the button is up: the click comes at once, where there is one.
    function pressLifted(e) {
        if (!pressed || (e.type === 'keyup' && e.key !== ' ')) return;
        clearTimeout(pressEnds);
        pressEnds = setTimeout(pressOver, e.type === 'keyup' || e.pointerType === 'mouse' ? 0 : TAP_CLICKS_WITHIN_MS);
    }

    function pressOver() {
        if (!pressed) return;
        pressed = null;
        clearTimeout(pressEnds);
        // After the click has done its work.
        setTimeout(() => {
            const all = Array.from(held.values());
            held.clear();
            all.forEach(({ box, draw }) => { if (box.isConnected) draw(); });
        }, 0);
    }

    ['pointerdown', 'keydown'].forEach((kind) => window.addEventListener(kind, pressBegins, true));
    ['pointerup', 'keyup'].forEach((kind) => window.addEventListener(kind, pressLifted, true));
    // A menu that opens, or a finger that scrolls, ends a press without a click.
    ['click', 'contextmenu', 'pointercancel'].forEach((kind) => window.addEventListener(kind, (e) => {
        if (e.isTrusted) pressOver();
    }, true));

    // Whether something is being written in `box`: a field has the keyboard, or holds text nobody has sent yet.
    function writing(box) {
        const at = document.activeElement;
        if (at && box.contains(at) && at.matches(FIELD)) return true;
        return Array.from(box.querySelectorAll('input, textarea')).some((f) => f.value !== f.defaultValue
            && !/^(search|checkbox|radio|hidden|button|submit|file)$/.test(f.type));
    }

    // What scrolls the list: itself or the nearest element around it that does, else the page. A list in a layer over
    // the page (the bell's) does not move with the page, so nothing scrolls it (null).
    function scroller(box) {
        for (let p = box; p; p = p.parentElement) {
            const css = getComputedStyle(p);
            if (p.scrollHeight > p.clientHeight && /auto|scroll/.test(css.overflowY)) return p;
            if (/fixed|absolute/.test(css.position)) return null;
        }
        return document.scrollingElement;
    }

    // The first row the reader sees, and where it stands.
    function firstSeen(view, rows, pane) {
        const edge = Math.max(0, pane.getBoundingClientRect().top);
        const top = rows.find((r) => { const y = r.getBoundingClientRect(); return y.height > 0 && y.bottom > edge; });
        return top && { id: view.id(top), y: top.getBoundingClientRect().top, pane };
    }

    // The controls of a row, or those of the list (or a part of it) that stand in no row.
    function controls(view, box, row) {
        return Array.from((row || box).querySelectorAll(CONTROLS)).filter((c) => row || !c.closest(view.row));
    }

    // Draws a view again (`draw`, the page's own function), then puts back every row that `same(id, was, now)` says did
    // not change, what a table was narrowed to, the keyboard on the control that had it, and the list where it was
    // scrolled to.
    function redraw(view, same, draw) {
        const kept = boxesOf(view).map((box) => {
            const rows = Array.from(box.querySelectorAll(view.row));
            const at = box.contains(document.activeElement) ? document.activeElement : null;
            const row = at && at.closest(view.row);
            const part = at && !row && view.part ? at.closest(view.part) : null;
            const pane = scroller(box);
            return {
                box, rows, at,
                focus: at && { id: row ? view.id(row) : null, part: part && view.partId(part),
                    find: again(controls(view, part || box, row), at) },
                top: pane && pane.scrollTop > 0 && firstSeen(view, rows, pane),
                narrowed: Array.from(box.querySelectorAll(NARROWED)).map((f) => [f.id, f.value]),
            };
        });
        draw();
        kept.forEach((h) => {
            // The names just drawn open their cards at once, as those that stood there: one of them may have the
            // keyboard.
            if (window.PersonCard) window.PersonCard.ready(h.box);
            const find = (id) => Array.from(h.box.querySelectorAll(view.row)).find((r) => view.id(r) === id);
            h.rows.forEach((was) => {
                const now = was.isConnected ? null : find(view.id(was));
                if (now && same(view.id(was), was, now)) now.replaceWith(was);
                else if (now && view.carry) view.carry(was, now);
            });
            h.narrowed.forEach(([id, value]) => {
                const field = byId(id);
                if (!field || field.value === value) return;
                field.value = value;
                field.dispatchEvent(new Event(field.matches('select') ? 'change' : 'input'));
            });
            if (h.at && document.activeElement !== h.at) {
                const row = h.focus.id === null ? null : find(h.focus.id);
                // A heading's own control, wherever its heading stands now: never the same one of another heading.
                const around = h.focus.part === null ? h.box
                    : Array.from(h.box.querySelectorAll(view.part)).find((p) => view.partId(p) === h.focus.part);
                const one = around && (h.focus.id === null || row) ? h.focus.find(controls(view, around, row)) : null;
                const to = h.at.isConnected ? h.at : (one || row);
                // A control that is gone leaves the keyboard on its row, where Enter does nothing with it.
                if (to && to === row && !(row.tabIndex >= 0)) row.tabIndex = -1;
                if (to) to.focus({ preventScroll: true });
            }
            const row = h.top && find(h.top.id);
            if (row) h.top.pane.scrollTop += row.getBoundingClientRect().top - h.top.y;
        });
    }

    // Reads a view's list again and draws it when it changed. `have`: what the page drew it from; `draw`: draws it from
    // a new answer; `items`: the items of either, each with an `id` (or `key`); `of`: the id of a row's item; `rest`:
    // what every row is drawn from besides its item.
    async function refresh(view) {
        const boxes = boxesOf(view);
        // Its own first read is under way, or someone is writing there.
        const busy = () => boxes.some((b) => b.querySelector(':scope > .spinner') || writing(b));
        if (!view.shows()) return undefined;
        if (busy()) return LATER;
        const had = text(view.have());
        const now = await view.read();
        if (!view.shows()) return undefined;
        // Something was done on the page meanwhile: what came may be older than what it shows.
        if (now === LATER || busy() || text(view.have()) !== had) return LATER;
        if (text(now) === had && !boxes.some((b) => b.querySelector(':scope > .alert-error'))) return undefined;
        const items = view.items || list;
        const key = view.key || ((it) => it.id);
        const known = (all) => new Map(items(all).map((it) => [String(key(it)), text(it)]));
        const before = known(JSON.parse(had) || []);
        const after = known(now);
        const rest = !view.rest || text(view.rest(JSON.parse(had))) === text(view.rest(now));
        const of = view.of || view.id;
        const same = (id, was) => rest && before.has(of(was)) && before.get(of(was)) === after.get(of(was));
        redraw(view, view.same || same, () => view.draw(now));
        return undefined;
    }

    // ---- the pages --------------------------------------------------------------------------------------------

    const data = (name) => (el) => el.dataset[name];
    const pair = (el) => (el.matches('.exp-detail') ? 'detail ' : 'row ') + el.dataset.id;    // a row and its details

    const SHARED_WITH_ME = {
        shows: () => shows('shared'), boxes: ['shared-list'], row: '[data-share-id]', id: data('shareId'),
        have: () => state.sharedWithMe, read: () => whole('/shares/shared-with-me', 'shared with me', 'shared'),
        key: (it) => it.share_id,
        draw: (now) => { state.sharedWithMe = now; renderShared(); },
    };
    const SHARED_BY_ME = {
        shows: () => shows('shared') && byId('shared-tab-by-me').style.display !== 'none',
        boxes: ['shared-by-me-list'], row: '[data-share-id]', id: data('shareId'),
        have: () => state.sharedByMe, read: () => whole('/shares', 'shared by me', 'shared'),
        draw: (now) => { state.sharedByMe = now; renderSharedByMe(); },
        // The recipients of a card that shows them stay shown, and are read again.
        carry: (was, now) => {
            const [shown, next] = [was, now].map((card) => card.querySelector('.share-recipients'));
            if (!shown || !next || shown.style.display === 'none') return;
            const id = now.dataset.shareId;
            next.style.display = '';
            next.replaceChildren(...shown.childNodes);
            ask('/shares/' + id + '/claims').then((claims) => renderShareClaims(id, claims, next)).catch(() => {});
        },
    };
    const UPLOAD_LINKS = {
        shows: () => shows('uploadlinks'), boxes: ['receivers-list', 'receivers-vaults'], row: '[data-receiver-id]',
        id: data('receiverId'), have: () => state.myReceivers,
        read: async () => list(((await ask('/receivers')) || {}).receivers),
        draw: (now) => { renderMyReceivers(now); renderReceiverVaults(now); },
    };
    const TEMP_CREDS = {
        shows: () => shows('temp-creds') && !tempCredsNotOffered(), boxes: ['active-temp-creds'],
        row: '.cred-row, .exp-detail', id: pair,
        have: () => tempCredsAll, read: async () => tempCredsNewestFirst(await ask('/temp-creds/list')),
        // A row's countdown looks for the row it was started for, so none of the old ones is put back.
        same: () => false, draw: (now) => { tempCredsAll = now; tempCredsLost = false; renderTempCreds(); },
    };
    const NOTES = {
        shows: () => shows('notes') && !!state.noteLinks,
        boxes: ['notes-list', 'notes-received-list', 'notes-shared-list'], row: '[data-note-id], [data-link-id]',
        id: (el) => el.dataset.noteId || el.dataset.linkId,
        // Whether the links' last read failed is part of what the page shows (renderNotes says so).
        have: () => ({ mine: state.notes, received: state.notesReceived, links: state.noteLinks,
            missing: !!state.noteLinksMissing }),
        read: async () => {
            const q = listQuestion('follow notes', 'notes');
            const of = (path, name) => wholeList(path, name, { silent: true, list: q });
            try {
                const [mine, received, links] = await Promise.all([of('/notes', 'notes'),
                    of('/notes/received', 'notes'),
                    of('/note-links', 'links').catch((e) => { if (isGivenUp(e)) throw e; return null; })]);
                return { mine, received, links: links || state.noteLinks, missing: !links };
            } finally {
                q.over();
            }
        },
        items: (all) => [].concat(list(all.mine), list(all.received), list(all.links)),
        draw: (now) => {
            state.notes = now.mine; state.notesReceived = now.received; state.noteLinks = now.links;
            state.noteLinksMissing = now.missing;
            // One that became encrypted while the other lists were on their way would keep its words after a lock.
            if (typeof NotesPage !== 'undefined') NotesPage.forgetLate();
            renderNotes();
        },
    };
    const VAULTS = {
        shows: () => shows('vaults'), boxes: ['vaults-list'], row: '.vault-card', id: data('vaultId'),
        // The person's own groups (static/js/vault-groups.js).
        part: '.vault-group', partId: (el) => el.dataset.group || '',
        have: () => state.allVaults,
        read: async () => {
            const now = (await whole('/vaults', 'vaults', 'vaults')).filter((v) => !v.is_receiver);
            try { await zkDecryptVaultNames(now); } catch (_) { /* their labels stay */ }
            return now;
        },
        // A card's heading is a level lower under a group's.
        rest: (all) => list(all).some((v) => v.group && !v.is_default),
        draw: (now) => { state.allVaults = now; renderVaults(); },
    };
    const USERS = {
        shows: () => shows('users') && administrator(), boxes: ['users-list'], row: '.exp-row, .exp-detail', id: pair,
        of: data('id'),
        have: () => ({ users: usersView.users, total: usersView.total, groups: usersView.groups }),
        read: async () => {
            const asked = usersView.asked;
            const query = usersPageQuery().path;
            const [page, groups] = await Promise.all([ask(query), ask('/groups')]);
            // Another page or filter was asked for meanwhile, or this page is past the end now.
            if (asked !== usersView.asked || query !== usersPageQuery().path) return LATER;
            if (!page.users.length && page.total && usersView.skip) { loadUsers(); return LATER; }
            return { users: page.users, total: page.total, groups: list(groups) };
        },
        items: (all) => list(all.users), rest: (all) => all.groups,
        draw: (now) => {
            Object.assign(usersView, now);
            populateUsersGroupFilter();
            renderUsersTable();
        },
    };
    // The requests an administrator decides, above the accounts on the Users page. Read for every administrator, on
    // any page: their number stands on the menu's Users.
    const drawn = {};
    const waits = {};
    const CHANGES = {
        shows: administrator, boxes: ['credential-requests-list'], row: '[data-request-id]', id: data('requestId'),
        have: () => drawn.changes,
        read: async () => list(((await ask('/admin/credential-requests')) || {}).requests),
        draw: (now) => renderCredentialRequests(now),
    };
    const ADMINISTRATORS = {
        shows: administrator, boxes: ['sso-admin-requests-list', 'sso-admin-requests-decided-list'],
        row: '[data-request-id]', id: data('requestId'), have: () => drawn.administrators,
        read: async () => (await ask('/admin/sso/admin-requests')) || {},
        items: (all) => [].concat(list(all.held), list(all.decided)),
        draw: (now) => renderSsoAdminRequests(now),
    };
    // The dashboard's "What's waiting for you": unread notices, then what was shared with this person.
    const LANE = { boxes: ['lane-waiting'], row: '[data-lane-id]', id: data('laneId') };
    const laneShows = () => shows('dashboard') && Array.isArray(state.dashboardShared);
    const DASHBOARD = Object.assign({
        shows: laneShows, have: () => state.dashboardShared,
        read: async () => {
            const now = ((await ask('/api/dashboard/mine?part=shared_with_me')) || {}).shared_with_me;
            if (!Array.isArray(now)) throw new Error('not read');
            return now;
        },
        same: equal,
        draw: (now) => { state.dashboardShared = now; state.dashboardSharedMissing = false; renderWaitingLane(now); },
    }, LANE);

    // The pages by what a target begins with; what stands after that names a part of the page. Each is a list of what
    // is read again, and none of it asks for anything while its page does not show.
    const PAGES = {
        '#shared': [SHARED_WITH_ME, DASHBOARD],
        '#shared/by-me': [SHARED_BY_ME],
        '#uploadlinks': [UPLOAD_LINKS],
        '#temp-creds': [TEMP_CREDS],
        '#notes': [NOTES],
        '#vaults': [VAULTS],
        '#vault': [VAULTS],
        '#contacts': [{ run: () => AccountPages.followContacts() }],
        '#compliance': [{ run: () => followCompliance() }],
        '#users': [USERS, CHANGES, ADMINISTRATORS],
    };
    const BELL = { run: () => loadNotifications() };

    function viewsOf(target) {
        const parts = String(target || '').split('/');
        const known = (n) => Object.prototype.hasOwnProperty.call(PAGES, n);
        const name = [parts.slice(0, 2).join('/'), parts[0]].find(known);
        return name ? PAGES[name] : [];
    }

    // ---- when ------------------------------------------------------------------------------------------------

    const FIRST_MS = 1000;
    const LONGEST_MS = 8000;

    // Each view's reads: `due` (it is to be read), `busy` (it is being read, or waits after a read), when the last one
    // ended (`at`) and how long it waited after it (`pause`). A sign-out ends them all: an answer for the account that
    // left never comes (app.js, _sessionsEnded), and the next one begins afresh.
    let reads = new Map();
    let session = null;

    async function follow(view) {
        if (session !== _sessionsEnded) { session = _sessionsEnded; reads = new Map(); }
        const all = reads;
        if (!all.has(view)) all.set(view, { due: false, busy: false, at: 0, pause: 0 });
        const mine = all.get(view);
        mine.due = true;
        if (mine.busy) return;
        mine.busy = true;
        await null;               // those that come in one go are one
        if (Date.now() - mine.at > LONGEST_MS) mine.pause = 0;
        while (mine.due && all === reads && session === _sessionsEnded) {
            mine.due = false;
            try {
                if (await (view.run ? view.run() : refresh(view)) === LATER) mine.due = true;
            } catch (_) { /* the page stays as it is */ }
            mine.at = Date.now();
            mine.pause = Math.min(mine.pause * 2 || FIRST_MS, LONGEST_MS);
            await new Promise((done) => { setTimeout(done, mine.pause); });
        }
        mine.busy = false;
    }

    function notice(target) {
        follow(BELL);
        viewsOf(target).forEach(follow);
    }

    function all() {
        follow(BELL);
        new Set([].concat(...Object.values(PAGES))).forEach(follow);
    }

    function bell(draw) {
        redraw({ boxes: ['notif-list'], row: '.notif-item', id: data('id') }, equal, draw);
        if (laneShows()) redraw(LANE, equal, () => renderWaitingLane(state.dashboardShared));
    }

    // ---- the number on the menu's Users ------------------------------------------------------------------------

    function requests(kind, shown, mine) {
        drawn[kind] = shown;
        waits[kind] = mine;
        const n = (waits.changes || 0) + (waits.administrators || 0);
        if (window.Live) window.Live.setCount('users', n,
            n + (n === 1 ? ' request waits' : ' requests wait') + ' for your approval');
    }

    function signedIn() { [CHANGES, ADMINISTRATORS].forEach(follow); }

    // The requests are drawn for an administrator on any page, so the page a sign-out leaves holds them too.
    function reset() {
        renderCredentialRequests([]);
        renderSsoAdminRequests({});
        [drawn, waits].forEach((kept) => Object.keys(kept).forEach((k) => { delete kept[k]; }));
        held.clear();
    }

    window.Follow = { notice, signedIn, all, bell, redraw, equal, again, hold, words, requests, reset, LATER };
})();
