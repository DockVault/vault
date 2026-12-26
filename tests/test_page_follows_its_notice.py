"""A page that shows follows the notices about it: read again quietly, without a reload.

A notice reached the bell and, of all pages, Notes and Users. The others stayed as they were until a reload, the
dashboard said "You're all caught up." beside a bell that showed 1, and the number of approvals on the menu was the one
of the sign-in. static/js/follow.js reads the page a notice points at. The page's own code runs here under Node
(tests/js/whole_page.js) with a clock the test moves; tests/test_ui_page_follows_its_notice.py sees it in a browser,
with what Node's small document cannot show: the scroll, the tables drawn as markup, the two themes."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
(async () => {
const { document, print } = require('./tests/js/whole_page.js').load(
    { scripts: ['people.js', 'person-card.js', 'tables.js', 'live.js', 'follow.js', 'account-pages.js',
                'compliance.js'],
      missing: ['cmp-body'] });

const { Element } = require('./tests/js/mini_dom.js');
global.Node = Object.getPrototypeOf(Element);

// ---- a layout: every row of a list is 100 high, and stands where what scrolls its list puts it
global.getComputedStyle = ({ style }) => ({ overflowY: style.overflowY || '', position: style.position || '' });
document.scrollingElement = document.documentElement;
document.documentElement.scrollTop = 0;
const placed = new Map();                             // list -> what scrolls it
Element.prototype.getBoundingClientRect = function () {
    const by = placed.get(this.parentNode);
    const top = by ? (by.from || 0) + 100 * [...this.parentNode.children].indexOf(this) - by.scrollTop : this.from || 0;
    return { left: 0, right: 0, top, bottom: top + (by ? 100 : 0), width: 0, height: by ? 100 : 0 };
};

// ---- a clock the test moves
let now = 0, serial = 0;
const timers = new Map();
global.setTimeout = (fn, ms) => { serial += 1; timers.set(serial, { at: now + (ms || 0), fn }); return serial; };
global.clearTimeout = (id) => { timers.delete(id); };
global.setInterval = () => 0;
const started = Date.now();
Date.now = () => started + now;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((done) => setImmediate(done)); };
async function pass(ms) {
    const end = now + ms;
    await settle();
    for (;;) {
        const next = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        timers.delete(next[0]);
        now = Math.max(now, next[1].at);
        next[1].fn();
        await settle();
    }
    now = end;
}

// ---- the server
const asked = [];
const answers = {
    '/notifications?limit=20': { notifications: [], unread_count: 0 }, '/notifications/unread-count': { count: 0 },
    '/api/dashboard/mine?part=shared_with_me': { shared_with_me: [] },
    '/shares/shared-with-me': [], '/shares': [], '/receivers': { receivers: [] }, '/temp-creds/list': [],
    '/notes': { notes: [] }, '/notes/received': { notes: [] }, '/note-links': { links: [] }, '/vaults': [],
    '/contacts': { contacts: [] }, '/contacts/requests': { incoming: [], outgoing: [] },
    '/compliance/cases': { cases: [], access_enabled: true },
    '/compliance/auditors': { grants: [], access_enabled: true },
    '/compliance/holds': { cases: [], access_enabled: true }, '/compliance/me': { grant: null },
    '/admin/credential-requests': { requests: [] }, '/admin/sso/admin-requests': { held: [], decided: [] },
};
const refused = {};                                   // path -> how it fails
let held = null;                                      // while set, answers wait for it
async function answer(path) {
    asked.push(path);
    const value = JSON.parse(JSON.stringify(answers[path] === undefined ? {} : answers[path]));
    if (held) await held;
    if (refused[path]) throw refused[path];
    return value;
}
global.apiRequest = answer;
global.fetch = async (url) => {
    const value = await answer(String(url).replace(API_BASE, ''));
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => value, clone() { return this; } };
};
const since = () => asked.splice(0).sort();

// ---- the page
const el = (tag, id, parent, cls) => {
    const made = document.createElement(tag);
    if (id) made.id = id;
    if (cls) made.className = cls;
    (parent || document.body).appendChild(made);
    return made;
};
const LISTS = { shared: ['shared-list'], uploadlinks: ['receivers-list', 'receivers-vaults'], notes: ['notes-list',
    'notes-received-list', 'notes-shared-list'], dashboard: ['lane-waiting', 'lane-favourites', 'lane-recent'],
    users: ['credential-requests-block', 'sso-admin-requests'], compliance: ['cmp-root'],
    vaults: [], 'temp-creds': [] };
Object.entries(LISTS).forEach(([name, boxes]) => {
    const section = el('div', name + '-section', null, 'content-section');
    boxes.forEach((id) => el('div', id, section));
});
const byMe = el('div', 'shared-tab-by-me', document.getElementById('shared-section'));
byMe.style.display = 'none';
el('div', 'shared-by-me-list', byMe);
el('div', 'credential-requests-list', document.getElementById('credential-requests-block'));
['sso-admin-requests-list', 'sso-admin-requests-decided-list'].forEach((id) => {
    el('div', id, document.getElementById('sso-admin-requests'));
});
el('div', 'notif-list');
['users', 'compliance'].forEach((name) => { el('span', 'nav-' + name + '-count').hidden = true; });
const open = (name) => document.querySelectorAll('.content-section').forEach((s) => {
    s.classList.toggle('active', s.id === name + '-section');
});
const box = (id) => document.getElementById(id);
const rows = (id, sel) => box(id).querySelectorAll(sel);
const signIn = (role) => { authToken = 'made-up'; currentUser = { id: 'me', username: 'ada', role: role || 'user' };
    isScopedTemp = false; sessionAccess = {}; };
const frame = (target) => handleSocketFrame({ type: 'monitor',
    event: { type: 'notification', owner_user_id: 'me', target } });
const share = (id, name, more) => Object.assign({ share_id: id, vault_id: 'v-' + id, target_type: 'vault',
    vault_name: name, status: 'active' }, more || {});
const said = (id) => ({ hidden: box(id).hidden, text: box(id).textContent, title: box(id).title });
signIn();
await askPageSurface();                               // what the page asks for as it loads
await pass(0);
since();
const out = {};
BODY
print(JSON.stringify(out));
process.exit(0);
})().catch((e) => { process.stdout.write('FAILED ' + e.stack); process.exit(1); });
"""


def _page(body, *more_scripts):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    page = PAGE.replace("'compliance.js']", ", ".join(["'compliance.js'", *map(repr, more_scripts)]) + "]")
    page = page.replace("BODY", body)
    done = subprocess.run([node, "-"], input=page, capture_output=True, text=True,
                          encoding="utf-8", timeout=60, cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


BELL = "/notifications?limit=20"
WAITING = "/api/dashboard/mine?part=shared_with_me"        # what the dashboard's lane is drawn from
READS = {
    "shared": ["/shares/shared-with-me"], "uploadlinks": ["/receivers"],
    "notes": ["/note-links", "/notes", "/notes/received"],
    "vaults": ["/vaults"], "temp-creds": ["/temp-creds/list"], "dashboard": [WAITING],
}


@pytest.mark.parametrize("target, page", [
    ("#shared", "shared"), ("#shared", "dashboard"), ("#uploadlinks", "uploadlinks"),
    ("#uploadlinks/drops/x", "uploadlinks"),
    ("#notes", "notes"), ("#vault/11111111-1111-4111-8111-111111111111", "vaults"), ("#temp-creds", "temp-creds"),
])
def test_a_notice_reads_its_page_when_that_page_shows_and_nothing_else(target, page):
    got = _page("""
state.noteLinks = []; state.dashboardShared = [];
open(%s); frame(%s); await pass(9000); out.shows = since();
open('settings'); frame(%s); await pass(9000); out.elsewhere = since();
""" % (json.dumps(page), json.dumps(target), json.dumps(target)))
    assert got["shows"] == sorted([BELL] + READS[page])
    assert got["elsewhere"] == [BELL]


def test_a_reminder_about_what_the_person_shared_reads_that_list_only():
    got = _page(r"""
state.sharedWithMe = []; state.sharedByMe = [];
open('shared');
frame('#shared/by-me/x'); await pass(9000); out.other_tab = since();
byMe.style.display = '';
frame('#shared/by-me/x'); await pass(9000); out.its_tab = since();
""")
    assert got == {"other_tab": [BELL], "its_tab": sorted([BELL, "/shares"])}


@pytest.mark.parametrize("target", ["", "#nothing", "constructor", "#shared-by-someone", "#settings", "#profile"])
def test_a_target_that_names_none_of_them_reads_the_bell_alone(target):
    got = _page("open('shared'); frame(%s); await pass(9000); out.asked = since();" % json.dumps(target))
    assert got == {"asked": [BELL]}


def test_what_a_notice_brings_is_drawn_and_what_did_not_change_is_the_same_element():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas'), share('b', 'Birch')];
renderShared();
open('shared');
let spun = 0;
const draw = box('shared-list').replaceChildren.bind(box('shared-list'));
box('shared-list').replaceChildren = (...nodes) => { draw(...nodes); spun += rows('shared-list', '.spinner').length; };
const [a, b] = rows('shared-list', '[data-share-id]');
b.querySelector('.open-shared-btn').focus();
answers['/shares/shared-with-me'] = [share('c', 'Cedar', { status: 'available' }), share('a', 'Atlas two'),
    share('b', 'Birch')];
frame('#shared');
await pass(0);
const cards = [...box('shared-list').children];
out.names = cards.map((r) => r.querySelector('.vault-name').childNodes[0].textContent);
out.kept = [cards[1] === a, cards[2] === b];
out.keyboard = document.activeElement === b.querySelector('.open-shared-btn');
out.spun = spun;
frame('#shared'); await pass(9000);
out.drawn_again = box('shared-list').children[0] !== cards[0];
""")
    assert got == {"names": ["Cedar", "Atlas two", "Birch"], "kept": [False, True], "keyboard": True, "spun": 0,
                   "drawn_again": False}


def test_a_reader_further_down_a_list_stays_where_they_were():
    got = _page(r"""
const page = document.documentElement;
// What is new comes second, so the rows from there on move and the first one does not.
const told = (n) => Array.from({ length: n }, (_, i) => ({ id: 'n' + (i ? n - i : 'first'), is_read: true }));
const some = (n) => Array.from({ length: n }, (_, i) => share('s' + (i ? n - i : 'first'), 'Number'));
const where = (list, id) => [...box(list).children].find((r) => (r.dataset.shareId || r.dataset.id) === id)
    .getBoundingClientRect().top;
open('shared');
state.sharedWithMe = some(9); renderShared();
notifItems = told(9); renderNotifications();
placed.set(box('shared-list'), page);
box('notif-list').style.position = 'absolute';        // over the page, and it does not move with it
placed.set(box('notif-list'), { scrollTop: 150 });

page.scrollTop = 330;                                  // the fourth card is the first one seen
answers['/shares/shared-with-me'] = some(10);
answers['/notifications?limit=20'] = { unread_count: 0, notifications: told(11) };
frame('#shared'); await pass(9000);
out.page = [page.scrollTop, where('shared-list', 's6')];

// The bell's list scrolls by itself.
const bell = box('notif-list');
Object.assign(bell, { scrollHeight: 1100, clientHeight: 300, scrollTop: 250, from: 200 });
bell.style.overflowY = 'auto';
placed.set(bell, bell);
answers['/notifications?limit=20'].notifications = told(12);
frame('#settings'); await pass(9000);
out.bell = [bell.scrollTop, where('notif-list', 'n9'), page.scrollTop];

// Who is at the top sees what is new.
page.scrollTop = 0;
answers['/shares/shared-with-me'] = [share('new', 'New')].concat(some(10));
frame('#shared'); await pass(9000);
out.top = [page.scrollTop, where('shared-list', 'new')];
""")
    assert got == {"page": [430, -30], "bell": [350, 150, 430], "top": [0, 0]}


def test_the_keyboard_goes_to_the_same_control_of_a_row_that_was_drawn_again():
    got = _page(r"""
const mine = (id, name) => Object.assign(share(id, name, { claim_count: 1 }), { id });
state.sharedByMe = [mine('a', 'Atlas'), mine('b', 'Birch')];
renderSharedByMe();
open('shared'); byMe.style.display = '';
const buttons = (id) => rows('shared-by-me-list', '[data-share-id]').find((r) => r.dataset.shareId === id)
    .querySelectorAll('button');
const second = buttons('b')[1];
second.focus();
answers['/shares'] = [mine('c', 'Cedar'), mine('a', 'Atlas'), mine('b', 'Birch two')];
frame('#shared/by-me/b'); await pass(0);
out.drawn_again = buttons('b')[1] !== second;
out.on = buttons('b').indexOf(document.activeElement);
""")
    assert got == {"drawn_again": True, "on": 1}


# What stands in a row before and after it was drawn again, which of them has the keyboard, and which has it then
# (None: none of them). A control is written as what it says, or as (its name for a screen reader, what it says).
AGAIN = {
    "a name before them no longer counts": (["ada", "Accept", "Decline"], 1, ["Accept", "Decline"], 0),
    "one more before it": (["Reply", "Delete"], 1, ["Reply", "Edit", "Delete"], 2),
    "it is gone, and another stands in its place": (["Reply", "Edit", "Delete"], 1, ["Reply", "Delete"], None),
    "the only one is another now": (["Withdraw"], 0, ["Remove"], None),
    "as many as before, and all of them others": (["Turn on", "Edit"], 0, ["Turn off", "Edit"], None),
    "its name holds a word that changed": ([("Accept ada", "Accept"), ("Decline ada", "Decline")], 0,
                                           [("Accept adele", "Accept"), ("Decline adele", "Decline")], 0),
    "its number moved": (["Recipients (2)", "Revoke"], 0, ["Recipients (13)", "Revoke"], 0),
    "two that differ by a number are two": (["Key 1", "Key 2"], 1, ["Key 2", "Key 3"], 0),
    "two that differ by a number, one of them gone": (["Key 1", "Key 2"], 0, ["Key 2", "Key 3"], None),
    "two of one name among the very same": (["Open", "Remove", "Remove"], 2, ["Open", "Remove", "Remove"], 2),
    "two of one name and one more": (["Remove", "Remove"], 1, ["Remove", "Remove", "Remove"], None),
    "one that says nothing": (["", "Open"], 0, ["", "Open"], 0),
    "one that says nothing in another row": (["", "Open"], 0, ["", "Close"], None),
}


@pytest.mark.parametrize("case", list(AGAIN))
def test_the_control_that_has_the_keyboard_is_known_by_what_it_is(case):
    before, at, after, to = AGAIN[case]
    got = _page("const before = %s, after = %s, at = %d;" % (json.dumps(before), json.dumps(after), at) + r"""
const row = (all) => all.map((one) => {
    const [name, words] = Array.isArray(one) ? one : [null, one];
    const made = el('button');
    made.textContent = words;
    if (name) made.setAttribute('aria-label', name);
    return made;
});
const was = row(before);
const find = Follow.again(was, was[at]);
const drawn = row(after);
const to = find(drawn);
out.to = to === null ? null : drawn.indexOf(to);
out.elsewhere = Follow.again(was, document.body)(was);
""")
    assert got == {"to": to, "elsewhere": None}, case


def test_the_recipients_of_a_card_stay_shown_and_are_read_again():
    got = _page(r"""
const mine = (count) => Object.assign(share('a', 'Atlas', { claim_count: count }), { id: 'a' });
const claim = (id) => ({ id, user_id: id, username: id, download_count: 0, preview_count: 0 });
const card = () => rows('shared-by-me-list', '[data-share-id]')[0];
const told = () => card().querySelectorAll('.share-claim-row').length;
state.sharedByMe = [mine(1)];
renderSharedByMe();
open('shared'); byMe.style.display = '';
answers['/shares/a/claims'] = [claim('ben')];
card().querySelectorAll('button').find((b) => /Recipients/.test(b.textContent)).click(); await pass(0);
const was = card();
answers['/shares'] = [mine(2)];
answers['/shares/a/claims'] = [claim('ben'), claim('cy')];
let go;
const ready = new Promise((done) => { go = done; });
const ask = global.apiRequest;
global.apiRequest = async (path) => {
    const got = await ask(path);
    if (path.endsWith('/claims')) await ready;
    return got;
};
frame('#shared/by-me/a'); await pass(0);
out.meanwhile = [card() !== was, told(), rows('shared-by-me-list', '.spinner').length];
go(); await pass(0);
out.read = [told(), card().querySelector('.share-recipients').style.display];
card().querySelectorAll('button').find((b) => /Recipients/.test(b.textContent)).click();
await pass(9000); since();
answers['/shares'] = [mine(3)];
frame('#shared/by-me/a'); await pass(9000);
out.closed = [since(), card().querySelector('.share-recipients').style.display];
""")
    assert got == {"meanwhile": [True, 1, 0], "read": [2, ""], "closed": [[BELL, "/shares"], "none"]}


def test_a_page_that_did_not_change_is_not_drawn():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')];
renderShared();
open('shared');
el('p', 'marker', box('shared-list'));          // gone as soon as the list is drawn
answers['/shares/shared-with-me'] = [share('a', 'Atlas')];
frame('#shared'); await pass(9000);
out.same = [since().length, !!box('shared-list').querySelector('#marker')];
answers['/shares/shared-with-me'] = [share('a', 'Atlas two')];
frame('#shared'); await pass(9000);
out.changed = [since().length, !!box('shared-list').querySelector('#marker')];
""")
    assert got == {"same": [2, True], "changed": [2, False]}


def test_many_notices_read_the_page_a_few_times():
    """Thirty in one go, then one every second for half a minute: ever fewer reads the longer it goes on. What the last
    one brought is there."""
    got = _page(r"""
state.sharedWithMe = [];
open('shared');
for (let i = 0; i < 30; i++) frame('#shared');
await pass(20000);
out.at_once = since().length;
for (let i = 0; i < 30; i++) {
    answers['/shares/shared-with-me'] = [share('s' + i, 'Number ' + i)];
    frame('#shared');
    await pass(1000);
}
await pass(20000);
out.over_time = since().length;
out.shown = box('shared-list').querySelector('.vault-name').textContent;
frame('#shared'); await pass(0);
out.next_one_at_once = since().length;
await pass(9000);                               // quiet again: the pauses begin at a second again
frame('#shared'); await pass(500);
frame('#shared'); await pass(1000);
out.and_the_one_after = since().length;
""")
    # The bell and the page, once each: they came before the first read began.
    assert got["at_once"] == 2, got
    assert got["over_time"] <= 2 * 8, got
    assert got["shown"] == "Number 29" and got["next_one_at_once"] == 2, got
    assert got["and_the_one_after"] == 4, got


def test_a_notice_that_comes_while_the_page_is_read_is_not_lost():
    got = _page(r"""
state.sharedWithMe = [];
open('shared');
let go; held = new Promise((done) => { go = done; });
frame('#shared'); await pass(0);
answers['/shares/shared-with-me'] = [share('a', 'Atlas')];      // after the read that is under way
frame('#shared'); await pass(5000);
out.meanwhile = since().length;
held = null; go();
await pass(5000);
out.after = since();
out.shown = rows('shared-list', '.vault-name').map((n) => n.textContent);
""")
    assert got == {"meanwhile": 2, "after": sorted([BELL, "/shares/shared-with-me"]), "shown": ["Atlas"]}


def test_a_page_left_during_its_read_is_not_drawn():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')]; renderShared(); open('shared');
answers['/shares/shared-with-me'] = [share('a', 'Atlas'), share('b', 'Beta')];
let go; held = new Promise((r) => { go = r; });
frame('#shared'); await pass(0);
open('vaults'); held = null; go(); await pass(20000);
out.drawn = rows('shared-list', '[data-share-id]').length;
""")
    assert got == {"drawn": 1}


def test_a_sign_out_ends_the_reads_that_wait():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')]; renderShared(); open('shared');
frame('#shared'); await pass(10); frame('#shared'); await pass(10);
out.before = since().length;
_sessionsEnded += 1; await pass(30000);
out.after = since();
""")
    assert got["before"] > 0 and got["after"] == []


def test_what_was_done_on_the_page_meanwhile_is_not_undone_by_an_older_answer():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')];
renderShared();
open('shared');
answers['/shares/shared-with-me'] = [share('a', 'Atlas', { status: 'available' })];
let go; held = new Promise((done) => { go = done; });
frame('#shared'); await pass(0);
answers['/shares/shared-with-me'] = [share('a', 'Atlas'), share('b', 'Birch')];
state.sharedWithMe = [share('a', 'Atlas'), share('b', 'Birch')];      // claimed here, and the page drew it
renderShared();
held = null; go(); await pass(0);
out.at_once = rows('shared-list', '.vault-name').map((n) => n.textContent);
await pass(5000);
out.later = rows('shared-list', '.vault-name').map((n) => n.textContent);
""")
    assert got == {"at_once": ["Atlas", "Birch"], "later": ["Atlas", "Birch"]}


def test_a_page_someone_writes_on_waits_until_they_are_done():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')];
renderShared();
open('shared');
const field = el('input', 'typing', rows('shared-list', '[data-share-id]')[0]);
field.defaultValue = '';
field.focus();
answers['/shares/shared-with-me'] = [];
frame('#shared'); await pass(20000);
out.focused = [since(), rows('shared-list', '[data-share-id]').length];
document.activeElement = document.body;
field.value = 'half a sentence';
await pass(20000);
out.typed = [since(), rows('shared-list', '[data-share-id]').length];
field.value = '';
await pass(9000);
out.done = [since(), rows('shared-list', '[data-share-id]').length];
""")
    assert got == {"focused": [[BELL], 1], "typed": [[], 1], "done": [["/shares/shared-with-me"], 0]}


def test_a_page_in_its_own_first_read_is_left_to_it():
    got = _page(r"""
state.sharedWithMe = undefined;
el('div', null, box('shared-list'), 'spinner');
open('shared');
frame('#shared'); await pass(3000);
out.while_loading = since();
state.sharedWithMe = [];
renderShared();
await pass(9000);
out.then = since();
""")
    assert got == {"while_loading": [BELL], "then": ["/shares/shared-with-me"]}


def test_a_read_that_fails_leaves_the_page_and_the_next_notice_reads_again():
    got = _page(r"""
state.sharedWithMe = [share('a', 'Atlas')];
renderShared();
open('shared');
let toasts = 0;
global.showToast = () => { toasts += 1; };
refused['/shares/shared-with-me'] = new Error('No answer.');
frame('#shared'); await pass(9000);
out.failed = [since().length, rows('shared-list', '.vault-name').map((n) => n.textContent), toasts];
delete refused['/shares/shared-with-me'];
answers['/shares/shared-with-me'] = [];
frame('#shared'); await pass(9000);
out.again = [since().length, rows('shared-list', '.vault-name').length];
""")
    assert got == {"failed": [2, ["Atlas"], 0], "again": [2, 0]}


def test_the_notes_page_keeps_its_links_when_they_alone_cannot_be_read():
    got = _page(r"""
state.notes = [{ id: 'n1', title: 'One' }]; state.notesReceived = [];
state.noteLinks = [{ id: 'l1', tag_name: 'Link' }];
state.notesTab = 'received'; state.notesQuery = '';
open('notes');
answers['/notes'] = { notes: [{ id: 'n1', title: 'One' }] };
answers['/notes/received'] = { notes: [{ id: 'n2', title: 'Two' }] };
refused['/note-links'] = new Error('No answer.');
frame('#notes'); await pass(0);
out.received = rows('notes-received-list', '[data-note-id]').map((n) => n.dataset.noteId);
out.links = state.noteLinks.map((l) => l.id);
out.tab = state.notesTab;
""")
    assert got == {"received": ["n2"], "links": ["l1"], "tab": "received"}


def test_a_note_encrypted_while_its_page_was_read_again_leaves_no_words():
    """In another tab, while the links were still on their way. Its words would stay after a lock. Mutation: the page
    drawn without a look."""
    got = _page(r"""
state.notes = [{ id: 'n1', title: 'One', body: 'words' }]; state.notesReceived = [];
state.noteLinks = []; state.notesTab = 'mine'; state.notesQuery = '';
open('notes');
answers['/notes'] = { notes: [{ id: 'n1', title: 'One now', body: 'words' }, { id: 'n2', title: 'Two', body: '' }] };
const links = new Promise((done) => { out.come = done; });
global.apiRequest = async (path) => {
    const got = await answer(path);
    if (path === '/note-links') await links;
    return got;
};
frame('#notes'); await pass(0);
localStorage.setItem('dv-note-revisions:me', JSON.stringify([['n1', 1, 'x']]));
out.come(); delete out.come; await pass(0);
out.notes = state.notes.map((n) => [n.title, n.body, !!n.encrypted]);
out.shown = box('notes-list').textContent.includes('One now');
""", "notes-encrypted.js", "note-links-encrypted.js", "notes-encrypted-page.js")
    assert got == {"notes": [["", "", True], ["Two", "", False]], "shown": False}


@pytest.mark.parametrize("came", ["null", "{ notes: 1 }", "new Error('No answer.')"])
def test_a_list_of_notes_that_did_not_come_whole_leaves_the_page_as_it_is(came):
    """A proxy may turn an answer that broke off into one without a body: that is no empty list."""
    got = _page(r"""
state.notes = [{ id: 'n1', title: 'One' }, { id: 'n2', title: 'Two' }]; state.notesReceived = [];
state.noteLinks = []; state.notesTab = 'mine'; state.notesQuery = '';
open('notes'); renderNotes();
answers['/notes/received'] = { notes: [] }; answers['/note-links'] = { links: [] };
const came = CAME;
if (came instanceof Error) refused['/notes'] = Object.assign(came, { unanswered: true });
else answers['/notes'] = came;
frame('#notes'); await pass(0);
out.at_once = since().filter((p) => p === '/notes').length;
await pass(4000);                                   // the second question, after a pause
out.shown = rows('notes-list', '[data-note-id]').map((n) => n.dataset.noteId).sort();
out.kept = state.notes.length;
out.asked = out.at_once + since().filter((p) => p === '/notes').length;
delete refused['/notes'];
answers['/notes'] = { notes: [{ id: 'n3', title: 'Three' }] };
frame('#notes'); await pass(9000);
out.after = rows('notes-list', '[data-note-id]').map((n) => n.dataset.noteId);
""".replace("CAME", came))
    assert got == {"at_once": 1, "shown": ["n1", "n2"], "kept": 2, "asked": 2, "after": ["n3"]}


def test_the_dashboards_lane_follows_the_bell():
    got = _page(r"""
state.dashboardShared = [];
renderWaitingLane([]);
open('dashboard');
out.before = box('lane-waiting').textContent;
answers['/notifications?limit=20'] = { unread_count: 1, notifications: [
    { id: 'x', type: 'share_received', title: 'ada shared a vault with you', target: '#shared', is_read: false }] };
answers['/api/dashboard/mine?part=shared_with_me'] = { shared_with_me: [share('a', 'Atlas', { status: 'available' })] };
frame('#shared'); await pass(0);
out.after = rows('lane-waiting', '.dashboard-lane-title').map((n) => n.textContent);
out.badge = box('notif-badge').textContent;
const [first, second] = [...box('lane-waiting').children];
notifItems[0].is_read = true;
renderNotifications();
out.read = rows('lane-waiting', '.dashboard-lane-title').map((n) => n.textContent);
out.same = box('lane-waiting').children[0] === second;
open('vaults');
notifItems[0].is_read = false;
renderNotifications();
out.not_on_another_page = rows('lane-waiting', '.dashboard-lane-title').length;
""")
    assert got == {"before": "You're all caught up.", "after": ["ada shared a vault with you", "Atlas"], "badge": "1",
                   "read": ["Atlas"], "same": True, "not_on_another_page": 1}


# ---- the numbers on the menu ---------------------------------------------------------------------------------------

REQUESTS = r"""
const change = (id, mine) => ({ id, label: 'A new password', target_username: 'ben', requested_by: 'cy',
    can_approve: mine });
const wait = (id, mine) => ({ id, username: 'dee', provider: 'P', provider_group: 'g', state: 'held',
    you_may_decide: mine });
answers['/admin/credential-requests'] = { requests: [change('1', true), change('2', false)] };
answers['/admin/sso/admin-requests'] = { held: [wait('3', true), wait('4', false)], decided: [] };
"""


def test_an_administrators_menu_says_how_many_requests_they_can_decide():
    got = _page(REQUESTS + r"""
signIn('admin');
open('users');
Follow.signedIn(); await pass(9000);
out.signed_in = [since(), said('nav-users-count')];
answers['/admin/credential-requests'] = { requests: [] };
open('dashboard');
frame('#users'); await pass(9000);
out.one_decided = [since(), said('nav-users-count')];
refused['/admin/sso/admin-requests'] = new Error('No answer.');
frame('#users'); await pass(9000);
out.no_answer = said('nav-users-count');
box('login-form').reset = () => {};
logout();
out.signed_out = [said('nav-users-count'), rows('users-section', '[data-request-id]').length];
""")
    reads = ["/admin/credential-requests", "/admin/sso/admin-requests"]
    one = {"hidden": False, "text": "1", "title": "1 request waits for your approval"}
    assert got["signed_in"] == [reads, {"hidden": False, "text": "2", "title": "2 requests wait for your approval"}]
    assert got["one_decided"] == [sorted([BELL] + reads), one]
    assert got["no_answer"] == one
    assert got["signed_out"] == [{"hidden": True, "text": "", "title": ""}, 0]


@pytest.mark.parametrize("who", ["signIn('user')", "signIn('admin'); isScopedTemp = true",
                                 "signIn('admin'); sessionAccess = { is_temp_session: true }", "currentUser = null"])
def test_nobody_else_asks_for_the_requests(who):
    got = _page(REQUESTS + who + r""";
Follow.signedIn(); await followCompliance(); await pass(9000);
out.asked = since();
out.number = said('nav-users-count').text;
""")
    assert got == {"asked": [], "number": ""}


def test_the_sign_in_asks_for_the_number_once_the_session_is_known():
    got = _page(REQUESTS + r"""
signIn('admin');
await loadSessionAccess(); await pass(9000);
out.asked = since().filter((p) => p.startsWith('/admin/'));
out.number = said('nav-users-count').text;
""")
    assert got == {"asked": ["/admin/credential-requests", "/admin/sso/admin-requests"], "number": "2"}


CASES = r"""
const kase = (id, mine) => ({ id, number: 'C-' + id, status: 'pending', you_may_approve: mine, vaults: [] });
const grant = (id, mine) => ({ id, username: 'dee', status: 'proposed', you_may_approve: mine });
"""


def test_the_compliance_number_follows_its_notices_on_any_page():
    got = _page(CASES + r"""
signIn('admin');
await initCompliance(); await pass(0);
open('vaults');
out.before = said('nav-compliance-count');
since();
answers['/compliance/cases'].cases = [kase('1', true), kase('2', false)];
answers['/compliance/auditors'].grants = [grant('3', true)];
frame('#compliance'); await pass(9000);
out.asked = since();
out.after = said('nav-compliance-count');
refused['/compliance/cases'] = new Error('No answer.');
frame('#compliance'); await pass(9000);
out.no_answer = said('nav-compliance-count').text;
""")
    assert got["before"] == {"hidden": True, "text": "", "title": ""}
    assert got["asked"] == ["/compliance/auditors", "/compliance/cases", BELL]
    assert got["after"] == {"hidden": False, "text": "2", "title": "2 steps wait for your approval"}
    assert got["no_answer"] == "2"


def test_the_open_list_of_the_compliance_page_follows_and_keeps_its_filter_and_the_keyboard():
    got = _page(CASES + r"""
signIn('admin');
answers['/compliance/cases'].cases = [kase('1', true)];
open('compliance');
await initCompliance(); await pass(0);
const chip = (name) => rows('cmp-root', '.cmp-chip').find((c) => c.dataset.filter === name);
chip('mine').click();
rows('cmp-root', '.cmp-case-row')[0].focus();
since();
let loading = 0;
const draw = box('cmp-body').replaceChildren.bind(box('cmp-body'));
box('cmp-body').replaceChildren = (...nodes) => {
    draw(...nodes);
    loading += /Loading/.test(box('cmp-body').textContent);
};
answers['/compliance/cases'].cases = [kase('2', true), kase('1', true), kase('3', false)];
frame('#compliance'); await pass(9000);
out.asked = since();
out.rows = rows('cmp-root', '.cmp-case-row').map((r) => r.dataset.caseId);
out.filter = chip('mine').getAttribute('aria-checked');
out.keyboard = document.activeElement.dataset.caseId;
out.loading = loading;
const row = rows('cmp-root', '.cmp-case-row')[0];
frame('#compliance'); await pass(9000);
out.same = rows('cmp-root', '.cmp-case-row')[0] === row;
""")
    assert got == {"asked": ["/compliance/auditors", "/compliance/cases", BELL], "rows": ["2", "1"], "filter": "true",
                   "keyboard": "1", "loading": 0, "same": True}


def test_an_open_case_and_another_tab_are_left_as_they_are():
    got = _page(CASES + r"""
signIn('admin');
answers['/compliance/cases'].cases = [kase('1', true)];
answers['/compliance/cases/1'] = Object.assign(kase('1', true), { you_may: {}, requested_at: null });
open('compliance');
await initCompliance(); await pass(0);
rows('cmp-root', '.cmp-case-row')[0].click(); await pass(0);
const shown = box('cmp-root').children[0];
since();
answers['/compliance/cases'].cases = [];
frame('#compliance'); await pass(9000);
out.case_asked = since();
out.case_kept = box('cmp-root').children[0] === shown && shown.className;
await initCompliance(); await pass(0);
let go; held = new Promise((done) => { go = done; });
answers['/compliance/cases'].cases = [kase('4', true)];
frame('#compliance'); await pass(0);
held = null;
rows('cmp-root', '.tab-btn')[1].click(); await pass(0);          // Legal holds, while the cases are read
const holds = box('cmp-body').children[0];
go(); await pass(0);
out.tab_kept = box('cmp-body').children[0] === holds && !rows('cmp-root', '.cmp-case-row').length;

// The same list opened again meanwhile: the older answer is not what its filter works on.
await pass(9000); rows('cmp-root', '.tab-btn')[0].click(); await pass(0);
answers['/compliance/cases'].cases = [kase('4', true), kase('6', true)];
held = new Promise((done) => { go = done; });
frame('#compliance'); await pass(0);
held = null;
answers['/compliance/cases'].cases = [kase('5', true)];
await initCompliance(); await pass(0);
go(); await pass(0);
rows('cmp-root', '.cmp-chip').find((c) => c.dataset.filter === 'mine').click();
out.newest = rows('cmp-root', '.cmp-case-row').map((r) => r.dataset.caseId);
""")
    assert got == {"case_asked": ["/compliance/auditors", "/compliance/cases", BELL], "case_kept": "cmp-case",
                   "tab_kept": True, "newest": ["5"]}


def test_an_auditors_page_follows_from_its_first_read_on():
    """An auditor who is no administrator has no number on the menu: what is asked is the list alone."""
    got = _page(CASES + r"""
signIn('user');
answers['/compliance/me'] = { grant: { id: '9', username: 'ada', status: 'active', live: true } };
const shown = () => rows('cmp-root', '.cmp-case-row').map((r) => r.dataset.caseId);
open('compliance');
let go; held = new Promise((done) => { go = done; });
initCompliance(); held = null; go(); await pass(0);
since();
held = new Promise((done) => { go = done; });
rows('cmp-root', '.tab-btn')[0].click(); await pass(0);         // its first read, begun before the change
out.first = since();
answers['/compliance/cases'].cases = [kase('5', false)];
frame('#compliance'); await pass(500);
out.meanwhile = since();
held = null; go(); await pass(0);
out.older = shown();
await pass(9000);
out.then = [since(), shown()];

refused['/compliance/cases'] = new Error('No answer.');
rows('cmp-root', '.tab-btn')[0].click(); await pass(9000);
out.failed = [since(), shown()];
delete refused['/compliance/cases'];
frame('#compliance'); await pass(9000);
out.again = [since(), shown()];

answers['/compliance/cases/5'] = Object.assign(kase('5', false), { you_may: {}, requested_at: null });
rows('cmp-root', '.cmp-case-row')[0].click(); await pass(9000);
since();
frame('#compliance'); await pass(9000);
out.case_open = since();
""")
    assert got == {"first": ["/compliance/cases"], "meanwhile": [BELL], "older": [],
                   "then": [["/compliance/cases"], ["5"]], "failed": [["/compliance/cases"], []],
                   "again": [["/compliance/cases", BELL], ["5"]], "case_open": [BELL]}


@pytest.mark.parametrize("tab, before, after", [
    ("auditors", "/compliance/auditors", {"grants": [{"id": "9", "username": "dee", "status": "proposed"}]}),
    ("holds", "/compliance/holds",
     {"cases": [{"id": "9", "number": "C-9", "status": "active", "kept": {"files": 1, "bytes": 2}}]}),
    ("me", "/compliance/me",
     {"grant": {"id": "9", "username": "ada", "status": "active", "live": True, "proposed_by": "bea"}}),
])
def test_every_tab_of_the_compliance_page_follows(tab, before, after):
    got = _page(CASES + r"""
signIn('admin');
answers['/compliance/me'] = { grant: { id: '9', username: 'ada', status: 'active', live: true, proposed_by: 'dee' } };
open('compliance');
await initCompliance(); await pass(0);
rows('cmp-root', '.tab-btn').find((b) => b.dataset.cmpTab === TAB).click(); await pass(0);
const was = box('cmp-body').children[0];
frame('#compliance'); await pass(9000);
out.unchanged = box('cmp-body').children[0] === was;
answers[BEFORE] = AFTER;
frame('#compliance'); await pass(9000);
out.drawn = box('cmp-body').children[0] !== was;
out.tab = rows('cmp-root', '.tab-btn').find((b) => b.classList.contains('active')).dataset.cmpTab;
""".replace("TAB)", json.dumps(tab) + ")").replace("BEFORE", json.dumps(before)).replace("AFTER", json.dumps(after)))
    assert got == {"unchanged": True, "drawn": True, "tab": tab}


CONTACTS = r"""
const person = (id, name) => ({ id, username: name, since: '2026-12-01T10:00:00' });
const asks = (id, name) => ({ id, from: { id: 'u' + id, username: name }, created_at: '2026-12-01T10:00:00' });
answers['/contacts'] = { contacts: [person('1', 'ben'), person('2', 'cy')] };
el('div', 'contacts-modal-body', el('div', 'contacts-modal', null, 'modal'));
AccountPages.sessionKnown({});
await pass(0); since();
"""


def test_the_contacts_page_follows_while_it_is_open():
    got = _page(CONTACTS + r"""
frame('#contacts'); await pass(9000);
out.closed = since();
await AccountPages.openContacts(); await pass(0); since();
const list = document.querySelector('.contact-lists');
const names = () => list.querySelectorAll('.contact-row').map((r) => r.dataset.id).sort();
const [ben] = list.querySelectorAll('.contact-row');
box('contact-username').value = 'half a na';
box('contact-username').focus();
answers['/contacts/requests'] = { incoming: [asks('7', 'dee')], outgoing: [] };
frame('#contacts'); await pass(9000);
out.asked = since();
out.names = names();
out.kept = list.querySelectorAll('.contact-row').includes(ben);
out.typed = [box('contact-username').value, document.activeElement === box('contact-username')];
refused['/contacts'] = new Error('No answer.');
frame('#contacts'); await pass(9000);
out.no_answer = names();
box('contacts-modal').classList.remove('active');
since();
frame('#contacts'); await pass(9000);
out.closed_again = since();
""")
    assert got == {"closed": [BELL], "asked": ["/contacts", "/contacts/requests", BELL], "names": ["1", "2", "7"],
                   "kept": True, "typed": ["half a na", True], "no_answer": ["1", "2", "7"], "closed_again": [BELL]}


def test_a_contact_request_that_comes_does_not_move_the_keyboard_to_another_button():
    """It moved from Accept to Decline, and Enter declined without a question: the name in a row that stands opens a
    card, so it counted as a control, and in the row just drawn it did not yet."""
    got = _page(CONTACTS + r"""
answers['/contacts/requests'] = { incoming: [asks('7', 'dee'), asks('8', 'eve')], outgoing: [] };
await AccountPages.openContacts(); await pass(0);
const list = document.querySelector('.contact-lists');
const row = (id) => list.querySelectorAll('.contact-row').find((r) => r.dataset.id === id);
const dressed = () => PersonCard.ready(document);          // in a browser it follows every change of the page
const on = () => { const at = document.activeElement; return [at.closest('.contact-row').dataset.id, at.textContent]; };
const comes = async (...incoming) => {
    answers['/contacts/requests'] = { incoming, outgoing: [] };
    frame('#contacts'); await pass(9000); dressed();
};
dressed();
const [accept, decline] = row('8').querySelectorAll('button');
accept.focus();
await comes(asks('9', 'fay'), asks('7', 'dee'), asks('8', 'eve'));
out.accept = [on(), document.activeElement === accept];
decline.focus();
await comes(asks('9', 'fay'), asks('8', 'eve'));
out.decline = [on(), document.activeElement === decline];
row('8').querySelector('.contact-name').focus();
await comes(asks('8', 'eve'));
out.name = on();
accept.focus();
await comes(asks('8', 'evelyn'));                          // the row itself changed
out.renamed = [on(), document.activeElement === accept];
document.activeElement.closest('.contact-row').querySelector('.contact-name').focus();
await comes(asks('8', 'evelyn'), asks('7', 'dee'));
out.its_name = on();
await comes({ ...asks('8', 'evelyn'), created_at: '2026-12-02T10:00:00' }, asks('7', 'dee'));   // drawn anew
out.its_new_name = on();
await comes(asks('7', 'dee'));                             // the request was taken back
out.gone = document.activeElement === document.body;
""")
    assert got == {"accept": [["8", "Accept"], True], "decline": [["8", "Decline"], True], "name": ["8", "eve"],
                   "renamed": [["8", "Accept"], False], "its_name": ["8", "evelyn"], "its_new_name": ["8", "evelyn"],
                   "gone": True}


def test_a_name_whose_card_is_open_keeps_its_row():
    got = _page(r"""
const name = People.card(el('span'), { id: 'u7', username: 'dee' });
name.title = 'dee, since yesterday';
const row = el('div');
row.appendChild(name);
const drawn = row.cloneNode(true);
PersonCard.ready(row);
const alike = () => Follow.equal('', row, drawn);
out.marked = row.isEqualNode(drawn);
out.alike = alike();
PersonCard.open({ id: 'u7', username: 'dee' }, { anchor: name, plain: true });
out.open = [name.getAttribute('aria-expanded'), name.hasAttribute('title')];
out.alike_while_open = alike();
drawn.firstElementChild.title = 'dee, since today';
out.another = alike();
// A name inside a button: the button opens the card with a key of its own, and says so.
const button = el('button');
button.appendChild(People.card(el('span'), { id: 'u8', username: 'eve' }));
const fresh = button.cloneNode(true);
PersonCard.ready(button);
out.button = [button.getAttribute('aria-keyshortcuts'), Follow.equal('', button, fresh)];
""")
    assert got == {"marked": False, "alike": True, "open": ["true", False], "alike_while_open": True,
                   "another": False, "button": ["Alt+Enter", True]}


def test_a_hold_another_administrator_confirmed_does_not_put_the_keyboard_on_its_next_button():
    """Confirm and Still needed act at once. A button that is gone leaves the keyboard on its row, and Enter there
    does nothing."""
    got = _page(r"""
const can = (...names) => Object.fromEntries(names.map((n) => [n, { may: true }]));
const hold = (id, status, ...may) => ({ id, number: 'C-' + id, status, started_by: 'ada', kept: { files: 1, bytes: 1 },
    holds: [{ standing: true }], you_may: can(...may) });
signIn('admin');
answers['/compliance/holds'].cases = [hold('1', 'active', 'confirm', 'release'), hold('2', 'active', 'confirm')];
open('compliance');
await initCompliance(); await pass(0);
rows('cmp-root', '.tab-btn').find((b) => b.dataset.cmpTab === 'holds').click(); await pass(0);
const row = (id) => rows('cmp-root', '.cmp-hold').find((r) => r.dataset.caseId === id);
const second = row('2');
row('1').querySelector('.cmp-hold-confirm').focus();
answers['/compliance/holds'].cases = [hold('1', 'active', 'review', 'release'), hold('2', 'active', 'confirm')];
frame('#compliance'); await pass(9000);
out.gone = document.activeElement === row('1');
out.tab = row('1').getAttribute('tabindex');
out.same = row('2') === second;
row('1').querySelector('.cmp-hold-release').focus();
answers['/compliance/holds'].cases = [hold('1', 'active', 'release'), hold('2', 'active', 'confirm')];
frame('#compliance'); await pass(9000);
out.stays = document.activeElement.textContent;
""")
    assert got == {"gone": True, "tab": "-1", "same": True, "stays": "Release"}


def test_a_connection_that_was_lost_reads_the_page_that_shows_and_the_bell():
    got = _page(REQUESTS + r"""
state.sharedWithMe = []; state.sharedByMe = [];
open('shared');
appSocketCatchUp(); await pass(9000);
out.shared = since();
open('settings');
appSocketCatchUp(); await pass(9000);
out.elsewhere = since();
isScopedTemp = true;
open('shared');
appSocketCatchUp(); frame('#shared'); await pass(9000);
out.temporary = since();
""")
    assert got["shared"] == sorted([BELL, "/shares/shared-with-me"])
    assert got["elsewhere"] == [BELL]
