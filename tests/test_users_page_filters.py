"""GET /users narrowed by the Users page's filters, so the page asks for a page of what it shows and never every
account (app/api/api_server.py _users_narrowed), offline on the house's world through the whole application.

  * ``search``: the username or the address contains it, any case, its wildcards taken literally;
  * ``role``; ``status``: active (and not locked), inactive (suspended), locked (by an administrator, or by an
    automatic sign-in lock in force; one whose time ran out is no lock); ``group_id``: a department's members;
  * a page's ``total`` is of the accounts that match, and walking the pages meets each of them once;
  * a status the page does not know is refused (422), and the whole list without filters is as before.

The Users page's own side (static/js/app.js usersPageQuery, loadUsers, usersPager) runs in Node below.
"""
import json
import os
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_paging import PEOPLE, _get, deployment  # noqa: E402,F401

pytestmark = pytest.mark.unit

APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")


@pytest.fixture
def town(deployment):
    """The world's people with a status each: p0001 suspended, p0002 locked by an administrator, p0003 held by an
    automatic lock in force, p0004 by one whose time ran out, p0005 with failures counted and no lock."""
    d = deployment
    users, locks = d.tables["users"], d.tables["sign_in_lockouts"]
    now = datetime.utcnow()
    with d.engine.begin() as c:
        c.execute(users.update().where(users.c.id == d.people[1]).values(is_active=False))
        c.execute(users.update().where(users.c.id == d.people[2]).values(is_locked=True))
        for who, until in ((d.people[3], now + timedelta(hours=1)), (d.people[4], now - timedelta(hours=1))):
            c.execute(locks.insert().values(id=uuid.uuid4(), user_id=who, source="account", failed_attempts=9,
                                            window_start=now, locked_at=now - timedelta(hours=2), locked_until=until))
        # p0005: failures counted, no lock (locked_at empty): not locked.
        c.execute(locks.insert().values(id=uuid.uuid4(), user_id=d.people[5], source="account", failed_attempts=2,
                                        window_start=now, locked_at=None, locked_until=None))
    return d


def _names(d, query):
    status, _h, body, _seen = _get(d, d.admin, "/users", query)
    assert status == 200, (query, status, body)
    return sorted(r["username"] for r in body["users"]), body["total"]


def test_each_filter_narrows_the_page_and_its_total(town):
    d = town
    assert _names(d, "limit=100&search=P001") == ([f"p{i:04d}" for i in range(10, 20)], 10), "any case"
    assert _names(d, "limit=100&search=EXAMPLE.TEST&role=admin") == (["admin"], 1), "the address, and the role"
    assert _names(d, "limit=100&search=%25") == ([], 0), "a wildcard is taken literally"
    assert _names(d, "limit=100&search=p_0") == ([], 0)
    assert _names(d, "limit=100&status=inactive") == (["p0001"], 1)
    assert _names(d, "limit=100&status=locked") == (["p0002", "p0003"], 2), "an administrator's lock, a lock in force"
    active, total = _names(d, "limit=100&status=active")
    assert total == PEOPLE + 2 - 2 and "p0001" not in active and "p0002" not in active and "p0004" in active
    assert "p0005" in active, "failures counted without a lock are no lock"
    assert _names(d, f"limit=100&group_id={d.small}") == (["p0000", "p0010", "p0020"], 3)
    assert _names(d, f"limit=100&group_id={d.small}&search=p002") == (["p0020"], 1), "filters together"


def test_walking_the_filtered_pages_meets_each_match_once(town):
    d = town
    seen, skip = [], 0
    while True:
        status, _h, body, _seen = _get(d, d.admin, "/users", f"limit=4&skip={skip}&group_id={d.everyone}")
        assert status == 200 and body["total"] == PEOPLE
        if not body["users"]:
            break
        seen += [r["username"] for r in body["users"]]
        skip += 4
    assert sorted(seen) == [f"p{i:04d}" for i in range(PEOPLE)] and len(seen) == len(set(seen))


def test_an_unknown_status_is_refused_and_no_filter_is_the_whole_list(town):
    d = town
    status, _h, _body, _seen = _get(d, d.admin, "/users", "limit=10&status=deleted")
    assert status == 422
    status, _h, body, _seen = _get(d, d.admin, "/users")
    assert status == 200 and isinstance(body, list) and len(body) == PEOPLE + 2


# --------------------------------------------------------------------------- the page, in Node

def _js(name: str) -> str:
    start = re.search(r"\n(async )?function " + re.escape(name) + r"\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _js_const(name: str) -> str:
    start = APP.index(f"\nconst {name} = ") + 1
    return APP[start:APP.index(";\n", start) + 2]


PAGE = r"""
class El {
    constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.listeners = {};
                       this.className = ''; this._text = ''; this.value = ''; this.classList = new Set(); }
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
    append(...n) { this.children.push(...n); }
    appendChild(n) { this.children.push(n); return n; }
    replaceChildren(...n) { this._html = ''; this.children = n; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    addEventListener(k, f) { this.listeners[k] = f; }
    querySelector() { return null; }
    querySelectorAll() { return this.children.filter(c => c.tagName === 'BUTTON'); }
    focus() { focused = this.textContent; }
    set innerHTML(v) { this._html = String(v); this.children = []; }
    get innerHTML() { return this._html || ''; }
    set textContent(v) { this._text = String(v); this.children = []; }
    get textContent() { return this._text + Array.from(this.children, c => c.textContent || '').join(''); }
}
let focused = null;
function _el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
}
const byId = {};
['users-search', 'users-role-filter', 'users-group-filter', 'users-status-filter', 'users-count', 'users-list']
    .forEach(id => { byId[id] = new El(id === 'users-list' ? 'div' : 'input'); });
global.document = { createElement: (t) => new El(t), createElementNS: (_ns, t) => new El(t),
                    getElementById: (id) => byId[id] || null };
let currentUser = { role: 'admin' };
const asked = [];
let answers = {};
async function apiRequest(path) {
    asked.push(path);
    if (path === '/groups') return [];
    if (path === '/settings') return {};
    if (path in answers) return answers[path];
    throw Object.assign(new Error('not stubbed: ' + path), { status: 404 });
}
const noop = () => {};
const populateUsersGroupFilter = noop, fillCredentialChangeNotes = noop, updateActionButtonPermissions = noop,
      loadInvites = noop, loadCredentialRequests = noop, loadSsoAdminRequests = noop, attachUserListeners = noop,
      iconSvg = () => '', escapeHtml = (s) => String(s), renderUserRow = (u) => '<tr>' + u.username + '</tr>';
let currentSettings = null;
global.window = {};
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = PAGE + _js_const("usersView") + _js_const("USERS_PAGE") + _js_const("USERS_SORT_COLUMNS") + "".join(
        _js(n) for n in ("usersSort", "usersSortBy", "usersSortHeaders", "usersPageQuery", "usersFiltersChanged",
                         "usersGoToPage", "loadUsers", "renderUsersTable", "usersPageCount", "usersPager")) + \
        "\n(async () => {\n" + body + \
        "\n})().catch(e => { console.error(e); process.exit(1); });\n"
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_page_asks_a_page_with_its_filters_and_pages_through_the_rest():
    got = _node(r"""
const rows = (from, n) => Array.from({ length: n }, (_, i) => ({ id: 'u' + (from + i), username: 'u' + (from + i) }));
byId['users-search'].value = ' ada ';
byId['users-role-filter'].value = 'user';
byId['users-status-filter'].value = 'locked';
byId['users-group-filter'].value = 'g1';
const q = 'search=ada&role=user&status=locked&group_id=g1';
answers['/users?limit=50&skip=0&' + q] = { users: rows(0, 50), total: 120 };
answers['/users?limit=50&skip=50&' + q] = { users: rows(50, 50), total: 120 };
await loadUsers();
const list = byId['users-list'];
const pager = list.children[0];
const first = { count: byId['users-count'].textContent, where: pager.children[1].textContent,
                label: pager.attrs['aria-label'], prevDisabled: pager.children[0].disabled,
                nextDisabled: pager.children[2].disabled, rows: (list.innerHTML.match(/<tr>u/g) || []).length };
pager.children[2].listeners.click();
await new Promise(r => setTimeout(r, 0));
await new Promise(r => setTimeout(r, 0));
out({ asked: asked.filter(a => a.startsWith('/users')), first, second: byId['users-count'].textContent, focused });
""")
    assert got["asked"] == ["/users?limit=50&skip=0&search=ada&role=user&status=locked&group_id=g1",
                            "/users?limit=50&skip=50&search=ada&role=user&status=locked&group_id=g1"]
    assert got["focused"] == "Next", "the button that opened the page has the focus back"
    assert got["first"] == {"count": "1–50 of 120", "where": "Page 1 of 3", "label": "Pages of users",
                            "prevDisabled": True, "nextDisabled": False, "rows": 50}
    assert got["second"] == "51–100 of 120"


def test_a_filter_change_goes_back_to_the_first_page_and_an_overtaken_answer_is_not_drawn():
    got = _node(r"""
usersView.skip = 100;
let release = null;
answers['/users?limit=50&skip=0&role=admin'] = { users: [{ id: 'a', username: 'admin' }], total: 1 };
byId['users-role-filter'].value = 'admin';
const slow = (async () => {
    const real = apiRequest;
    apiRequest = async (path) => { if (path.startsWith('/users')) await new Promise(r => { release = r; });
                                   return { users: [{ id: 'late', username: 'late' }], total: 1 }; };
    const p = loadUsers();
    apiRequest = real;
    return p;
})();
usersFiltersChanged(false);
await new Promise(r => setTimeout(r, 0));
release();
await slow;
out({ skip: usersView.skip, names: Array.from(usersView.users, u => u.username),
     count: byId['users-count'].textContent });
""")
    assert got == {"skip": 0, "names": ["admin"], "count": "1–1 of 1"}


def test_an_empty_page_says_whether_filters_hid_everyone_and_one_page_has_no_pager():
    got = _node(r"""
answers['/users?limit=50&skip=0'] = { users: [], total: 0 };
await loadUsers();
const none = byId['users-list'].textContent;
byId['users-search'].value = 'zz';
answers['/users?limit=50&skip=0&search=zz'] = { users: [], total: 0 };
await loadUsers();
const unmatched = byId['users-list'].textContent;
byId['users-search'].value = '';
answers['/users?limit=50&skip=0'] = { users: [{ id: 'a', username: 'ada' }], total: 1 };
await loadUsers();
out({ none, unmatched, pager: byId['users-list'].children.length });
""")
    assert "No users yet" in got["none"] and "No users match your filters." in got["unmatched"]
    assert got["pager"] == 0, "one page needs no pager"


def test_a_page_past_the_end_reads_the_last_page_there_is():
    got = _node(r"""
usersView.skip = 100;
answers['/users?limit=50&skip=100'] = { users: [], total: 60 };
answers['/users?limit=50&skip=50'] = { users: [{ id: 'z', username: 'zed' }], total: 60 };
await loadUsers();
out({ asked: asked.filter(a => a.startsWith('/users')), count: byId['users-count'].textContent });
""")
    assert got == {"asked": ["/users?limit=50&skip=100", "/users?limit=50&skip=50"], "count": "51–51 of 60"}


def test_the_filters_read_the_server_and_the_table_filters_nothing_itself():
    body = _js("renderUsersTable")
    assert ".filter(" not in body, "the server narrows the list"
    wiring = APP[APP.index("['users-search', 'users-role-filter', 'users-group-filter', 'users-status-filter']"):]
    assert "usersFiltersChanged(typing)" in wiring[:400]
