"""GET /users sorted by a column of the Users table, so the order holds across its pages (app/api/api_server.py
USERS_SORTS, _users_order), offline on the house's world through the whole application.

  * ``sort`` is one of the table's columns that is one stored field: username, email, role, created and
    last_sign_in; ``dir`` is asc or desc; anything else is refused (422);
  * the name and the address are sorted in any case;
  * the order ends with the row's id in the same direction, so accounts that tie on the column (the role, no sign-in
    yet) keep one order and a walk through the pages meets each once; desc is asc turned round;
  * an account with nothing in the column (never signed in) comes last either way;
  * without ``sort`` a page is newest first and the whole list unordered, as before.

The page's side (static/js/app.js usersSort, usersSortBy, usersSortHeaders) runs in Node below: a header sends the
column and the direction, goes back to the first page, says which way with aria-sort and keeps the focus, with one
page or many. tests/test_lists_constant_pg.py walks the sorted pages on PostgreSQL, where tied rows come back in no
fixed order, and counts a sorted page's statements at 50 and 500 people.
"""
import re
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import world  # noqa: E402,F401
from test_paging import PEOPLE, _get, deployment  # noqa: E402,F401
from test_users_page_filters import _node, town  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402

pytestmark = pytest.mark.unit

_ORDER = re.compile(r"ORDER BY (.+?)(?: LIMIT| OFFSET|$)", re.S)


def _walk(d, query, size=4):
    """The usernames of every page of GET /users?<query>, in the order the pages give them."""
    seen, skip = [], 0
    while True:
        status, _h, body, _seen = _get(d, d.admin, "/users", f"limit={size}&skip={skip}&{query}")
        assert status == 200, (query, status, body)
        assert body["total"] == PEOPLE + 2, (query, body["total"])
        if not body["users"]:
            return seen
        seen += [r["username"] for r in body["users"]]
        skip += size


def _signed_in(d):
    """Three accounts that signed in, at three times; the others never did."""
    users = d.tables["users"]
    now = datetime.utcnow()
    with d.engine.begin() as c:
        for n, who in enumerate((d.people[7], d.people[2], d.people[11])):
            c.execute(users.update().where(users.c.id == who).values(last_login=now - timedelta(hours=n)))
    return ["p0007", "p0002", "p0011"]          # most recent first


def _capital(d):
    """p0003 renamed P0003 (and its address with it): the sort by name and by address ignores the case."""
    users = d.tables["users"]
    with d.engine.begin() as c:
        c.execute(users.update().where(users.c.id == d.people[3]).values(username="P0003",
                                                                          email="P0003@example.test"))


@pytest.mark.parametrize("sort", api.USERS_SORTS)
def test_each_sorted_walk_meets_every_account_once_and_desc_is_asc_turned_round(town, sort):
    d = town
    _capital(d)
    everyone = sorted(["admin", "hoarder"] + [f"p{i:04d}" for i in range(PEOPLE) if i != 3] + ["P0003"],
                      key=str.lower)
    if sort == "last_sign_in":
        recent = _signed_in(d)
    up, down = _walk(d, f"sort={sort}&dir=asc"), _walk(d, f"sort={sort}&dir=desc")
    assert sorted(up, key=str.lower) == everyone and len(up) == len(set(up)), (sort, up)
    assert sorted(down, key=str.lower) == everyone and len(down) == len(set(down)), (sort, down)
    if sort == "last_sign_in":
        assert up[:3] == recent[::-1] and down[:3] == recent, "the ones who signed in, by when, the others after"
        assert up[3:] == down[3:][::-1], "those who never signed in, last both ways, by their id"
    else:
        assert down == up[::-1], (sort, "desc is asc turned round, ties included")
    if sort in ("username", "email"):
        assert up == everyone, "by the name, any case"
    if sort == "role":
        assert up[0] == "admin" and down[-1] == "admin"


def test_the_sorted_order_ends_with_the_id_in_the_same_direction(town):
    """Accounts tie on a column (every person's role; no sign-in yet): the id at the end of the order, in the
    column's direction, is what keeps the pages from repeating and losing accounts (PostgreSQL gives tied rows in no
    fixed order between two LIMITs). Pinned in the statement for every column, whatever the world's rows hold."""
    d = town
    for sort in api.USERS_SORTS:
        for way in ("asc", "desc"):
            _s, _h, _b, seen = _get(d, d.admin, "/users", f"limit=5&sort={sort}&dir={way}")
            paged = [s for s in seen if "LIMIT" in s and "OFFSET" in s and "ORDER BY" in s]
            assert paged, (sort, way)
            for statement in paged:
                order = _ORDER.search(" ".join(statement.split())).group(1).strip()
                assert order.endswith("users.id " + way.upper()), (sort, way, order)


@pytest.mark.parametrize("query", ["sort=status", "sort=password_hash", "sort=", "sort=username&dir=up",
                                   "sort=username&dir=DESC", "dir=sideways"])
def test_a_sort_the_table_does_not_have_is_refused(town, query):
    status, _h, body, _seen = _get(town, town.admin, "/users", "limit=5&" + query)
    assert status == 422, (query, status, body)


def test_without_a_sort_a_page_is_newest_first_and_the_whole_list_as_before(town):
    d = town
    _s, _h, _b, seen = _get(d, d.admin, "/users", "limit=5")
    paged = [" ".join(s.split()) for s in seen if "LIMIT" in s and "OFFSET" in s and "ORDER BY" in s]
    assert paged and all(_ORDER.search(s).group(1).strip() == "users.created_at DESC, users.id" for s in paged)
    status, _h, body, seen = _get(d, d.admin, "/users")
    assert status == 200 and isinstance(body, list) and len(body) == PEOPLE + 2
    listed = [s for s in seen if "FROM users" in s and "users.username" in s and "WHERE" not in s.split("FROM")[-1]]
    assert listed and not any("ORDER BY" in s for s in listed), "the whole list keeps no order, as before"
    status, _h, body, _seen = _get(d, d.admin, "/users", "limit=100&dir=desc")
    assert status == 200 and [r["username"] for r in body["users"]] == \
        [r["username"] for r in _get(d, d.admin, "/users", "limit=100")[2]["users"]], "dir alone changes nothing"


def test_a_route_called_directly_sorts_nothing():
    from fastapi import Query
    assert api._users_order(Query(None), Query(None)) is None
    assert api._users_order("status", "asc") is None


# --------------------------------------------------------------------------- the page, in Node

HEADERS = r"""
globalThis.errorKind = () => '';
const Th = (col, text) => { const th = new El('th'); th.attrs['data-col'] = col; th._text = text; return th; };
const ths = [Th('user', 'User'), Th('role', 'Role'), Th('signin-methods', 'Sign-in methods'),
             Th('departments', 'Departments'), Th('status', 'Status'), Th('mfa', 'MFA'),
             Th('last-signin', 'Last sign-in'), Th('created', 'Created')];
const table = { querySelectorAll: (sel) => (sel === 'thead th[data-col]' ? ths : []) };
byId['users-list'].querySelector = (sel) => (sel === 'table' ? table : null);
const sorts = () => Object.fromEntries(Array.from(ths, th => [th.attrs['data-col'], th.attrs['aria-sort'] || null]));
const rows = (from, n) => Array.from({ length: n }, (_, i) => ({ id: 'u' + (from + i), username: 'u' + (from + i) }));
const settle = async () => { for (let i = 0; i < 4; i++) await new Promise(r => setTimeout(r, 0)); };
"""


def test_a_header_sorts_through_the_server_from_the_first_page_and_says_which_way():
    got = _node(HEADERS + r"""
answers['/users?limit=50&skip=0'] = { users: rows(0, 50), total: 120 };
answers['/users?limit=50&skip=50'] = { users: rows(50, 50), total: 120 };
answers['/users?limit=50&skip=0&sort=username&dir=asc'] = { users: rows(0, 50), total: 120 };
answers['/users?limit=50&skip=0&sort=username&dir=desc'] = { users: rows(70, 50), total: 120 };
answers['/users?limit=50&skip=50&sort=username&dir=desc'] = { users: rows(20, 50), total: 120 };
await loadUsers();
const before = sorts();
const user = ths[0];
const sortable = Array.from(ths.filter(th => th.classList.has('sortable')), th => th.attrs['data-col']);
const keyboard = Array.from(ths.filter(th => th.attrs.tabindex === '0'), th => th.attrs['data-col']);
byId['users-list'].children[0].children[2].listeners.click();          // Next: page 2
await settle();
user.listeners.click();                                                 // User: ascending, back to page 1
await settle();
const first = { sorts: sorts(), skip: usersView.skip, focused };
focused = null;
let stopped = false;
user.listeners.keydown({ key: 'Enter', preventDefault: () => { stopped = true; } });    // again: descending
await settle();
const second = { sorts: sorts(), focused, stopped };
byId['users-list'].children[0].children[2].listeners.click();          // the next page keeps the sort
await settle();
out({ before, sortable, keyboard, first, second, asked: asked.filter(a => a.startsWith('/users')) });
""")
    assert got["sortable"] == ["user", "role", "last-signin", "created"] == got["keyboard"]
    assert got["before"] == {"user": "none", "role": "none", "signin-methods": None, "departments": None,
                             "status": None, "mfa": None, "last-signin": "none", "created": "descending"}
    assert got["first"]["sorts"]["user"] == "ascending" and got["first"]["sorts"]["created"] == "none"
    assert got["first"]["skip"] == 0 and got["first"]["focused"] == "User"
    assert got["second"] == {"sorts": dict(got["first"]["sorts"], user="descending"), "focused": "User",
                             "stopped": True}
    assert got["asked"] == ["/users?limit=50&skip=0", "/users?limit=50&skip=50",
                            "/users?limit=50&skip=0&sort=username&dir=asc",
                            "/users?limit=50&skip=0&sort=username&dir=desc",
                            "/users?limit=50&skip=50&sort=username&dir=desc"]


def test_a_header_sorts_through_the_server_when_one_page_holds_everyone_too():
    got = _node(HEADERS + r"""
answers['/users?limit=50&skip=0'] = { users: rows(0, 3), total: 3 };
answers['/users?limit=50&skip=0&sort=last_sign_in&dir=asc'] = { users: rows(0, 3), total: 3 };
answers['/users?limit=50&skip=0&sort=created&dir=asc'] = { users: rows(0, 3), total: 3 };
await loadUsers();
ths[6].listeners.click();
await settle();
const last = sorts();
ths[7].listeners.click();                       // Created, newest first already: now oldest first
await settle();
out({ last, created: sorts(), pager: byId['users-list'].children.length,
      asked: asked.filter(a => a.startsWith('/users')) });
""")
    assert got["pager"] == 0
    assert got["last"]["last-signin"] == "ascending" and got["created"]["created"] == "ascending"
    assert got["asked"] == ["/users?limit=50&skip=0", "/users?limit=50&skip=0&sort=last_sign_in&dir=asc",
                            "/users?limit=50&skip=0&sort=created&dir=asc"]


def test_the_sort_is_remembered_for_the_account_and_one_the_server_does_not_have_counts_as_none():
    got = _node(HEADERS + r"""
const store = { users: { col: 'role', dir: 'desc' } };
const kept = [];
global.Tables = window.Tables = {               // a page's globals are the window's
    kept: (k) => store[k] || null, keep: (k, col, dir) => { kept.push([k, col, dir]); store[k] = { col, dir }; } };
const remembered = usersPageQuery().path;
store.users = { col: 'status', dir: 'asc' };     // sorted by a column of one page, before the server sorted
const unknown = usersPageQuery().path;
usersSortBy('mfa');
usersSortBy('departments');
store.users = { col: 'role', dir: 'asc' };
answers['/users?limit=50&skip=0&sort=role&dir=desc'] = { users: rows(0, 1), total: 1 };
usersSortBy('role');
await settle();
out({ remembered, unknown, kept, filtered: usersView.filtered });
""")
    assert got["remembered"] == "/users?limit=50&skip=0&sort=role&dir=desc"
    assert got["unknown"] == "/users?limit=50&skip=0"
    assert got["kept"] == [["users", "role", "desc"]], "only a column the server sorts is kept"
    assert got["filtered"] is False, "a sort is no filter: an empty page still says there are no users yet"


def test_a_header_takes_no_focus_from_a_filter_changed_meanwhile_nor_after_a_failed_load():
    """The header has the focus back only when its own sort is drawn: a filter changed before the answer (the sort's
    answer is then overtaken) or a load that failed leaves the focus where the person is."""
    got = _node(HEADERS + r"""
answers['/users?limit=50&skip=0'] = { users: rows(0, 3), total: 3 };
answers['/users?limit=50&skip=0&role=admin&sort=username&dir=asc'] = { users: rows(0, 1), total: 1 };
await loadUsers();
focused = null;
ths[0].listeners.click();                       // User, and before its answer a filter
byId['users-role-filter'].value = 'admin';
usersFiltersChanged(false);
await settle();
const overtaken = { focused, count: byId['users-count'].textContent };
byId['users-role-filter'].value = 'user';       // its answer is not arranged: the load fails
ths[0].listeners.click();
await settle();
answers['/users?limit=50&skip=0&role=admin&sort=username&dir=desc'] = { users: rows(0, 1), total: 1 };
byId['users-role-filter'].value = 'admin';
focused = null;
await loadUsers();                              // drawn again after an action (a change saved, a person added)
out({ overtaken, failed: focused, sorts: sorts() });
""")
    assert got["overtaken"] == {"focused": None, "count": "1–1 of 1"}
    assert got["failed"] is None
    assert got["sorts"]["user"] == "descending"
