"""The administration's pickers search the administrators' directory instead of loading every account
(static/js/app.js).

- A department's "Add members" dialog asks a page of the directory for what is typed (any account: a department may
  hold a suspended or an external one), leaves out the department's members, keeps what was ticked across searches,
  and drops an answer that a later search overtook.
- A sharing tag's chips name the people the tag holds by asking for those ids alone (150 a request, so the address
  stays short), and only the ones not named yet.
- The email template dialog offers the people of such a page who have an address.
- The departments page and the vault's old add-permission list load no account list (loadUsersForPermission is gone).
Run in Node, with the few page objects each needs.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

APP = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")
INDEX = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")


def _js(name: str) -> str:
    start = re.search(r"\n(async )?function " + re.escape(name) + r"\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


def _js_const(name: str) -> str:
    start = APP.index(f"\nconst {name} = ") + 1
    return APP[start:APP.index(";\n", start) + 2]


# A page just big enough for these functions: elements with children, classes, text and a few properties.
DOM = r"""
class El {
    constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.className = ''; this._text = '';
                       this.options = this.children; }
    append(...n) { this.children.push(...n); }
    appendChild(n) { this.children.push(n); return n; }
    replaceChildren(...n) { this.children = n; this.options = this.children; }
    querySelector(tag) { return this.children.find(c => c.tagName === tag.toUpperCase()); }
    set textContent(v) { this._text = String(v); this.children = []; }
    get textContent() { return this._text + Array.from(this.children, c => c.textContent || '').join(''); }
}
const byId = {};
global.document = {
    createElement: (tag) => new El(tag),
    getElementById: (id) => byId[id] || null,
};
// A row as static/js/people.js makes it: a label with its box first.
const People = { row: (p, o) => { const row = new El('label'); const box = new El('input');
                                  Object.assign(box, { type: o.box, value: p.id });
                                  row.append(box, p.username + ' ' + (o.say || '')); return row; } };
"""


def _run(code: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_add_members_dialog_searches_a_page_and_keeps_what_was_ticked():
    code = DOM + r"""
byId['add-members-list'] = new El('div');
byId['add-members-count'] = new El('span');
byId['add-members-confirm'] = new El('button');
let holds = null;
const Dialogs = { unsaved: (dialog, on) => { holds = on; } };
const groupsView = { currentMemberIds: new Set(['m1']) };
const asked = [];
let hold = null;
async function apiRequest(path) {
    asked.push(path);
    if (path.includes('search=slow')) await new Promise(r => { hold = r; });
    if (path.includes('search=slow')) return [{ id: 'late', username: 'late' }];
    return [{ id: 'm1', username: 'member', email: '', role: 'user' },
            { id: 'u2', username: 'bea', email: 'bea@example.com', role: 'admin' },
            { id: 'u3', username: 'cy', email: '', role: 'user' }];
}
""" + _js("_adminUserAsPerson") + _js("_adminUserRows") + _js_const("addMembersState") + _js_const("ADD_MEMBERS_PAGE") \
        + _js("renderAddMembersList") + _js("updateAddMembersCount") + r"""
const rowsOf = () => byId['add-members-list'].children.filter(r => r.tagName === 'LABEL');
(async () => {
    await renderAddMembersList('b');
    const first = Array.from(rowsOf(), r => r.children[0].value);
    const box = rowsOf()[0].children[0];
    box.checked = true;
    updateAddMembersCount({ target: box });
    const slow = renderAddMembersList('slow');            // overtaken by the next search
    await renderAddMembersList('c');
    hold();
    await slow;
    const after = Array.from(rowsOf(), r => [r.children[0].value, r.children[0].checked]);
    console.log(JSON.stringify({ asked, first, after, chosen: Array.from(addMembersState.chosen),
                                 count: byId['add-members-count'].textContent,
                                 disabled: byId['add-members-confirm'].disabled, holds }));
})().catch(e => { console.error(e); process.exit(1); });
"""
    got = _run(code)
    assert got["asked"][0] == "/api/user-management/users?limit=50&search=b", "a page, any account, what is typed"
    assert all(a.startswith("/api/user-management/users?limit=50&search=") for a in got["asked"])
    assert got["first"] == ["u2", "u3"], "the department's members are left out"
    assert got["after"] == [["u2", True], ["u3", False]], "the tick is kept; the overtaken answer is not drawn"
    assert got["chosen"] == ["u2"] and got["count"] == "1 selected" and got["disabled"] is False
    assert got["holds"] is True, "a click beside the dialog must not lose the tick, also one the search has hidden"


def test_a_tags_chips_name_only_the_people_it_holds():
    code = r"""
const asked = [];
async function apiRequest(path) {
    asked.push(path);
    const ids = Array.from(path.matchAll(/ids=([^&]+)/g), m => decodeURIComponent(m[1]));
    return Array.from(ids, id => ({ id, username: 'name-' + id }));
}
let shareTagUsersById = { known: { username: 'already named' } };
""" + _js_const("NAMES_PER_REQUEST") + _js("_adminUserAsPerson") + _js("_adminUsersNamed") \
        + _js("loadShareTagUsers") + r"""
(async () => {
    await loadShareTagUsers(['known', 'a', 'b']);
    const big = Array.from({ length: 1500 }, (_, i) => 'x' + i);
    const many = await _adminUsersNamed(big);
    console.log(JSON.stringify({ first: asked[0], requests: asked.length, sizes: Array.from(asked.slice(1),
        a => (a.match(/ids=/g) || []).length), limits: Array.from(asked.slice(1), a => a.match(/limit=(\d+)/)[1]),
        names: Object.fromEntries(Object.entries(shareTagUsersById).map(([id, p]) => [id, p.username])),
        many: Object.keys(many).length }));
})().catch(e => { console.error(e); process.exit(1); });
"""
    got = _run(code)
    assert got["first"] == "/api/user-management/users?limit=2&ids=a&ids=b", "the unknown ids alone, by name"
    assert got["names"] == {"known": "already named", "a": "name-a", "b": "name-b"}
    assert got["requests"] == 11 and got["sizes"] == [150] * 10, "short enough for any proxy in front"
    assert got["limits"] == ["150"] * 10
    assert got["many"] == 1500


def test_the_template_dialog_offers_a_page_of_people_with_an_address():
    code = r"""
const asked = [];
async function apiRequest(path) {
    asked.push(path);
    return [{ id: 'u2', username: 'bea', email: 'bea@example.com', photo: 'f'.repeat(32), full_name: 'Bea Low' },
            { id: 'u3', username: 'bob', email: '' }];
}
""" + _js("_adminUserAsPerson") + _js("_adminUserRows") + _js_const("SEND_USERS_PAGE") + _js("peopleWithAnAddress") \
        + r"""
(async () => {
    const found = await peopleWithAnAddress('b');
    await peopleWithAnAddress('x'.repeat(400));
    console.log(JSON.stringify({ asked, found }));
})().catch(e => { console.error(e); process.exit(1); });
"""
    got = _run(code)
    start = "/api/user-management/users?limit=50&search="
    assert got["asked"] == [start + "b", start + "x" * 128], "a page, and no more letters than the server takes"
    assert [(p["id"], p["email"], p["photo"], p["full_name"]) for p in got["found"]] == [
        ("u2", "bea@example.com", "f" * 32, "Bea Low")], "only people with an address"


def test_no_picker_loads_every_account():
    for name in ("loadGroups", "renderAddMembersList", "loadShareTagUsers", "openSendModal", "peopleWithAnAddress"):
        assert "apiRequest('/users'" not in _js(name), name
    assert "loadUsersForPermission" not in APP, "the old add-permission list is gone"


def test_a_full_page_of_members_says_more_may_be_found():
    code = DOM + r"""
byId['add-members-list'] = new El('div');
const groupsView = { currentMemberIds: new Set(Array.from({ length: 50 }, (_, i) => 'm' + i)) };
async function apiRequest() { return Array.from({ length: 50 }, (_, i) => ({ id: 'm' + i, username: 'm' + i })); }
""" + _js("_adminUserAsPerson") + _js("_adminUserRows") + _js_const("addMembersState") + _js_const("ADD_MEMBERS_PAGE") \
        + _js("renderAddMembersList") + "function updateAddMembersCount() {}\n" + r"""
renderAddMembersList('').then(() => console.log(JSON.stringify({ said: byId['add-members-list'].textContent })),
                              (e) => { console.error(e); process.exit(1); });
"""
    got = _run(code)
    assert got["said"] == "No one outside the department among the first 50. Type to find someone."
