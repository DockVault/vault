"""The departments' part of a vault's Permissions tab (static/js/app.js, loadVaultGroupAccess): it is there where a
department can have access to a vault, or has it already, and the sentence over the tab speaks of departments only then.

Where people share only with their contacts, as on a vault for personal workspaces, there is nothing to choose in it and
nobody is told of departments. A list that could not be read is said everywhere, with the way to ask again.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")

BOTH = "Choose which departments and people can open this vault."
PEOPLE = "Choose which people can open this vault."
ONE_BY_ONE = "Here people are given access one by one, through their contacts, so a department cannot be given access."


def _function(name):
    start = next(APP.index(head) for head in (f"\nasync function {name}(", f"\nfunction {name}(") if head in APP) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


PAGE = r"""
const { oneByOne, known, zk, access, breaks, left } = JSON.parse(process.argv[1]);
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const put = (id, inside) => { const n = document.createElement('div'); n.id = id;
                              (inside || document.body).appendChild(n); return n; };
const lead = put('vault-access-lead');
const card = put('vault-group-access');
const list = put('vault-group-access-list', card);
const drawn = [];
list.insertAdjacentHTML = (where, html) => { drawn.push(html); };
const _el = (tag, cls, text) => { const n = document.createElement(tag); n.className = cls || '';
                                  if (text) n.textContent = text; return n; };
const vault = { id: 'v1' };
const state = { currentVault: vault };
const currentUser = { role: 'user' };
let said = known;                    // whether the page has heard yet how people are found here
const AccountPages = { oneByOne: () => said && oneByOne,
                       discoveryPolicy: async () => { said = true; if (left) leaves(); } };
const isZkVault = () => zk, isOpenVault = (v) => state.currentVault === v;
const callerDepartments = async () => [];
const apiRequest = async () => { if (breaks) throw new Error('down'); return access; };
const parseServerTime = (t) => new Date(t), chipColorValue = () => 'blue', escapeHtml = (t) => t, iconSvg = () => '';
const People = { placeholder: () => '' };
const now = () => [!card.hidden, lead.textContent];
const leaves = () => { state.currentVault = { id: 'v2' }; card.hidden = false; lead.textContent = 'the other one'; };
"""


def _tab(one_by_one=False, known=True, zk=False, access=(), breaks=False, left=False):
    """What the tab shows as it opens and once the list is read: [the part is there, the sentence], and its text."""
    node = shutil.which("node")
    assert node, "these tests need Node"
    names = ("sharingWithContactsOnly", "listsAccessTo", "listNotLoaded", "showDepartmentAccess",
             "loadVaultGroupAccess")
    script = PAGE + "".join(_function(name) for name in names) + """
const reading = loadVaultGroupAccess();
const first = now();
reading.then(() => console.log(JSON.stringify([first, now(), list.textContent, drawn.length])));
"""
    given = {"oneByOne": one_by_one, "known": known, "zk": zk, "access": list(access), "breaks": breaks,
             "left": left}
    done = subprocess.run([node, "-e", script, json.dumps(given)], capture_output=True, text=True, encoding="utf-8",
                          cwd=ROOT, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


SALES = {"group_id": "g1", "name": "Sales", "permission": "read"}


def test_where_departments_can_have_access_the_tab_offers_it():
    assert _tab() == [[True, BOTH], [True, BOTH], "", 1]


@pytest.mark.parametrize("known", [True, False], ids=["known", "heard later"])
@pytest.mark.parametrize("zk", [False, True], ids=["standard", "zero-knowledge"])
def test_where_people_share_with_their_contacts_nobody_reads_of_departments(zk, known):
    first, then, text, drawn = _tab(one_by_one=True, known=known, zk=zk)
    assert then == [False, PEOPLE] and drawn == 0 and (zk or text == "")
    if known:
        assert first == [False, PEOPLE], "nor for a moment as the tab opens"


def test_a_department_that_has_access_there_is_still_shown_so_that_it_can_be_taken_away():
    first, then, text, drawn = _tab(one_by_one=True, access=[SALES])
    assert then == [True, BOTH] and text == ONE_BY_ONE and drawn == 1


def test_a_zero_knowledge_vault_says_where_people_are_added():
    first, then, text, _ = _tab(zk=True)
    assert first == then == [True, PEOPLE]
    assert text == "A zero-knowledge vault is shared with people one by one. Add them below."
    assert INDEX.index('id="vault-group-access-list"') < INDEX.index('id="add-permission-btn"')


def test_whoever_opened_another_vault_meanwhile_keeps_what_that_one_says():
    _, then, _, _ = _tab(one_by_one=True, known=False, zk=True, left=True)
    assert then == [True, "the other one"]


@pytest.mark.parametrize("one_by_one", [False, True])
def test_a_list_that_could_not_be_read_is_said_with_the_way_to_ask_again(one_by_one):
    _, then, text, _ = _tab(one_by_one=one_by_one, breaks=True)
    assert then == [True, BOTH] and text == "Which departments have access could not be loaded.Try again"


def test_the_page_starts_with_the_sentence_and_the_part_it_is_about():
    assert f'id="vault-access-lead">{BOTH}</p>' in INDEX
    part = INDEX.index('id="vault-group-access">')
    assert part < INDEX.index('id="vault-group-access-list"') < INDEX.index('id="permissions-table-body"')
