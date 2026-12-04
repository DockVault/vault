"""The person's own pages from the account menu (static/js/account-pages.js).

My plan reads GET /account/plan, the signed-in person's own answer, and shows what the account may hold and what it
holds now: storage (what is set aside for the vaults, or with stored bytes counted the larger of that and what they
store), vaults, the largest file, and the two extras (zero-knowledge vaults, public links: included, included but not
offered here, or not included). It is offered only to the account's own session: its menu item stays hidden until
GET /auth/session says the session is not a temporary credential's, and is hidden again at sign-out, its page emptied.

The page loads the module from a file of its own (the CSP runs no inline script), builds every node with createElement
and textContent, and asks for no other person's numbers. Its functions run in Node on tests/js/mini_dom.js.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
JS = (ROOT / "static" / "js" / "account-pages.js").read_text(encoding="utf-8")
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
GB = 1024 ** 3
# What turns text into markup or code: none of it is used (spelled in pieces so this file does not hold them whole).
SINKS = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", "document." + "write", "ev" + "al(",
         "new " + "Function")


def test_the_page_loads_the_module_and_its_styles_and_the_menu_offers_it_hidden():
    assert len(re.findall(r'<script src="/static/js/account-pages\.js\?v=\d{8}[a-z]"></script>', INDEX)) == 1
    assert len(re.findall(r'<link rel="stylesheet" href="/static/css/account-pages\.css\?v=\d{8}[a-z]">', INDEX)) == 1
    item = re.search(r'<button[^>]*id="my-plan-btn"[^>]*>', INDEX)
    assert item and " hidden" in item.group(0) and 'type="button"' in item.group(0), \
        "hidden until the session is known to be the account's own"
    assert INDEX.index('id="my-plan-btn"') < INDEX.index('id="dropdown-logout-btn"'), "in the account menu"


def test_the_module_builds_nodes_and_never_parses_html():
    for sink in SINKS:
        assert sink not in JS, sink
    assert "/account/plan" in JS and "/users/" not in JS, "the person's own plan, and nobody else's"


def test_app_tells_the_module_the_session_at_sign_in_and_at_sign_out():
    assert APP.count("AccountPages.sessionKnown(sessionAccess)") == 1
    told = APP.index("AccountPages.sessionKnown(sessionAccess)")
    assert APP.rindex("if (asked === _sessionsEnded) {", 0, told) > told - 400, "never for a session that ended"
    assert APP.count("AccountPages.sessionKnown(null)") >= 2, "a session probe that failed, and a sign-out"


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const fs = require('fs');
const vm = require('vm');
const menu = document.createElement('div'); menu.className = 'profile-menu active'; document.body.appendChild(menu);
const item = document.createElement('button'); item.id = 'my-plan-btn'; item.hidden = true; menu.appendChild(item);
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    asked.push(key);
    if (!Object.prototype.hasOwnProperty.call(answers, key)) throw new Error('Not arranged: ' + key);
    if (answers[key] instanceof Error) throw answers[key];
    return answers[key];
};
vm.runInThisContext(fs.readFileSync('static/js/account-pages.js', 'utf8'), { filename: 'account-pages.js' });
const P = window.AccountPages;
const GB = 1024 ** 3, MB = 1024 ** 2;
const plan = (over) => Object.assign({
    account: 'ada', exempt: false, stored_bytes_counted: false,
    limits: { storage_bytes: 2 * GB, vaults: 3, file_size_bytes: 100 * MB },
    use: { storage_bytes: GB / 2, vaults: 1, stored_bytes: 300 * MB },
    entitlements: { zero_knowledge: false, public_links: true },
    entitled: { zero_knowledge: false, public_links: true },
}, over || {});
const rows = (p) => { const s = P.planRows(p); return s && s.rows.reduce((o, r) => { o[r.key] = r; return o; }, {}); };
const shown = () => {
    const modal = document.getElementById('my-plan-modal');
    if (!modal) return null;
    return { open: modal.classList.contains('active'), role: modal.getAttribute('role'),
        labelled: modal.getAttribute('aria-labelledby'), title: document.getElementById('my-plan-modal-title') &&
        document.getElementById('my-plan-modal-title').textContent,
        rows: Array.from(document.querySelectorAll('#my-plan-modal .plan-row'), (r) => [r.getAttribute('data-row'),
            r.querySelector('.plan-label').textContent, r.querySelector('.plan-value').textContent]),
        meters: Array.from(document.querySelectorAll('#my-plan-modal progress'), (m) => [m.getAttribute('value'),
            m.getAttribute('max'), m.getAttribute('aria-label')]),
        text: document.getElementById('my-plan-modal-body').textContent };
};
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_plan_says_what_the_account_may_hold_and_holds():
    got = _node("""
const r = rows(plan());
out(Object.fromEntries(Array.from(Object.entries(r), ([k, v]) => [k, [v.label, v.value, v.detail, v.meter]])));
""")
    assert got["storage"][:2] == ["Storage", "512 MB of 2 GB"]
    assert "set aside for your vaults" in got["storage"][2] and "300 MB" in got["storage"][2]
    assert got["storage"][3] == {"now": GB // 2, "most": 2 * GB}
    assert got["vaults"][:2] == ["Vaults", "1 of 3"] and got["vaults"][3] == {"now": 1, "most": 3}
    assert got["file-size"][:2] == ["Largest file", "100 MB"]
    assert got["zero-knowledge"][1] == "Not included in your plan"
    assert got["public-links"][1] == "Included"


def test_stored_bytes_counted_take_the_larger_and_say_uploads_stop():
    got = _node("""
const r = rows(plan({ stored_bytes_counted: true, use: { storage_bytes: GB / 4, vaults: 1, stored_bytes: GB } }));
out([r.storage.value, r.storage.detail, r.storage.meter]);
""")
    assert got[0] == "1 GB of 2 GB" and got[2] == {"now": GB, "most": 2 * GB}
    assert "new uploads stop, unless other people gave your vaults room of their own" in got[1]


def test_a_bar_never_runs_past_its_end_and_a_number_not_known_is_not_shown_as_nothing():
    got = _node("""
const over = rows(plan({ stored_bytes_counted: true, use: { storage_bytes: GB, vaults: 5, stored_bytes: 3 * GB } }));
const unknown = rows(plan({ use: { storage_bytes: null, vaults: null, stored_bytes: null } }));
out({ over: [over.storage.value, over.storage.meter, over.vaults.value, over.vaults.meter],
      unknown: [unknown.storage.value, unknown.storage.meter, unknown.vaults.value, unknown.vaults.meter] });
""")
    assert got["over"] == ["3 GB of 2 GB", {"now": 2 * GB, "most": 2 * GB}, "5 of 3", {"now": 3, "most": 3}]
    assert got["unknown"] == ["Up to 2 GB", None, "Up to 3", None]


def test_no_limit_an_exemption_and_an_extra_not_offered_here():
    got = _node("""
const exempt = P.planRows(plan({ exempt: true }));
const free = rows(plan({ limits: { storage_bytes: null, vaults: null, file_size_bytes: 100 * MB },
                         entitlements: { zero_knowledge: false, public_links: false },
                         entitled: { zero_knowledge: true, public_links: false } }));
out({ exempt: exempt.exempt, exemptStorage: exempt.rows[0].value, exemptVaults: exempt.rows[1].value,
      storage: [free.storage.value, free.storage.meter], vaults: [free.vaults.value, free.vaults.meter],
      zk: free['zero-knowledge'].value, links: free['public-links'].value, none: P.planRows({}),
      nothing: P.planRows(null) });
""")
    assert got["exempt"] is True and got["exemptStorage"] == "No limit" and got["exemptVaults"] == "1, no limit"
    assert got["storage"] == ["No limit", None] and got["vaults"] == ["1, no limit", None]
    assert got["zk"] == "Included in your plan, but not offered here at the moment"
    assert got["links"] == "Not included in your plan"
    assert got["none"] is None and got["nothing"] is None


def test_offered_to_the_accounts_own_session_only_and_drawn_as_a_dialog():
    got = _node("""
P.sessionKnown({ is_temp_session: true, is_scoped_temp: false });
const temporary = item.hidden;
await P.openMyPlan();
const tempAsked = asked.slice();
P.sessionKnown({ is_temp_session: false, is_scoped_temp: false });
const ownItem = item.hidden;
answers = { 'GET /account/plan': plan() };
item.click();
await new Promise((r) => setTimeout(r, 0));
const page = shown();
const menuOpen = menu.classList.contains('active');
P.sessionKnown(null);
out({ temporary, tempAsked, ownItem, page, menuOpen, after: { item: item.hidden, page: shown() }, asked });
""")
    assert got["temporary"] is True and got["tempAsked"] == [], "a temporary credential is not offered it"
    assert got["ownItem"] is False
    page = got["page"]
    assert page["open"] is True and page["role"] == "dialog" and page["labelled"] == "my-plan-modal-title"
    assert page["title"] == "My plan"
    assert [r[0] for r in page["rows"]] == ["storage", "vaults", "file-size", "zero-knowledge", "public-links"]
    assert page["meters"] == [[str(GB // 2), str(2 * GB), "Storage: 512 MB of 2 GB"], ["1", "3", "Vaults: 1 of 3"]]
    assert got["menuOpen"] is False, "the account menu closes"
    assert got["after"]["item"] is True and got["after"]["page"]["open"] is False
    assert got["after"]["page"]["text"] == "", "nothing of the plan stays on the page after sign-out"
    assert got["asked"] == ["GET /account/plan"]


def test_a_plan_that_cannot_be_read_says_so_and_an_answer_after_sign_out_draws_nothing():
    got = _node("""
P.sessionKnown({ is_temp_session: false });
answers = { 'GET /account/plan': new Error('down') };
await P.openMyPlan();
const failed = shown().text;
let release;
global.apiRequest = () => new Promise((r) => { release = r; });
const opening = P.openMyPlan();
P.sessionKnown(null);
P.sessionKnown({ is_temp_session: false });
release(plan());
await opening;
out({ failed, late: shown().text });
""")
    assert got["failed"] == "Your plan could not be loaded. Try again in a moment."
    assert got["late"] == "", "an answer for an earlier sign-in draws nothing"
