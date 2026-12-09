"""Where a person's limits and extras, and accounts, come from the host (DEPLOYMENT_PROFILE=personal).

The server refuses an administrator's change of a person's limits or extras (PATCH /users/{id}: 403
LIMITS_FROM_HOST) and any account made in the app (POST /users: ACCOUNTS_FROM_HOST). The web app follows GET
/settings' ``deployment_profile``: the edit dialog offers no storage quota control there and says the managing
operator sets a person's limits; its save never sends one, so its other changes (email, role, active) still save; and
"Create User" is not offered (hidden until the settings are known; a server that reports no profile makes accounts,
as every release before it did). The page's functions run in Node on tests/js/mini_dom.js.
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
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = APP.index(f"function {name}(")
    start = APP.rindex("\n", 0, start) + 1
    return APP[start:APP.index("\n}\n", start) + 3]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
let currentSettings = {};
const asked = [];
let answers = {};
async function apiRequest(path) {
    asked.push(path);
    if (!(path in answers)) throw new Error('Not arranged: ' + path);
    return answers[path];
}
function formatBytes(n) { return n + ' B'; }
function _gbFromBytes(n) { return n / 1024 ** 3; }
const make = (tag, id, parent) => { const e = document.createElement(tag); e.id = id; (parent || document.body)
    .appendChild(e); return e; };
const group = make('div', 'edit-user-storage-quota');
const mode = make('select', 'edit-user-quota-mode', group);
const gb = make('input', 'edit-user-quota-gb', group);
const help = make('small', 'edit-user-quota-help', group);
const note = make('p', 'edit-user-limits-from-host'); note.hidden = true;
const modal = make('div', 'edit-user-modal');
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = PRELUDE + "".join(_function(n) for n in ("limitsFromHost", "accountsMadeHere", "settingsKnown",
                                                     "renderUserQuotaField"))
    done = subprocess.run([node, "-"], input=code + "\n(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_dialog_offers_no_limit_where_the_host_sets_them_and_says_who_does():
    got = _node("""
currentSettings = { deployment_profile: 'personal', invite_enabled: false };
answers = { '/users/u1/storage': { allocated_bytes: 0, effective_quota_bytes: null } };
renderUserQuotaField({ id: 'u1', storage_quota_bytes: 2 * 1024 ** 3 });
await new Promise((r) => setTimeout(r, 0));
const personal = { group: group.hidden, note: note.hidden, asked: asked.slice(),
                   described: modal.getAttribute('aria-describedby') };
currentSettings = { deployment_profile: 'standard', invite_enabled: false };
renderUserQuotaField({ id: 'u1', storage_quota_bytes: null });
await new Promise((r) => setTimeout(r, 0));
const standard = { group: group.hidden, note: note.hidden, asked: asked.slice(),
                   described: modal.getAttribute('aria-describedby') };
currentSettings = { invite_enabled: false };          // a server that reports no profile
out({ personal, standard, older: limitsFromHost() });
""")
    assert got["personal"] == {"group": True, "note": False, "asked": [], "described": "edit-user-limits-from-host"}, \
        "no control, the line saying who sets limits (read with the dialog), and no storage read for it"
    assert got["standard"] == {"group": False, "note": True, "asked": ["/users/u1/storage"], "described": None}
    assert got["older"] is False, "a server that reports no profile sets limits in the app, as before"


def test_create_user_is_offered_only_once_the_settings_say_accounts_are_made_here():
    got = _node("""
const said = [];
currentSettings = {}; said.push(accountsMadeHere());
currentSettings = { deployment_profile: 'personal' }; said.push(accountsMadeHere());
currentSettings = { deployment_profile: 'standard' }; said.push(accountsMadeHere());
currentSettings = { invite_enabled: true }; said.push(accountsMadeHere());      // a server that reports no profile
currentSettings = null; said.push(accountsMadeHere());
out(said);
""")
    assert got == [False, False, True, True, False]


def test_the_dialog_reads_the_settings_when_the_page_has_none():
    got = _node("""
answers = { '/settings': { deployment_profile: 'personal' } };
await settingsKnown();
const first = [currentSettings.deployment_profile, asked.length];
await settingsKnown();
out({ first, again: asked.length, personal: limitsFromHost() });
""")
    assert got == {"first": ["personal", 1], "again": 1, "personal": True}


def test_the_save_never_sends_a_limit_where_the_host_sets_them_and_the_rest_still_saves():
    assert "if (quotaChanged && !limitsFromHost()) changes.storage_quota_gb = storageQuotaGb;" in APP
    assert "const changes = { email: email.trim() ? email.trim() : null, role, is_active: isActive };" in APP
    opens = _function("showEditUserModal")
    assert "await settingsKnown();" in opens and opens.index("await settingsKnown();") < \
        opens.index("renderUserQuotaField(user);")
    gate = APP[APP.index("// Create User"):]
    assert "!scoped && hasPermission('USER_MANAGE') && accountsMadeHere());" in gate[:400]


def test_the_page_carries_the_line_hidden():
    line = re.search(r'<p class="form-help" id="edit-user-limits-from-host" role="note" hidden>(.*?)</p>', INDEX,
                     re.S)
    assert line, "the line is in the edit dialog, hidden until the host sets limits"
    words = " ".join(line.group(1).split())
    assert words == ("This person's storage, vaults, largest file and extras are set by the managing operator, not "
                     "here. Your other changes save as usual.")
    dialog = INDEX.index('id="edit-user-modal"')
    assert dialog < INDEX.index('id="edit-user-limits-from-host"') < INDEX.index('id="edit-user-id"', dialog), \
        "first in the dialog's body"
