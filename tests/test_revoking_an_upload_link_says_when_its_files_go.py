"""What the web app's confirmation says before an upload link is revoked (static/js/app.js) of the files the link
received: its owner's (revokeReceiver, on Upload links, and from the dialog after Move to my vault, whose "End the
link" asks it) and the administration's (adminRevokeReceiver), and what each says once the link is revoked.

Where the deployment keeps what a link received a number of days after the link ends (receiver_keep_days_after_close,
the personal profile's preset 10), revoking ends the link now and its files are deleted that many days from now
(app/core/upload_link_deadlines.py, ended), with reminders 3 days and 1 day before (app/core/expiry_reminders.py), and
once nothing is left in the link's vault the vault is deleted, and the link with it (app/core/emptied_link_vaults.py).
The confirmation says so, and the owner's, where the person has a main vault to move them into, says Move to my vault
keeps them. It says nothing of the vault counting toward the person's vaults: under the personal profile no link's
vault counts, live or ended (app/core/account_limits.py, owned_vaults). The owner's page learns the days from GET
/receiver-policy (keep_days_after_close, said also when the person may make no link), the administration's from GET
/settings (receiver_keep_days_after_close). Without the setting, from a server that does not say it, or when nothing
answers, the files stay in the link's vault, and the confirmation says what it always said.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server; the server's answer is asked of the real route.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from _async_run import run_coroutine
from test_account_limits_enforcement import _personal_links, _raw, _own, api, m, people, world  # noqa: F401
from test_links_page_without_public_links import _constant, _function

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"
_FUNCTIONS = ("refreshReceiverAvailability", "_askReceiverPolicy", "_showReceiverCreateControl",
              "_revokedFilesWords", "revokeReceiver", "adminRevokeReceiver", "settingsKnown", "limitsFromHost")
ASKED = "Revoke this upload link? It stops accepting uploads. "
OWNERS_KEPT = "The files already received stay in its vault."
ADMINS_KEPT = "Received files stay in its vault."
GOES = " Once nothing is left in its vault, the vault is deleted, and the link with it."

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; document.body.appendChild(e); return e; };
mk('a', 'nav-uploadlinks'); mk('button', 'receiver-new-btn'); mk('p', 'receiver-new-reason');
let authToken = 'token-of-mia';
const state = {};
let _receiverPolicyAsking = null;
let _rcMainVault = null;
let currentSettings = {};
function navDecided() {}
const succeeded = [];
function showSuccess(message) { succeeded.push(message); }
function showError() {}
async function loadMyReceivers() {}
async function loadAdminReceivers() {}
const confirmed = [];
let confirming = false;
async function showConfirm(message) { confirmed.push(message); return confirming; }
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key]
        : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return answer;
};
const out = (value) => console.log(JSON.stringify(value));
const TAG = { id: 't1', name: 'Drop' };
const owner = async (policy, main) => {
    state._receiverPolicy = undefined; _receiverPolicyAsking = null; _rcMainVault = main || null;
    confirmed.length = 0;
    answers = { 'GET /receiver-policy': policy, 'GET /receivers': { receivers: [] } };
    await revokeReceiver('link-1');
    return confirmed.slice();
};
const admin = async (settings) => {
    currentSettings = {}; confirmed.length = 0;
    answers = { 'GET /settings': settings };
    await adminRevokeReceiver('link-1');
    return confirmed.slice();
};
const MAIN = { available: true, vault_id: 'main-1' };
"""


def page_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + _constant(js, "LINK_VAULT_DELETED") + "".join(_function(js, n) for n in _FUNCTIONS)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_owners_revoke_says_the_files_are_deleted_days_after_where_they_are_kept_so_long():
    got = page_node(r"""
const seen = {};
seen.kept_with_main = await owner({ enabled: true, tags: [TAG], keep_days_after_close: 10 }, MAIN);
seen.kept_no_main = await owner({ enabled: true, tags: [TAG], keep_days_after_close: 10 }, null);
seen.one_day = await owner({ enabled: true, tags: [TAG], keep_days_after_close: 1 }, MAIN);
seen.no_types = await owner({ enabled: false, tags: [], reason: 'Upload links are turned off on this deployment.',
                              keep_days_after_close: 10 }, MAIN);
seen.personal = await owner({ enabled: true, tags: [TAG], keep_days_after_close: 10, drop_vaults_counted: false },
                            MAIN);
seen.not_kept = await owner({ enabled: true, tags: [TAG], keep_days_after_close: null }, MAIN);
seen.older_server = await owner({ enabled: true, tags: [TAG] }, MAIN);
seen.nothing_answers = await owner(new Error('down'), MAIN);
out(seen);
""")
    ten = ("The files it received are kept 10 days from now, then deleted. You are reminded 3 days and 1 day "
           "before." + GOES)
    move = " To keep them, press Move to my vault first."
    assert got["kept_with_main"] == [ASKED + ten + move]
    assert got["kept_no_main"] == [ASKED + ten]
    assert got["one_day"] == [ASKED + "The files it received are kept 1 day from now, then deleted. You are "
                                      "reminded 3 days and 1 day before." + GOES + move]
    # The personal profile, whose policy says no link's vault counts: nothing about a count.
    assert got["personal"] == [ASKED + ten + move]
    # A person who may make no link any more still revokes the ones they have: the days are said all the same.
    assert got["no_types"] == [ASKED + ten + move]
    for case in ("not_kept", "older_server", "nothing_answers"):
        assert got[case] == [ASKED + OWNERS_KEPT], case


def test_the_administrations_revoke_says_the_files_are_deleted_days_after_where_they_are_kept_so_long():
    got = page_node(r"""
const seen = {};
seen.kept = await admin({ receiver_keep_days_after_close: 10 });
seen.personal = await admin({ receiver_keep_days_after_close: 10, deployment_profile: 'personal' });
seen.not_kept = await admin({ receiver_keep_days_after_close: null });
seen.older_server = await admin({ max_vaults_per_user: 5 });
seen.nothing_answers = await admin(new Error('down'));
out(seen);
""")
    kept = [ASKED + "The files it received are kept 10 days from now, then deleted. Its owner is reminded 3 days and "
                    "1 day before." + GOES]
    assert got["kept"] == kept and got["personal"] == kept
    for case in ("not_kept", "older_server", "nothing_answers"):
        assert got[case] == [ASKED + ADMINS_KEPT], case


@pytest.mark.parametrize("entitled", [True, False])
def test_the_receiver_policy_says_the_days_kept_also_to_a_person_who_may_make_no_link(people, monkeypatch,  # noqa: F811
                                                                                      entitled):
    """GET /receiver-policy, the real route, under the personal profile (kept 10 days after a link ends): the days
    are said with link types to make, and also to a person whose account no longer includes public links, who may
    still revoke the links they have."""
    _personal_links(people.w, monkeypatch, people.mia)
    if not entitled:
        _own(people.w, people.mia, public_links_entitled=False)
    with people.w.factory() as db:
        got = run_coroutine(_raw(api.get_receiver_policy)(current_user=db.get(m.User, people.mia), db=db))
    assert bool(got["tags"]) is entitled and (got["reason"] is None) is entitled, got
    assert got["keep_days_after_close"] == 10, got


def test_a_revoke_that_took_the_links_vault_says_so_and_one_that_did_not_says_what_it_always_said():
    """The revoke's answer says vault_deleted when the link held nothing and its vault went with it (the server's
    side: tests/test_emptied_upload_link_vaults.py): both pages say so once it is done."""
    got = page_node(r"""
confirming = true;
const seen = {};
const policy = { enabled: true, tags: [TAG], keep_days_after_close: 10 };
for (const [name, answer] of [['gone', { ok: true, revoked: true, vault_deleted: true }],
                              ['kept', { ok: true, revoked: true, vault_deleted: false }]]) {
    succeeded.length = 0;
    state._receiverPolicy = undefined; _receiverPolicyAsking = null;
    answers = { 'GET /receiver-policy': policy, 'GET /receivers': { receivers: [] },
                'POST /receivers/link-1/revoke': answer };
    await revokeReceiver('link-1');
    seen['owner_' + name] = succeeded.slice();
    succeeded.length = 0; currentSettings = {};
    answers = { 'GET /settings': { receiver_keep_days_after_close: 10 },
                'POST /admin/receivers/link-1/revoke': answer };
    await adminRevokeReceiver('link-1');
    seen['admin_' + name] = succeeded.slice();
}
out(seen);
""")
    gone = ["Upload link revoked. The upload link had ended and nothing was left in its vault, so the vault was "
            "deleted, and the link with it."]
    assert got["owner_gone"] == gone and got["admin_gone"] == gone
    assert got["owner_kept"] == ["Upload link revoked"] and got["admin_kept"] == ["Upload link revoked"]
