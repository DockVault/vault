"""What the web app's confirmation says before an upload link is revoked (static/js/app.js): its owner's
(revokeReceiver, on Upload links) and the administration's (adminRevokeReceiver).

Under DEPLOYMENT_PROFILE=personal the vault of a live upload link does not count toward its owner's vaults, and counts
again once the link ends (app/core/account_limits.py, drop_vaults_counted). Revoking ends it, so there the confirmation
says that its vault then counts as one of the person's vaults. The owner's page learns it from GET /receiver-policy
(drop_vaults_counted false), the administration's from GET /settings (deployment_profile, limitsFromHost): the
administration does not read a person's policy. On the standard profile, from a server that does not say it, or when
nothing answers, the confirmation says what it always said.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server (the server's side: tests/test_account_limits_enforcement.py).
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from test_links_page_without_public_links import _function

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"
_FUNCTIONS = ("refreshReceiverAvailability", "_askReceiverPolicy", "_showReceiverCreateControl",
              "_linkVaultCountedOnceEnded", "_revokedFilesWords", "revokeReceiver", "adminRevokeReceiver",
              "settingsKnown", "limitsFromHost")
OWNERS = "Revoke this upload link? It stops accepting uploads. The files already received stay in its vault."
ADMINS = "Revoke this upload link? It stops accepting uploads. Received files stay in its vault."

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; document.body.appendChild(e); return e; };
mk('a', 'nav-uploadlinks'); mk('button', 'receiver-new-btn'); mk('p', 'receiver-new-reason');
let authToken = 'token-of-mia';
const state = {};
let _receiverPolicyAsking = null;
let currentSettings = {};
function navDecided() {}
function showSuccess() {}
function showError() {}
async function loadMyReceivers() {}
async function loadAdminReceivers() {}
const confirmed = [];
async function showConfirm(message) { confirmed.push(message); return false; }
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    asked.push(key);
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key]
        : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return answer;
};
const out = (value) => console.log(JSON.stringify(value));
const TAG = { id: 't1', name: 'Drop' };
const owner = async (policy, { known } = {}) => {
    state._receiverPolicy = known ? policy : undefined; _receiverPolicyAsking = null;
    asked.length = 0; confirmed.length = 0;
    answers = { 'GET /receiver-policy': policy, 'GET /receivers': { receivers: [] } };
    await revokeReceiver('link-1');
    return { said: confirmed.slice(), asked: asked.slice() };
};
const admin = async (settings, { known } = {}) => {
    currentSettings = known ? settings : {};
    asked.length = 0; confirmed.length = 0;
    answers = { 'GET /settings': settings };
    await adminRevokeReceiver('link-1');
    return { said: confirmed.slice(), asked: asked.slice() };
};
"""


def page_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_function(js, n) for n in _FUNCTIONS)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_owners_revoke_says_its_vault_then_counts_only_under_the_personal_profile():
    got = page_node(r"""
const seen = {};
seen.personal = await owner({ enabled: true, tags: [TAG], entitled: true, reason: null, drop_vaults_counted: false });
seen.personal_known = await owner({ enabled: true, tags: [TAG], drop_vaults_counted: false }, { known: true });
seen.personal_no_types = await owner({ enabled: false, tags: [], entitled: true,
                                       reason: 'Upload links are turned off on this deployment.',
                                       drop_vaults_counted: false });
seen.standard = await owner({ enabled: true, tags: [TAG], entitled: true, reason: null, drop_vaults_counted: true });
seen.older_server = await owner({ enabled: true, tags: [TAG], entitled: true, reason: null });
seen.nothing_answers = await owner(new Error('down'));
out(seen);
""")
    counts = OWNERS + " Its vault then counts as one of your vaults."
    assert got["personal"] == {"said": [counts], "asked": ["GET /receiver-policy"]}
    # The page that lists the links has read the policy already: nothing more is asked.
    assert got["personal_known"] == {"said": [counts], "asked": []}
    assert got["personal_no_types"]["said"] == [counts]
    for case in ("standard", "older_server", "nothing_answers"):
        assert got[case]["said"] == [OWNERS], case


def test_the_administrations_revoke_says_the_owners_vault_then_counts_only_under_the_personal_profile():
    got = page_node(r"""
const seen = {};
seen.personal = await admin({ deployment_profile: 'personal' });
seen.personal_known = await admin({ deployment_profile: 'personal' }, { known: true });
seen.standard = await admin({ deployment_profile: 'standard' });
seen.older_server = await admin({ max_vaults_per_user: 5 });
seen.nothing_answers = await admin(new Error('down'));
out(seen);
""")
    counts = ADMINS + " Its vault then counts as one of its owner's vaults."
    assert got["personal"] == {"said": [counts], "asked": ["GET /settings"]}
    assert got["personal_known"] == {"said": [counts], "asked": []}
    for case in ("standard", "older_server", "nothing_answers"):
        assert got[case]["said"] == [ADMINS], case
    assert got["standard"]["asked"] == ["GET /settings"]
