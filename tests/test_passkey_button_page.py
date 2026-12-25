"""The sign-in page's two buttons (static/js/app.js): in a browser where a passkey was used, "Sign in with a passkey" comes
first and is the strong one; in any other, and while a sign-in waits for its password, "Sign in" is. Driven in Node
against the shipped functions, on the small document of tests/js/mini_dom.js. Offline."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent
_SHIPPED = ("_passkeyUsedHere", "_passkeyButtonLeads", "_initPasskeySignIn", "_beginPasswordStage", "_endPasswordStage",
            "_cancelPasswordStage", "_loginNote", "_el")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const make = (tag, id, into, cls) => { const n = document.createElement(tag); n.id = id; n.className = cls || '';
    into.appendChild(n); return n; };
const form = make('form', 'login-form', document.body);
make('input', 'username', form); make('input', 'password', form);
const actions = make('div', 'actions', form);
const submit = make('button', 'login-submit', actions, 'btn btn-primary btn-block');
const passkey = make('button', 'passkey-sign-in-btn', actions, 'btn btn-secondary btn-block'); passkey.style.display = 'none';
const kept = {};
const storage = { getItem: (k) => (k in kept ? kept[k] : null) };
const PASSKEY_USED_HERE = 'passkeyUsedHere';
window.Passkeys = global.Passkeys = { supported: () => true };
let _passwordStage = null;
const _noteSignInOrigin = () => {}, _signInOriginElsewhere = () => false, _signInHoldEnd = () => {},
    _showLocalSignIn = () => {}, _offerOnUsername = () => {}, _passkeyLetsGo = () => {};
const POLICY = { methods: { passkeys: true } };
const look = () => actions.children.filter((b) => b.style.display !== 'none')
    .map((b) => [b.id, b.classList.contains('btn-primary'), b.classList.contains('btn-secondary')]);
const out = (value) => console.log(JSON.stringify(value));
"""


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


def _page(scenario):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_function(js, name) for name in _SHIPPED)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


SIGN_IN_FIRST = [["login-submit", True, False], ["passkey-sign-in-btn", False, True]]
PASSKEY_FIRST = [["passkey-sign-in-btn", True, False], ["login-submit", False, True]]


def test_the_passkey_leads_where_one_was_used_and_nowhere_else():
    got = _page(r"""
const seen = [];
await _initPasskeySignIn(POLICY); seen.push(look());
kept.passkeyUsedHere = '1';
await _initPasskeySignIn(POLICY); seen.push(look());
await _initPasskeySignIn({ methods: { passkeys: false } }); seen.push(look());
out(seen);
""")
    assert got == [SIGN_IN_FIRST, PASSKEY_FIRST, SIGN_IN_FIRST[:1]]


def test_while_the_password_is_asked_for_its_button_is_the_strong_one():
    got = _page(r"""
kept.passkeyUsedHere = '1';
await _initPasskeySignIn(POLICY);
_beginPasswordStage({ pre_auth_token: 't', username: 'alice' });
const during = look();
await _initPasskeySignIn(POLICY);                        // the vault's policy came late
const late = look();
_cancelPasswordStage();
out([during, late, look()]);
""")
    assert got == [SIGN_IN_FIRST[:1], SIGN_IN_FIRST[:1], PASSKEY_FIRST]
