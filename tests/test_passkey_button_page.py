"""The sign-in page's two buttons (static/js/app.js): "Sign in with a passkey" comes first and is the strong one where the last
sign-in in this browser was one touch of a passkey, or where a passkey for the next one was just made; everywhere else,
and while a sign-in waits for its password, "Sign in" is. And what the page forgets when the vault refuses a passkey.
Driven in Node against the shipped functions, on the small document of tests/js/mini_dom.js. Offline."""
import base64
import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent
_SHIPPED = ("_passkeyUsedHere", "_passkeyLeads", "_setPasskeyLeads", "_passkeysHere", "_myPasskeyHere", "_setMyPasskeyHere",
            "_forgetPasskeyHere", "_passkeyRefusedHere", "_markPasskeyUsedHere", "_passkeyPressed", "_passkeySignIn",
            "_passkeySignInAnswer", "_signInRefusal", "finishSecondFactorLogin", "_passkeyButtonLeads", "_initPasskeySignIn",
            "_beginPasswordStage", "_endPasswordStage", "_cancelPasswordStage", "_loginNote", "_el")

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
const storage = { getItem: (k) => (k in kept ? kept[k] : null), setItem: (k, v) => { kept[k] = String(v); },
                  removeItem: (k) => { delete kept[k]; } };
const PASSKEY_USED_HERE = 'passkeyUsedHere', PASSKEYS_HERE = 'passkeysHere', PASSKEY_LEADS = 'passkeyLeads';
const buffer = (value) => new Uint8Array(Buffer.from(value, 'base64url')).buffer;
let given = null;                                   // the passkey the person's device answers with
window.Passkeys = global.Passkeys = { supported: () => true, kept: () => null, get: async () => given,
    cancelled: () => false, failureText: (e) => { throw e; }, _codec: { toBuffer: buffer } };
let _passwordStage = null, _passwordSending = false, _passkeyFlow = 0, _passkeyOffer = null, _passkeyRenewal = null;
let authToken = null, isScopedTemp = false, sessionAccess = null, _pageEnded = false;
const API_BASE = '', _SIGN_IN_AGAIN = { passkey: 'your passkey.' };
const _tokenClaims = (token) => (token ? { sub: token } : null);
const _keepSignIn = () => {}, _sfBox = () => null, _openOnlyTheHashThePageCameWith = () => {}, enterAuthedSession = async () => {},
    _stopPasskeyOffer = () => {}, _passkeyHoldsPage = () => {}, beginSecondFactor = () => {}, errors = [],
    _showLoginError = (message) => { errors.push(message); };
// The vault's answers to one press of the button: the challenge, then what it says of the passkey.
let verdict = null, lives = 300;
const answer = (status, body) => ({ status, ok: status < 400, json: async () => body });
global.fetch = async () => answer(200, { challenge_id: 'c', options: {}, expires_in: lives });
const _signInFetch = async () => answer(...verdict);
const press = async (account, status, body) => { given = { response: { userHandle: account } }; verdict = [status, body];
    await _passkeySignIn(); };
form.reset = () => {};
let _saysWhereItWorks = () => {};
let elsewhere = '', _passkeysElsewhere = '', _passwordWaits = false, _passwordTries = 0;
const _signInOriginElsewhere = () => elsewhere, _signInHoldEnd = () => {},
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


def test_the_passkey_leads_where_one_touch_signed_in_last_and_nowhere_else():
    """The page does not know who comes next. After another person's password it does not lead, though the first one's
    passkey is still there; nor by the mark an earlier release left; nor where the password was asked for as well."""
    got = _page(r"""
const seen = {};
const look_at = async (name, policy) => { await _initPasskeySignIn(policy || POLICY); seen[name] = look(); };
await look_at('nothing used');
kept.passkeyUsedHere = '1';
await look_at('used in an earlier release');
await press('', 200, { session: 'eleni' });
await look_at('one touch');
await look_at('no passkeys here', { methods: { passkeys: false } });
await finishSecondFactorLogin('maria');                       // her password and a code
await look_at('the next person');
await press('', 200, { session: 'eleni' });
await press('', 200, { second_factor_required: true, stage: 'password', pre_auth_token: 't' });
_cancelPasswordStage();
await look_at('the password step left');
await _passkeySignInAnswer({ session: 'eleni' }, 'provider');
await look_at('by a provider');
out({ seen, kept });
""")
    assert got["seen"] == {"nothing used": SIGN_IN_FIRST, "used in an earlier release": SIGN_IN_FIRST,
                           "one touch": PASSKEY_FIRST, "no passkeys here": SIGN_IN_FIRST[:1], "the next person": SIGN_IN_FIRST,
                           "the password step left": PASSKEY_FIRST, "by a provider": SIGN_IN_FIRST}
    assert json.loads(got["kept"]["passkeysHere"]) == {"eleni": ""} and "passkeyLeads" not in got["kept"]


def test_the_password_form_ends_the_lead_too():
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    form = js[js.index("getElementById('login-form').addEventListener('submit'"):]
    assert re.search(r"_keepSignIn\(authToken\);\n\s*_setPasskeyLeads\(false\);", form[:form.index("\n});\n")])


def test_a_refused_passkey_is_forgotten_and_the_password_comes_first_again():
    """Removed on another device, or by an administrator: every press would be refused, and the page believed that this
    browser holds one, so none was offered again. Whose it was is in the handle it carries. An answer that does not
    judge the passkey changes nothing. Mutations: any failure forgets; everybody's marks go with one person's."""
    eleni, maria = str(uuid.uuid4()), str(uuid.uuid4())
    handle = base64.urlsafe_b64encode(uuid.UUID(eleni).bytes).rstrip(b"=").decode()
    got = _page(r"""
const [eleni, maria, handle] = %s;
const seen = {}, no = { detail: 'That passkey was not accepted.' };
const start = async (people) => { kept.passkeysHere = JSON.stringify(people); kept.passkeyUsedHere = kept.passkeyLeads = '1';
    await _initPasskeySignIn(POLICY); };
const now = () => [look()[0][0], JSON.parse(kept.passkeysHere || '{}'), kept.passkeyUsedHere || null];
await start({ [eleni]: 'k1' });
await press(handle, 503, { detail: 'Sign-in is temporarily unavailable.' }); seen.unavailable = now();
await press(handle, 429, { detail: 'Too many attempts.' }); seen.busy = now();
await press(handle, 401, null); seen.proxy = now();                   // a 401 that is not the vault's
lives = -1; await press(handle, 401, no); lives = 300; seen.late = now();     // the time was up, the passkey may be good
await press(handle, 401, no); seen.refused = now();
await start({ [eleni]: 'k1', [maria]: 'k2' });
await press(handle, 401, no); seen.shared = now();
await start({ [eleni]: 'k1', [maria]: 'k2' });
await press(null, 401, no); seen.unnamed = now();
out({ seen, errors });
""" % json.dumps([eleni, maria, handle]))
    seen = got["seen"]
    as_before = ["passkey-sign-in-btn", {eleni: "k1"}, "1"]
    assert [seen[name] for name in ("unavailable", "busy", "proxy", "late")] == [as_before] * 4
    assert seen["refused"] == ["login-submit", {}, None]
    assert seen["shared"] == ["login-submit", {maria: "k2"}, "1"] and seen["unnamed"] == ["login-submit", {}, None]
    assert got["errors"][-1] == "That passkey was not accepted."


def test_while_the_password_is_asked_for_its_button_is_the_strong_one():
    got = _page(r"""
kept.passkeyLeads = '1';
await _initPasskeySignIn(POLICY);
_beginPasswordStage({ pre_auth_token: 't', username: 'alice' });
const during = look();
await _initPasskeySignIn(POLICY);                        // the vault's policy came late
const late = look();
_cancelPasswordStage();
out([during, late, look()]);
""")
    assert got == [SIGN_IN_FIRST[:1], SIGN_IN_FIRST[:1], PASSKEY_FIRST]


def test_the_button_at_another_address_names_the_vaults_and_asks_nothing():
    """The button is there and nothing is said beforehand; the username field offers no passkey, for the browser has
    none here. Over plain http a browser does not say whether it has passkeys: the button is there too. In one that
    has none it is not. Mutations: the button left out, the press asks the server, the field's offer made: caught."""
    got = _page(r"""
let asked = 0; global.fetch = async () => { asked += 1; return answer(400, {}); };
const said = []; _saysWhereItWorks = (works, where) => said.push([works, where]);
const button = document.getElementById('passkey-sign-in-btn'), field = document.getElementById('username');
const seen = {};
const look_at = async (name, supported, secure) => { Passkeys.supported = () => supported; window.isSecureContext = secure;
    await _initPasskeySignIn(POLICY); seen[name] = button.style.display !== 'none'; };
elsewhere = 'https://vault.example.test';
await look_at('over https', true, true);
const quiet = said.length;
button.click(); await new Promise((done) => setTimeout(done, 5));
const offer = [field.getAttribute('autocomplete'), field.dataset.passkeyOffer || null];
await look_at('over plain http', false, false);
await look_at('a browser without', false, true);
const pressed = asked;
elsewhere = ''; await look_at('at the address', true, true);
button.click(); await new Promise((done) => setTimeout(done, 5));
out({ seen, quiet, said, pressed, asked, offer });
""")
    assert got == {"seen": {"over https": True, "over plain http": True, "a browser without": False,
                            "at the address": True},
                   "quiet": 0, "said": [["Passkeys work", "https://vault.example.test"]], "pressed": 0, "asked": 1,
                   "offer": [None, None]}
