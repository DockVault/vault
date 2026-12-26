"""Your account's passkeys (static/js/app.js, renderAccountPasskeys): what each row says of its key beyond its dates.

GET /users/me/passkeys says of every key whether it is a factor now (``usable``), why not (``not_usable_because``),
until when its signature algorithm is still accepted (``accepted_until``) and whether it ever checked the person
(``user_verified``). A key that no longer signs its owner in must not look like one that does: its row says why, and
what the owner can do about it; a key whose algorithm was removed says the day it stops. The usable key's row says
nothing more.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server (the server's side has its own tests).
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
APP_JS = ROOT / "static" / "js" / "app.js"
# Your account's passkeys, as shipped; a name that is not in app.js is left out (and its test fails on what the page
# does, not on a missing name).
_SHIPPED = ("_el", "parseServerTime", "_passkeyWhen", "_passkeyStateText", "_addressFixable", "renderAccountPasskeys",
            "_addPasskey", "_account2FAPasskeys", "renderAccount2FA", "_accountFactorsChanged", "_passkeyAskedSwitch",
            "_passkeyAskBox", "_passkeyMadeHere", "_passkeysHere", "_myPasskeyHere", "_setMyPasskeyHere",
            "_markPasskeyUsedHere", "_forgetPasskeyHere", "_setPasskeyLeads", "_beforeANewPassword", "_ofOwnRemoval",
            "tellNewNotifications")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    if not found:
        return ""
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const section = document.createElement('div'); section.id = 'us-passkeys-section'; document.body.appendChild(section);
const body = document.createElement('div'); body.id = 'us-passkeys-body'; section.appendChild(body);
global.location = { origin: 'https://vault.example.test', hostname: 'vault.example.test', protocol: 'https:' };
var currentUser = { id: 'me', username: 'alice', role: 'user' };
const asked = [], toasts = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    asked.push({ path, method, body: (options || {}).body || null });
    const key = method + ' ' + path;
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key] : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return typeof answer === 'function' ? answer() : answer;
};
const showSuccess = (m) => toasts.push(['success', m]);
const showError = (m) => toasts.push(['error', m]);
let promptAnswer = null;
const prompts = [];
const showPrompt = async (message, title, options) => {
    prompts.push(message);
    if (options && options.below) {
        below = options.below; if (tick_the_box !== null) below.querySelector('input').checked = tick_the_box; }
    return promptAnswer; };
let below = null, tick_the_box = null;
const confirms = [];
const showConfirm = async (message) => { confirms.push(message); return true; };
// What this browser keeps, and whose session it is.
const kept = {};
const storage = { getItem: (k) => (k in kept ? kept[k] : null), setItem: (k, v) => { kept[k] = String(v); },
                  removeItem: (k) => { delete kept[k]; } };
const PASSKEY_USED_HERE = 'passkeyUsedHere', PASSKEYS_HERE = 'passkeysHere', PASSKEY_LEADS = 'passkeyLeads';
let authToken = 'me';
const _tokenClaims = (token) => (token ? { sub: token } : null);
let _passkeyAskChoice = null;
// The one-press way (static/js/passkey-offer.js has its own tests).
let can = false; const touched = [];
window.PasskeyOffer = global.PasskeyOffer = { canSetUpHere: async () => can, setUpHere: async () => { touched.push(1); } };
global.Passkeys = { supported: () => true, kept: () => null, create: async () => ({ id: 'made' }),
                    cancelled: () => false, failureText: (e) => String(e) };
let _passkeyFirstProof = null;
let _passkeyAddConfirmed = false;
// The bell.
const notifOwnRemovals = [], _NOTIF_SOUNDS = {}, _ofOwnKey = () => false;
let notifNewest = 0, notifItems = [], notifSeen = new Set(), notifUnread = 1;
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const day = (v) => new Date(v).toLocaleDateString();
// Each row: its key, the lines of its text column, the class of each line, and its buttons.
const rows = () => body.querySelectorAll('.passkey-row').map((row) => ({
    id: row.dataset.passkeyId,
    lines: row.children[0].children.map((c) => c.textContent),
    classes: row.children[0].children.map((c) => c.className),
    buttons: row.querySelectorAll('button').map((b) => b.textContent) }));
const LIST = (passkeys, more) => Object.assign({ passkeys, limit: 20, enabled: true, origin: 'https://vault.example.test',
    requirement: {}, first_proof: { kind: 'step_up', providers: [] }, provider_only: null, attestation: 'none' }, more || {});
const KEY = (id, more) => Object.assign({ id, label: id, created_at: '2026-03-02T10:00:00Z', last_used_at: null,
    synced: false, usable: true, not_usable_because: null, accepted_until: null, algorithm: 'ES256',
    user_verified: true, provisional: false, provisional_until: null }, more || {});
const out = (value) => console.log(JSON.stringify(value));
"""


def account_node(scenario: str):
    """Runs ``scenario`` after the shipped functions of Your account's passkeys, and returns what it printed last."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_function(js, n) for n in _SHIPPED)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_form_for_a_new_password_says_first_that_the_next_sign_in_can_stop_at_a_passkey():
    """The vault's own sentence, in the form, and gone again where the vault says none, has passkeys off, or does not
    answer: a line from before a removal would send the person to an administrator for nothing."""
    got = account_node(r"""
const line = document.createElement('p'); line.id = 'us-password-passkeys'; line.hidden = true;
document.body.appendChild(line);
const said = [];
const SAYS = 'The next sign-in asks for it.';
const says = LIST([KEY('a')], { before_a_new_password: SAYS });
for (const answer of [says, LIST([KEY('a')], { before_a_new_password: null }), says, new Error('no answer'), says,
                      LIST([], { enabled: false })]) {
    answers['GET /users/me/passkeys'] = answer;
    await renderAccountPasskeys();
    said.push([line.textContent, line.hidden]);
}
out(said);
""")
    says, silent = ["The next sign-in asks for it.", False], ["", True]
    assert got == [says, silent, says, silent, says, silent]
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    form = page[page.index('<form id="us-password-form"'):]
    form = " ".join(form[:form.index("</form>")].split())
    line = form.index('id="us-password-passkeys" hidden></p>')
    # Before the first field, and read with it by a screen reader, which goes to that field as the form opens.
    assert line < form.index('id="us-cur-pw"') and 'aria-describedby="us-password-passkeys us-cur-pw-error"' in form


def test_ones_own_new_password_is_answered_on_the_sign_in_screen_in_the_vaults_words():
    """What the vault says of the kept passkeys goes to the sign-in screen the change leads to. A page that finds only
    the note in the tab's name, which holds no names, says what is true whichever way the sign-in goes."""
    js = APP_JS.read_text(encoding="utf-8")
    note = re.search(r"\nconst PASSKEYS_STAY = .*?;\n", js, re.S).group(0)
    lifted = "".join(_function(js, n) for n in ("passkeysInWords", "myPasskeysThatStay", "ownPasswordChanged"))
    got = account_node("let _staysAfterMine = '';" + note + lifted + r"""
const keys = [{ label: 'Mac', created_at: null }];
const after = (answer) => { ownPasswordChanged(answer); return _staysAfterMine; };
out([after({ passkeys_that_stay: keys, passkeys_say: 'The next sign-in asks for it.' }),
     after({ passkeys_that_stay: keys }), after({}), after(null), PASSKEYS_STAY]);
""")
    assert got == ["Your account keeps 1 passkey: “Mac”. The next sign-in asks for it.",
                   "Your account keeps 1 passkey: “Mac”.", "", "",
                   "Your account keeps its passkeys. Look at them under Your account. If the sign-in asks for a "
                   "passkey you do not have, tell whoever runs this vault at once."]


def test_a_key_that_no_longer_signs_its_owner_in_says_why_and_what_to_do():
    """One usable key, one key for each reason a key is no factor while passkeys are on (turned off, the section is
    not shown at all), and one whose algorithm was removed and still runs out its days: each sentence on its own
    row, and nothing more on the usable one."""
    got = account_node(r"""
answers['GET /users/me/passkeys'] = LIST([
    KEY('works'),
    KEY('moved', { usable: false, not_usable_because: 'passkeys_at_another_address' }),
    KEY('old-alg', { usable: false, not_usable_because: 'passkeys_no_longer_accepted', algorithm: 'RS256' }),
    KEY('no-pin', { usable: false, not_usable_because: 'passkeys_without_verification', user_verified: false }),
    KEY('ending', { accepted_until: '2026-07-01T09:00:00Z', algorithm: 'RS256' })]);
await renderAccountPasskeys();
out({ rows: rows(), ending: day('2026-07-01T09:00:00Z') });
""")
    by_id = {row["id"]: row for row in got["rows"]}
    assert set(by_id) == {"works", "moved", "old-alg", "no-pin", "ending"}
    assert len(by_id["works"]["lines"]) == 2, by_id["works"]          # its name and its dates, nothing more
    said = {
        "moved": ("Made at another address than this vault has now: it no longer signs you in or confirms it is "
                  "you here. Remove it and add a new one.", "passkey-not-usable"),
        "old-alg": ("Uses RS256, which this vault no longer accepts: it no longer signs you in or confirms it is "
                    "you. Remove it and add a new one.", "passkey-not-usable"),
        "no-pin": ("This vault now asks a passkey to check your PIN, fingerprint or face, and this one has not: it "
                   "does not sign you in or confirm it is you until it does. Set that up on it and use it once, or "
                   "remove it and add another.", "passkey-not-usable"),
        "ending": (f"Uses RS256, which this vault stops accepting on {got['ending']}: add a new passkey before "
                   "then, then remove this one.", "passkey-accepted-until"),
    }
    for key, (sentence, marker) in said.items():
        row = by_id[key]
        assert row["lines"][2:] == [sentence], row
        # Right under the key's dates, in the colour of a warning.
        assert row["classes"][2].split() == ["text-warning", "text-xs", marker], row
        assert row["buttons"] == ["Rename", "Remove"], row
    for other in by_id.values():
        assert sum(sentence in line for line in other["lines"] for sentence, _ in said.values()) == (
            0 if other["id"] == "works" else 1), other


def test_the_words_for_each_reason_are_the_owners_or_the_administrators_and_an_unknown_one_says_nothing():
    got = account_node(r"""
const reasons = ['passkeys_turned_off', 'passkeys_at_another_address', 'passkeys_no_longer_accepted',
                 'passkeys_without_verification', 'something_new', 'key_too_short'];
const said = {};
for (const owner of [true, false]) {
    said[owner ? 'owner' : 'administrator'] = reasons.map((why) =>
        _passkeyStateText(KEY('k', { usable: false, not_usable_because: why, algorithm: 'RS256' }), owner));
}
said.usable = [true, false].map((owner) => _passkeyStateText(KEY('k'), owner));
out(said);
""")
    owner, admin = got["owner"], got["administrator"]
    assert owner[0] == {"text": "Passkeys are turned off on this vault: it counts again if they are turned back on.",
                        "cls": "text-warning text-xs passkey-not-usable"}
    assert admin[0] == {"text": "Not usable: passkeys are turned off on this vault.",
                        "cls": "text-warning text-xs passkey-not-usable"}
    assert [a["text"] for a in admin[1:4]] == [
        "Not usable: it was made at another address than this vault has now.",
        "Not usable: its signature algorithm (RS256) is no longer accepted here.",
        "Not usable: it has never checked the person with a PIN, fingerprint or face, and this vault asks for that."]
    assert owner[4] is None and admin[4] is None
    # An RSA key under 2048 bits.
    assert owner[5] == {"text": "This passkey's key is too short to trust.",
                        "cls": "text-warning text-xs passkey-not-usable"}
    assert admin[5] == {"text": "Not usable: this passkey's key is too short to trust.",
                        "cls": "text-warning text-xs passkey-not-usable"}
    assert got["usable"] == [None, None]


def test_a_usable_key_that_never_checked_the_person_says_so_with_its_dates():
    """A key that has not asked for its owner's PIN, fingerprint or face yet is usable while the vault does not ask
    for that, and counts as one that does from its first use that does. Its dates say so. A key that is no factor for
    that very reason says it in its own line, not twice; a key the server says nothing of is shown as before."""
    got = account_node(r"""
answers['GET /users/me/passkeys'] = LIST([
    KEY('tablet', { user_verified: false }),
    KEY('old', { usable: false, not_usable_because: 'passkeys_without_verification', user_verified: false }),
    { id: 'plain', label: 'plain', created_at: '2026-03-02T10:00:00Z', last_used_at: null, synced: true }]);
await renderAccountPasskeys();
out({ rows: rows(), added: day('2026-03-02T10:00:00Z') });
""")
    dates = {row["id"]: row["lines"][1] for row in got["rows"]}
    added = got["added"]
    assert dates == {
        "tablet": f"Added {added} · never used · on one device · has not asked for your PIN, fingerprint or face yet",
        "old": f"Added {added} · never used · on one device",
        "plain": f"Added {added} · never used · synced across devices"}


THERE = "https://vault.example.test"
BASE = f"Passkeys are added and used at {THERE}. Open the vault there to add one."


@pytest.mark.parametrize("here, role, more", [
    ("https://vault.example.test:8443", "admin",
     " If people open the vault at https://vault.example.test:8443, put that address first in ALLOWED_HOSTS in .env "
     "and run python dockvault.py restart."),
    ("https://vault.example.test:8443", "user",
     " If nothing answers there, tell your administrator: the vault's address is set to https://vault.example.test, "
     "and you opened it at https://vault.example.test:8443."),
    ("http://localhost:8200", "admin",
     " If people open the vault at http://localhost:8200, put that address first in ALLOWED_HOSTS in .env and run "
     "python dockvault.py restart."),
    # No passkey can be made at an IP address, nor at a name over plain http: that address is no fix.
    ("http://192.168.1.20:8200", "admin", ""),
    ("http://vault.lan", "user", ""),
], ids=["administrator", "anyone else", "administrator at localhost", "an IP address", "a name over http"])
def test_your_account_at_another_address_says_who_can_fix_the_vaults_address(here, role, more):
    """The vault's address (the first ALLOWED_HOSTS entry) may be the wrong one: an administrator is told the setting
    and the command that apply a change to it, anyone else what to tell the administrator; the Add button stays
    away, as before."""
    from urllib.parse import urlsplit
    parts = urlsplit(here)
    got = account_node(r"""
Object.assign(location, { origin: PAGE_AT, hostname: PAGE_HOST, protocol: PAGE_PROTOCOL });
currentUser = { id: 'me', username: 'alice', role: ACCOUNT_ROLE };
answers['GET /users/me/passkeys'] = LIST([KEY('works')], { origin: VAULT_AT });
await renderAccountPasskeys();
out({ said: body.children.filter((c) => c.localName === 'p' && !c.classList.contains('passkey-lost')).map((p) => p.textContent),
      add: body.querySelectorAll('#us-passkey-add').length });
""".replace("PAGE_AT", json.dumps(here)).replace("PAGE_HOST", json.dumps(parts.hostname))
                       .replace("PAGE_PROTOCOL", json.dumps(parts.scheme + ":"))
                       .replace("ACCOUNT_ROLE", json.dumps(role)).replace("VAULT_AT", json.dumps(THERE)))
    assert got == {"said": [BASE + more], "add": 0}, got


def test_the_two_factor_section_is_drawn_again_after_a_passkey_is_added_or_removed():
    """A passkey is a second factor, and the two-factor section above the passkeys counts them: an account that adds
    its first one reads at once that two-factor authentication is on, and one that removes its last reads that it is
    off, not what the section said when Your account opened."""
    got = account_node(r"""
const twoFactor = document.createElement('div'); twoFactor.id = 'us-2fa-body'; document.body.appendChild(twoFactor);
const STATE = (passkeys) => ({ enrolled: false, method: null, status: 'not_setup', awaiting_acknowledge: false,
    recovery_codes_remaining: 0, password_to_type: true, passkeys });
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const seen = {};
// Adding the first one.
answers['GET /users/me/passkeys'] = LIST([]);
answers['POST /users/me/passkeys/register/options'] = { challenge_id: 'c-1', options: { publicKey: {} } };
answers['POST /users/me/passkeys/register/verify'] = { passkey: { id: 'new', provisional: false } };
await renderAccountPasskeys();
answers['GET /users/me/passkeys'] = LIST([KEY('new')]);
answers['GET /users/me/second-factor'] = STATE(1);
asked.length = 0;
body.querySelector('#us-passkey-add').click();
await settle();
seen.added = { asked: asked.map((a) => a.method + ' ' + a.path), said: twoFactor.textContent };
// Removing the last one.
answers['DELETE /users/me/passkeys/new'] = {};
answers['GET /users/me/passkeys'] = LIST([]);
answers['GET /users/me/second-factor'] = STATE(0);
asked.length = 0;
body.querySelectorAll('button').find((b) => b.textContent === 'Remove').click();
await settle();
seen.removed = { asked: asked.map((a) => a.method + ' ' + a.path), said: twoFactor.textContent };
out(seen);
""")
    assert "GET /users/me/second-factor" in got["added"]["asked"], got["added"]
    assert got["added"]["asked"].index("POST /users/me/passkeys/register/verify") < got["added"]["asked"].index(
        "GET /users/me/second-factor")
    assert got["added"]["said"].startswith("Two-factor authentication is on (passkey)."), got["added"]
    assert "GET /users/me/second-factor" in got["removed"]["asked"], got["removed"]
    assert got["removed"]["asked"].index("DELETE /users/me/passkeys/new") < got["removed"]["asked"].index(
        "GET /users/me/second-factor")
    assert got["removed"]["said"].startswith("Two-factor authentication is off."), got["removed"]


def test_the_switch_beside_each_key_says_and_changes_whether_the_password_asks_for_it():
    """"Also ask for a passkey after my password": off for a key from the offer, on for any other. Turning it on
    sends the password that was asked for, turning it off goes to the step-up the server names, and the box shows what
    the vault holds until the vault has said yes. Where the server would refuse, its reason stands there."""
    got = account_node(r"""
const boxes = () => body.querySelectorAll('.passkey-asked').map((box) => {
    const input = box.querySelector('input');
    return { on: !!input.checked, off: !!input.disabled, name: input.getAttribute('aria-label'),
             why: box.children.slice(1).map((c) => c.textContent) }; });
const turn = async (n, on) => { const input = body.querySelectorAll('.passkey-asked')[n].querySelector('input');
    input.checked = on; input.dispatch('change');
    const meanwhile = !!input.checked; for (let i = 0; i < 20; i++) await tick(); return meanwhile; };
const SWITCH = { asked_switch: true, asked_stays_because: null };
answers['GET /users/me/passkeys'] = LIST([KEY('offered', Object.assign({ asked_after_password: false }, SWITCH)),
    KEY('older', Object.assign({ asked_after_password: true }, SWITCH)),
    KEY('last', { asked_switch: true, asked_after_password: true, asked_stays_because: 'You must hold one.' }),
    KEY('administrator', { asked_switch: false, asked_after_password: true }), KEY('of an older server')]);
await renderAccountPasskeys();
const seen = { boxes: boxes() };
// Turned on: the password is asked for; left there, nothing is sent.
asked.length = 0;
seen.left = [await turn(0, true), asked.length, boxes()[0].on, boxes()[0].off];
promptAnswer = 'pw';
answers['POST /users/me/passkeys/offered/asked-after-password'] = {};
seen.meanwhile = await turn(0, true);
seen.on = { sent: asked[0], again: asked.slice(1).map((a) => a.path), prompt: prompts[1], toast: toasts.pop() };
// Turned off: no password; refused, it stays and the reason is shown.
asked.length = 0;
answers['POST /users/me/passkeys/older/asked-after-password'] = new Error('Not now.');
await turn(1, false);
seen.refused = { sent: asked[0], toast: toasts.pop(), prompts: prompts.length };
answers['POST /users/me/passkeys/older/asked-after-password'] = {};
await turn(1, false);
seen.off = toasts.pop();
out(seen);
""")
    words = "Also ask for a passkey after my password: "
    assert got["boxes"] == [
        {"on": False, "off": False, "name": words + "offered", "why": []},
        {"on": True, "off": False, "name": words + "older", "why": []},
        {"on": True, "off": True, "name": words + "last", "why": ["You must hold one."]}]
    assert got["left"] == [False, 0, False, False] and got["meanwhile"] is False
    path = "/users/me/passkeys/%s/asked-after-password"
    assert got["on"]["sent"] == {"path": path % "offered", "method": "POST",
                                 "body": '{"asked":true,"current_password":"pw"}'}
    assert "/users/me/second-factor" in got["on"]["again"] or "/users/me/passkeys" in got["on"]["again"]
    assert "asks for a passkey as well" in got["on"]["prompt"]
    assert got["on"]["toast"] == ["success", "A sign-in with your password now asks for a passkey as well."]
    assert got["refused"] == {"sent": {"path": path % "older", "method": "POST", "body": '{"asked":false}'},
                              "toast": ["error", "Not now."], "prompts": 2}
    assert got["off"] == ["success", "This passkey is no longer asked for after your password."]


def test_with_the_password_the_person_says_whether_a_passkey_is_asked_for_after_it():
    """An account that signs in with its password alone chooses, at the window that asks for the password: ticked for
    its first passkey, not ticked where the passkeys it has are not asked for. Where the choice is not the person's (a
    role that must hold one, an account that owes a factor) the window is as it was."""
    got = account_node(r"""
const seen = [];
const add = async (list, more, box) => {
    answers['GET /users/me/passkeys'] = LIST(list, more);
    let first = true;
    answers['POST /users/me/passkeys/register/options'] = () => { if (first) { first = false;
        throw new Error('Your current password is required to add a first passkey.'); }
        return { challenge_id: 'c-1', options: { publicKey: {} } }; };
    answers['POST /users/me/passkeys/register/verify'] = { passkey: { id: 'new', provisional: false } };
    await renderAccountPasskeys();
    promptAnswer = 'pw'; prompts.length = 0; asked.length = 0; below = null; tick_the_box = box;
    body.querySelector('#us-passkey-add').click();
    for (let i = 0; i < 20; i++) await tick();
    seen.push({ prompt: prompts[0], box: below && below.textContent,
                sent: JSON.parse(asked.filter((a) => a.path.endsWith('/options'))[1].body) });
};
const CHOICE = { first_proof: { kind: 'password', providers: [] }, asked_choice: true };
await add([], CHOICE, null);
await add([KEY('offered', { asked_after_password: false })], CHOICE, null);
await add([KEY('offered', { asked_after_password: false })], CHOICE, true);
await add([], CHOICE, false);
await add([], { first_proof: { kind: 'password', providers: [] }, asked_choice: false }, null);
out(seen);
""")
    assert [s["prompt"] for s in got] == ["Enter your account password to add a passkey."] * 5
    assert [s["sent"].get("asked_after_password") for s in got] == [True, False, True, False, None]
    assert all(s["sent"]["current_password"] == "pw" for s in got) and "asked_after_password" not in got[4]["sent"]
    assert got[0]["box"].startswith("Also ask for a passkey after my password") and "on every device" in got[0]["box"]
    assert ["lock you out" in (s["box"] or "") for s in got] == [True, False, False, True, False]
    assert got[4]["box"] is None


def test_what_stands_under_the_prompts_field_goes_with_the_prompt():
    """One window serves every prompt: the box must not stand in the next one."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const make = (id, into) => { const n = document.createElement(id.endsWith('input') ? 'input' : 'div'); n.id = id;
    into.appendChild(n); return n; };
const modal = make('confirm-modal', document.body);
const field = make('confirm-modal-input', modal);
['confirm', 'cancel', 'close'].forEach((n) => make('confirm-modal-' + n + '-btn', modal));
let confirmModalResolver = null;
const settleConfirmModal = () => {}, writeConfirmModal = () => {}, writeConfirmProblem = () => {};
""" + _function(APP_JS.read_text(encoding="utf-8"), "showPrompt") + r"""
(async () => {
    const seen = [], box = document.createElement('p');
    const look = () => seen.push(modal.children.includes(box) && modal.children.indexOf(box) === modal.children.indexOf(field) + 1);
    let waits = showPrompt('one', 'title', { below: box }); look();
    field.value = 'typed'; document.getElementById('confirm-modal-confirm-btn').click();
    seen.push(await waits); look();
    waits = showPrompt('two'); look();
    document.getElementById('confirm-modal-cancel-btn').click(); seen.push(await waits);
    waits = showPrompt('three', 'title', { below: box });
    document.getElementById('confirm-modal-cancel-btn').click(); seen.push(await waits); look();
    console.log(JSON.stringify(seen));
    process.exit(0);
})();
"""
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == [True, "typed", False, False, None, None, False]


def test_the_passkey_of_this_device_is_marked_and_a_lost_one_has_its_sentence():
    """By account: another person's in the same browser marks nothing. One that is gone from the list is forgotten."""
    got = account_node(r"""
const marks = () => body.querySelectorAll('.passkey-row').filter((r) => r.querySelector('.passkey-this-device'))
    .map((r) => r.dataset.passkeyId);
const says = (name) => { const p = body.querySelector('.' + name); return p ? p.textContent : null; };
const seen = {};
kept.passkeysHere = JSON.stringify({ me: 'two', someone: 'one' });
answers['GET /users/me/passkeys'] = LIST([KEY('one', { asked_after_password: false }), KEY('two', { asked_after_password: false })],
    { password_goes_on: true });
await renderAccountPasskeys();
seen.mine = [marks(), says('passkey-lost')];
authToken = 'someone'; await renderAccountPasskeys(); seen.theirs = marks();
authToken = 'nobody yet'; await renderAccountPasskeys(); seen.none = marks();
authToken = 'me';
answers['GET /users/me/passkeys'] = LIST([KEY('one', { synced: true, asked_switch: true, asked_after_password: true })]);
await renderAccountPasskeys();
seen.gone = [marks(), JSON.parse(kept.passkeysHere), says('passkey-lost'), says('passkey-asked-says')];
answers['GET /users/me/passkeys'] = LIST([]);
await renderAccountPasskeys();
seen.empty = [says('passkey-lost'), says('passkey-asked-says')];
kept.passkeysHere = 'not json'; await renderAccountPasskeys(); seen.broken = _passkeysHere();
out(seen);
""")
    lost = "Lost a device? Remove its passkey here."
    assert got["mine"] == [["two"], lost + " Your password goes on working."]
    assert got["theirs"] == ["one"] and got["none"] == []
    # The password asks for a passkey here, so nothing is promised of it; and a synced one is somewhere else too.
    assert got["gone"][0] == [] and got["gone"][1] == {"someone": "one"} and "goes on working" not in got["gone"][2]
    assert got["gone"][2].startswith(lost) and "delete it there as well" in got["gone"][2]
    assert got["gone"][3].endswith("every sign-in with your password asks for a passkey, on every device.")
    assert got["empty"] == [None, None] and got["broken"] == {}


def test_the_only_factor_says_what_its_loss_costs_and_nothing_is_said_of_a_removal_that_is_refused():
    """With one passkey that a sign-in asks for and nothing else, whoever loses it gets no further than the password:
    there is no "here" to remove it in. Where every key must stay there is no button to press either. Mutations: the
    old sentence beside the new one; a promise of the password where a factor is demanded."""
    got = account_node(r"""
const says = (name) => { const p = body.querySelector('.' + name); return p ? p.textContent : null; };
const seen = {};
const look = async (name, keys, more) => { answers['GET /users/me/passkeys'] = LIST(keys, more);
    await renderAccountPasskeys(); seen[name] = [says('passkey-lost'), says('passkey-only-factor')]; };
await look('only', [KEY('one')], { only_factor_says: 'What the loss costs.' });
await look('stays', [KEY('one', { stays_because: 'It is the last one.' })], {});
await look('one of two', [KEY('one', { stays_because: 'It is the last one.' }), KEY('two')], { password_goes_on: false });
await look('demanded', [KEY('one', { asked_after_password: false })], { asked_choice: true, password_goes_on: false });
out(seen);
""")
    lost = "Lost a device? Remove its passkey here."
    assert got["only"] == [None, "What the loss costs."] and got["stays"] == [None, None]
    assert got["one of two"] == [lost, None] and got["demanded"] == [lost, None]


def test_the_question_before_a_removal_says_that_the_second_factor_goes_with_it():
    """Two passkeys, one of them asked for after the password: with that one removed the password signs in alone, and
    the other one is on the page as before. Unticking it does the same, and says the same. Whose sign-ins end with a
    passkey is said before and after, with the ones from before the vault wrote down which passkey made them."""
    got = account_node(r"""
const then = 'Your password will then sign you in alone, without a passkey.';
const keys = [KEY('Phone', { asked_after_password: true, asked_switch: true, removal_says: then }),
    KEY('Laptop', { asked_after_password: false, asked_switch: true, removal_says: null })];
answers['GET /users/me/passkeys'] = LIST(keys);
answers['DELETE /users/me/passkeys/Phone'] = { removed: true, older_sign_ins_ended: false };
answers['DELETE /users/me/passkeys/Laptop'] = { removed: true, older_sign_ins_ended: true };
answers['POST /users/me/passkeys/Phone/asked-after-password'] = {};
answers['GET /users/me/second-factor'] = {};
for (const name of ['Phone', 'Laptop']) {
    answers['GET /users/me/passkeys'] = LIST(keys, { older_sign_ins: name === 'Laptop' });
    await renderAccountPasskeys();
    body.querySelectorAll('button').find((b) => b.getAttribute('aria-label') === 'Remove ' + name).click();
    for (let i = 0; i < 20; i++) await tick();
}
currentUser.sso_only = true;
body.querySelectorAll('button').find((b) => b.getAttribute('aria-label') === 'Remove Phone').click();
for (let i = 0; i < 20; i++) await tick();
delete currentUser.sso_only;
const removed = toasts.splice(0).map((t) => t[1]);
confirms.pop();
await renderAccountPasskeys();
const box = body.querySelector('input');
box.checked = false; box.dispatch('change');
for (let i = 0; i < 20; i++) await tick();
out({ confirms, removed, unticked: toasts.map((t) => t[1]) });
""")
    asked = ('Remove the passkey "%s"? It will no longer sign you in or confirm it is you. Whoever signed in with it '
             "is signed out. You stay signed in here.")
    assert got["confirms"] == [
        asked % "Phone" + " Your password will then sign you in alone, without a passkey.",
        asked % "Laptop" + " Your other sign-ins from before the vault's last update end too."]
    done = "Passkey removed. Whoever was signed in with it is signed out."
    # Whoever added it knew the password, and may be signed in with it still: said there and then.
    too = " If somebody else added it, change your password too."
    assert got["removed"] == [done + too, done + " So are your other sign-ins from before the vault's last update." + too,
                              done]                 # an account with no password of its own has none to change
    assert got["unticked"] == ["Your password signs you in alone now, without a passkey."]


def test_the_notice_of_ones_own_removal_does_not_pop_up_over_the_message_that_says_it():
    """On a phone a newer message leaves a single line of the one before it, and that one says what to do now. Only the
    one notice of this removal is kept quiet: another passkey's, a second one that says the same, an administrator's
    removal, and the notice of a removal that was refused here pop up. In the list all of them stand."""
    got = account_node(r"""
let at = 0;
const told = [], seen = {};
window.Live = { seen() {}, chime() {}, news: (n) => told.push(n.text) };
const NAME = 'A passkey was removed from your account';
const pops = (body, title = NAME) => {
    told.length = 0; at++;
    notifItems = [{ id: at, type: 'passkey', title, body, is_read: false,
                    created_at: new Date(Date.UTC(2026, 0, 1, 0, at)).toISOString() }, ...notifItems];
    tellNewNotifications();
    return told.length === 1 && told[0] === title; };
const mine = (label) => `You removed the passkey "${label}" from your account. Whoever was signed in with it is signed out.`;
const remove = async (id) => {
    await renderAccountPasskeys();
    body.querySelectorAll('button').find((b) => b.getAttribute('aria-label') === 'Remove ' + id).click();
    for (let i = 0; i < 20; i++) await tick(); };
answers['GET /users/me/passkeys'] = LIST([KEY('Phone'), KEY('Laptop')]);
answers['GET /users/me/second-factor'] = {};
seen.before = pops(mine('Phone'));
answers['DELETE /users/me/passkeys/Phone'] = () => { seen.early = pops(mine('Phone')); return { removed: true }; };
await remove('Phone');
seen.again = pops(mine('Phone'));
answers['DELETE /users/me/passkeys/Phone'] = { removed: true };
await remove('Phone');
seen.other = pops(mine('Laptop'));
seen.administrators = pops('ada removed the passkey "Phone" from your account.');
seen.another_title = pops(mine('Phone'), 'Something else');
seen.late = pops(mine('Phone'));
await remove('Phone');
const now = Date.now; Date.now = () => now() + 61000; seen.a_minute_on = pops(mine('Phone')); Date.now = now;
notifOwnRemovals.length = 0;
answers['DELETE /users/me/passkeys/Laptop'] = new Error('refused');
await remove('Laptop');
seen.refused = pops(mine('Laptop'));
seen.listed = notifItems.length === at;
out(seen);
""")
    assert got == {"before": True, "early": False, "again": True, "other": True, "administrators": True,
                   "another_title": True, "late": False, "a_minute_on": True, "refused": True, "listed": True}
    api = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    page = APP_JS.read_text(encoding="utf-8")
    assert '"A passkey was removed from your account",' in api and 'f"You removed {named} from your account. ' in api
    assert "notifOwnRemovals.length = 0;" in _function(page, "resetNotifications")


def test_a_passkey_made_on_this_device_is_kept_as_its_own_and_one_beside_it_is_not():
    got = account_node(r"""
const seen = [];
answers['GET /users/me/passkeys'] = LIST([KEY('older')]);
answers['POST /users/me/passkeys/register/options'] = { challenge_id: 'c-1', options: { publicKey: {} } };
answers['POST /users/me/passkeys/register/verify'] = { passkey: { id: 'new', provisional: false } };
for (const attachment of ['cross-platform', 'platform', 'cross-platform']) {
    Passkeys.create = async () => ({ id: 'made', authenticatorAttachment: attachment });
    await _addPasskey();
    seen.push(_myPasskeyHere());
}
// Removed: not this device's any more.
answers['GET /users/me/passkeys'] = LIST([KEY('older'), KEY('new')]);
answers['DELETE /users/me/passkeys/new'] = {};
await renderAccountPasskeys();
body.querySelectorAll('.passkey-row')[1].querySelectorAll('button').find((b) => b.textContent === 'Remove').click();
for (let i = 0; i < 20; i++) await tick();
seen.push(_myPasskeyHere(), kept.passkeyUsedHere || null);
// Used at a sign-in whose session is not the page's yet.
_markPasskeyUsedHere('', 'the next'); seen.push(_passkeysHere());
out(seen);
""")
    assert got == ["", "new", "new", None, None, {"the next": ""}]


def test_a_passkey_that_is_gone_leaves_no_mark_that_leads_to_it():
    """Removed on another device, or here: the sign-in page must not put its button first any more. The marks of another
    person who uses this browser stay."""
    got = account_node(r"""
const seen = [];
const start = (people) => { kept.passkeysHere = JSON.stringify(people); kept.passkeyUsedHere = kept.passkeyLeads = '1'; };
const now = () => [kept.passkeysHere || null, kept.passkeyUsedHere || null, kept.passkeyLeads || null];
start({ me: 'gone' });
answers['GET /users/me/passkeys'] = LIST([]);
await renderAccountPasskeys(); seen.push(now());
start({ me: 'gone', someone: 'theirs' });
await renderAccountPasskeys(); seen.push(now());
start({ me: 'one' });
answers['GET /users/me/passkeys'] = LIST([KEY('one')]);
answers['DELETE /users/me/passkeys/one'] = {};
await renderAccountPasskeys(); seen.push(now());
body.querySelectorAll('button').find((b) => b.textContent === 'Remove').click();
for (let i = 0; i < 20; i++) await tick();
seen.push(now());
out(seen);
""")
    assert got == [[None, None, None], ['{"someone":"theirs"}', "1", None], ['{"me":"one"}', "1", "1"], [None, None, None]]


def test_whoever_could_be_offered_one_sets_this_device_up_with_one_press():
    got = account_node(r"""
const seen = [];
const look = async (more, device) => { can = device;
    answers['GET /users/me/passkeys'] = LIST([], more); await renderAccountPasskeys();
    seen.push(!!body.querySelector('#us-passkey-here')); };
await look({ one_touch: false }, true); await look({ one_touch: true }, false);
await look({ one_touch: true, origin: null }, true);                 // the vault has no address for a passkey now
await look({ one_touch: true, origin: 'https://other.example.test' }, true);
await look({ one_touch: true }, true);
asked.length = 0;
body.querySelector('#us-passkey-here').click();
for (let i = 0; i < 20; i++) await tick();
out({ seen, touched, says: body.querySelector('.passkey-here').textContent, again: asked.map((a) => a.path) });
""")
    assert got["seen"] == [False, False, False, False, True] and got["touched"] == [1]
    assert "Your password still works." in got["says"] and "/users/me/passkeys" in got["again"]


def test_a_key_that_must_stay_says_why_and_offers_no_remove():
    """Its removal would be refused, but only after the step-up, which may cost a recovery code: the server's reason
    stands in the row instead of the button."""
    why = "This vault's administration asks you for a code at each sign-in, and this passkey is your last second factor."
    got = account_node(f"""
answers['GET /users/me/passkeys'] = LIST([KEY('stays', {{ stays_because: {json.dumps(why)} }}),
    KEY('goes', {{ stays_because: null }}), KEY('of an older server')]);
await renderAccountPasskeys();
out(rows());
""")
    assert [row["buttons"] for row in got] == [["Rename"], ["Rename", "Remove"], ["Rename", "Remove"]], got
    assert got[0]["lines"][-1] == why and "passkey-stays" in got[0]["classes"][-1], got[0]
    assert all(len(row["lines"]) == 2 for row in got[1:]), got
