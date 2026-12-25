"""Your account's two-factor section (static/js/app.js, renderAccount2FA and account2FADisable).

GET /users/me/second-factor says whether an authenticator app is in use (``enrolled``), how many recovery codes are
left, whether the account has a password somebody can type (``password_to_type``) and how many usable passkeys it
holds (``passkeys``). A passkey is a second factor: the sign-in asks for it. An account whose only factor is a passkey
must not read that two-factor authentication is off, and turning the authenticator app off must not promise a sign-in
with the password only while passkeys still confirm it is the person.

Under Your account, an account that holds a factor (a passkey) gives it before it adds an authenticator app: the
set-up (POST /users/me/second-factor/totp/enroll) and the acknowledgement of the recovery codes each answer 403
second_factor_required, and each spends a confirmation of its own. The set-up asks for it and sends the request once
more, and never shows a refusal's object as "[object Object]".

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
# Your account's two-factor section, as shipped; a name that is not in app.js is left out (and its test fails on what
# the page does, not on a missing name).
_SHIPPED = ("_el", "authHeaders", "_sfError", "_sfQrLargerPutAway", "_sfQrLarger", "renderAccount2FA",
            "account2FASetup", "_ownForm", "_account2FAPasskeys", "_accountFactorsChanged", "account2FADisable", "account2FAChange",
            "_account2FASend", "_account2FAIsNow", "account2FAFinish", "account2FARegenerate", "renderEnrollmentWizard",
            "_signInFetch")


def _function(js, name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", js)
    if not found:
        return ""
    start = found.start() + 1
    return js[start:js.index("\n}\n", start) + 3]


PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const body = document.createElement('div'); body.id = 'us-2fa-body'; document.body.appendChild(body);
const API_BASE = 'https://vault.example.test';
let authToken = 'token-of-alice';
// What a sign-in waits for (_signInFetch): here no sign-out is on its way.
const SIGN_IN_WAIT_MS = 3000;
const _signOutCalls = new Set();
let _signInsSending = 0;
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const method = (options || {}).method || 'GET';
    asked.push({ path, method });
    const key = method + ' ' + path;
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key]
        : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return typeof answer === 'function' ? answer() : answer;
};
// window.confirm, as the page asks it: what it asked, and the answer the test gives.
const confirms = [];
let confirmAnswer = false;
global.confirm = (message) => { confirms.push(message); return confirmAnswer; };
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
// Everything saved under Your account goes through the shipped static/js/account-saves.js.
const toasts = [];
global.showSuccess = (text) => { toasts.push(text); };
global.showToast = (text) => { toasts.push(text); return null; };
require('vm').runInThisContext(require('fs').readFileSync('static/js/account-saves.js', 'utf8'));
global.AccountSaves = window.AccountSaves;
const STATE = (more) => Object.assign({ enrolled: false, method: null, status: 'not_setup', awaiting_acknowledge: false,
    recovery_codes_remaining: 0, password_to_type: true, passkeys: 0 }, more || {});
const said = () => body.querySelectorAll('p').map((p) => p.textContent);
const buttons = () => body.querySelectorAll('button').map((b) => b.textContent);
const button = (text) => body.querySelectorAll('button').find((b) => b.textContent === text);
const out = (value) => console.log(JSON.stringify(value));
// The server, at the set-up's own requests: each request in order, and the answers given to them in order.
const sent = [];
let replies = [];
const reply = (status, data) => ({ ok: status >= 200 && status < 300, status,
    json: async () => JSON.parse(JSON.stringify(data)), clone: () => reply(status, data) });
global.fetch = async (url, init) => {
    init = init || {};
    sent.push({ url: String(url).replace(API_BASE, ''), headers: Object.assign({}, init.headers),
                body: init.body ? JSON.parse(init.body) : null });
    const next = replies.shift();
    if (!next) throw new Error('Not arranged: ' + url);
    if (next === 'lost') throw new TypeError('Failed to fetch');
    // A proxy's page, in place of the answer it did not get.
    if (next === 'proxy') return Object.assign(reply(502, {}), { json: async () => JSON.parse('<h1>502</h1>') });
    return reply(next[0], next[1]);
};
// The step-up dialog: what it was asked for, and the receipts the person's answers give (null: declined).
const stepUps = [];
let receipts = [];
async function requestStepUpReceipt(action, methods) {
    stepUps.push({ action, methods });
    return receipts.shift() || null;
}
const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
const STEP_UP = { detail: { second_factor_required: true, action: 'account.second_factor', reason: 'step_up_required',
                            methods: ['passkey'] } };
const ENROLL = { secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/x', qr_svg: '' };
"""


def page_node(scenario: str):
    """Runs ``scenario`` after the shipped functions of Your account's two-factor section, and returns what it
    printed last."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_function(js, n) for n in _SHIPPED)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_an_account_whose_only_second_factor_is_a_passkey_reads_that_two_factor_authentication_is_on():
    got = page_node(r"""
const seen = {};
for (const [name, state] of Object.entries({
        one: STATE({ passkeys: 1 }),
        three: STATE({ passkeys: 3 }),
        no_password: STATE({ passkeys: 1, password_to_type: false }),
        none: STATE(),
        older_server: (() => { const s = STATE(); delete s.passkeys; return s; })() })) {
    answers['GET /users/me/second-factor'] = state;
    await renderAccount2FA();
    seen[name] = { said: said(), buttons: buttons() };
}
out(seen);
""")
    on = "Two-factor authentication is on (passkey)."
    for name in ("one", "three"):
        assert got[name] == {"said": [on + " You can add an authenticator app as well."],
                             "buttons": ["Add an authenticator app"]}, got[name]
    # An account with no password anybody can type is not offered the set-up here (the server refuses it under
    # Your account), so it is not told that it can add one.
    assert got["no_password"] == {"said": [on], "buttons": []}, got["no_password"]
    # With no passkey (or a server that does not say), the section is as it was.
    off = "Two-factor authentication is off. Add an authenticator app for a second sign-in factor."
    for name in ("none", "older_server"):
        assert got[name] == {"said": [off], "buttons": ["Set up two-factor"]}, got[name]


def test_an_account_whose_passkeys_are_never_asked_for_reads_that_two_factor_authentication_is_off():
    """A passkey from the offer after a sign-in is no second factor: the password signs in alone. The section says
    both, and offers the set-up as to any account without one."""
    got = page_node(r"""
answers['GET /users/me/second-factor'] = STATE({ passkeys: 1, owed_after_password: false });
await renderAccount2FA();
const offered = { said: said(), buttons: buttons() };
answers['GET /users/me/second-factor'] = STATE({ passkeys: 2, owed_after_password: true });
await renderAccount2FA();
out({ offered, asked: said() });
""")
    assert got["offered"] == {
        "said": ["Your passkey signs you in by itself. A sign-in with your password does not ask for it.",
                 "Two-factor authentication is off. Add an authenticator app for a second sign-in factor."],
        "buttons": ["Set up two-factor"]}, got["offered"]
    assert got["asked"][0].startswith("Two-factor authentication is on (passkey)."), got["asked"]


def test_an_account_with_an_authenticator_app_and_passkeys_reads_both():
    got = page_node(r"""
const seen = {};
for (const [name, state] of Object.entries({
        two: STATE({ enrolled: true, method: 'totp', status: 'active', recovery_codes_remaining: 7, passkeys: 2 }),
        one: STATE({ enrolled: true, method: 'totp', status: 'active', recovery_codes_remaining: 1, passkeys: 1 }),
        none: STATE({ enrolled: true, method: 'totp', status: 'active', recovery_codes_remaining: 10 }) })) {
    answers['GET /users/me/second-factor'] = state;
    await renderAccount2FA();
    seen[name] = { said: said(), buttons: buttons() };
}
out(seen);
""")
    assert got["two"]["said"] == ["Two-factor authentication is on (authenticator app and 2 passkeys). 7 recovery "
                                  "codes remaining."], got["two"]
    assert got["one"]["said"] == ["Two-factor authentication is on (authenticator app and 1 passkey). 1 recovery code "
                                  "remaining."], got["one"]
    assert got["none"]["said"] == ["Two-factor authentication is on (authenticator app). 10 recovery codes "
                                   "remaining."], got["none"]
    for seen in got.values():
        assert seen["buttons"] == ["Regenerate recovery codes", "Change authenticator app", "Turn off"], seen


def test_a_factor_that_stays_says_why_in_place_of_the_button_and_only_an_authenticator_app_is_changed():
    got = page_node(r"""
const seen = {};
for (const [name, state] of Object.entries({
        stays: STATE({ enrolled: true, method: 'totp', status: 'active', recovery_codes_remaining: 9,
                       stays_because: 'The administration asks for it.' }),
        email: STATE({ enrolled: true, method: 'email', status: 'active', recovery_codes_remaining: 9 }) })) {
    answers['GET /users/me/second-factor'] = state;
    await renderAccount2FA();
    seen[name] = { said: said(), buttons: buttons() };
}
out(seen);
""")
    assert got["stays"]["buttons"] == ["Regenerate recovery codes", "Change authenticator app"], got
    assert got["stays"]["said"][1:] == ["The administration asks for it."], got
    assert got["email"]["buttons"] == ["Regenerate recovery codes", "Turn off"], got


CHANGE_URL = "/users/me/second-factor/totp/change"


def test_changing_the_authenticator_app_confirms_it_is_you_then_a_code_of_the_new_one():
    """The server's change goes back with the code; a code refused keeps the step open with the same change; new
    recovery codes are offered at the end, not asked for."""
    got = page_node(r"""
const ASK = { detail: { second_factor_required: true, action: 'account.authenticator.change',
                        reason: 'step_up_required', methods: ['totp', 'recovery'] } };
replies = [[403, ASK], [200, Object.assign({ change: 'sealed-1' }, ENROLL)], [400, { detail: 'That code is not valid.' }],
           [200, { changed: true, method: 'totp' }]];
receipts = ['receipt-1'];
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active',
                                                 recovery_codes_remaining: 9 });
answers['POST /users/me/second-factor/recovery/regenerate'] = { recovery_codes: ['new-one'] };
await renderAccount2FA();
button('Change authenticator app').click(); await settle();
const first = said();
const enter = async (code) => { document.getElementById('sf-enroll-code').value = code; button('Continue').click(); await settle(); };
await enter('111111');
const refused = body.querySelectorAll('div').map((d) => d.textContent).filter((t) => t === 'That code is not valid.').length;
await enter('222222');
const last = { said: said(), buttons: buttons() };
const before = asked.map((a) => a.method + ' ' + a.path);
button('Make new recovery codes').click(); await settle();
const codes = body.textContent.includes('new-one');
out({ first, refused, last, sent, stepUps, before, codes });
""")
    assert got["stepUps"] == [{"action": "account.authenticator.change", "methods": ["totp", "recovery"]}]
    assert [(s["url"], s["body"]) for s in got["sent"]] == [
        (CHANGE_URL, {}), (CHANGE_URL, {}), (CHANGE_URL + "/confirm", {"change": "sealed-1", "code": "111111"}),
        (CHANGE_URL + "/confirm", {"change": "sealed-1", "code": "222222"})]
    assert "X-Second-Factor" not in got["sent"][0]["headers"]
    assert got["sent"][1]["headers"]["X-Second-Factor"] == "receipt-1"
    assert any("Until then the app you have keeps working" in t and "signs you out everywhere else" in t
               for t in got["first"]), got["first"]
    assert got["refused"] == 1
    assert got["last"]["buttons"] == ["Done", "Make new recovery codes"], got["last"]
    assert "Codes from the old one no longer work" in got["last"]["said"][0]
    assert got["before"] == ["GET /users/me/second-factor"], "new recovery codes were made without being asked for"
    assert got["codes"] is True


@pytest.mark.parametrize("ends", [True, False])
def test_the_holder_of_an_auditor_right_is_told_before_the_code_that_it_ends(ends):
    got = page_node(r"""
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active',
                                                 recovery_codes_remaining: 9, auditor_right_ends: %s });
replies = [[200, Object.assign({ change: 'sealed-1' }, ENROLL)]];
await renderAccount2FA();
button('Change authenticator app').click(); await settle();
const says = body.textContent.includes('It also ends your auditor right');
out({ says, at: !!document.getElementById('sf-enroll-code') });
""" % ("true" if ends else "false"))
    assert got == {"says": ends, "at": True}, got


def test_a_change_left_or_refused_goes_back_to_the_section_as_it_was():
    got = page_node(r"""
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active',
                                                 recovery_codes_remaining: 9 });
const back = (text) => body.querySelectorAll('a').find((a) => a.textContent.includes(text));
const seen = {};
replies = [[200, Object.assign({ change: 'sealed-1' }, ENROLL)]];
await renderAccount2FA();
button('Change authenticator app').click(); await settle();
back('Keep the app you have').click(); await settle();
seen.left = buttons();
replies = [[409, { detail: 'Your account has no authenticator app to change.' }]];
button('Change authenticator app').click(); await settle();
seen.refused = body.textContent.includes('Your account has no authenticator app to change.');
back('Back').click(); await settle();
seen.after = buttons();
seen.sent = sent.length;
out(seen);
""")
    section = ["Regenerate recovery codes", "Change authenticator app", "Turn off"]
    assert got == {"left": section, "refused": True, "after": section, "sent": 2}, got


def test_turning_the_authenticator_app_off_says_what_still_confirms_it_is_you():
    """The removal takes the authenticator app and its recovery codes only: passkeys stay and are still asked for.
    An account with no password of its own does not sign in with a password after it; one with a password and no
    passkey does."""
    got = page_node(r"""
const seen = {};
for (const [name, state] of Object.entries({
        passkeys: STATE({ enrolled: true, status: 'active', recovery_codes_remaining: 4, passkeys: 2 }),
        offered: STATE({ enrolled: true, status: 'active', recovery_codes_remaining: 4, passkeys: 1, passkey_owed: false }),
        two: STATE({ enrolled: true, status: 'active', recovery_codes_remaining: 4, passkeys: 2, passkey_owed: false }),
        provider: STATE({ enrolled: true, status: 'active', recovery_codes_remaining: 4, password_to_type: false }),
        password: STATE({ enrolled: true, status: 'active', recovery_codes_remaining: 4 }) })) {
    answers['GET /users/me/second-factor'] = state;
    await renderAccount2FA();
    confirms.length = 0;
    button('Turn off').click();
    await tick();
    seen[name] = confirms.slice();
}
out({ seen, deleted: asked.filter((a) => a.method === 'DELETE').length });
""")
    seen = got["seen"]
    assert seen["passkeys"] == ["Turn off the authenticator app? Your passkeys stay, and still confirm it is you."]
    # Passkeys that are never asked for after the password: the second factor goes with the app.
    alone = " not asked for after your password. Your password will then sign you in alone."
    assert seen["offered"] == ["Turn off two-factor authentication? Your passkey stays, and is" + alone]
    assert seen["two"] == ["Turn off two-factor authentication? Your passkeys stay, and are" + alone]
    assert seen["provider"] == ["Turn off two-factor authentication? You will sign in through your organisation's "
                                "sign-in without a second factor from this vault."]
    assert seen["password"] == ["Turn off two-factor authentication? You will sign in with your password only."]
    assert not any("password only" in m for m in seen["passkeys"] + seen["provider"])
    assert got["deleted"] == 0            # every question was answered No


ENROLL_URL = "/users/me/second-factor/totp/enroll"
CONFIRM_URL = "/users/me/second-factor/totp/confirm"
ACK_URL = "/users/me/second-factor/recovery/acknowledge"


def test_an_account_that_must_have_a_factor_and_one_whose_set_up_was_left_read_so():
    got = page_node(r"""
const seen = {};
for (const [name, state] of Object.entries({ must: STATE({ required: true, at_sign_in: true }), chosen: STATE({ required: false }),
        touch: STATE({ required: true, at_sign_in: true, passkeys: 1, owed_after_password: false }),
        unasked: STATE({ required: true, at_sign_in: false }),
        left: STATE({ method: 'totp', status: 'unconfirmed', awaiting_acknowledge: true }) })) {
    answers['GET /users/me/second-factor'] = state;
    await renderAccount2FA();
    seen[name] = { said: said(), buttons: buttons() };
}
answers['POST /users/me/second-factor/recovery/acknowledge'] = { enrolled: true };
global.renderAccountPasskeys = async () => {};
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active' });
button('I saved them, turn it on').click();
await settle();
out({ seen, after: said()[0], toasts });
""")
    seen = got["seen"]
    assert "your account must have it" in seen["must"]["said"][0] and "next sign-in" in seen["must"]["said"][0], seen
    # Whoever holds a passkey that signs in alone does finish a sign-in: with it, and it is their factor from then on.
    touch = " ".join(seen["touch"]["said"])
    assert "Your passkey becomes your second factor the next time you sign in with it." in touch, seen
    assert "cannot finish" not in touch and "your account must have it" in touch, seen
    assert seen["unasked"]["said"] == ["Two-factor authentication is off, and your account must have it."], seen
    assert seen["chosen"]["said"] == ["Two-factor authentication is off. Add an authenticator app for a second sign-in "
                                      "factor."], seen
    assert "was not finished" in seen["left"]["said"][0], seen
    assert seen["left"]["buttons"] == ["I saved them, turn it on", "Start again"], seen
    assert got["after"].startswith("Two-factor authentication is on (authenticator app)."), got
    assert got["toasts"] == ["Two-factor authentication is on."], got


@pytest.mark.parametrize("held", [True, False])
def test_that_an_administrator_requires_it_is_said_only_at_a_sign_in_held_for_it(held):
    got = page_node(r"""
let go; const wait = new Promise((r) => { go = r; });
global.fetch = async () => { await wait; throw new Error('gone'); };
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, HELD ? { preAuthToken: 'held-1', password: 'pw' }
    : { token: authToken, password: 'pw', onComplete: () => {} });
await tick();
out(box.textContent);
""".replace("HELD", json.dumps(held)))
    assert ("Your administrator requires a second factor." in got) is held, got
    assert "Scan the QR code with an authenticator app" in got


def test_the_passkeys_are_drawn_again_when_an_authenticator_app_came_or_went():
    """Whether a passkey may be removed hangs on the app: with it set up, the last passkey may go; with it turned off,
    the last one must stay. A list drawn before says the opposite, until the account is opened again."""
    out = page_node("""
let drawn = 0;
global.renderAccountPasskeys = () => { drawn++; };
answers['GET /users/me/second-factor'] = STATE({ passkeys: 1 });
let complete = null;
renderEnrollmentWizard = (box, given) => { complete = given.onComplete; };
await renderAccount2FA();
button('Add an authenticator app').click();
document.getElementById('us-2fa-cur-pw').value = 'pw';
button('Continue').click();
const before = drawn;
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active', passkeys: 1 });
complete();
await tick();
const added = drawn;
const saysOn = said()[0];
answers['DELETE /users/me/second-factor'] = {};
confirmAnswer = true;
await account2FADisable(document.createElement('div'), STATE({ enrolled: true, passkeys: 1 }));
await settle();
const removed = drawn;
answers['DELETE /users/me/second-factor'] = new Error('refused');
await account2FADisable(document.createElement('div'), STATE({ enrolled: true, passkeys: 1 }));
await settle();
out({ before, added, removed, refused: drawn, saysOn });
""")
    assert (out["before"], out["added"], out["removed"], out["refused"]) == (0, 1, 2, 2), out
    assert "is on" in out["saysOn"], out


def test_an_account_that_holds_a_passkey_adds_an_authenticator_app_after_its_second_factor_each_time_asked():
    got = page_node(r"""
replies = [[403, STEP_UP], [200, ENROLL], [200, { recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] }], [403, STEP_UP],
           [200, { enrolled: true, method: 'totp' }]];
receipts = ['receipt-1', 'receipt-2'];
let completed = 0;
const box = document.createElement('div'); body.appendChild(box);
const texts = [];
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => { completed++; } });
await settle();
texts.push(box.textContent);
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle();
texts.push(box.textContent);
box.querySelector('#sf-ack-cb').checked = true;
box.querySelectorAll('button').find((b) => b.textContent === 'Finish').click();
await settle();
texts.push(box.textContent);
out({ sent, stepUps, completed, texts });
""")
    assert [s["url"] for s in got["sent"]] == [ENROLL_URL, ENROLL_URL, CONFIRM_URL, ACK_URL, ACK_URL], got["sent"]
    assert [s["headers"].get("X-Second-Factor") for s in got["sent"]] == [None, "receipt-1", None, None, "receipt-2"]
    # The request sent again is the same request: its token, and the password typed for the set-up.
    assert all(s["headers"]["Authorization"] == "Bearer token-of-alice" for s in got["sent"]), got["sent"]
    assert got["sent"][0]["body"] == got["sent"][1]["body"] == {"current_password": "pw"}
    # Asked twice: each route spends a confirmation of its own.
    assert got["stepUps"] == [{"action": "account.second_factor", "methods": ["passkey"]}] * 2
    assert "Scan this QR code" in got["texts"][0] and "Save your recovery codes" in got["texts"][1], got["texts"]
    assert got["completed"] == 1
    assert not any("[object Object]" in text for text in got["texts"]), got["texts"]


def test_a_declined_second_factor_says_what_the_set_up_needs_and_sends_nothing_more():
    got = page_node(r"""
const seen = {};
// Declined at the start.
replies = [[403, STEP_UP]];
receipts = [null];
let box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
seen.start = { sent: sent.length, said: box.querySelectorAll('.alert').map((a) => a.textContent),
               back: box.querySelectorAll('a').map((a) => a.textContent) };
// Declined at the recovery codes: the button can be pressed again.
sent.length = 0;
replies = [[200, ENROLL], [200, { recovery_codes: ['aaaa-bbbb'] }], [403, STEP_UP]];
receipts = [null];
box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle();
box.querySelector('#sf-ack-cb').checked = true;
const finish = box.querySelectorAll('button').find((b) => b.textContent === 'Finish');
finish.click();
await settle();
seen.ack = { sent: sent.map((s) => s.url), said: box.querySelectorAll('.alert').map((a) => a.textContent),
             disabled: !!finish.disabled };
out({ seen, stepUps: stepUps.length, text: body.textContent });
""")
    start, ack = got["seen"]["start"], got["seen"]["ack"]
    assert start["sent"] == 1 and start["said"] == ["This needs your second factor first."], start
    assert start["back"] == ["\u2190 Back"], start
    assert ack["sent"] == [ENROLL_URL, CONFIRM_URL, ACK_URL], ack
    assert ack["said"] == ["This needs your second factor first."] and ack["disabled"] is False, ack
    assert got["stepUps"] == 2
    assert "[object Object]" not in got["text"]


def test_a_set_up_goes_on_after_the_session_was_renewed():
    """Each step goes out with the session the page holds then: "Stay signed in" gives it another one, and the one of
    the step before is over."""
    got = page_node(r"""
replies = [[200, ENROLL], [200, { recovery_codes: ['aaaa-bbbb'] }], [403, STEP_UP], [200, { enrolled: true }]];
receipts = ['receipt-1'];
let completed = 0;
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { password: 'pw', onComplete: () => { completed++; } });
await settle();
authToken = 'renewed-once';
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle();
const ask = requestStepUpReceipt;
requestStepUpReceipt = async (...given) => { authToken = 'renewed-twice'; return ask(...given); };
box.querySelector('#sf-ack-cb').checked = true;
box.querySelectorAll('button').find((b) => b.textContent === 'Finish').click();
await settle();
out({ held: sent.map((s) => s.headers.Authorization), completed });
""")
    assert got == {"held": ["Bearer token-of-alice", "Bearer renewed-once", "Bearer renewed-once",
                            "Bearer renewed-twice"], "completed": 1}, got


@pytest.mark.parametrize("how", ["lost", "proxy"])
def test_a_set_up_goes_on_where_the_answer_to_a_step_was_lost(how):
    """The code never reached the vault and goes there once more. Finish is not sent twice, for the vault takes it
    once: the page asks whether two-factor authentication is on."""
    got = page_node(r"""
replies = [[200, ENROLL], HOW, [200, { recovery_codes: ['aaaa-bbbb'] }], HOW];
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active' });
let completed = 0;
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => { completed++; } });
await settle();
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle();
const codes = box.textContent.includes('aaaa-bbbb');
box.querySelector('#sf-ack-cb').checked = true;
box.querySelectorAll('button').find((b) => b.textContent === 'Finish').click();
await settle();
out({ sent: sent.map((s) => [s.url, s.body]), codes, completed,
      said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) });
""".replace("HOW", json.dumps(how)))
    code = [CONFIRM_URL, {"code": "123456"}]
    assert got == {"sent": [[ENROLL_URL, {"current_password": "pw"}], code, code, [ACK_URL, None]], "codes": True,
                   "completed": 1, "said": []}, got


def test_a_code_the_vault_took_though_its_answer_was_lost_asks_for_the_next_one():
    """A code gives the recovery codes once. The person reads what the vault says of it, and the next code goes on."""
    used = "That code was used already. Enter the next one your app shows."
    got = page_node(r"""
replies = [[200, ENROLL], 'lost', [400, { detail: USED }], [200, { recovery_codes: ['aaaa-bbbb'] }]];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
const enter = async (code) => {
    const input = box.querySelector('#sf-enroll-code');
    input.value = code;
    box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
    await settle();
    return { off: !!input.disabled, codes: box.textContent.includes('aaaa-bbbb'),
             said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) };
};
out([await enter('123456'), await enter('654321'), sent.map((s) => (s.body || {}).code || '')]);
""".replace("USED", json.dumps(used)))
    assert got == [{"off": False, "codes": False, "said": [used]}, {"off": False, "codes": True, "said": []},
                   ["", "123456", "123456", "654321"]], got


@pytest.mark.parametrize("changing", [True, False])
def test_a_code_nobody_can_say_was_taken_is_not_told_as_refused(changing):
    got = page_node(r"""
const real = global.setTimeout;
global.setTimeout = (run, ms) => real(run, ms > 100 ? 0 : ms);       // the page's own waits
replies = [[200, Object.assign({ change: 'sealed-1' }, ENROLL)], 'lost', 'lost', 'lost'];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', change: CHANGING, onComplete: () => {} });
await settle();
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle(); await settle();
out({ sent: sent.length, off: !!box.querySelector('#sf-enroll-code').disabled,
      said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) });
""".replace("CHANGING", json.dumps(changing)))
    said = ("Your authenticator app may have been changed. Enter the code the new app shows now and continue."
            if changing else "Two-factor authentication is not on yet. Enter the code your app shows now and continue.")
    assert got == {"sent": 4, "off": False, "said": ["The vault's answer did not arrive. " + said]}, got


def test_a_lost_answer_at_a_sign_in_held_for_the_set_up_says_what_to_do_now():
    got = page_node(r"""
replies = [[200, ENROLL], 'proxy', [200, { recovery_codes: ['aaaa-bbbb'] }], 'lost'];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { preAuthToken: 'held-1', password: 'pw' });
await settle();
const press = async (text) => {
    const b = box.querySelectorAll('button').find((one) => one.textContent === text);
    b.click(); await settle();
    return { off: !!b.disabled,
             said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) };
};
box.querySelector('#sf-enroll-code').value = '123456';
const code = await press('Continue');
await press('Continue');
box.querySelector('#sf-ack-cb').checked = true;
const finish = await press('Finish and sign in');
out({ code, finish, sent: sent.length });
""")
    lost = "The vault's answer did not arrive. "
    assert got["code"] == {"off": False, "said": [lost + "Enter the code your app shows now and continue."]}, got
    assert got["finish"] == {"off": False, "said": [
        lost + "Two-factor authentication may be on now. Go back, sign in, and enter a code from your app."]}, got
    assert got["sent"] == 4, got


@pytest.mark.parametrize("where", ["start", "code", "codes"])
def test_a_structured_refusal_shows_its_sentence(where):
    """A refusal whose detail is {reason, message} shows the message, at every step of the set-up."""
    got = page_node(r"""
const refusal = [409, { detail: { reason: 'something', message: 'The words of the refusal.' } }];
replies = WHERE === 'start' ? [refusal]
    : WHERE === 'code' ? [[200, ENROLL], refusal]
    : [[200, ENROLL], [200, { recovery_codes: ['aaaa-bbbb'] }], refusal];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
if (WHERE !== 'start') {
    box.querySelector('#sf-enroll-code').value = '123456';
    box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
    await settle();
}
if (WHERE === 'codes') {
    box.querySelector('#sf-ack-cb').checked = true;
    box.querySelectorAll('button').find((b) => b.textContent === 'Finish').click();
    await settle();
}
out({ said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent),
      stepUps: stepUps.length });
""".replace("WHERE", json.dumps(where)))
    assert got == {"said": ["The words of the refusal."], "stepUps": 0}, got


def test_a_sign_in_held_for_the_set_up_asks_for_no_second_factor_here():
    """At a sign-in held for the set-up the account's factor is asked where the sign-in is held, never here: an
    answer that asks for one is shown, and nothing is sent again."""
    got = page_node(r"""
replies = [[403, STEP_UP]];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { preAuthToken: 'held-1', password: 'pw' });
await settle();
out({ sent: sent.map((s) => [s.url, s.headers.Authorization, s.headers['X-Second-Factor'] || null]),
      stepUps: stepUps.length, text: box.textContent });
""")
    assert got["sent"] == [[ENROLL_URL, "Bearer held-1", None]] and got["stepUps"] == 0, got
    assert "[object Object]" not in got["text"]


QR_STEP = r"""
const SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 37 37"></svg>';
const keydown = (key) => {
    const e = { key, prevented: false, stopped: false, preventDefault() { this.prevented = true; },
                stopPropagation() { this.stopped = true; } };
    (document.listeners.keydown || []).slice().forEach((f) => f(e));
    return { prevented: e.prevented, stopped: e.stopped };
};
const large = () => document.querySelector('#sf-qr-large');
"""


def test_the_qr_code_is_a_button_that_shows_it_larger_and_gives_the_focus_back():
    """The set-up's QR code is drawn as a button holding the image (its size is the stylesheet's, .sf-qr, pinned in
    the browser). A press shows the code larger over the page, as a dialog with the same image and a Close button that
    takes the focus; Escape puts it away and gives the focus back to the code, and so do a press on it and Close.
    While it is open, Escape and Tab are its own: a dialog under it (Your account) does not close or take the focus."""
    got = page_node(QR_STEP + r"""
replies = [[200, Object.assign({}, ENROLL, { qr_svg: SVG })]];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
const qr = box.querySelector('#sf-enroll-qr');
const img = qr && qr.querySelector('img');
const seen = { tag: qr && qr.localName, type: qr && qr.type, cls: qr && qr.className,
               name: qr && qr.getAttribute('aria-label'), alt: img && img.alt,
               src: img && String(img.src).slice(0, 26),
               decoded: img && Buffer.from(String(img.src).split(',')[1], 'base64').toString('utf8'),
               inlineSize: img && Object.keys(img.style).filter((k) => img.style[k]),
               hint: box.querySelectorAll('.sf-qr-hint').map((p) => p.textContent) };
qr.click();
const shade = large();
seen.opened = shade && { role: shade.getAttribute('role'), modal: shade.getAttribute('aria-modal'),
    label: shade.getAttribute('aria-label'), same: shade.querySelector('img').src === img.src,
    alt: shade.querySelector('img').alt, focus: document.activeElement.textContent,
    onBody: shade.parentNode === document.body };
seen.tab = keydown('Tab');
seen.focusAfterTab = document.activeElement.textContent;
seen.other = keydown('Enter');
seen.escape = keydown('Escape');
seen.closedByEscape = large() === null;
seen.focusBack = document.activeElement === qr;
seen.keysLeft = (document.listeners.keydown || []).length;
qr.click();
large().click();
seen.closedByPress = large() === null && document.activeElement === qr;
qr.click();
large().querySelectorAll('button').find((b) => b.textContent === 'Close').click();
seen.closedByClose = large() === null && document.activeElement === qr;
seen.afterAll = keydown('Escape');
out(seen);
""")
    assert got["tag"] == "button" and got["type"] == "button" and got["cls"] == "sf-qr", got
    assert got["name"] == "Two-factor QR code: show it larger" and got["alt"] == "Two-factor QR code", got
    assert got["src"] == "data:image/svg+xml;base64," and got["decoded"].startswith("<svg"), got
    # No size of its own on the element: the stylesheet draws it (the old 180 px inline size is gone).
    assert got["inlineSize"] == [], got
    assert got["hint"] == ["Select the code to see it larger."], got
    assert got["opened"] == {"role": "dialog", "modal": "true", "label": "Two-factor QR code, larger", "same": True,
                             "alt": "Two-factor QR code", "focus": "Close", "onBody": True}, got
    assert got["tab"] == {"prevented": True, "stopped": True} and got["focusAfterTab"] == "Close", got
    assert got["other"] == {"prevented": False, "stopped": False}, got
    assert got["escape"] == {"prevented": True, "stopped": True}, got
    assert got["closedByEscape"] is True and got["focusBack"] is True and got["keysLeft"] == 0, got
    assert got["closedByPress"] is True and got["closedByClose"] is True, got
    # Put away, it holds no key any more: Escape reaches the dialog under it again.
    assert got["afterAll"] == {"prevented": False, "stopped": False}, got


def test_a_sign_out_puts_the_larger_qr_code_away_and_its_keys_with_it():
    """A sign-out (logout calls _sfQrLargerPutAway) takes the larger code off the page and lets go of Escape and Tab,
    without moving the focus to a code that is going too. And a larger code taken off the page some other way, say
    with the page it was opened over, lets go of the keys at the next one: it no longer catches them."""
    got = page_node(QR_STEP + r"""
replies = [[200, Object.assign({}, ENROLL, { qr_svg: SVG })]];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
const qr = box.querySelector('#sf-enroll-qr');
const seen = {};
qr.click();
seen.open = large() !== null && (document.listeners.keydown || []).length === 1;
const before = document.activeElement;
_sfQrLargerPutAway();
seen.gone = large() === null;
seen.keysLeft = (document.listeners.keydown || []).length;
seen.focusKept = document.activeElement === before;
seen.afterSignOut = keydown('Escape');
qr.click();
large().remove();
seen.removedElsewhere = keydown('Tab');
seen.keysLeftAfter = (document.listeners.keydown || []).length;
_sfQrLargerPutAway();
qr.click();
qr.click();
seen.oneAtATime = document.querySelectorAll('#sf-qr-large').length;
seen.oneHandler = (document.listeners.keydown || []).length;
out(seen);
""")
    assert got["open"] is True and got["gone"] is True and got["keysLeft"] == 0, got
    assert got["focusKept"] is True, got
    assert got["afterSignOut"] == {"prevented": False, "stopped": False}, got
    assert got["removedElsewhere"] == {"prevented": False, "stopped": False} and got["keysLeftAfter"] == 0, got
    assert got["oneAtATime"] == 1 and got["oneHandler"] == 1, got


def test_logout_puts_the_larger_qr_code_away():
    """logout is not run here: that it calls _sfQrLargerPutAway is read from its source."""
    js = APP_JS.read_text(encoding="utf-8")
    assert "_sfQrLargerPutAway();" in _function(js, "logout"), "logout no longer puts the larger QR code away"


def test_a_set_up_without_a_qr_code_draws_no_button_and_the_session_warning_keeps_its_keys():
    """The server sends no QR code when it could not draw one (the key is then typed in): no button and no hint. And
    while the session's stay-or-sign-out warning stands over the larger view, its keys are the warning's."""
    got = page_node(QR_STEP + r"""
const seen = {};
replies = [[200, ENROLL]];
let box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
seen.none = { qr: box.querySelectorAll('#sf-enroll-qr').length, imgs: box.querySelectorAll('img').length,
              hint: box.querySelectorAll('.sf-qr-hint').length,
              secret: box.querySelector('#sf-enroll-secret').textContent };
replies = [[200, Object.assign({}, ENROLL, { qr_svg: SVG })]];
box = document.createElement('div'); body.replaceChildren(box);
const warning = document.createElement('div'); warning.id = 'session-expiry-modal'; document.body.appendChild(warning);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
box.querySelector('#sf-enroll-qr').click();
warning.classList.add('active');
seen.warned = { escape: keydown('Escape'), tab: keydown('Tab'), open: large() !== null };
warning.classList.remove('active');
seen.after = { escape: keydown('Escape'), open: large() !== null };
out(seen);
""")
    assert got["none"] == {"qr": 0, "imgs": 0, "hint": 0, "secret": "JBSWY3DPEHPK3PXP"}, got
    assert got["warned"] == {"escape": {"prevented": False, "stopped": False},
                             "tab": {"prevented": False, "stopped": False}, "open": True}, got
    assert got["after"] == {"escape": {"prevented": True, "stopped": True}, "open": False}, got


# The vault lost its database while it saved, and cannot tell whether it did (503, reason database-unsure). The page
# takes that as an answer that never came, in the vault's own words, and never as "not set up".
UNSURE = ("The vault lost its database while it was saving this, and cannot tell whether it was saved. "
          "Look before you try again.")
UNSURE_BODY = {"detail": UNSURE, "reason": "database-unsure"}


def test_a_code_the_vault_cannot_say_it_took_is_sent_again_and_the_next_one_gives_codes_to_keep():
    """The code may have been taken, and the recovery codes made with it were in the answer: the same code goes once
    more, the vault says it was used, and the next one gives codes the person sees before the app is on. (mutation:
    take the answer for a refusal -> the vault's sentence is shown as one, and the code is not sent again.)"""
    used = "That code was used already. Enter the next one your app shows."
    got = page_node(r"""
replies = [[200, ENROLL], [503, UNSURE_BODY], [400, { detail: USED }], [200, { recovery_codes: ['aaaa-bbbb'] }]];
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => {} });
await settle();
const enter = async (code) => {
    const input = box.querySelector('#sf-enroll-code');
    input.value = code;
    box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
    await settle();
    return { codes: box.textContent.includes('aaaa-bbbb'),
             said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) };
};
out([await enter('123456'), await enter('654321'), sent.map((s) => (s.body || {}).code || '')]);
""".replace("UNSURE_BODY", json.dumps(UNSURE_BODY)).replace("USED", json.dumps(used)))
    assert got == [{"codes": False, "said": [used]}, {"codes": True, "said": []},
                   ["", "123456", "123456", "654321"]], got


@pytest.mark.parametrize("on", [True, False])
def test_turning_it_on_when_the_vault_cannot_say_looks_whether_it_is_on(on):
    """The recovery codes were seen and kept before Finish. On: it is done. Off: it was not turned on, for good, and
    Finish is there again. (mutations: take the answer for a refusal, or say "so far: the answer did not arrive" of an
    answer that came -> red.)"""
    got = page_node(r"""
const real = global.setTimeout;
global.setTimeout = (run, ms) => real(run, ms > 100 ? 0 : ms);       // the page's own waits
replies = [[200, ENROLL], [200, { recovery_codes: ['aaaa-bbbb'] }], [503, UNSURE_BODY]];
answers['GET /users/me/second-factor'] = STATE(ON ? { enrolled: true, method: 'totp', status: 'active' }
                                                  : { awaiting_acknowledge: true });
let completed = 0;
const box = document.createElement('div'); body.replaceChildren(box);
renderEnrollmentWizard(box, { token: authToken, password: 'pw', onComplete: () => { completed++; } });
await settle();
box.querySelector('#sf-enroll-code').value = '123456';
box.querySelectorAll('button').find((b) => b.textContent === 'Continue').click();
await settle();
box.querySelector('#sf-ack-cb').checked = true;
const finish = box.querySelectorAll('button').find((b) => b.textContent === 'Finish');
finish.click();
await settle(); await settle();
out({ completed, looked: asked.filter((a) => a.path === '/users/me/second-factor').length > 0, off: !!finish.disabled,
      said: box.querySelectorAll('.alert').filter((a) => a.style.display !== 'none').map((a) => a.textContent) });
""".replace("UNSURE_BODY", json.dumps(UNSURE_BODY)).replace("ON", json.dumps(on)))
    if on:
        assert got == {"completed": 1, "looked": True, "off": False, "said": []}, got
    else:
        assert got == {"completed": 0, "looked": True, "off": False,
                       "said": ["Two-factor authentication was not turned on. Try again."]}, got


def test_new_recovery_codes_the_vault_cannot_say_it_made_are_said_to_be_lost_and_others_are_offered():
    """The codes were in the answer: the old ones may be gone and nobody saw the new ones. The vault's sentence, that,
    and the block drawn again with its button for new codes. The error is the one the request helper makes of that
    answer (tests/test_users_page_disable_instead.py). (mutation: say that no answer came -> red.)"""
    got = page_node(r"""
answers['GET /users/me/second-factor'] = STATE({ enrolled: true, method: 'totp', status: 'active',
                                                 recovery_codes_remaining: 10 });
answers['POST /users/me/second-factor/recovery/regenerate'] = Object.assign(new Error(UNSURE),
    { status: 503, reason: 'database-unsure', unanswered: true, unsure: true });
await renderAccount2FA();
button('Regenerate recovery codes').click(); await settle(); await settle();
out({ said: body.querySelectorAll('.alert').map((a) => a.textContent), buttons: buttons(),
      read: asked.filter((a) => a.path === '/users/me/second-factor').length });
""".replace("UNSURE", json.dumps(UNSURE)))
    assert got["said"] == [UNSURE + " Your old codes may no longer work. Make new ones."], got
    assert "Regenerate recovery codes" in got["buttons"] and got["read"] == 2, got


def test_what_may_have_been_done_is_said_after_the_vaults_own_sentence_where_it_gave_one():
    """AccountSaves.lost, for the passkeys, the email address and the sign-in providers: the vault's sentence where it
    said it cannot tell, else that no answer came. (mutation: always "did not arrive" -> red.)"""
    got = page_node(r"""
const unsure = Object.assign(new Error(UNSURE), { status: 503, unanswered: true, unsure: true });
out([AccountSaves.lost('It may be done.', unsure), AccountSaves.lost('It may be done.', new TypeError('x')),
     AccountSaves.lost('It may be done.')]);
""".replace("UNSURE", json.dumps(UNSURE)))
    lost = "The vault's answer did not arrive. It may be done."
    assert got == [UNSURE + " It may be done.", lost, lost], got
