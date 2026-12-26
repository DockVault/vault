"""The web app's step-up dialog where a passkey alone is enough (the server lists ``passkey_alone``,
app/core/step_up_methods.py): one button above whatever else would do where the person used one in this browser, beneath it
in any other (another device, where the password is what is at hand), nothing to type where the passkey is all the
account has, and the rest asked for as before when the passkey was refused or the browser has none. Driven in Node
against the shipped functions, on the small document of tests/js/mini_dom.js."""
import pytest

from test_step_up_by_provider import _node

pytestmark = pytest.mark.unit

STUBS = r"""
let closed = false, supported = true, here = true;
globalThis._myPasskeyHere = () => (here ? '' : null);
window.Passkeys = { supported: () => supported, kept: () => null, get: async () => { if (closed) throw new Error('closed'); return { rawId: 'k' }; },
                    cancelled: (e) => e.message === 'closed', failureText: () => 'It did not work.' };
globalThis.Passkeys = window.Passkeys;
globalThis._markPasskeyUsedHere = () => asked.push('used-here');
const options = { ok: true, json: { challenge_id: 'c-1', options: {} } };
const settle = async () => { for (let i = 0; i < 6; i += 1) await tick(); };
const onScreen = () => inOrder(modalBody, []).filter((b) => b.style.display !== 'none').map((b) => b.textContent);
const look = () => ({ buttons: onScreen(), password: !!byId('stepup-password-input'), code: !!byId('stepup-code-input'),
                      text: modalBody.textContent, noAutofocus: modal.hasAttribute('data-no-autofocus') });
"""


def test_the_button_stands_above_the_password_and_sends_no_password():
    got = _node(STUBS + r"""
const pending = requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
const before = look();
answers = [options, { ok: true, json: { receipt: 'R' } }];
press('Use a passkey');
const receipt = await pending;
out({ before, receipt, posted, asked });
""")
    before = got["before"]
    assert before["buttons"] == ["Use a passkey", "Cancel", "Confirm"] and before["password"] is True
    assert before["code"] is False and "Or with your password:" in before["text"] and before["noAutofocus"] is True
    assert got["receipt"] == "R" and got["asked"] == ["used-here"]
    assert [p["url"] for p in got["posted"]] == ["/api/auth/passkeys/step-up/options", "/api/auth/second-factor/step-up"]
    assert got["posted"][1]["body"] == {"action": "account.ssh_key.add", "method": "passkey_alone", "challenge_id": "c-1",
                                        "credential": {"rawId": "k"}}


def test_on_another_device_the_password_comes_first_as_before():
    """No passkey was used in this browser: the cursor goes to the password (the dialogs' controller puts it into the
    first field) and Enter sends it; the passkey stands beneath, and does what it does above."""
    got = _node(STUBS + r"""
here = false;
const pending = requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
const before = look();
answers = [options, { ok: true, json: { receipt: 'R' } }];
press('Use a passkey');
const receipt = await pending;
requestStepUpReceipt('account.ssh_key.add', ['totp', 'recovery', 'passkey', 'passkey_alone', 'password']);
const code = look();
requestStepUpReceipt('account.ssh_key.add', ['passkey', 'passkey_alone', 'password']);
out({ before, receipt, sent: posted[1].body, code, only: look() });
""")
    before = got["before"]
    assert before["noAutofocus"] is False and before["password"] is True
    text = before["text"]
    assert text.index("Account password") < text.index("Or with a passkey alone:") < text.index("Use a passkey")
    assert "Or with your password" not in text and text.count("Use a passkey") == 1
    assert got["receipt"] == "R" and got["sent"]["method"] == "passkey_alone" and "password" not in got["sent"]
    assert got["code"]["noAutofocus"] is False and got["code"]["text"].index("Authenticator code") < got["code"][
        "text"].index("Or with a passkey alone:")
    # All the account has is its passkey: still the one button, and nothing to type.
    assert got["only"]["password"] is False and got["only"]["noAutofocus"] is True


def test_the_password_goes_on_working_beside_it():
    got = _node(STUBS + r"""
const pending = requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
byId('stepup-password-input').value = 'typed';
answers = [{ ok: true, json: { receipt: 'R' } }];
press('Confirm');
out({ receipt: await pending, posted });
""")
    assert got["receipt"] == "R"
    assert got["posted"][0]["body"] == {"action": "account.ssh_key.add", "method": "password", "password": "typed"}


def test_with_the_passkey_as_the_one_factor_there_is_nothing_to_type():
    got = _node(STUBS + r"""
requestStepUpReceipt('account.ssh_key.add', ['passkey', 'passkey_alone', 'password']);
const before = look();
answers = [options, { ok: false, status: 403, json: { detail: 'That passkey does not confirm this alone. Use your password.' } }];
press('Use a passkey');
await settle();
out({ before, after: look() });
""")
    assert got["before"]["buttons"] == ["Use a passkey", "Cancel"] and got["before"]["password"] is False
    assert "Or with" not in got["before"]["text"]
    # Refused, the dialog asks for the password and the passkey together, as it did before there was a shorter way.
    after = got["after"]
    assert after["password"] is True and after["buttons"] == ["Use a passkey", "Cancel"]
    assert "does not confirm this alone" in after["text"]


def test_too_many_tries_keep_the_button():
    got = _node(STUBS + r"""
requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
answers = [options, { ok: false, status: 429, json: { detail: 'Too many attempts; please wait a few minutes.' } }];
press('Use a passkey');
await settle();
out(look());
""")
    assert got["buttons"] == ["Use a passkey", "Cancel", "Confirm"] and "Too many attempts" in got["text"]


def test_a_code_and_the_password_stand_beside_it_for_an_account_with_an_authenticator():
    got = _node(STUBS + r"""
requestStepUpReceipt('account.ssh_key.add', ['totp', 'recovery', 'passkey', 'passkey_alone', 'password']);
out(look());
""")
    assert got["buttons"] == ["Use a passkey", "Cancel", "Confirm"] and got["password"] and got["code"]
    assert "Or with a code and your password:" in got["text"]


def test_closing_the_browsers_window_leaves_the_dialog_and_a_browser_without_passkeys_is_asked_as_before():
    got = _node(STUBS + r"""
requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
answers = [options]; closed = true;
press('Use a passkey');
await settle();
const left = look();
supported = false;
requestStepUpReceipt('account.ssh_key.add', ['passkey_alone', 'password']);
out({ left, without: look() });
""")
    assert got["left"]["buttons"] == ["Use a passkey", "Cancel", "Confirm"] and "did not work" not in got["left"]["text"]
    assert got["without"]["buttons"] == ["Cancel", "Confirm"] and got["without"]["password"] is True
