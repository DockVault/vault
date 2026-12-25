"""What a person does for their own account (an SSH key, a device, a temporary credential from the page) is confirmed by
a passkey alone, one that could sign them in alone, or by the password with the factor they owe: the policy "person"
(app/core/second_factor_policy.py). An administrator's step and a compliance step take no passkey alone, and neither
does a provisional key, one that did not verify the person, one that is not discoverable, or an administrator's.
Through the ASGI app with a software authenticator. Offline."""
import types
import uuid
from datetime import datetime, timedelta

import pytest

from _webauthn_softauth import FLAG
from test_passkey_second_factor import ORIGIN, Harness, _call, _call_h, _user

pytestmark = pytest.mark.unit

SSH_KEY, DEVICE, CREDENTIAL = ("account.ssh_key.add", "account.device.register_from_page",
                               "account.temp_credential.create_from_page")
LOG_TOKEN, OWN_FACTOR = "admin.log_token.create_from_page", "account.second_factor"


def _signed_in(monkeypatch, *, offered=True, totp=False, **user):
    """(harness, software authenticator, the account's passkey): ``offered``: taken from the vault's offer."""
    person = _user(**user)
    h = Harness(monkeypatch, [person])
    auth, row = h.enroll(person)
    row.asked_after_password = False if offered else None
    if totp:
        from app.core.models import SecondFactorEnrollment
        h.db.rows_of(SecondFactorEnrollment).append(types.SimpleNamespace(
            id=uuid.uuid4(), user_id=person.id, method="totp", status="active"))
    return h, auth, row


def _methods(h, action):
    status, body = _call(h.S, "POST", "/auth/second-factor/challenge", {"action": action})
    assert status == 200, body
    return body["methods"]


def _touch(h, auth, action, *, method="passkey_alone", flags=FLAG.UP | FLAG.UV, sign_count=3, **more):
    status, body = _call(h.S, "POST", "/auth/passkeys/step-up/options")
    assert status == 200, body
    credential = auth.get_assertion(body["options"], ORIGIN, flags=flags, sign_count=sign_count)
    return _call(h.S, "POST", "/auth/second-factor/step-up",
                 {"action": action, "method": method, "challenge_id": body["challenge_id"], "credential": credential, **more})


def _by_password(h, action, password="pw"):
    return _call(h.S, "POST", "/auth/second-factor/step-up", {"action": action, "method": "password", "password": password})


@pytest.mark.parametrize("action", [SSH_KEY, DEVICE, CREDENTIAL])
def test_a_touch_alone_confirms_what_a_person_does_for_their_own_account(monkeypatch, action):
    h, auth, row = _signed_in(monkeypatch)
    assert _methods(h, action) == ["passkey_alone", "password"]
    status, body = _touch(h, auth, action)
    assert status == 200, body
    assert h.receipts[body["receipt"]] == (str(h.current_user.id), action, "sess-1", f"passkey:{row.id}")
    # The password alone does it too, as before the offer: this account owes nothing after it.
    assert _by_password(h, action)[0] == 200
    assert _by_password(h, action, "not-it")[0] == 403


def test_a_key_from_before_is_enough_alone_and_is_still_owed_beside_the_password(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch, offered=False)
    assert _methods(h, SSH_KEY) == ["passkey", "passkey_alone", "password"]
    assert _touch(h, auth, SSH_KEY)[0] == 200
    # A page that does not know the new way asks for both, and both go through; the password alone does not.
    assert _touch(h, auth, SSH_KEY, method="passkey", password="pw", sign_count=4)[0] == 200
    assert _touch(h, auth, SSH_KEY, method="passkey", sign_count=5)[0] == 403
    assert _by_password(h, SSH_KEY)[0] == 403


def test_with_an_authenticator_the_code_goes_with_the_password_and_a_touch_with_nothing(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch, totp=True)
    assert _methods(h, SSH_KEY) == ["totp", "recovery", "passkey", "passkey_alone", "password"]
    assert _touch(h, auth, SSH_KEY)[0] == 200


def test_an_administrators_step_and_a_compliance_step_take_no_touch_alone(monkeypatch):
    h, auth, row = _signed_in(monkeypatch, offered=False)
    from app.core import auditor_rights
    for count, action in enumerate((LOG_TOKEN, "compliance.case.request", "admin.auth_policy.write"), start=3):
        assert "passkey_alone" not in _methods(h, action), action
        status, body = _touch(h, auth, action, sign_count=count)
        assert status == 403, (action, body)
    monkeypatch.setattr(auditor_rights, "open_grant",
                        lambda db, user_id, **kw: types.SimpleNamespace(approved_credential_ids=[str(row.id)], status="active"))
    assert "passkey_alone" not in _methods(h, SSH_KEY)                      # an auditor always adds the password
    assert _touch(h, auth, SSH_KEY, sign_count=9)[0] == 403


def test_an_administrators_own_key_is_no_confirmation_alone(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch, role="admin")
    # Their key is asked for whatever was said when it was made, with the password.
    assert _methods(h, SSH_KEY) == ["passkey", "password"]
    assert _touch(h, auth, SSH_KEY)[0] == 403
    assert _touch(h, auth, SSH_KEY, method="passkey", password="pw", sign_count=4)[0] == 200


def test_a_key_that_could_not_sign_the_person_in_alone_is_not_enough(monkeypatch):
    h, auth, row = _signed_in(monkeypatch)
    # Provisional: added soon after an administrator changed the account's sign-in details.
    row.provisional_until = datetime.utcnow() + timedelta(days=3)
    assert _methods(h, SSH_KEY) == ["password"]
    assert _touch(h, auth, SSH_KEY)[0] == 403
    row.provisional_until = datetime.utcnow() - timedelta(days=1)
    assert _methods(h, SSH_KEY) == ["passkey_alone", "password"]
    # The browser said it is not discoverable, so it signs nobody in alone.
    row.discoverable = False
    assert _methods(h, SSH_KEY) == ["password"]
    row.discoverable = True
    # The role is not let in with a passkey alone.
    from app.core import webauthn_settings
    with monkeypatch.context() as patch:
        patch.setattr(webauthn_settings, "sign_in_roles", lambda: ("external",))
        assert _methods(h, SSH_KEY) == ["password"]
    assert _methods(h, SSH_KEY) == ["passkey_alone", "password"]
    # The account is let in through its provider only: a passkey comes after that sign-in, and never stands for it.
    from app.services import sso_freshness
    with monkeypatch.context() as patch:
        patch.setattr(sso_freshness, "held_to_a_provider", lambda db, user, **kw: object())
        assert _methods(h, SSH_KEY) == ["password"]
    from app.core import password_origin
    with monkeypatch.context() as patch:
        patch.setattr(password_origin, "nobody_knows", lambda user: True)
        assert h.S._a_passkey_confirms_alone(h.db, h.current_user) is False
    h.current_user.sso_only = True
    assert _methods(h, SSH_KEY) == ["passkey"]


def test_a_provisional_key_beside_a_good_one_is_refused_when_it_is_the_one_that_answers(monkeypatch):
    from app.core.models import WebAuthnCredential
    h, auth, row = _signed_in(monkeypatch)
    h.db.rows_of(WebAuthnCredential).append(types.SimpleNamespace(
        **{**vars(row), "id": uuid.uuid4(), "credential_id": b"another"}))
    row.provisional_until = datetime.utcnow() + timedelta(days=3)
    assert _methods(h, SSH_KEY) == ["passkey_alone", "password"]                  # the other one would do
    status, body = _touch(h, auth, SSH_KEY)
    assert status == 403 and body["detail"] == "That passkey does not confirm this alone. Use your password."
    assert ("action", "second_factor_failed") in [tuple(a[:2]) for a in h.audits]


def test_the_touch_must_have_verified_the_person_whatever_the_vaults_rule_is(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch)
    from app.services import webauthn_service as ws
    monkeypatch.setattr(h.S, "_passkey_policy", lambda db: ws.PasskeyPolicy(require_uv=False))
    assert _touch(h, auth, SSH_KEY, flags=FLAG.UP)[0] == 403
    assert _touch(h, auth, SSH_KEY, sign_count=4)[0] == 200


@pytest.mark.parametrize("how", ["password", "touch"])
def test_an_offered_key_is_removed_with_the_password_alone_or_with_a_touch(monkeypatch, how):
    """The step-up of managing your own second factor, for an account that holds nothing but keys from the offer:
    somebody who lost the phone removes its key with the password."""
    h, auth, row = _signed_in(monkeypatch)
    assert _methods(h, OWN_FACTOR) == ["passkey_alone", "password"]
    status, body = _call_h(h.S, "DELETE", f"/users/me/passkeys/{row.id}")
    assert status == 403 and body["detail"]["methods"] == ["passkey_alone", "password"]
    status, body = _touch(h, auth, OWN_FACTOR) if how == "touch" else _by_password(h, OWN_FACTOR)
    assert status == 200, body
    status, out = _call_h(h.S, "DELETE", f"/users/me/passkeys/{row.id}", None, {"X-Second-Factor": body["receipt"]})
    assert status == 200 and out == {"removed": True, "older_sign_ins_ended": False}, out


def test_an_account_that_owes_a_factor_still_gives_it_to_manage_its_own(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch, offered=False)
    assert _methods(h, OWN_FACTOR) == ["passkey"]
    assert _by_password(h, OWN_FACTOR)[0] == 403
    assert _touch(h, auth, OWN_FACTOR)[0] == 403                                  # not a name this step offers
    assert _touch(h, auth, OWN_FACTOR, method="passkey", sign_count=4)[0] == 200


def test_an_account_without_a_password_gives_what_it_can_show(monkeypatch):
    """No password anybody can type and no provider that confirms it now: the offered key is all there is, so it is
    asked for, and nothing is let through unasked."""
    from app.services import sso_sign_in
    h, auth, _row = _signed_in(monkeypatch)
    monkeypatch.setattr(sso_sign_in, "password_part_possible", lambda db, user, action=None: False)
    for count, action in enumerate((SSH_KEY, LOG_TOKEN), start=3):
        assert _methods(h, action) == ["passkey"], action
        assert _touch(h, auth, action, method="passkey", sign_count=count)[0] == 200, action


def test_a_public_link_that_wants_a_factor_takes_the_offered_key_and_asks_nobody_to_set_one_up(monkeypatch):
    h, auth, _row = _signed_in(monkeypatch)
    from app.core import second_factor_actions as acts
    (action,) = [key for key in acts.ACTION_KEYS if key.startswith("public") and key.endswith("create")][:1]
    monkeypatch.setattr(h.S, "_sf_action_toggles", lambda db, asked: (True, False))
    assert _methods(h, action) == ["passkey"]
    assert _touch(h, auth, action, method="passkey")[0] == 200
