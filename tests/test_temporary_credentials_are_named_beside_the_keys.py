"""A temporary credential somebody made while they were in an account opens it after the new password and after their
passkey is gone. Nothing ends it by itself, since it may be the owner's own: its owner is told how many there are and
where to end them, beside the SSH keys and the devices, wherever they are told of a new password or a removed passkey.
"""
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from _vault_on_sqlite import every_table

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core import deployment_profile, webauthn_settings  # noqa: E402
from app.core.models import (ActiveSession, Device, RoleEnum, TemporaryCredential, User,  # noqa: E402
                             UserEndpointPermission, UserSSHKey)

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent


class _Told(list):
    """The notices in the app as (title, text, target), and the texts of the emails (``emails``)."""
    emails: list


@pytest.fixture
def told(monkeypatch):
    notices = _Told()
    notices.emails = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        notices.append((title, body, target)) or list(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None:
                        notices.emails.append(action_context["change"]))
    return notices


@pytest.fixture
def db(monkeypatch, told):
    monkeypatch.setenv("RUN_SFTP", "1")
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (False, 15))
    with every_table() as session:
        yield session


def _account(db, name="anna", role=RoleEnum.USER, manages=True):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=role, is_active=True,
                is_locked=False, sessions_ended=0)
    db.add(user)
    db.commit()
    if manages:
        db.add_all([UserEndpointPermission(user_id=user.id, endpoint_group=group)
                    for group in ("TEMP_CREDS_VIEW", "TEMP_CREDS_MANAGE")])
        db.commit()
    return user


def _temporary(db, user, *, open_session=False, **state):
    now = datetime.utcnow()
    made = TemporaryCredential(**{
        "id": uuid.uuid4(), "user_id": user.id, "temp_username": f"temp_{uuid.uuid4().hex[:12]}",
        "credential_hash": "h", "expires_at": now + timedelta(days=31), "deactivate_at": now + timedelta(days=30),
        "is_used": False, "is_active": True, "vault_access_mode": "all", **state})
    db.add(made)
    if open_session:
        db.add(ActiveSession(session_token=uuid.uuid4().hex, user_id=user.id, ip_address="203.0.113.7",
                             temp_credential_id=made.id, expires_at=now + timedelta(days=1), channel="web"))
    db.commit()
    return made


def _ssh_key(db, user, name="theirs"):
    db.add(UserSSHKey(id=uuid.uuid4(), user_id=user.id, name=name, key_type="ssh-ed25519",
                      public_key=f"ssh-ed25519 {name}", fingerprint=f"SHA256:{name}"))
    db.commit()


def _device(db, user):
    device = Device(id=uuid.uuid4(), user_id=user.id, label="Laptop", secret_hash=uuid.uuid4().hex * 2, epoch=1,
                    is_active=True)
    db.add(device)
    db.commit()
    return device


def test_only_those_that_still_sign_in_are_counted(db):
    """Mutations: one of another account, one deactivated, one run out, one spent whose session is over, or a device's
    own counted; one spent whose session is open left out: caught."""
    anna, ben = _account(db), _account(db, "ben")
    past = datetime.utcnow() - timedelta(minutes=1)
    _temporary(db, ben)
    _temporary(db, anna, is_active=False)
    _temporary(db, anna, deactivate_at=past)
    _temporary(db, anna, is_used=True)
    _temporary(db, anna, is_used=True, slot_released_at=past)
    _temporary(db, anna, device_id=_device(db, anna).id)
    assert api._temporary_credentials_that_open_it(db, anna.id) == 0
    _temporary(db, anna)
    in_use = _temporary(db, anna, is_used=True, open_session=True)
    assert api._temporary_credentials_that_open_it(db, anna.id) == 2
    # The change it is told of has just ended that session, and is not written yet: spent, it signs in no more.
    db.query(ActiveSession).filter_by(temp_credential_id=in_use.id).one().is_active = False
    assert api._temporary_credentials_that_open_it(db, anna.id) == 1


def test_where_the_vault_offers_none_none_is_named(db, told, monkeypatch):
    anna = _account(db)
    _temporary(db, anna)
    monkeypatch.setattr(deployment_profile, "temporary_credentials_offered", lambda settings=None: False)
    api._remind_of_ssh_keys(db, anna, changed=True)
    ((title, body, _target),) = told
    assert title == "Your password was changed" and "temporary" not in body
    assert "temporary" not in api._what_a_removed_passkey_leaves(db, anna)


@pytest.mark.parametrize("how_many, says", [
    (1, "Your account has 1 temporary credential. It still signs in to your account: a new password does not end it. "
        "Look at the temporary credential under Temp Credentials, and deactivate it if you did not make it."),
    (2, "Your account has 2 temporary credentials. They still sign in to your account: a new password does not end "
        "them. Look at the temporary credentials under Temp Credentials, and deactivate any you did not make.")])
def test_a_new_password_is_followed_by_how_many_there_are_and_where_they_end(db, told, how_many, says):
    """In the app and by email, also where the account keeps nothing else; the notice opens their page."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    made = [_temporary(db, anna) for _ in range(how_many)]
    api._remind_of_ssh_keys(db, anna)
    ((title, body, target),) = told
    assert title == "Your password was reset" and target == "#temp-creds"
    assert body.endswith(says) and told.emails == [body]
    db.expire_all()
    assert all(one.is_active for one in made)                   # told of, never ended: it may be the owner's own
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert '<span class="sidebar-text">Temp Credentials</span>' in page
    assert "'#temp-creds': 'temp-creds'" in (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def test_who_may_not_open_their_page_reads_whom_to_ask(db, told):
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db, manages=False)
    _temporary(db, anna)
    _temporary(db, anna)
    api._remind_of_ssh_keys(db, anna)
    assert told[0][1].endswith("a new password does not end them. If you did not make one of the temporary "
                               "credentials, ask an administrator to end it.")


def test_a_password_somebody_else_set_is_followed_by_all_that_is_left(db, told):
    """The administrator's one change: what the stranger made stays, and each of it is named once, SSH keys too."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _ssh_key(db, anna)
    _device(db, anna)
    _temporary(db, anna)
    api._remind_of_ssh_keys_once_committed(db, anna)
    db.commit()
    ((title, body, target),) = told
    assert title == "Your account keeps its SSH keys, devices and temporary credentials" and target == "#profile/sftp"
    assert body.startswith("A new password was set for your account. Your account has 1 SSH key. ")
    for one in ("registered device", "temporary credential"):
        assert f"Your account also has 1 {one}." in body


# ---- what is said of a removed passkey ----

LEFT = ("If somebody else added it, change your password too. Your account also has 1 SSH key, 2 temporary credentials "
        "and 1 registered device: that stays. Look at your SSH keys under Your account, and remove any you do not "
        "recognise. Look at the temporary credentials under Temp Credentials, and deactivate any you did not make. If "
        "you do not know of a device, ask an administrator to remove it.")


def _left_behind(db, user):
    _ssh_key(db, user)
    _device(db, user)
    _temporary(db, user)
    _temporary(db, user)


def test_a_passkey_its_owner_removed_leaves_the_rest_and_the_notice_names_it(db, told):
    _account(db, "ada", RoleEnum.ADMIN)
    anna, ben = _account(db), _account(db, "ben")
    _left_behind(db, anna)
    assert api._what_a_removed_passkey_leaves(db, anna) == " " + LEFT
    # Nothing else is there: only the password is left to say, and that not to whoever has none.
    assert api._what_a_removed_passkey_leaves(db, ben) == " If somebody else added it, change your password too."
    ben.sso_only = True
    assert api._what_a_removed_passkey_leaves(db, ben) == ""


@pytest.mark.parametrize("kind, result, opens", [
    (cc.PASSKEY, {"passkey_label": "Mac"}, 'An administrator removed the passkey "Mac" from your account.'),
    (cc.SECOND_FACTOR, {"passkeys_retired": 1}, "An administrator reset your second factor")])
def test_a_passkey_an_administrator_removed_says_the_same(db, told, kind, result, opens):
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _left_behind(db, anna)
    api._notify_credential_change(db, kind, anna, result, by_name="ada")
    ((_title, body, _target),) = told
    assert body.startswith(opens) and f" {LEFT} By: ada. " in body
    (email,) = told.emails
    assert email.startswith(opens) and email.endswith(LEFT)


@pytest.mark.parametrize("kind, result", [
    (cc.PASSKEY, {"passkey_gone": True}), (cc.SECOND_FACTOR, {}), (cc.PASSWORD, {}),
    (cc.EMAIL, {"old_email": "a@x.org", "new_email": "b@x.org"})])
def test_where_no_passkey_went_nothing_is_added(db, told, kind, result):
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _left_behind(db, anna)
    api._notify_credential_change(db, kind, anna, result, by_name="ada")
    assert "temporary credential" not in told[0][1]


def test_several_passkeys_that_went_are_spoken_of_as_several(db, told):
    anna = _account(db)
    api._notify_credential_change(db, cc.SECOND_FACTOR, anna, {"passkeys_retired": 2}, by_name="ada")
    assert "If somebody else added one of them, change your password too." in told[0][1]


def test_what_cannot_be_read_is_left_out_and_the_notice_goes_all_the_same(db, told, monkeypatch):
    anna = _account(db)

    def broken(*_a, **_k):
        raise RuntimeError("the credentials cannot be read")
    monkeypatch.setattr(api, "_temporary_credentials_that_open_it", broken)
    api._notify_credential_change(db, cc.PASSKEY, anna, {"passkey_label": "Mac"}, by_name="ada")
    assert len(told) == len(told.emails) == 1


# ---- a password that somebody else changed ----

@pytest.mark.parametrize("policy, mail, address, sso_only, self_service", [
    (True, True, "https://vault.example.test", False, True), (False, True, "https://vault.example.test", False, False),
    (True, False, "https://vault.example.test", False, False), (True, True, "", False, False),
    (True, True, "https://vault.example.test", True, False)])
def test_whose_password_somebody_else_changed_reads_what_works_without_it(db, told, monkeypatch, policy, mail, address,
                                                                          sso_only, self_service):
    """Their own password signs in no more, so "sign in and remove it" helps them nothing. The way on the sign-in page
    is named only where it is there and sends them a link. Mutations: named where it is off, where no email goes, or
    where the vault knows no address of its own: caught."""
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (policy, 15))
    monkeypatch.setattr(api, "_smtp_configured", lambda db: mail)
    monkeypatch.setattr(api, "_public_base_url", lambda: address)
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    anna.sso_only = sso_only
    _ssh_key(db, anna)
    api._remind_of_ssh_keys(db, anna, changed=True)
    theirs = ('set a new one at once with "Forgot your password?" on the sign-in page, and tell an administrator. '
              if self_service else
              "tell an administrator at once. They can lock your account and set a new password for you. ")
    assert told[0][1].startswith(f"Your password was changed. If you did not change it, {theirs}Your account has 1 SSH")
    assert told.emails == [told[0][1]]
    assert ">Forgot your password?</a>" in (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    # Whoever used a link that was not theirs reads where links go: the owner is not sent for another one.
    api._remind_of_ssh_keys(db, anna)
    assert told[1][1].startswith("Your password was reset. If you did not reset it, tell an administrator at once. "
                                 "They can lock your account and set a new password for you. Your account has 1 SSH key.")


# ---- the documents ----

def _between(name, start, end):
    text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
    assert text.count(start) == 1, start
    return text.split(start)[1].split(end)[0]


@pytest.mark.parametrize("name, start, end", [
    ("README.md", "**When somebody else is in an account:**", "From the host:"),
    ("docs/guides/hardening.md", "**When a password was stolen, look for a passkey.**", "- **")])
def test_the_documents_name_each_and_where_it_is_ended(name, start, end):
    said = _between(name, start, end)
    for each in ("SSH keys", "temporary credentials", "devices", "**Temp Credentials**",
                 "`DELETE /devices/{device_id}`"):
        assert each in said, each
