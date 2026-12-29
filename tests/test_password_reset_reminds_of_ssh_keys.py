"""After a password reset by link, after a change of one's own password, and after a password somebody else set,
the account is told of the passkeys, the SSH keys and the registered devices it keeps, in the app and by email.

A new password ends the account's sessions and leaves them, and each signs in without the password. Someone who set a
new one because another person may have had the account is told they are there, and what to do about them; an account
with none is told that its password is new, which is also the title and the first words of the others. Offline, on
the SQLite copy of the model.

A password an administrator set (or a user who manages users, an approved request, the server's operator) is one
the person did not choose: they are told once the change is committed, in the app beside the notice of the change
itself and in the one email of it, and the administrator's dialog says that the keys stay valid and where to remove
them.
"""
import re
import uuid
from pathlib import Path

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_password_origin import OLD, _link, _request, _use, world  # noqa: E402,F401  (world: a fixture)

from app.api import api_server as api  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core.models import RoleEnum, User, UserSSHKey  # noqa: E402

pytestmark = pytest.mark.unit

# How the reminder opens where the account has no administrator to ask, as in most tests here: whoever did not do it
# themselves reads what to do first, since their own password signs in no more.
RESET, CHANGED = (f"Your password was {done}. If you did not {do} it, tell the person who runs the server at once. They "
                  "can set a new password for you." for do, done in (("reset", "reset"), ("change", "changed")))

# The notice of the change itself, as the vault has it: ``world`` puts a stand-in in its place.
THE_CHANGES_OWN = {name: getattr(api, name) for name in ("_notify_credential_change", "_notify_account_change")}


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture(autouse=True)
def sftp_runs(monkeypatch):
    monkeypatch.setenv("RUN_SFTP", "1")
    from app.core import webauthn_settings
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")    # passkeys work there


@pytest.fixture
def told(monkeypatch):
    """The notices in the app; what was emailed, and to which address, in ``.emails``."""
    class Told(list):
        emails = None
    notices = Told()
    notices.emails = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        notices.append((list(ids), ntype, title, body, target)) or list(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None:
                        notices.emails.append((key, email, username, action_context["change"])))
    return notices


@pytest.fixture(autouse=True)
def nothing_is_mailed(monkeypatch):
    """No test here starts the thread that sends an email."""
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)


def _alone(user, done):
    """The notice of an account that keeps nothing: the password alone."""
    return ([str(user.id)], "account_changed", f"Your password was {done}",
            {"reset": RESET, "changed": CHANGED}[done], "#profile")


def _user(db, name):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.USER, is_active=True,
                is_locked=False)
    db.add(user)
    db.commit()
    return user


def _key(db, user, name):
    db.add(UserSSHKey(id=uuid.uuid4(), user_id=user.id, name=name, key_type="ssh-ed25519",
                      public_key=f"ssh-ed25519 {name}", fingerprint=f"SHA256:{name}"))
    db.commit()


def test_where_the_vault_runs_no_sftp_the_kept_keys_are_said_to_sign_nobody_in(db, told, monkeypatch):
    monkeypatch.delenv("RUN_SFTP")
    monkeypatch.setattr("app.core.tripwire_heartbeat.split_layout", lambda: False)
    alice = _user(db, "alice")
    _key(db, alice, "laptop")
    api._remind_of_ssh_keys(db, alice)
    ((_ids, _ntype, _title, body, target),) = told
    assert "This vault has SFTP turned off, so it signs nobody in now." in body and "still signs" not in body
    # The person removes them there themselves: the tab is shown to whoever still has a key.
    assert "remove any you do not recognise" in body and "ask an administrator" not in body
    assert target == "#profile/sftp"


def test_an_account_with_keys_is_told_they_are_kept(db, told):
    alice, bob = _user(db, "alice"), _user(db, "bob")
    _key(db, alice, "laptop")
    _key(db, bob, "bobs")                      # another account's key is not counted
    api._remind_of_ssh_keys(db, alice)
    ((ids, ntype, title, body, target),) = told
    assert ids == [str(alice.id)] and ntype == "account_changed" and target == "#profile/sftp"
    assert title == "Your password was reset"
    assert body.startswith(RESET + " Your account has 1 SSH key. It still signs in to SFTP as you")
    assert "a new password does not remove an SSH key" in body and "remove any you do not recognise" in body
    _key(db, alice, "server")
    api._remind_of_ssh_keys(db, alice)
    assert "Your account has 2 SSH keys. They still sign in to SFTP as you" in told[-1][3]


def _passkey(db, user, **state):
    from app.core.models import WebAuthnCredential
    db.add(WebAuthnCredential(**{"user_id": user.id, "credential_id": uuid.uuid4().bytes, "public_key_cose": b"key",
                                 "cose_alg": -7, "uv_initialized": True, "discoverable": True,
                                 "rp_id": "vault.example.test", **state}))
    db.commit()


def test_an_account_with_passkeys_is_told_they_sign_in_without_the_password(db, told, monkeypatch):
    """Whoever had the account may have added one, and it lasts: a new password is no answer to it. Only the ones that
    sign the account in by themselves are counted: a retired one, one that never checked the person and one that is a
    way in only after the password are not, nor is another account's. (Where the sign-in asks for a passkey, those it
    asks for are named too: test_the_next_sign_in_asks_for_a_passkey.py.)"""
    from datetime import datetime
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    alice, bob = _user(db, "alice"), _user(db, "bob")
    _passkey(db, bob)
    for state in ({"retired_at": datetime(2026, 11, 1)}, {"uv_initialized": False}, {"discoverable": False},
                  {"rp_id": "old.example.test"}):
        _passkey(db, alice, **state)
    api._remind_of_ssh_keys(db, alice)
    assert told == [_alone(alice, "reset")] and api._passkeys_after_a_password(db, alice) == ([], None)
    told.clear()
    with monkeypatch.context() as off:                      # one that never checked the person comes after the password
        off.setattr("app.core.webauthn_settings.require_uv", lambda: False)
        assert api._passkeys_after_a_password(db, alice) == ([], None)
    _passkey(db, alice, label="Mac", created_at=datetime(2026, 12, 3, 9))
    api._remind_of_ssh_keys(db, alice)
    ((ids, ntype, title, body, target),) = told
    assert ids == [str(alice.id)] and ntype == "account_changed" and target == "#profile/sign-in"
    assert title == "Your password was reset"
    # By its name and the day it was added: the one somebody else made is told from the others by that.
    assert body == (RESET + ' Your account has 1 passkey: "Mac" (added on 3 December 2026). A new '
                    "password does not remove a passkey. It still signs you in without the password. If you do not "
                    "know it, sign in and remove it under Your account.")
    # One from the offer signs in alone just the same.
    _passkey(db, alice, asked_after_password=False, label="Windows computer", created_at=datetime(2026, 12, 9, 9))
    _key(db, alice, "laptop")
    _device(db, alice)
    api._remind_of_ssh_keys(db, alice, changed=True)
    _ids, _ntype, title, body, target = told[-1]
    assert title == "Your password was changed" and target == "#profile/sign-in"
    assert body.startswith(CHANGED + ' Your account has 2 passkeys: "Mac" (added on 3 December 2026) '
                           'and "Windows computer" (added on 9 December 2026). A new password does not remove a '
                           "passkey. They still sign you in ")
    assert "Your account has 1 SSH key." in body and "Your account also has 1 registered device." in body


def test_the_reminder_of_a_passkey_goes_by_email_too(db, world, told):  # noqa: F811
    """Somebody who signs in with the passkey they made dismisses the notice in the app before its owner reads it. The
    same words go to the owner's address: after a reset and after a change of their own. Once a password somebody else
    set is committed, the notice in the app has no email of its own: the one that says so names what stays as well
    (:func:`test_one_new_password_is_one_email_whoever_set_it`). An account with no address gets
    none."""
    from datetime import datetime
    ada, alice = _user(db, "ada"), _with_the_old_password(db, "alice")
    _passkey(db, alice, asked_after_password=False, label="Mac", created_at=datetime(2026, 12, 3, 9))
    api._remind_of_ssh_keys(db, alice)
    _change(db, alice, new_password="Mine-Now-8x!")
    _set_by(db, ada, alice)
    assert len(told) == 2                               # not before it is committed
    db.commit()
    assert [e[:3] for e in told.emails] == [("sign_in_method_changed", "alice@example.com", "alice")] * 2
    assert [e[3] for e in told.emails] == [n[3] for n in told[:2]]
    assert all('"Mac" (added on 3 December 2026)' in n[3] for n in told) and len(told) == 3
    alice.email = None
    db.commit()
    api._remind_of_ssh_keys(db, alice)
    assert len(told) == 4 and len(told.emails) == 2


def test_whoever_sets_a_new_password_is_told_there_and_then_which_passkeys_go_on_signing_in(db, world, told, monkeypatch):  # noqa: F811
    """In the answer itself, by name and day: to the person who changed their password, to whoever used a reset link
    (and to nobody whose link is no good), and to an administrator who set one."""
    from datetime import datetime
    ada, alice, bob = _user(db, "ada"), _with_the_old_password(db, "alice"), _user(db, "bob")
    ada.role = RoleEnum.ADMIN
    db.commit()
    monkeypatch.setattr(api, "_sessions_turn", lambda db, user_id: None)
    _passkey(db, alice, asked_after_password=False, label="Mac", created_at=datetime(2026, 12, 3, 9))
    _passkey(db, alice, asked_after_password=False, discoverable=False, label="comes after the password")
    stay = [{"label": "Mac", "created_at": "2026-12-03T09:00:00Z", "alone": True, "asked": False}]
    says = ("It still signs you in without the password. If you do not know it, sign in and remove it under Your "
            "account.")
    unchanged = _change(db, alice, sftp_enabled=not bool(alice.sftp_enabled))
    assert unchanged.passkeys_that_stay is None and unchanged.passkeys_say is None
    changed = _change(db, alice, new_password="Mine-Now-8x!")
    assert changed.passkeys_that_stay == stay and changed.passkeys_say == says
    token = _link(db, alice, created_by=None, made_by_other=False)
    assert _use(db, token) == {"ok": True, "passkeys_that_stay": stay, "passkeys_say": says}
    with pytest.raises(HTTPException) as used:
        _use(db, token)
    assert used.value.status_code == 404 and "Mac" not in str(used.value.detail)
    assert _use(db, _link(db, bob, created_by=None, made_by_other=False)) == {"ok": True}

    def by_ada(**fields):
        return run_coroutine(api.update_user(user_id=alice.id, user_update=api.UserUpdate(**fields), current_user=ada,
                                             db=db, request=_request()))
    chosen = by_ada(password="Admin-Chosen-8x!")
    assert chosen.passkeys_that_stay == stay and chosen.passkeys_say is None     # that is said to the owner
    assert by_ada(sftp_enabled=not bool(alice.sftp_enabled)).passkeys_that_stay is None
    # What an administrator who approves a colleague's change is answered with (_approve_credential_change).
    assert _set_by(db, ada, alice)["passkeys_that_stay"] == stay and _set_by(db, ada, bob) == {}


def test_the_answer_to_a_new_password_stands_when_the_passkeys_cannot_be_read(db, world, monkeypatch):  # noqa: F811
    alice = _with_the_old_password(db, "alice")

    def broken(*_a, **_k):
        raise RuntimeError("the passkeys cannot be read")
    monkeypatch.setattr(api, "_passkeys_after_a_password", broken)
    assert _change(db, alice, new_password="Mine-Now-8x!").passkeys_that_stay is None


def test_whose_passkey_comes_after_the_password_reads_that_the_next_sign_in_asks_for_it(db, told, monkeypatch):
    """An administrator's passkey is not said to sign in without the password. It is named all the same: where it is a
    stranger's, the new password opens nothing for its owner."""
    ada = _user(db, "ada")
    ada.role = RoleEnum.ADMIN
    _passkey(db, ada)
    api._remind_of_ssh_keys(db, ada)
    ((_ids, _ntype, _title, body, _target),) = told
    assert "The next sign-in asks for it." in body and "without the password" not in body
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    api._remind_of_ssh_keys(db, ada)
    assert told[1:] == [_alone(ada, "reset")]           # nothing asks for it, and it opens nothing by itself


def _device(db, user, **state):
    from app.core.models import Device
    db.add(Device(user_id=user.id, label="Laptop", secret_hash=uuid.uuid4().hex * 2, epoch=1,
                  **{"is_active": True, **state}))
    db.commit()


def test_an_account_with_devices_is_told_they_are_kept(db, told):
    """Mutations: the devices not counted; another account's, a removed, a suspended or a run out one counted:
    caught."""
    from datetime import datetime, timedelta
    alice, bob = _user(db, "alice"), _user(db, "bob")
    _device(db, bob)
    _device(db, alice, is_active=False)
    _device(db, alice, suspended=True)
    _device(db, alice, expires_at=datetime.utcnow() - timedelta(minutes=1))
    api._remind_of_ssh_keys(db, alice)
    assert told == [_alone(alice, "reset")], "none of these syncs"
    _device(db, alice, expires_at=datetime.utcnow() + timedelta(days=1))
    api._remind_of_ssh_keys(db, alice)
    ids, ntype, title, body, target = told[-1]
    assert (ids, ntype, title, target) == ([str(alice.id)], "account_changed", "Your password was reset", "#profile")
    assert body == (RESET + " Your account has 1 registered device. It still syncs the vaults you gave "
                    "it: a new password does not remove a device. If you do not know of one, ask an administrator to "
                    "remove it.")


def test_one_notice_tells_of_keys_and_devices(db, told):
    alice = _user(db, "alice")
    _key(db, alice, "laptop")
    _device(db, alice)
    _device(db, alice)
    api._remind_of_ssh_keys(db, alice)
    ((_ids, _type, title, body, _target),) = told
    assert title == "Your password was reset" and body.startswith(RESET)
    assert api._ssh_key_reminder(db, alice, opening="x")["title"] == "Your account keeps its SSH keys and devices"
    assert "Your account has 1 SSH key. It still signs in to SFTP as you" in body
    assert "Your account also has 2 registered devices. They still sync the vaults you gave them" in body


def test_an_account_with_no_key_is_told_of_the_password_alone(db, told, monkeypatch):
    """In the app, and by email where the account has an address; also when what it keeps cannot be read."""
    carol = _user(db, "carol")
    api._remind_of_ssh_keys(db, carol)
    assert told == [_alone(carol, "reset")]
    assert told.emails == [("sign_in_method_changed", "carol@example.com", "carol", told[0][3])]
    carol.email = None
    db.commit()
    api._remind_of_ssh_keys(db, carol, changed=True)
    assert told[1:] == [_alone(carol, "changed")] and len(told.emails) == 1

    def unread(*_a, **_k):
        raise RuntimeError("the keys cannot be read")
    monkeypatch.setattr(api, "_ssh_key_reminder", unread)
    api._remind_of_ssh_keys(db, carol)
    assert told[2:] == [_alone(carol, "reset")]


def test_the_reminder_goes_by_email_too(db, world, told):  # noqa: F811
    """Whoever else can sign in to the account can dismiss the notice in the app before its owner reads it."""
    ada, alice = _user(db, "ada"), _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")
    api._remind_of_ssh_keys(db, alice)
    _change(db, alice, new_password="Mine-Now-8x!")
    assert [e[:3] for e in told.emails] == [("sign_in_method_changed", "alice@example.com", "alice")] * 2
    assert [e[3] for e in told.emails] == [n[3] for n in told]
    _set_by(db, ada, alice)
    db.commit()
    assert len(told) == 3 and len(told.emails) == 2     # that one is told in the email of the change itself


@pytest.mark.parametrize("keeps", [(), ("a passkey",), ("an SSH key",), ("a device",), ("an SSH key", "a device")])
def test_one_new_password_is_one_email_whoever_set_it(db, world, told, monkeypatch, keeps):  # noqa: F811
    """And that one says what the account keeps too. Mutations: the reminder of a password somebody else set emailed
    as well; the email of the change without what is kept: caught."""
    for name, notice in THE_CHANGES_OWN.items():
        monkeypatch.setattr(api, name, notice)
    ada, alice = _user(db, "ada"), _with_the_old_password(db, "alice")
    ada.role = RoleEnum.ADMIN
    db.commit()
    if "a passkey" in keeps:
        _passkey(db, alice)
    if "an SSH key" in keeps:
        _key(db, alice, "laptop")
    if "a device" in keeps:
        _device(db, alice)

    def told_now():
        bells, emails = list(told), list(told.emails)
        told.clear(), told.emails.clear()
        for bell in bells:
            assert bell[0] == [str(alice.id)]
        for name, words in (("a passkey", "1 passkey"), ("an SSH key", "1 SSH key"),
                            ("a device", "1 registered device")):
            assert (words in emails[0][3]) == (name in keeps)
        return len(bells), len(emails)

    _change(db, alice, new_password="Mine-Now-8x!")
    assert told_now() == (1, 1)
    run_coroutine(api.update_user(user_id=alice.id, user_update=api.UserUpdate(password="Admin-Chosen-8x!"),
                                  current_user=ada, db=db, request=_request()))
    assert told.emails[0][:2] == ("account_changed_by_admin", "alice@example.com") and told.emails[0][3].startswith(
        "An administrator set a new password for your account and signed it out everywhere.")
    assert ["contact your administrators at once" in n[3] for n in told if n[2] == "Your password was changed"] == [True]
    assert told_now() == (2 if keeps else 1, 1)


def test_the_very_same_password_again_is_no_news(db, world, told):  # noqa: F811
    """Nothing changed, so nobody is told. A new one always is, and there is no way to say that it is not to be."""
    alice = _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")
    _change(db, alice, new_password=OLD)
    assert told == [] and told.emails == []
    _change(db, alice, new_password="Mine-Now-8x!")
    assert [n[2] for n in told] == ["Your password was changed"] and len(told.emails) == 1


def test_a_new_password_and_a_new_address_in_one_save_are_told_at_the_address_there_was(db, world, told):
    """Who has somebody's password and changes both at once does not send the email to themselves."""
    alice = _with_the_old_password(db, "alice")
    _change(db, alice, new_password="Mine-Now-8x!", email="elsewhere@example.net")
    db.expire_all()
    assert db.get(User, alice.id).email == "elsewhere@example.net"
    assert [e[1] for e in told.emails] == ["alice@example.com"] * 2          # of the address, and of the password
    assert [t[2] for t in told] == ["Your email address was changed", "Your password was changed"]
    assert told[1] == _alone(alice, "changed")


def test_a_reminder_that_fails_does_not_fail_the_reset(db, monkeypatch):
    alice = _user(db, "alice")
    _key(db, alice, "laptop")

    def broken(*_a, **_k):
        raise RuntimeError("the notices are away")

    monkeypatch.setattr(api, "_notify_users", broken)
    api._remind_of_ssh_keys(db, alice)          # no error reaches the reset


def test_a_reset_by_link_reminds_and_a_refused_one_does_not(db, world, told, monkeypatch):  # noqa: F811
    """The reset route itself: a password too weak and a link used already are refused, and tell nobody anything; the
    reset that sets the password reminds, once the new password is in the database."""
    monkeypatch.setattr(api, "_sessions_turn", lambda db, user_id: None)
    alice = _user(db, "alice")
    _key(db, alice, "laptop")
    token = _link(db, alice, created_by=None, made_by_other=False)

    def weak(_db, _password):
        raise HTTPException(status_code=400, detail="too weak")

    with monkeypatch.context() as refusing:
        refusing.setattr(api, "_validate_password_policy", weak)
        with pytest.raises(HTTPException) as refused:
            _use(db, token)
    assert refused.value.status_code == 400 and told == []

    kept, reminded = [], api._remind_of_ssh_keys

    def remind(session, user, **more):
        kept.append(user.password_hash != "x" and not session.dirty)
        reminded(session, user, **more)

    monkeypatch.setattr(api, "_remind_of_ssh_keys", remind)
    assert _use(db, token) == {"ok": True}
    assert kept == [True] and [notice[2] for notice in told] == ["Your password was reset"]
    with pytest.raises(HTTPException) as used:
        _use(db, token)
    assert used.value.status_code == 404 and len(told) == 1


# --------------------------------------------------------------------------- a change of one's own password

def _with_the_old_password(db, name):
    from app.core.security import hash_password
    user = _user(db, name)
    user.password_hash = hash_password(OLD)
    db.commit()
    return user


def _change(db, user, **fields):
    return run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=OLD, **fields),
                                                request=_request(), current_user=user, db=db))


def test_a_change_of_ones_own_password_is_followed_by_the_reminder(db, world, told):
    alice, bob = _with_the_old_password(db, "alice"), _with_the_old_password(db, "bob")
    _key(db, alice, "laptop")
    _key(db, alice, "server")
    _key(db, bob, "bobs")
    answer = _change(db, alice, new_password="Mine-Now-8x!")
    assert answer.username == "alice"
    ((ids, ntype, title, body, target),) = told
    assert ids == [str(alice.id)] and ntype == "account_changed" and target == "#profile/sftp"
    assert title == "Your password was changed"
    assert body.startswith(CHANGED + " Your account has 2 SSH keys. They still sign in to SFTP as you")
    assert "a new password does not remove an SSH key" in body and "remove any you do not recognise" in body
    assert "reset" not in body


def test_the_reminder_after_a_reset_still_says_reset(db, told):
    alice = _user(db, "alice")
    _key(db, alice, "laptop")
    api._remind_of_ssh_keys(db, alice)
    assert told[-1][3].startswith(RESET + " Your account has 1 SSH key. It still signs in to SFTP")


def test_a_change_that_leaves_the_password_alone_reminds_of_nothing(db, world, told):
    alice = _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")
    _change(db, alice, email="alice.new@example.com")
    _change(db, alice, sftp_enabled=not bool(alice.sftp_enabled))
    assert [t[2] for t in told] == ["Your email address was changed"]


def test_a_change_of_password_of_an_account_with_no_key_is_told_too(db, world, told):
    carol = _with_the_old_password(db, "carol")
    _change(db, carol, new_password="Mine-Now-8x!")
    assert told == [_alone(carol, "changed")]
    assert told.emails == [("sign_in_method_changed", "carol@example.com", "carol", told[0][3])]


def test_a_refused_change_reminds_of_nothing(db, world, told):
    alice = _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api.update_own_account(
            body=api.SelfUpdate(current_password="Not-The-Password-1!", new_password="Mine-Now-8x!"),
            request=_request(), current_user=alice, db=db))
    assert refused.value.status_code == 400 and told == []


def test_a_reminder_that_fails_does_not_fail_the_change(db, world, monkeypatch):
    alice = _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")

    def broken(*_a, **_k):
        raise RuntimeError("the notices are away")

    monkeypatch.setattr(api, "_notify_users", broken)
    assert _change(db, alice, new_password="Mine-Now-8x!").username == "alice"
    from app.core.security import verify_password
    db.expire_all()
    assert verify_password("Mine-Now-8x!", db.get(User, alice.id).password_hash)


# --------------------------------------------------------------------------- a password somebody else set

SET_FOR_YOU = "A new password was set for your account. "


def _set_by(db, actor, target, **more):
    return api._apply_credential_change(db, cc.PASSWORD, target, {"password_hash": "h"},
                                        actor_id=actor.id if actor is not None else None,
                                        actor_name=actor.username if actor is not None else cc.HOST_OPERATOR, **more)


def test_a_password_an_administrator_sets_through_the_edit_route_is_followed_by_the_reminder(db, world, told):
    ada, bob = _user(db, "ada"), _with_the_old_password(db, "bob")
    ada.role = RoleEnum.ADMIN
    db.commit()
    _key(db, bob, "laptop")
    _key(db, ada, "adas")                      # the administrator's own key is not counted, and ada is told nothing
    run_coroutine(api.update_user(user_id=bob.id, user_update=api.UserUpdate(password="Admin-Chosen-8x!"),
                                  current_user=ada, db=db, request=_request()))
    reminders = [n for n in told if n[2] == "Your account keeps its SSH keys"]
    ((ids, ntype, _title, body, target),) = reminders
    assert ids == [str(bob.id)] and ntype == "account_changed" and target == "#profile/sftp"
    assert body.startswith(SET_FOR_YOU + "Your account has 1 SSH key. It still signs in to SFTP as you")
    assert "remove any you do not recognise" in body and "reset" not in body and "changed" not in body


def test_the_reminder_waits_for_the_commit_and_a_change_rolled_back_tells_nobody(db, world, told):
    ada, bob = _user(db, "ada"), _user(db, "bob")
    _key(db, bob, "laptop")
    _key(db, bob, "server")
    _set_by(db, ada, bob)
    assert told == []                          # the change is not committed yet
    db.rollback()
    db.commit()
    assert told == []                          # and never was
    _set_by(db, ada, bob)
    db.commit()
    ((ids, _ntype, _title, body, _target),) = told
    assert ids == [str(bob.id)] and body.startswith(SET_FOR_YOU + "Your account has 2 SSH keys. They still sign")
    db.commit()
    assert len(told) == 1                      # once


def test_a_password_the_servers_operator_sets_is_followed_by_the_reminder(db, world, told):
    bob = _user(db, "bob")
    _key(db, bob, "laptop")
    _set_by(db, None, bob)
    db.commit()
    assert [(n[0], n[3].startswith(SET_FOR_YOU)) for n in told] == [([str(bob.id)], True)]


def test_a_password_set_for_an_account_with_no_key_reminds_of_nothing(db, world, told):
    """That it was changed, and by whom, is its own notice (test_account_change_notices.py)."""
    ada, carol = _user(db, "ada"), _user(db, "carol")
    _key(db, ada, "adas")
    _set_by(db, ada, carol)
    db.commit()
    assert told == []


def test_an_administrators_own_password_through_their_route_is_not_one_somebody_else_set(db, world, told):
    """Their own change is theirs: the reminder for a password somebody else set is not sent for it."""
    ada = _user(db, "ada")
    _key(db, ada, "adas")
    _set_by(db, ada, ada, for_someone_else=False)
    db.commit()
    assert told == []


def test_a_reminder_that_cannot_be_made_does_not_refuse_the_change(db, world, told, monkeypatch):
    ada, bob = _user(db, "ada"), _user(db, "bob")
    _key(db, bob, "laptop")

    def broken(*_a, **_k):
        raise RuntimeError("the keys cannot be counted")

    monkeypatch.setattr(api, "_ssh_key_reminder", broken)
    _set_by(db, ada, bob)
    db.commit()
    db.expire_all()
    assert db.get(User, bob.id).password_hash == "h" and told == []


def test_a_reminder_that_cannot_be_delivered_does_not_undo_the_change(db, world, monkeypatch):
    ada, bob = _user(db, "ada"), _user(db, "bob")
    _key(db, bob, "laptop")

    def broken(*_a, **_k):
        raise RuntimeError("the notices are away")

    monkeypatch.setattr(api, "_notify_users", broken)
    _set_by(db, ada, bob)
    db.commit()
    db.expire_all()
    assert db.get(User, bob.id).password_hash == "h"


def test_the_administrators_dialog_says_the_keys_stay_and_where_to_remove_them():
    page = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")
    dialog = page[page.index('<div id="change-password-modal"'):page.index('<!-- Step-up confirmation')]
    note = re.search(r'<p id="change-password-keys-note" class="form-help">(.*?)</p>', dialog, re.S)
    assert note, "the dialog has no note about SSH keys"
    said = " ".join(note.group(1).split())
    assert "signs this person out everywhere" in said
    assert "Their SSH keys stay valid and still sign in to SFTP" in said
    assert "in their row under Users, SSH keys" in said
    assert "Their passkeys stay valid too, unless you also remove them below." in said
    # Inside the form, above the fields, and shown: not the hidden note the dialog fills for some accounts.
    assert dialog.index('id="change-password-keys-note"') < dialog.index('id="change-password-new"')
    assert "hidden" not in note.group(0) and "display" not in note.group(0)

