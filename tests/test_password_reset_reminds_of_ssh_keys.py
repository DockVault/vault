"""After a password reset by link, and after a change of one's own password, the account is told of the SSH keys
it keeps.

A new password ends the account's sessions and leaves its SSH keys, and a key signs in to SFTP without the
password. Someone who set a new one because another person may have had the account is told the keys are
there and where to look at them; an account with no key is told nothing. Offline, on the SQLite copy of
the model.
"""
import inspect
import uuid

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_password_origin import OLD, _request, world  # noqa: E402,F401  (world is a fixture, used by name)

from app.api import api_server as api  # noqa: E402
from app.core.models import RoleEnum, User, UserSSHKey  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture
def told(monkeypatch):
    notices = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        notices.append((list(ids), ntype, title, body, target)) or list(ids))
    return notices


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


def test_an_account_with_keys_is_told_they_are_kept(db, told):
    alice, bob = _user(db, "alice"), _user(db, "bob")
    _key(db, alice, "laptop")
    _key(db, bob, "bobs")                      # another account's key is not counted
    api._remind_of_ssh_keys(db, alice)
    ((ids, ntype, title, body, target),) = told
    assert ids == [str(alice.id)] and ntype == "account_changed" and target == "#profile"
    assert title == "Your account keeps its SSH keys"
    assert "Your account has 1 SSH key. It still signs in to SFTP as you" in body
    assert "a new password does not remove an SSH key" in body and "remove any you do not recognise" in body
    _key(db, alice, "server")
    api._remind_of_ssh_keys(db, alice)
    assert "Your account has 2 SSH keys. They still sign in to SFTP as you" in told[-1][3]


def test_an_account_with_no_key_is_told_nothing(db, told):
    api._remind_of_ssh_keys(db, _user(db, "carol"))
    assert told == []


def test_a_reminder_that_fails_does_not_fail_the_reset(db, monkeypatch):
    alice = _user(db, "alice")
    _key(db, alice, "laptop")

    def broken(*_a, **_k):
        raise RuntimeError("the notices are away")

    monkeypatch.setattr(api, "_notify_users", broken)
    api._remind_of_ssh_keys(db, alice)          # no error reaches the reset


def test_the_reset_reminds_after_the_password_is_set():
    reset = inspect.getsource(api.do_reset)
    assert reset.index("db.commit()") < reset.index("_remind_of_ssh_keys(db, user)") < reset.rindex('return {"ok": True}')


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
    assert ids == [str(alice.id)] and ntype == "account_changed" and target == "#profile"
    assert title == "Your account keeps its SSH keys"
    assert body.startswith("Your password was changed. Your account has 2 SSH keys. They still sign in to SFTP as you")
    assert "a new password does not remove an SSH key" in body and "remove any you do not recognise" in body
    assert "reset" not in body


def test_the_reminder_after_a_reset_still_says_reset(db, told):
    alice = _user(db, "alice")
    _key(db, alice, "laptop")
    api._remind_of_ssh_keys(db, alice)
    assert told[-1][3].startswith("Your password was reset. Your account has 1 SSH key. It still signs in to SFTP")


def test_a_change_that_leaves_the_password_alone_reminds_of_nothing(db, world, told):
    alice = _with_the_old_password(db, "alice")
    _key(db, alice, "laptop")
    _change(db, alice, email="alice.new@example.com")
    _change(db, alice, sftp_enabled=not bool(alice.sftp_enabled))
    assert told == []


def test_a_change_of_password_of_an_account_with_no_key_reminds_of_nothing(db, world, told):
    _change(db, _with_the_old_password(db, "carol"), new_password="Mine-Now-8x!")
    assert told == []


def test_a_refused_change_reminds_of_nothing(db, world, told):
    from fastapi import HTTPException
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
