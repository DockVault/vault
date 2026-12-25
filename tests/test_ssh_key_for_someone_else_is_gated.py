"""Adding an SSH key to someone else's account takes the USER_MANAGE permission and the
admin.user.manage step-up, like the other four credential changes, offline; removing one there takes the
same; and adding your own takes your password again.

A key signs in to SFTP as the account it is on. Setting someone's password, sending them a reset link,
resetting their second factor and changing their email all ask for both; adding a key was the one
credential change that asked for neither. Adding your OWN key is not an administrator's action and
asks for neither of those: it asks for the step-up of its own (account.ssh_key.add: the password, and
any second factor the account has enrolled), since a key outlives a change of password and a sign-out of
every session, and a session somebody else holds must not be enough to add one. Removing your own key
asks for nothing. test_api_second_factor_admin_routes.py drives the step-up on a running stack."""
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import endpoint_permissions  # noqa: E402

pytestmark = pytest.mark.unit


class _Parsed(Exception):
    """Raised by the stand-in key parser: the route got past its gates."""


@pytest.fixture
def gates(monkeypatch):
    seen = []

    def permission(db, user, group, kwargs=None):
        seen.append(("permission", group))

    def step_up(db, user, request, action):
        seen.append(("step_up", action))
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": action})

    def parse(_key):
        raise _Parsed()

    def own_step_up(db, user, request):
        seen.append(("own_step_up", api._own_ssh_key_step_up.action))
        raise HTTPException(status_code=403, detail={"second_factor_required": True,
                                                     "action": api._own_ssh_key_step_up.action})

    own_step_up.action = api._own_ssh_key_step_up.action
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", permission)
    monkeypatch.setattr(api, "_enforce_step_up", step_up)
    monkeypatch.setattr(api, "_own_ssh_key_step_up", own_step_up)
    monkeypatch.setattr(api, "_parse_ssh_public_key", parse)
    return seen


def _add(monkeypatch, caller_id, target_id, db=None):
    monkeypatch.setattr(api, "_ssh_key_target_user", lambda uid, cu, db, write=False: SimpleNamespace(id=target_id))
    caller = SimpleNamespace(id=caller_id, username="alice", role=api.RoleEnum.ADMIN)
    body = api.SSHKeyCreate(name="laptop", public_key="ssh-ed25519 AAAA")
    return run_coroutine(api.add_ssh_key(user_id=target_id, body=body, request=SimpleNamespace(headers={}),
                                         current_user=caller, db=db))


def test_a_key_for_someone_else_needs_the_permission_and_the_step_up(monkeypatch, gates):
    with pytest.raises(HTTPException) as refused:
        _add(monkeypatch, uuid.uuid4(), uuid.uuid4())
    assert refused.value.status_code == 403
    assert gates == [("permission", "USER_MANAGE"), ("step_up", "admin.user.manage")]


def test_your_own_key_needs_your_password_again_and_no_administrators_gate(monkeypatch, gates):
    me = uuid.uuid4()
    monkeypatch.setattr(api, "_parse_ssh_public_key", lambda _key: ("ssh-ed25519", "ssh-ed25519 AAAA", "SHA256:a"))
    with pytest.raises(HTTPException) as refused:
        _add(monkeypatch, me, me, db=_NoKey())
    assert refused.value.status_code == 403
    assert refused.value.detail["action"] == "account.ssh_key.add"
    assert gates == [("own_step_up", "account.ssh_key.add")]


def test_nobody_types_a_password_for_a_key_of_their_own_that_is_refused(monkeypatch, gates):
    """A key that cannot be read, and one the account has already, are refused before the password is asked. For
    someone else's account the permission and the step-up come first: whoever lacks them learns nothing of its keys."""
    me = uuid.uuid4()
    with pytest.raises(_Parsed):
        _add(monkeypatch, me, me)
    monkeypatch.setattr(api, "_parse_ssh_public_key", lambda _key: ("ssh-ed25519", "ssh-ed25519 AAAA", "SHA256:a"))
    has_it = _NoKey()
    has_it.first = lambda: SimpleNamespace(fingerprint="SHA256:a")
    with pytest.raises(HTTPException) as refused:
        _add(monkeypatch, me, me, db=has_it)
    assert refused.value.status_code == 409 and gates == []


def test_the_step_up_of_your_own_key_is_fixed_and_guarded():
    """No toggle of the matrix switches it off: it is a fixed step-up, asking every time for the password (or what
    an account with none can give) and any second factor the account has enrolled, or for a passkey that could sign the
    person in alone, and a route guards it (the boot contract's check)."""
    from app.core import fixed_step_up
    from app.core import second_factor_actions as acts
    from app.core import second_factor_policy as pol

    assert acts.OWN_SSH_KEY_ADD == "account.ssh_key.add"
    assert acts.fixed_policy(acts.OWN_SSH_KEY_ADD) == pol.POLICY_PERSON
    assert acts.OWN_SSH_KEY_ADD not in acts.ACTION_KEYS
    assert acts.OWN_SSH_KEY_ADD in fixed_step_up.GUARDED
    assert api._own_ssh_key_step_up.action == acts.OWN_SSH_KEY_ADD


class _NoKey:
    """A database with no SSH key in it: a removal that got past its gates answers 404."""

    def query(self, *_a):
        return self

    def filter(self, *_a):
        return self

    def first(self):
        return None


def _remove(monkeypatch, caller_id, target_id):
    monkeypatch.setattr(api, "_ssh_key_target_user", lambda uid, cu, db, write=False: SimpleNamespace(id=target_id))
    caller = SimpleNamespace(id=caller_id, username="alice", role=api.RoleEnum.ADMIN)
    return run_coroutine(api.delete_ssh_key(user_id=target_id, key_id=uuid.uuid4(),
                                            request=SimpleNamespace(headers={}), current_user=caller, db=_NoKey()))


def test_removing_a_key_from_someone_else_needs_the_permission_and_the_step_up(monkeypatch, gates):
    with pytest.raises(HTTPException) as refused:
        _remove(monkeypatch, uuid.uuid4(), uuid.uuid4())
    assert refused.value.status_code == 403
    assert gates == [("permission", "USER_MANAGE"), ("step_up", "admin.user.manage")]


def test_removing_your_own_key_needs_nothing(monkeypatch, gates):
    me = uuid.uuid4()
    with pytest.raises(HTTPException) as gone:
        _remove(monkeypatch, me, me)
    assert gone.value.status_code == 404      # past every gate, to a key that is not there
    assert gates == []
