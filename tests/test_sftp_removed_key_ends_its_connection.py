"""What an SFTP connection is held to after it opened: the key or the password that made it, and the session it
runs under.

A connection an SSH key opened goes no further once the key is removed from the account: every operation
asks for the key again, as it asks whether the account is still active. One a password opened goes no further once
signing in there with the password is switched off, and it is the password's whatever key the client offered before
it (the library asks about a key before any signature, and the server noted the key then). And a download under way
asks now and then whether its session still stands, so an ended session stops it even when the signal that closes the
connection did not arrive. Offline, on the SQLite copy of the model.
"""
import contextlib
import os
import types
import uuid

import paramiko
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core.models import RoleEnum, User, UserSSHKey  # noqa: E402
from app.sftp import sftp_server as S  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _user(db, name):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=RoleEnum.USER, is_active=True,
                is_locked=False)
    db.add(user)
    db.commit()
    return user


def _key(db, user, name="laptop"):
    key = UserSSHKey(id=uuid.uuid4(), user_id=user.id, name=name, key_type="ssh-ed25519",
                     public_key=f"ssh-ed25519 {name}", fingerprint=f"SHA256:{name}")
    db.add(key)
    db.commit()
    return key


@pytest.fixture
def no_other_rule(monkeypatch):
    """Nothing else ends the connection: no temporary-credential policy, no single sign-on deadline."""
    from app.services import sso_freshness
    monkeypatch.setattr(S, "_user_requires_temp_cred_for_sftp", lambda db, user, **kw: False)
    monkeypatch.setattr(sso_freshness, "closes_a_connection", lambda db, user, by_password: False)


def _principal(db, user, *, key=None, temporary=False):
    made_by = types.SimpleNamespace(_is_temp_session=temporary)
    server = types.SimpleNamespace(user_id=user.id, user=made_by, _key_id=key, client_address="203.0.113.9")
    handler = types.SimpleNamespace(server=server, _SCOPE_ATTRS=("_is_temp_session",))
    return S.SFTPServerInterface._load_principal(handler, db)


def test_a_removed_key_ends_the_connection_it_opened(db, no_other_rule):
    alice = _user(db, "alice")
    laptop, server = _key(db, alice, "laptop"), _key(db, alice, "server")
    assert _principal(db, alice, key=laptop.id).id == alice.id
    assert _principal(db, alice, key=server.id).id == alice.id
    db.delete(laptop)
    db.commit()
    # The laptop's connection stops at its next operation; the other key's goes on, and so does a password's.
    assert _principal(db, alice, key=laptop.id) is None
    assert _principal(db, alice, key=server.id).id == alice.id
    assert _principal(db, alice).id == alice.id


def test_a_key_of_another_account_holds_no_connection_open(db, no_other_rule):
    """The key is asked for on the account the connection signed in as: one that exists on another account
    does not stand in for it."""
    alice, bob = _user(db, "alice"), _user(db, "bob")
    bobs = _key(db, bob, "bobs")
    assert _principal(db, alice, key=bobs.id) is None
    assert _principal(db, bob, key=bobs.id).id == bob.id


def test_a_temporary_credential_is_not_asked_for_a_key(db, no_other_rule):
    alice = _user(db, "alice")
    assert _principal(db, alice, key=uuid.uuid4(), temporary=True).id == alice.id


def test_the_password_switched_off_ends_the_connection_it_opened(db, no_other_rule):
    """Signing in to SFTP with the password was switched off while a connection it had opened was in use: a new sign-in
    was refused and the open connection went on, now that one in use is never idle, for up to 31 days. Mutation: the
    switch not asked for at an operation: the connection goes on."""
    alice = _user(db, "alice")
    laptop = _key(db, alice)
    assert _principal(db, alice).id == alice.id
    alice.sftp_password_auth = False
    db.commit()
    assert _principal(db, alice) is None
    # A key's connection and a temporary credential's were not opened by that password.
    assert _principal(db, alice, key=laptop.id).id == alice.id
    assert _principal(db, alice, temporary=True).id == alice.id
    alice.sftp_password_auth = True
    db.commit()
    assert _principal(db, alice).id == alice.id


# --------------------------------------------------------------------------- a password's connection is the password's

class _Audit:
    def __init__(self, db):
        pass

    def log_login_success(self, *a, **k):
        pass

    def log_login_failure(self, *a, **k):
        pass


@pytest.mark.parametrize("username", ["alice", "temp_alice_1"])
def test_a_password_sign_in_forgets_the_key_offered_before_it(monkeypatch, username):
    account = types.SimpleNamespace(id=uuid.uuid4(), username="alice", sftp_enabled=True, sftp_password_auth=True)

    class _Auth:
        def __init__(self, db):
            pass

        def authenticate_user(self, name, password, ip, **kw):
            return account, "session-token"

        def authenticate_temporary_credential(self, **kw):
            return account, "session-token"

    monkeypatch.setattr(S, "get_db_context", lambda: contextlib.nullcontext(object()))
    monkeypatch.setattr(S, "AuthService", _Auth)
    monkeypatch.setattr(S, "AuditLogger", _Audit)
    monkeypatch.setattr(S, "_user_requires_temp_cred_for_sftp", lambda db, user, **kw: False)
    server = S.SFTPServer("203.0.113.9")
    server._key_id = uuid.uuid4()        # as the unsigned question about a key leaves it
    assert server.check_auth_password(username, "right-password") == paramiko.AUTH_SUCCESSFUL
    assert server.session_token == "session-token" and server._key_id is None


# --------------------------------------------------------------------------- a download under way

class _Reader:
    size = 1024

    def read(self, offset, length):
        return b"x" * min(length, self.size - offset)


class _Session:
    """The interface of the handle's session: says whether the session and its account still stand."""

    def __init__(self):
        self.valid, self.account, self.asked = True, object(), 0

    def _check_session_valid(self):
        self.asked += 1
        return self.valid

    def _load_principal(self, db):
        return self.account


def _download(monkeypatch):
    monkeypatch.setattr(S, "get_db_context", lambda: contextlib.nullcontext(object()))
    handle = S.VaultSFTPHandle(flags=os.O_RDONLY)
    handle.reader, handle.file_id, handle._interface = _Reader(), "file", _Session()
    return handle, handle._interface


def _later(handle):
    """Move the handle's last check back past the time it waits before asking again."""
    handle._session_checked_at -= handle.SESSION_RECHECK_SECONDS + 1


def test_a_download_reads_on_without_asking_at_every_read(monkeypatch):
    handle, session = _download(monkeypatch)
    for _ in range(50):
        assert handle.read(0, 10) == b"x" * 10
    assert session.asked == 0          # the open asked; within the wait nothing asks again


def test_a_download_stops_once_its_session_is_ended(monkeypatch):
    handle, session = _download(monkeypatch)
    _later(handle)
    assert handle.read(0, 10) == b"x" * 10 and session.asked == 1        # asked, and it stands
    session.valid = False
    assert handle.read(0, 10) == b"x" * 10 and session.asked == 1        # within the wait: not asked again
    _later(handle)
    assert handle.read(0, 10) == paramiko.SFTP_PERMISSION_DENIED
    # A refusal is not kept: every read after it asks, and is refused while the session is ended.
    assert handle.read(0, 10) == paramiko.SFTP_PERMISSION_DENIED and session.asked == 3


def test_a_download_stops_once_its_account_or_its_key_is_gone(monkeypatch):
    """The session's row still stands, and what the operations ask of the account does not (locked, SFTP turned
    off, the key removed): _load_principal answers None."""
    handle, session = _download(monkeypatch)
    session.account = None
    _later(handle)
    assert handle.read(0, 10) == paramiko.SFTP_PERMISSION_DENIED


def test_a_check_that_cannot_run_refuses_the_read(monkeypatch):
    handle, session = _download(monkeypatch)

    def broken():
        raise RuntimeError("the database is away")

    session._check_session_valid = broken
    _later(handle)
    assert handle.read(0, 10) == paramiko.SFTP_PERMISSION_DENIED


def test_a_handle_with_no_session_to_ask_reads(monkeypatch):
    """A handle made outside a session (a test's) has nothing to ask and reads; the server's own opens always
    name their session (_open_read)."""
    handle = S.VaultSFTPHandle(flags=os.O_RDONLY)
    handle.reader = _Reader()
    _later(handle)
    assert handle.read(0, 10) == b"x" * 10


def test_a_download_opened_by_the_server_names_its_session():
    import inspect
    opened = inspect.getsource(S.SFTPServerInterface._open_read)
    assert "handle._interface = self" in opened


@pytest.mark.parametrize("stands", [True, False])
def test_an_upload_whose_session_is_over_stores_nothing_at_its_end(monkeypatch, stands):
    """An upload's writes ask nothing; its end does, before anything is stored: the check both kinds of upload make
    there answers None (do not store) once the session is over, or the account or its key is gone."""
    reached = []

    class _Vaults:
        def __init__(self, *_a):
            pass

        def get_vault(self, *_a, **_k):
            reached.append("vault")
            raise PermissionError("far enough")

    monkeypatch.setattr(S, "VaultService", _Vaults)
    monkeypatch.setattr(S, "PermissionService", lambda db: None)
    said = []
    monkeypatch.setattr(S, "safe_event", lambda name, *_a, **_k: said.append(name))
    for principal, session in ((object(), stands), (None, True)):
        handler = types.SimpleNamespace(_load_principal=lambda db, p=principal: p,
                                        _check_session_valid=lambda ok=session: ok)
        assert S.SFTPServerInterface._authorize_upload_persist(handler, None, uuid.uuid4(), None, 1) is None
    assert reached == (["vault"] if stands else [])
    assert said[-1] == "upload.aborted.principal-invalid"
