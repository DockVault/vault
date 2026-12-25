"""An owner's anonymous links stop when an administrator locks or deactivates the owner, or when the owner's
account does not include public links, and only then.

Note links, public file links and upload links are used with no login: whoever holds the token uses
it. Each one is published on its owner's behalf, so it must stop the moment an administrator locks or
deactivates that owner, and answer exactly as a missing link does.

Before this, file and upload links compared only the lock's expiry. An administrator's lock has no
expiry, so an admin-locked owner's links kept serving files and accepting uploads. A note link never
looked at its owner at all, so a lock and a deactivation both left it serving the note. All three
now go through one check, _link_owner_if_live.

That check does NOT count the automatic lock that wrong passwords arm, which has an end time. Anyone
who knows a username can arm it, again and again, so counting it would let a stranger take every link
of that user down. An administrator's lock has no end time; so does the automatic lock on a deployment
whose lockout duration is 0, which then holds until an administrator clears it and counts as theirs.

These tests drive the real resolvers and the real note-link redeem handler against a stand-in
database, one owner state at a time. test_link_owner_state_live.py does the same against a running
deployment. An account's own answer on public links (app/core/account_limits.py) is one more state;
tests/test_account_entitlements.py runs it against a real database, the deployment's default with it.
"""
import types
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit


class _Query:
    def __init__(self, result):
        self._result = result

    def filter(self, *args, **kwargs):
        return self

    def options(self, *args):
        return self

    def scalar(self):               # how long a note's texts are
        return 0

    def first(self):
        return self._result


class _FakeDB:
    """Answers db.query(Model)...first() from a {Model: row} map. Writes are accepted and dropped,
    so the audit rows the handlers write (best-effort) cost nothing here."""

    def __init__(self, rows):
        self.rows = rows

    def query(self, model, *more):
        return _Query(self.rows.get(model))

    def execute(self, *args, **kwargs):
        return types.SimpleNamespace(rowcount=1)

    def add(self, obj):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass


def _owner(**state):
    fields = dict(id=uuid.uuid4(), is_active=True, is_locked=False, locked_until=None)
    fields.update(state)
    return types.SimpleNamespace(**fields)


# name -> (owner fields, may the owner's links serve?)
OWNER_STATES = {
    "active": ({}, True),
    "admin_locked": ({"is_locked": True, "locked_until": None}, False),
    # The automatic lock armed by wrong passwords: a stranger can arm it, so it must not stop links.
    "login_locked": ({"is_locked": True, "locked_until": datetime.utcnow() + timedelta(hours=1)}, True),
    "login_lock_expired": ({"is_locked": True,
                            "locked_until": datetime.utcnow() - timedelta(minutes=1)}, True),
    "deactivated": ({"is_active": False}, False),
    "deactivated_and_login_locked": ({"is_active": False, "is_locked": True,
                                      "locked_until": datetime.utcnow() + timedelta(hours=1)}, False),
    # The account's own answer on public links: off stops them, on (or none: the deployment's default, on here)
    # leaves them.
    "public_links_not_included": ({"public_links_entitled": False}, False),
    "public_links_included": ({"public_links_entitled": True}, True),
}


@pytest.mark.parametrize("state", sorted(OWNER_STATES))
def test_the_owner_check_counts_only_an_administrators_lock(state):
    fields, serves = OWNER_STATES[state]
    owner = _owner(**fields)
    got = S._link_owner_if_live(_FakeDB({S.User: owner}), owner.id)
    assert (got is owner) if serves else (got is None), state


def test_a_missing_owner_is_not_live():
    assert S._link_owner_if_live(_FakeDB({}), uuid.uuid4()) is None


@pytest.mark.parametrize("state", sorted(OWNER_STATES))
def test_an_upload_link_follows_its_owner(state):
    fields, serves = OWNER_STATES[state]
    owner = _owner(**fields)
    vault = types.SimpleNamespace(id=uuid.uuid4(), type="standard")
    receiver = types.SimpleNamespace(vault_id=vault.id, owner_id=owner.id)
    got = S._receiver_resolve_live(_FakeDB({S.Vault: vault, S.User: owner}), receiver)
    assert (got == (vault, owner)) if serves else (got is None), state


@pytest.fixture
def upload_page(monkeypatch):
    """Call the real GET /receivers/{token}/page handler with the rate limiter and the feature switch out
    of the way, for a link of `owner` into `vault` (None: the drop vault is gone)."""
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.10")
    monkeypatch.setattr(S.receiver_policy, "public_receivers_enabled", lambda blob: True)

    def page(owner, vault="standard", secret_kind="none", message="Send the signed pages."):
        token = "tok-" + uuid.uuid4().hex
        rows = {S.User: owner}
        if vault is not None:
            rows[S.Vault] = types.SimpleNamespace(id=uuid.uuid4(), type=vault)
        rows[S.Receiver] = types.SimpleNamespace(
            id=uuid.uuid4(), token_hash=S._receiver_token_hash(token), owner_id=owner.id,
            vault_id=rows[S.Vault].id if vault is not None else uuid.uuid4(),
            revoked=False, expires_at=None, max_uploads=None, upload_count=0, paused=False,
            secret_kind=secret_kind, message=message)
        return run_coroutine(S.receiver_upload_page_info(token, None, _FakeDB(rows)))

    return page


@pytest.mark.parametrize("state", sorted(OWNER_STATES))
def test_an_upload_links_page_follows_its_owner(state, upload_page):
    """The page route is asked before anything is sent, so it must answer as the upload itself would: a
    missing link's 404 for a locked or deactivated owner, and nothing (not even a code prompt) that says
    the link is still there."""
    fields, serves = OWNER_STATES[state]
    owner = _owner(**fields)
    if serves:
        assert upload_page(owner)["secret_kind"] == "none"
        return
    with pytest.raises(HTTPException) as refused:
        upload_page(owner, secret_kind="pin")
    assert refused.value.status_code == 404
    assert refused.value.detail == "This upload link is not available.", "must read exactly as a missing link"


def test_an_upload_links_page_is_gone_with_its_drop_vault(upload_page):
    with pytest.raises(HTTPException) as refused:
        upload_page(_owner(), vault=None)
    assert refused.value.status_code == 404
    with pytest.raises(HTTPException) as refused:
        upload_page(_owner(), vault="zero_knowledge")
    assert refused.value.status_code == 404


def test_a_protected_upload_links_page_keeps_the_message_behind_the_code(upload_page):
    """As the public file and note pages do: the owner's message is for whoever has the code, and the
    session open returns it once the code is accepted. A link without a code shows it at once."""
    plain = upload_page(_owner(), secret_kind="none")
    assert plain["message"] == "Send the signed pages." and plain["secret_kind"] == "none"
    for kind in ("pin", "password"):
        guarded = upload_page(_owner(), secret_kind=kind)
        assert guarded["secret_kind"] == kind
        assert guarded["message"] is None, kind
        # "terminal" is the vault's own switch, the same for every link of it.
        assert set(guarded) == {"brand", "message", "secret_kind", "terminal"}, "nothing else leaks past the code"


@pytest.mark.parametrize("state", sorted(OWNER_STATES))
def test_a_file_link_follows_its_owner(state, monkeypatch):
    class _Allowed:
        def __init__(self, db):
            pass

        def can_access_vault(self, *args, **kwargs):
            return True

    # The owner still reads the vault in every state, so only the owner's account decides.
    monkeypatch.setattr(S, "PermissionService", _Allowed)
    fields, serves = OWNER_STATES[state]
    owner = _owner(**fields)
    vault = types.SimpleNamespace(id=uuid.uuid4(), type="standard", password_hash=None)
    link = types.SimpleNamespace(vault_id=vault.id, owner_id=owner.id)
    got = S._publiclink_resolve_live(_FakeDB({S.Vault: vault, S.User: owner}), link)
    assert (got == (vault, owner)) if serves else (got is None), state


@pytest.fixture
def note_redeem(monkeypatch):
    """Call the real redeem handler with the rate limiter and the feature switch out of the way."""
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.10")
    monkeypatch.setattr(S.note_link_policy, "public_note_links_enabled", lambda blob: True)

    def redeem(owner, secret_kind="none"):
        token = "tok-" + uuid.uuid4().hex
        link = types.SimpleNamespace(
            id=uuid.uuid4(), token_hash=S._notelink_token_hash(token), owner_id=owner.id,
            revoked=False, expires_at=None, max_uses=None, use_count=0, secret_kind=secret_kind,
            password_hash=None, title_snapshot="T", body_snapshot="the note", encrypted=False)
        db = _FakeDB({S.NoteLink: link, S.User: owner})
        return run_coroutine(S.redeem_note_link(token, S.NoteLinkRedeem(), None, db))

    return redeem


@pytest.mark.parametrize("state", sorted(OWNER_STATES))
def test_a_note_link_follows_its_owner(state, note_redeem):
    fields, serves = OWNER_STATES[state]
    owner = _owner(**fields)
    if serves:
        assert note_redeem(owner)["body"] == "the note"
        return
    with pytest.raises(HTTPException) as refused:
        note_redeem(owner)
    assert refused.value.status_code == 404
    assert refused.value.detail == "This link is not available.", "must read exactly as a missing link"


def test_a_protected_note_link_of_a_locked_owner_does_not_ask_for_its_secret(note_redeem):
    """Checked before the secret prompt. A 401 asking for the PIN would tell a token holder that
    the link is still alive; a missing link never asks."""
    with pytest.raises(HTTPException) as refused:
        note_redeem(_owner(is_locked=True, locked_until=None), secret_kind="pin")
    assert refused.value.status_code == 404
