"""A held credential change is applied once, however many administrators approve it at the same moment,
offline on a real database.

Approving a held reset link mints the link, and minting commits on its own, part-way through the
approval. That released the request's row lock while the request still read "held", so a second approval
waiting on the lock went on to apply the change again: a second link, a second approval record. The
approval now claims the request in one guarded statement before anything is applied.
test_credential_change_rule_live.py races two approvals on a running stack."""
import tempfile
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core.models import AdminGrant, AuditLog, CredentialChange, RoleEnum, User  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def factory():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'approve.db'}")
        for model in (User, CredentialChange, AuditLog, AdminGrant):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


@pytest.fixture
def applied(monkeypatch):
    """Each application of a change, recorded. It commits part-way, as minting a reset link does."""
    out = []

    def apply(db, kind, target, payload, **_kw):
        out.append((kind, dict(payload)))
        db.commit()
        return {"reset_link": f"https://vault.example.com/?reset=link-{len(out)}", "expires_in_minutes": 30}

    monkeypatch.setattr(api, "_apply_credential_change", apply)
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: None)
    return out


def _setup(factory):
    s = factory()
    names = ("alice", "bob", "dave")
    admins = [User(username=n, password_hash="x", role=RoleEnum.ADMIN, is_active=True, is_locked=False)
              for n in names]
    carol = User(username="carol", password_hash="x", role=RoleEnum.USER, is_active=True, is_locked=False)
    s.add_all(admins + [carol])
    s.commit()
    held = cc.hold(s, kind=cc.RESET_LINK, target_id=carol.id, requester_id=admins[0].id,
                   requester_name="alice", summary="s", payload={"delivery": "copy"})
    s.commit()
    ids = (held.id, carol.id, admins[1].id, admins[2].id)
    s.close()
    return ids


def test_two_approvals_at_once_apply_the_change_once(factory, applied):
    change_id, carol_id, bob_id, dave_id = _setup(factory)
    first, second = factory(), factory()
    try:
        # Both administrators have read the request while it was held.
        loaded = []
        for s, approver_id in ((first, bob_id), (second, dave_id)):
            loaded.append((s.get(CredentialChange, change_id), s.get(User, carol_id), s.get(User, approver_id)))
        (c1, t1, bob), (c2, t2, dave) = loaded
        assert c1.status == c2.status == cc.HELD

        result = api._approve_credential_change(first, c1, t1, approver=bob)
        assert result["reset_link"].endswith("link-1")
        with pytest.raises(HTTPException) as refused:
            api._approve_credential_change(second, c2, t2, approver=dave)
        assert refused.value.status_code == 409
    finally:
        first.close()
        second.close()

    assert applied == [(cc.RESET_LINK, {"delivery": "copy"})]
    check = factory()
    try:
        row = check.get(CredentialChange, change_id)
        # What the request would have set is not kept: only the address the account had when it was applied
        # (none here), where the code that releases its encryption key goes during the hold.
        assert (row.status, row.decided_by_name, row.payload) == (cc.APPROVED, "bob", {"email_at_change": None})
        approvals = check.query(AuditLog).filter(AuditLog.action == "credential_change_approved").all()
        assert len(approvals) == 1
    finally:
        check.close()


def test_a_change_refused_while_applying_leaves_the_request_held(factory, monkeypatch):
    # The host tool's session commits whatever is left when it ends, so a refusal must roll the claim back.
    change_id, carol_id, bob_id, _dave = _setup(factory)

    def refuse(*_a, **_k):
        raise HTTPException(status_code=400, detail="That email address is already in use.")

    monkeypatch.setattr(api, "_apply_credential_change", refuse)
    s = factory()
    try:
        with pytest.raises(HTTPException):
            api._approve_credential_change(s, s.get(CredentialChange, change_id), s.get(User, carol_id),
                                           approver=s.get(User, bob_id))
        s.commit()
        assert s.get(CredentialChange, change_id).status == cc.HELD
    finally:
        s.close()


def test_an_approved_passkey_removal_names_the_passkey_in_its_record(factory, applied, monkeypatch):
    # A removal held under the two-person rule and approved later writes no passkey_admin_removed row: its
    # approval's record is the one an administrator finds, so it names the passkey that was removed.
    s = factory()
    try:
        alice, bob = (User(username=n, password_hash="x", role=RoleEnum.ADMIN, is_active=True, is_locked=False)
                      for n in ("alice", "bob"))
        carol = User(username="carol", password_hash="x", role=RoleEnum.USER, is_active=True, is_locked=False)
        s.add_all([alice, bob, carol])
        s.commit()
        key = "5b0c3a4e-7d0f-4e0a-9a51-3c2f0b8d6e11"
        held = cc.hold(s, kind=cc.PASSKEY, target_id=carol.id, requester_id=alice.id, requester_name="alice",
                       summary="s", payload={"passkey_id": key})
        s.commit()
        answer = api._approve_credential_change(s, held, carol, approver=bob)
        assert applied == [(cc.PASSKEY, {"passkey_id": key})]
        (row,) = s.query(AuditLog).filter(AuditLog.action == "credential_change_approved").all()
        assert row.details["kind"] == cc.PASSKEY and row.details["passkey_id"] == key, row.details
        assert "passkeys_that_stay" not in answer
        # Where the account is left with no factor, whoever approves is told which passkeys still sign it in, as
        # whoever removes one at once is.
        stay = [{"label": "Mac", "created_at": "2026-12-03T09:00:00Z"}]
        monkeypatch.setattr(api, "_apply_credential_change", lambda *a, **k: {
            "passkey_id": key, "left_without_a_factor": True, "passkeys_that_stay": stay})
        held = cc.hold(s, kind=cc.PASSKEY, target_id=carol.id, requester_id=alice.id, requester_name="alice",
                       summary="s", payload={"passkey_id": key})
        s.commit()
        assert api._approve_credential_change(s, held, carol, approver=bob) == {"passkeys_that_stay": stay}
    finally:
        s.close()


def test_an_approval_of_another_kind_names_no_passkey(factory, applied):
    change_id, carol_id, bob_id, _dave = _setup(factory)
    s = factory()
    try:
        api._approve_credential_change(s, s.get(CredentialChange, change_id), s.get(User, carol_id),
                                       approver=s.get(User, bob_id))
        (row,) = s.query(AuditLog).filter(AuditLog.action == "credential_change_approved").all()
        assert row.details["kind"] == cc.RESET_LINK and "passkey_id" not in row.details, row.details
    finally:
        s.close()


def test_a_failure_after_the_link_is_made_keeps_the_approval_and_its_record(factory, monkeypatch):
    """Minting the link commits, and the claim with it. A failure after that (a lost connection, a lock wait that
    runs out) cannot leave a link made under an approval nothing records: the record went into that commit."""
    change_id, carol_id, bob_id, _dave = _setup(factory)

    def link_then_fail(db, kind, target, payload, **_kw):
        db.commit()                                     # the link's own commit
        raise HTTPException(status_code=503, detail="busy")

    monkeypatch.setattr(api, "_apply_credential_change", link_then_fail)
    s = factory()
    try:
        with pytest.raises(HTTPException):
            api._approve_credential_change(s, s.get(CredentialChange, change_id), s.get(User, carol_id),
                                           approver=s.get(User, bob_id))
    finally:
        s.close()
    check = factory()
    try:
        row = check.get(CredentialChange, change_id)
        assert (row.status, row.decided_by_name, row.payload) == (cc.APPROVED, "bob", {"email_at_change": None})
        (approval,) = check.query(AuditLog).filter(AuditLog.action == "credential_change_approved").all()
        assert approval.details["change_id"] == str(change_id) and approval.details["approved_by"] == "bob"
    finally:
        check.close()


def test_a_link_its_helper_could_not_make_leaves_the_request_held(factory, monkeypatch):
    """The emailed link's helper rolls back when the link cannot be made, and the claim and the record with it:
    the approval says so instead of announcing a change nothing made."""
    change_id, carol_id, bob_id, _dave = _setup(factory)
    announced = []

    def helper_rolled_back(db, kind, target, payload, **_kw):
        db.rollback()
        return {"email_sent": False}

    monkeypatch.setattr(api, "_apply_credential_change", helper_rolled_back)
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: announced.append(a))
    s = factory()
    try:
        with pytest.raises(HTTPException) as refused:
            api._approve_credential_change(s, s.get(CredentialChange, change_id), s.get(User, carol_id),
                                           approver=s.get(User, bob_id))
        assert refused.value.status_code == 503 and "still waiting" in refused.value.detail
    finally:
        s.close()
    assert announced == []
    check = factory()
    try:
        row = check.get(CredentialChange, change_id)
        assert (row.status, row.payload) == (cc.HELD, {"delivery": "copy"})
        assert check.query(AuditLog).filter(AuditLog.action == "credential_change_approved").count() == 0
    finally:
        check.close()


@pytest.mark.parametrize("kind,order", [(cc.RESET_LINK, ["rights", "cases", "make"]),
                                        (cc.PASSWORD, ["make", "rights", "cases"])])
def test_a_reset_links_follow_ups_go_before_the_link_is_made(monkeypatch, kind, order):
    """A reset link's helpers commit on their own: what follows a change made by someone else (the auditor right
    suspended, the cases the account started marked) goes before, so that commit carries it. Each waits for a row
    lock; one that ran out after the link was made would leave the link with the right unsuspended."""
    import uuid
    from types import SimpleNamespace

    from app.core import auditor_rights, legal_holds
    calls = []
    monkeypatch.setattr(api, "_make_credential_change", lambda *a, **k: calls.append("make") or {})
    monkeypatch.setattr(auditor_rights, "after_credential_change", lambda *a, **k: calls.append("rights"))
    monkeypatch.setattr(legal_holds, "after_starter_change", lambda *a, **k: calls.append("cases"))
    api._apply_credential_change(None, kind, SimpleNamespace(id=uuid.uuid4()), {}, actor_id=uuid.uuid4(),
                                 actor_name="alice")
    assert calls == order


def test_a_reset_link_made_at_once_keeps_its_record_when_nothing_commits_after_the_link(factory, monkeypatch):
    """Made at once (the first change in the window), the link's own commit carries the change's record with the
    address the account had: the route's later commit (its audit row) may fail and is not waited for."""
    s = factory()
    alice = User(username="alice", password_hash="x", role=RoleEnum.ADMIN, is_active=True, is_locked=False)
    carol = User(username="carol", email="carol@example.test", password_hash="x", role=RoleEnum.USER,
                 is_active=True, is_locked=False)
    s.add_all([alice, carol])
    s.commit()
    alice_id, carol_id = alice.id, carol.id

    def link_committed(db, kind, target, payload, **_kw):
        db.commit()                                     # the link's own commit
        return {"reset_link": "https://vault.example.test/?reset=x", "expires_in_minutes": 5}

    monkeypatch.setattr(api, "_apply_credential_change", link_committed)
    api._credential_change(s, s.get(User, alice_id), s.get(User, carol_id), cc.RESET_LINK, summary=None,
                           payload={"delivery": "copy"})
    s.close()                                           # nothing commits after the link
    check = factory()
    try:
        (row,) = check.query(CredentialChange).all()
        assert row.status == cc.MADE and cc.address_before(row) == "carol@example.test", row.payload
    finally:
        check.close()


def test_an_approval_whose_link_was_not_made_tells_a_decision_another_approval_made_meanwhile(factory, monkeypatch):
    """The emailed link's helper rolled back, which released the request's lock; another administrator approved it
    before this approval looked again. This one decided nothing: it says so, and tells nobody."""
    change_id, carol_id, bob_id, dave_id = _setup(factory)
    announced = []

    def rolled_back_then_decided_elsewhere(db, kind, target, payload, **_kw):
        db.rollback()
        other = factory()
        try:
            assert cc.claim_approval(other, other.get(CredentialChange, change_id), approver_id=dave_id,
                                     approver_name="dave")
            other.commit()
        finally:
            other.close()
        return {"email_sent": False}

    monkeypatch.setattr(api, "_apply_credential_change", rolled_back_then_decided_elsewhere)
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: announced.append(a))
    s = factory()
    try:
        with pytest.raises(HTTPException) as refused:
            api._approve_credential_change(s, s.get(CredentialChange, change_id), s.get(User, carol_id),
                                           approver=s.get(User, bob_id))
        assert refused.value.status_code == 409 and "already decided" in refused.value.detail
    finally:
        s.close()
    assert announced == []
    check = factory()
    try:
        assert check.get(CredentialChange, change_id).decided_by_name == "dave"
        assert check.query(AuditLog).filter(AuditLog.action == "credential_change_approved").count() == 0
    finally:
        check.close()
