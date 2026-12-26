"""An invitation keeps who could have signed in as the one who made it, as it is made (and as it is sent again), and the
account that accepts it gets that, by password and through a provider: the maker may be deleted by then, and an
invitation may be accepted weeks later, when the maker's own records of 14 days are gone
(app/core/credential_changes.py, made_as). Through the routes, offline. tests/test_sso_resolution.py covers the
provider's acceptance, and tests/test_rooms_core.py a room's guest."""
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from _async_run import run_coroutine
from test_second_person_sign_in import DAY, _request, _take_over, _user, around, db, people  # noqa: F401
from test_who_stood_behind_the_asker import MINE, NOBODY, _asked, _create, _delete, quiet, zoe  # noqa: F401

from app.api import api_server as api
from app.core import auditor_rights as rights
from app.core import credential_changes as cc
from app.core import models as m

pytestmark = pytest.mark.unit

# What the vault keeps with a moment in it, moved back together when time is made to pass.
DATED = ("users", "admin_grants", "credential_changes", "account_invitations", "password_reset_tokens")


@pytest.fixture(autouse=True)
def invites(monkeypatch):
    from app.core import endpoint_permissions
    real = api._account_policy
    monkeypatch.setattr(api, "_invite_pepper", lambda: "p" * 48)
    monkeypatch.setattr(api, "_account_policy", lambda db: {**(real(db) or {}), "invite_enabled": True,
                                                            "email_requirement": "optional", "invite_ttl_hours": 720})
    monkeypatch.setattr(endpoint_permissions, "grant_default_permissions_for_role", lambda *a, **k: [])


def _passes(db, delta):
    """``delta`` goes by: every moment kept lies that much further back, and what the vault prunes after 14 days is
    pruned."""
    for name in DATED:
        table = m.Base.metadata.tables[name]
        dated = [c for c in table.columns if isinstance(c.type, sa.DateTime)]
        key = list(table.primary_key.columns)[0]
        for row in db.execute(sa.select(key, *dated)).all():
            moved = {c.name: v - delta for c, v in zip(dated, row[1:]) if v is not None}
            if moved:
                db.execute(table.update().where(key == row[0]).values(**moved))
    db.commit()
    db.expire_all()
    cc.expire_due(db)
    cc.prune_done(db)
    db.commit()
    db.expire_all()


def _invite(db, by, name, role):
    return run_coroutine(api.create_invite(payload=api.InviteCreate(username=name, role=role), request=_request(),
                                           current_user=by, db=db))["token"]


def _again(db, by):
    inv = db.query(m.AccountInvitation).filter(m.AccountInvitation.accepted_at.is_(None),
                                               m.AccountInvitation.revoked_at.is_(None)).one()
    return run_coroutine(api.resend_invite.__wrapped__.__wrapped__(invite_id=str(inv.id), current_user=by, db=db,
                                                                   request=_request()))["token"]


def _accept(db, token, name):
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"))
    run_coroutine(api.accept_invite(token=token, payload=api.InviteAccept(password=MINE), request=request, db=db))
    made = db.query(m.User).filter(m.User.username == name).one()
    db.add(m.SecondFactorEnrollment(user_id=made.id, method="totp", secret_enc="sealed", status="active"))
    db.commit()
    return made


def _proposed(db, account, by):
    grant = rights.propose(db, account, proposer=by)
    db.commit()
    return grant


@pytest.mark.parametrize("deleted", [False, True], ids=["bob stays", "bob is deleted since"])
@pytest.mark.parametrize("how", ["invited", "created"])
def test_an_account_made_in_a_colleagues_name_stays_hers(db, people, zoe, how, deleted):
    """mallory, signed in as bob, invites (or creates) an ordinary account; zoe, honest, proposes it for the auditor
    right. mallory may not approve it, also when bob's account is deleted since; somebody with no part in it may.
    Mutation: the invitation keeps nothing of its maker: 'invited, bob is deleted since' caught."""
    ida = _user(db, "ida", m.RoleEnum.ADMIN)
    _take_over(db, people)
    if how == "invited":
        x = _accept(db, _invite(db, people.bob, "newest", "user"), "newest")
    else:
        x = _create(db, people.bob, "newest")
    if deleted:
        _delete(db, people.bob)
        db.refresh(x)
    grant = _proposed(db, x, zoe)
    assert rights.approver_refusal(db, grant, people.mallory) is not None
    assert rights.approver_refusal(db, grant, ida) is None


def test_what_an_invitation_keeps_is_its_makers_and_whoever_stood_behind_them():
    """The invitation's own record: who made it, and who could have signed in as them then, sorted; the host's
    invitation keeps nothing (made_as)."""
    assert cc.made_as(None, None, cc.utcnow()) is None
    kept = {"requester": "b", "asked_as": ["m"]}
    assert cc.made_as(None, None, cc.utcnow(), kept) == kept


def test_an_invitation_keeps_its_maker_as_it_is_made_and_as_it_is_sent_again(db, people):
    _take_over(db, people)
    _invite(db, people.bob, "newest", "admin")
    first = db.query(m.AccountInvitation).one()
    assert first.made_as == {"requester": str(people.bob.id), "asked_as": [str(people.mallory.id)]}
    _again(db, people.bob)
    made = db.query(m.AccountInvitation).filter(m.AccountInvitation.id != first.id).one()
    assert made.made_as == first.made_as
    # One whose maker nobody else could have signed in as keeps the maker alone.
    _invite(db, people.mallory, "other", "user")
    assert db.query(m.AccountInvitation).filter(m.AccountInvitation.username == "other").one().made_as == {
        "requester": str(people.mallory.id), "asked_as": []}


@pytest.mark.parametrize("days", [0, 13, 15])
@pytest.mark.parametrize("again", [False, True], ids=["as it was made", "sent again"])
def test_an_administrators_invitation_accepted_weeks_later_is_still_hers(db, people, zoe, again, days):
    """mallory, signed in as bob, invites an administrator; 0, 13 or 15 days later, when mallory's change to bob's
    account is gone from the records, the invitation is accepted (or sent again, then accepted). What the new
    administrator asks she may not approve; somebody with no part in it may. Mutations: the lineage worked out at the
    acceptance only, or what an invitation sent again keeps not carried on: the 15 days caught."""
    _take_over(db, people)
    token = _invite(db, people.bob, "newest", "admin")
    _passes(db, days * DAY)
    db.query(m.AccountInvitation).update({"expires_at": cc.utcnow() + DAY})
    db.commit()
    if again:                    # sent again only now: nothing of mallory is found any more but what it kept
        token = _again(db, people.bob)
    x = _accept(db, token, "newest")
    asked = _asked(db, people, x)
    assert asked(zoe) == NOBODY
    assert None not in asked(people.mallory)


def test_an_administrators_record_keeps_what_the_invitation_kept(db, people):
    """The administrator's record of the account an invitation made carries what the invitation kept, beside what is
    found at the acceptance."""
    _take_over(db, people)
    token = _invite(db, people.bob, "newest", "admin")
    _passes(db, 15 * DAY)
    db.query(m.AccountInvitation).update({"expires_at": cc.utcnow() + DAY})
    db.commit()
    x = _accept(db, token, "newest")
    grant = db.query(m.AdminGrant).filter(m.AdminGrant.user_id == x.id).one()
    assert str(people.mallory.id) in grant.made_as["asked_as"]
    assert str(people.mallory.id) in x.made_as["asked_as"]
