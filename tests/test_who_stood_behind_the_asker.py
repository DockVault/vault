"""Whoever could have signed in as the one who asked does not approve it, however they came by that. Offline, on a real
(SQLite) database, through the routes.

mallory takes a colleague's account over (one new password, which asks nobody; then one more as the colleague) and has
the colleague make what asks next: a new administrator, or an auditor's account; or the colleague asks, and what shows
it is gone by then: the password replaced, the account in between deleted, the change's own record 14 days old. Each
way has its control: an administrator who had no part in it still approves. app/core/credential_changes.py,
could_sign_in_as and made_as.
"""
from datetime import timedelta

import pytest

from _async_run import run_coroutine
from test_second_person_sign_in import (  # noqa: F401
    AGAIN, CHOSEN, DAY, TEXT, _edit, _own, _request, _take_over, _user, _vault, around, db, people)

from app.api import api_server as api
from app.core import admin_grants, cases
from app.core import auditor_rights as rights
from app.core import credential_changes as cc
from app.core import independence as ind
from app.core import legal_holds as holds
from app.core import models as m
from app.core import password_origin as po

pytestmark = pytest.mark.unit

FIRST, MINE = "First-Of-Nia-8x!y", "Own-Of-Nia-8x!yyy"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    for name in ("_announce_admin_granted", "_enforce_user_cap"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)


@pytest.fixture
def zoe(db, people):
    """An administrator of long standing who has no part in any of it."""
    return _user(db, "zoe", m.RoleEnum.ADMIN)


def _create(db, maker, name, role="user"):
    """POST /users as ``maker``, then the new person's own password."""
    run_coroutine(api.create_user(
        user_create=api.UserCreate(username=name, email=f"{name}@example.com", password=FIRST, role=role),
        _a_token=None, _hash_turn=None, current_user=maker, db=db, request=_request()))
    made = db.query(m.User).filter(m.User.username == name).one()
    _own(db, made, FIRST, MINE)
    db.add(m.SecondFactorEnrollment(user_id=made.id, method="totp", secret_enc="sealed", status="active"))
    db.commit()
    db.refresh(made)
    assert not po.is_set_by_other(made)
    return made


def _asked(db, people, by):
    """What ``by`` asks: a second change to carol's sign-in details, ugo's auditor right, a hold on olga's vault."""
    change = cc.hold(db, kind=cc.EMAIL, target_id=people.carol.id, requester_id=by.id, requester_name=by.username,
                     summary="s", payload={"email": "elsewhere@example.com"})
    grant = rights.propose(db, people.ugo, proposer=by)
    hold = holds.place_hold_only(db, by, [_vault(db, people.olga).id], **{**TEXT, "purpose": "litigation_hold"})
    db.commit()
    return lambda who: (cc.approval_refusal(db, change, who.id), rights.approver_refusal(db, grant, who),
                        holds.confirm_refusal(db, hold, who))


NOT_MALLORY = (cc.CHANGED_REQUESTER, ind.CHANGED_REQUESTER, ind.CHANGED_ACCOUNT)
NOBODY = (None, None, None)


def _delete(db, user):
    """The account and what the database takes with it, as DELETE /users/{id} leaves them."""
    name = user.username
    for change in db.query(m.CredentialChange).filter(m.CredentialChange.target_user_id == user.id):
        db.delete(change)
    db.query(m.CredentialChange).filter(m.CredentialChange.requested_by_id == user.id).update({"requested_by_id": None})
    db.query(m.AdminGrant).filter(m.AdminGrant.user_id == user.id).delete()
    db.query(m.AdminGrant).filter(m.AdminGrant.granted_by_id == user.id).update({"granted_by_id": None})
    db.query(m.User).filter(m.User.created_by == user.id).update({"created_by": None})
    db.query(m.User).filter(m.User.password_set_by == user.id).update({"password_set_by": None})
    db.query(m.SecondFactorEnrollment).filter(m.SecondFactorEnrollment.user_id == user.id).delete()
    db.commit()
    db.execute(m.User.__table__.delete().where(m.User.id == user.id))
    db.commit()
    db.expire_all()
    assert db.query(m.User).filter(m.User.username == name).first() is None


@pytest.mark.parametrize("deleted", [False, True], ids=["bob stays", "bob is deleted since"])
@pytest.mark.parametrize("made", ["created", "promoted"])
def test_an_administrator_made_in_a_colleagues_name(db, people, zoe, made, deleted):
    if made == "created":
        _take_over(db, people)
        nia = _create(db, people.bob, "nia", "admin")
    else:
        nia = _create(db, _user(db, "carl", m.RoleEnum.ADMIN), "nia")
        nia.created_at -= 20 * DAY          # her account is older: what counts is who made her an administrator
        _take_over(db, people)
        _edit(db, people.bob, nia, role="admin")
        db.refresh(nia)
        po.set_by_self(nia)
    db.commit()
    assert nia.role == m.RoleEnum.ADMIN
    if deleted:
        _delete(db, people.bob)
    asked = _asked(db, people, nia)
    assert asked(people.mallory) == NOT_MALLORY
    assert asked(zoe) == NOBODY


def test_what_the_second_account_of_an_administrator_changed(db, people, zoe):
    """mallory made nia an administrator long ago: the two are never each other's second person. And neither is mallory
    the one of whoever nia changed, or made."""
    nia = _user(db, "nia", m.RoleEnum.ADMIN)
    admin_grants.record(db, nia.id, granted_by_id=people.mallory.id, granted_by_name="mallory", now=cc.utcnow() - DAY)
    db.commit()
    _edit(db, nia, people.bob, password=CHOSEN)
    db.refresh(people.bob)
    _own(db, people.bob, CHOSEN, AGAIN)
    db.refresh(people.bob)
    asked = _asked(db, people, people.bob)
    assert asked(people.mallory) == NOT_MALLORY
    assert asked(zoe) == NOBODY


def test_a_colleague_deleted_after_they_changed_the_asker(db, people, zoe):
    """mallory as bob changes nia's address, deletes bob, and asks as nia."""
    nia, bob = _user(db, "nia", m.RoleEnum.ADMIN), people.bob.id
    _take_over(db, people)
    _edit(db, people.bob, nia, email="nia@elsewhere.example.com")
    _delete(db, people.bob)
    assert cc.could_sign_in_as(db, nia.id, cc.utcnow()) == {bob, people.mallory.id}
    asked = _asked(db, people, nia)
    assert asked(people.mallory) == NOT_MALLORY
    assert asked(zoe) == NOBODY


@pytest.mark.parametrize("times", [1, 2])
@pytest.mark.parametrize("days,refused", [(300, True), (15, True), (0, False)])
def test_a_password_set_long_ago_and_replaced_since(db, people, zoe, times, days, refused):
    """mallory set bob's password long ago. Whoever knows it replaces it, once or more, and asks as bob. It counts for
    14 days after it ended; days=0 is the control: it ended long ago as well."""
    now = cc.utcnow()
    ended = now - (15 * DAY if days == 0 else DAY)
    po.set_by_other(people.bob, people.mallory.id, now=now - 300 * DAY)
    for i in range(times):
        po.set_by_self(people.bob, now=ended + timedelta(minutes=i))
    db.commit()
    assert not po.is_set_by_other(people.bob) and people.bob.password_set_by_other_ended_at == ended
    asked = _asked(db, people, people.bob)
    assert asked(people.mallory) == (NOT_MALLORY if refused else NOBODY)
    assert asked(zoe) == NOBODY


@pytest.mark.parametrize("kept", [True, False], ids=["as it is kept now", "from before the update"])
def test_who_asked_for_a_change_and_who_approved_it_both_count(db, people, zoe, kept):
    """bob's address was changed at mallory's word and with ann's approval."""
    ann, now = _user(db, "ann", m.RoleEnum.ADMIN), cc.utcnow()
    db.add(m.CredentialChange(target_user_id=people.bob.id, kind=cc.EMAIL, status=cc.APPROVED, requested_at=now,
                              requested_by_id=people.mallory.id, requested_by_name="mallory", applied_at=now,
                              decided_by_id=ann.id, decided_by_name="ann", decided_at=now,
                              approval_snapshot=cc.made_as(db, people.mallory.id, now) if kept else None))
    db.commit()
    asked = _asked(db, people, people.bob)
    assert asked(people.mallory) == asked(ann) == NOT_MALLORY
    assert asked(zoe) == NOBODY


# --------------------------------------------------------------------------- an auditor's account

def _invite(db, inviter, name):
    """An account that came by ``inviter``'s invitation: nobody else ever held a password of it."""
    from app.services.auth_service import AuthService
    made = AuthService(db).create_user(name, f"{name}@example.com", MINE, created_by=inviter.id, takes_a_place=False)
    db.add(m.SecondFactorEnrollment(user_id=made.id, method="totp", secret_enc="sealed", status="active"))
    db.commit()
    return made


@pytest.mark.parametrize("deleted", [False, True], ids=["bob stays", "bob is deleted since"])
@pytest.mark.parametrize("comes_by", [_create, _invite], ids=["made", "invited"])
def test_an_auditors_account_made_or_invited_in_a_colleagues_name(db, people, zoe, comes_by, deleted):
    """nia's right is proposed and approved by two who have nothing to do with it. mallory neither approves the right
    nor a case nia asks for, however long after."""
    _take_over(db, people)
    nia = comes_by(db, people.bob, "nia")
    if deleted:
        _delete(db, people.bob)
    grant = rights.propose(db, nia, proposer=zoe)
    db.commit()
    assert rights.approver_refusal(db, grant, people.mallory) == ind.COULD_BE_AUDITOR
    assert ind.WHO_ELSE in rights.approver_text(ind.COULD_BE_AUDITOR)
    ann = _user(db, "ann", m.RoleEnum.ADMIN)
    assert rights.approver_refusal(db, grant, ann) is None
    rights.approve(db, grant, approver=ann)
    db.commit()
    first = cases.request_case(db, nia, scope=[{"kind": "vault", "target_id": _vault(db, people.olga).id}], **TEXT)
    db.commit()
    assert cases.approver_refusal(db, first, people.mallory) == ind.CHANGED_ACCOUNT
    # The 14 days are over, and what the account kept is read no more: the right still says it.
    nia.created_at -= 20 * DAY
    nia.password_set_by_other_ended_at = None
    db.query(m.CredentialChange).delete()
    db.commit()
    later = cases.request_case(db, nia, scope=[{"kind": "vault", "target_id": _vault(db, people.olga).id}], **TEXT)
    db.commit()
    assert cases.approver_refusal(db, later, people.mallory) == ind.COULD_BE_AUDITOR
    assert "you could have signed in as the auditor" in cases.text(ind.COULD_BE_AUDITOR)
    assert cases.approver_refusal(db, first, ann) is None and cases.approver_refusal(db, later, ann) is None


def test_a_case_under_a_right_that_was_proposed_in_a_colleagues_name(db, people, zoe):
    """mallory as bob proposes ugo, who is mallory's; zoe approves, in good faith; mallory does not approve his case."""
    _take_over(db, people)
    grant = rights.propose(db, people.ugo, proposer=people.bob)
    db.commit()
    rights.approve(db, grant, approver=zoe)
    db.commit()
    case = cases.request_case(db, people.ugo, scope=[{"kind": "vault", "target_id": _vault(db, people.olga).id}], **TEXT)
    db.commit()
    assert cases.approver_refusal(db, case, people.mallory) == ind.COULD_BE_AUDITOR
    assert cases.approver_refusal(db, case, zoe) is None


# --------------------------------------------------------------------------- what an update finds

def test_records_from_before_the_update_are_read_as_they_stand(db, people, zoe):
    """An earlier release kept nothing beside a change, an administrator's record or an account: while the accounts in
    between are there, their own records say it. What it did not keep is not made up."""
    _take_over(db, people)
    nia = _create(db, people.bob, "nia", "admin")
    db.query(m.CredentialChange).update({"approval_snapshot": None})
    db.query(m.AdminGrant).update({"made_as": None})
    db.query(m.User).update({"made_as": None})
    db.commit()
    db.expire_all()
    asked = _asked(db, people, nia)
    assert asked(people.mallory) == NOT_MALLORY and asked(zoe) == NOBODY
    _delete(db, people.bob)
    assert asked(people.mallory) == NOT_MALLORY, "a request keeps what it found when it was made"
    assert cc.could_sign_in_as(db, nia.id, cc.utcnow()) == set()


@pytest.mark.parametrize("how", ["bob made the account", "bob made her an administrator"])
def test_who_made_an_account_from_before_the_update_counts_for_its_first_14_days(db, people, how):
    _take_over(db, people)
    db.query(m.CredentialChange).update({"approval_snapshot": None})
    nia, now = _user(db, "nia"), cc.utcnow()
    if how == "bob made the account":
        nia.created_by, nia.created_at = people.bob.id, now
    else:
        admin_grants.record(db, nia.id, granted_by_id=people.bob.id, granted_by_name="bob", now=now).made_as = None
    db.commit()
    assert nia.made_as is None
    assert cc.could_sign_in_as(db, nia.id, now) == {people.bob.id, people.mallory.id}
    assert cc.could_sign_in_as(db, nia.id, now + 15 * DAY) == set()


def test_what_is_kept_names_nobody_and_nothing_of_the_host(db, people):
    """Ids, as text; and nothing where the server's operator made the change, the administrator or the account."""
    _take_over(db, people)
    nia = _create(db, people.bob, "nia", "admin")
    kept = {"requester": str(people.bob.id), "asked_as": [str(people.mallory.id)]}
    assert nia.made_as == kept and admin_grants.of(db, [nia.id])[nia.id].made_as == kept
    changed = cc.record_made(db, kind=cc.EMAIL, target_id=nia.id, requester_id=people.bob.id, requester_name="bob")
    assert changed.approval_snapshot == kept
    assert cc.made_as(db, None, cc.utcnow()) is None and people.bob.made_as is None
    assert admin_grants.of(db, [people.bob.id])[people.bob.id].made_as is None


def test_it_is_asked_in_the_same_few_questions_however_many_stand_behind(db, people):
    """could_sign_in_as asks three questions a step back, not one a person."""
    from test_second_person_sign_in import _count
    asker = people.bob.id

    def behind(n):
        for i in range(n):
            who = _user(db, f"someone{n}-{i}", m.RoleEnum.ADMIN)
            db.add(m.CredentialChange(target_user_id=asker, kind=cc.EMAIL, status=cc.MADE, requested_at=cc.utcnow(),
                                      applied_at=cc.utcnow(), requested_by_id=who.id, requested_by_name=who.username))
        db.commit()
        return _count(db, lambda: cc.could_sign_in_as(db, asker, cc.utcnow()))
    assert behind(1) == behind(12) == 6


def test_two_who_stand_behind_each_other_come_to_an_end(db, people):
    for a, b in (("bob", "mallory"), ("mallory", "bob")):
        db.add(m.CredentialChange(target_user_id=getattr(people, a).id, kind=cc.EMAIL, status=cc.MADE,
                                  requested_at=cc.utcnow(), applied_at=cc.utcnow(),
                                  requested_by_id=getattr(people, b).id, requested_by_name=b))
    db.commit()
    assert cc.could_sign_in_as(db, people.bob.id, cc.utcnow()) == {people.bob.id, people.mallory.id}


@pytest.mark.parametrize("ended_days", [None, 13, 15], ids=["still hers", "his own 13 days", "his own 15 days"])
def test_whom_a_notice_names_is_never_the_one_who_set_the_password(db, people, ended_days):
    """mallory sets bob's password: the only other administrator is the one who could have changed it again as him, so
    his notices name the person who runs the server, until his own password is 14 days old. With an administrator who
    had no part in it they name an administrator; what bob did to nobody changes mallory's. Mutation: whoever could
    sign in as the account not left out: caught."""
    _edit(db, people.mallory, people.bob, password=CHOSEN)
    db.refresh(people.bob)
    if ended_days is not None:
        _own(db, people.bob, CHOSEN, AGAIN)
        back = cc.utcnow() - ended_days * DAY
        people.bob.password_set_by_other_ended_at = back
        db.query(m.CredentialChange).filter(m.CredentialChange.target_user_id == people.bob.id).update(
            {"requested_at": back, "applied_at": back})      # the change's own record, as old
        db.commit()
    alone = ended_days is None or ended_days < 14
    assert api._whom_to_tell(db, people.bob) == (api.WHO_RUNS_THE_SERVER if alone else api.AN_ADMINISTRATOR)
    assert api._whom_to_tell(db, people.mallory) == api.AN_ADMINISTRATOR
    said = api._password_is_new(db, people.bob, changed=True)["body"]
    assert ("tell the person who runs the server at once" in said) is alone
    _user(db, "ida", m.RoleEnum.ADMIN)
    assert api._whom_to_tell(db, people.bob) == api.AN_ADMINISTRATOR
