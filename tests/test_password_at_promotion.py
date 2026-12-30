"""Every promotion asks for a new password, and who may leave it out (app/core/password_at_promotion.py).

Whoever makes somebody an administrator may say that no new password is needed, where the vault has no reason of its
own to ask for one. It has one where somebody else set the password, lately too, and where the account changed its own
email address: whoever was signed in may be somebody else. A request that says nothing gets the new password.
Offline; the routes run with the stand-ins of test_password_origin.py. The words on the page:
tests/test_users_page_sso_admin_requests.py; two at once: tests/test_judged_after_the_wait_pg.py.
"""
import inspect
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from test_password_known_by_others import (ADMIN, HERE, NEW, _his_own_since, _own_address, _patch,  # noqa: F401
                                           no_code_asked_for, people)
from test_password_origin import (OLD, PROMOTE, _answer, _audit, _use, _user, api, db, po, world)  # noqa: F401

from _async_run import run_coroutine
from app.core import models as m, password_at_promotion as at_promotion, run_admins
from app.core.security import verify_password

pytestmark = pytest.mark.unit


def _why(db, person):
    return at_promotion.why(db, person)


@pytest.mark.parametrize("route", sorted(PROMOTE))
@pytest.mark.parametrize("said", [{}, {"choose_new_password": True}], ids=["nothing said", "ticked"])
def test_a_password_that_was_only_ever_their_own_ends_too(db, world, route, said):
    """What follows is what follows everywhere. But nobody else ever held it: the account is not marked as one whose
    password somebody else set, and no time begins in which what is added counts as somebody else's."""
    carol, eve = _user(db, "carol", ADMIN), _user(db, "eve")
    world.smtp = True
    answer = _answer(PROMOTE[route](db, carol, eve, **said))
    db.expire_all()
    eve = db.get(m.User, eve.id)
    assert not verify_password(OLD, eve.password_hash) and po.nobody_knows(eve) and po.has_had_one(eve)
    assert eve.id in world.revoked
    assert not po.is_set_by_other(eve) and po.known_since(eve) is None and eve.password_set_by_other_ended_at is None
    ((who, created_by, to, note, _other),) = world.sent
    assert (who, created_by, to) == ("eve", None, "eve@example.com")
    assert "Whoever becomes one chooses a new password, so yours was reset: choose a new one with this link." in note
    assert answer == {"emailed": True, "reset_link": None, "expires_in_minutes": None, "why": "asked",
                      "says": "eve's old password no longer works. A link to choose a new one was emailed to them."}
    (row,) = _audit(db, "password_reset_at_promotion")
    assert row.details == {"target_username": "eve", "reason": "asked"} and row.user_id == carol.id
    (change,) = [n[2] for n in world.notices if n[:2] == ("eve", "Your password was reset")]
    assert change == ("You were made an administrator. Whoever becomes one chooses a new password, so yours was reset "
                      "and you were signed out everywhere. A link to choose a new one was sent to your email address.")


def test_whoever_uses_a_link_that_was_handed_to_somebody_has_a_password_somebody_may_know(db, world, monkeypatch):
    """No email: the administrator holds the link, so what is chosen with it may be theirs, as everywhere."""
    monkeypatch.setattr(api, "_reset_link_refusal", lambda *a, **k: None)
    carol, eve = _user(db, "carol", ADMIN), _user(db, "eve")
    link = _answer(_patch(db, carol, eve, role=ADMIN))["reset_link"]
    assert not po.is_set_by_other(db.get(m.User, eve.id))
    assert _use(db, link.split("reset=")[1]) == {"ok": True}
    db.expire_all()
    eve = db.get(m.User, eve.id)
    assert po.is_set_by_other(eve) and eve.password_set_by == carol.id and po.known_since(eve) is not None


@pytest.mark.parametrize("route", sorted(PROMOTE))
@pytest.mark.parametrize("case, reason", [
    ("set by somebody else", "set_by_other"), ("one of theirs since", "lately_set_by_other"),
    ("an address they put there", "address_changed"), ("corrected by an administrator", "address_changed")])
def test_where_it_is_needed_nobody_can_leave_it_out(db, world, people, route, case, reason):
    bob = people.bob
    if case == "one of theirs since":
        _his_own_since(db, bob, days=13)
    elif case != "set by somebody else":
        _his_own_since(db, bob, days=15)
        _own_address(db, bob, NEW)
    if case.startswith("corrected"):
        _patch(db, people.ada, bob, email="bob@corrected.example")
        db.refresh(bob)
    asked = api._before_a_promotion(db, bob)
    assert asked["new_password"] == "needed" and asked["why"].startswith("This is needed: ")
    answer = _answer(PROMOTE[route](db, people.carol, bob, choose_new_password=False))
    db.expire_all()
    assert answer["why"] == reason and po.nobody_knows(db.get(m.User, bob.id))
    assert not verify_password(OLD, db.get(m.User, bob.id).password_hash)
    assert _audit(db, "password_kept_at_promotion") == []
    # The address decides where the link goes, as before: to one the account put there, or whose it is unknown, none.
    assert bool(answer["reset_link"]) is (reason == "address_changed") and answer["emailed"] is not bool(
        answer["reset_link"])


def test_an_address_corrected_in_the_same_save_changes_nothing(db, world, people):
    _his_own_since(db, people.bob, days=15)
    _own_address(db, people.bob, NEW)
    answer = _answer(_patch(db, people.carol, people.bob, email="bob@corrected.example", role=ADMIN,
                            choose_new_password=False))
    assert answer["why"] == "address_changed" and po.nobody_knows(db.get(m.User, people.bob.id))
    assert world.sent == [] and answer["reset_link"]


def test_an_administrators_change_of_any_other_address_needs_none(db, world, people):
    """Only what the account did itself counts, and an administrator's correction of that for 14 days."""
    dan = _user(db, "dan")
    _patch(db, people.ada, dan, email="dan@corrected.example")
    db.refresh(dan)
    asked = api._before_a_promotion(db, dan)
    assert asked["new_password"] == "asked" and "The vault cannot tell whether it is dan's." in asked["address"]
    assert asked["link"] == HERE.format("dan"), "the address is a few days old, so the link is handed over"
    bob = people.bob
    _his_own_since(db, bob, days=15)
    _own_address(db, bob, NEW)
    _patch(db, people.ada, bob, email="bob@corrected.example")
    db.refresh(bob)
    assert _why(db, bob) == "address_changed"
    assert at_promotion.why(db, bob, datetime.utcnow() + timedelta(days=15)) == "asked"
    assert api._before_a_promotion(db, bob)["address"].endswith(
        "The one before had been put there by whoever was signed in to the account.")


def test_an_account_without_a_password_gets_its_first_one(db, world):
    """Its person signs in through their organisation. There is nothing to leave out: the question says it, no tick."""
    from app.core import sso_only
    carol, kim = _user(db, "carol", ADMIN), _user(db, "kim")
    kim.password_hash = sso_only.a_password_nobody_knows()
    po.set_by_other(kim, None, known=False)
    po.mark_nobody_knows(kim)
    db.commit()
    asked = api._before_a_promotion(db, kim)
    assert asked["new_password"] == "first" and asked["added"] == []
    assert asked["why"] == "kim has no password of their own, and an administrator needs one."
    assert asked["link"] == "You get a link here to choose one, and give it to kim in person."
    answer = _answer(_patch(db, carol, kim, role=ADMIN, choose_new_password=False))
    assert answer["why"] == "no_password" and answer["reset_link"]
    assert answer["says"] == "kim had no password of their own. Give them the link to choose one in person."
    (change,) = [n[2] for n in world.notices if n[:2] == ("kim", "Your password was reset")]
    assert change == ("You were made an administrator. An administrator needs a password, and you had none of your "
                      "own. You were signed out everywhere. The administrator who made you one has a link for you to "
                      "choose one.")


def test_the_link_of_a_password_that_was_their_own_can_be_shown_again(db, world, monkeypatch):
    from app.core import sign_in_lockout
    from test_password_known_by_others import _again, _listed
    monkeypatch.setattr(sign_in_lockout, "blocks_by_user", lambda db, ids: {})
    carol, eve = _user(db, "carol", ADMIN), _user(db, "eve")
    assert _answer(_patch(db, carol, eve, role=ADMIN))["reset_link"]
    eve = db.get(m.User, eve.id)
    assert _listed(db, carol) == {"eve"} and _again(db, carol, eve)["reset_link"]


def test_what_is_kept_and_what_ended_is_in_the_list_of_the_log():
    from app.core import audit_catalog
    named = {one.name: one.severity for one in audit_catalog.ACTIONS}
    assert named["password_kept_at_promotion"] == named["password_reset_at_promotion"] == "notice"


def test_a_temporary_administrator_is_told_nothing_of_what_is_on_an_account(db, world, people):
    """It makes nobody an administrator, and the names people gave their devices are kept from it elsewhere too. It
    hears the same of every id. Mutation: the question answered for whoever is an administrator: caught."""
    db.add(m.Device(id=uuid.uuid4(), user_id=people.bob.id, label="The blue laptop", secret_hash="x", is_active=True))
    db.commit()

    def asks(who, user_id):
        return run_coroutine(inspect.unwrap(api.admin_before_a_promotion)(user_id=user_id, request=None,
                                                                         current_user=who, db=db))
    told = asks(people.carol, people.bob.id)
    assert "The blue laptop" in str(told["added"] + told["older"])
    temporary = SimpleNamespace(id=uuid.uuid4(), admin_run_id=uuid.uuid4(), role=m.RoleEnum.ADMIN)
    for user_id in (people.bob.id, people.carol.id, uuid.uuid4()):
        with pytest.raises(HTTPException) as refused:
            asks(temporary, user_id)
        assert (refused.value.status_code, refused.value.detail) == (403, run_admins.NO_ADMINISTRATOR)
