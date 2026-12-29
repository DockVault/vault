"""Whether an account's current password is its own or one someone else set, offline on a real database.

Someone who set another person's password knows it. The account records when its current password was set
by someone else and by whom (app/core/password_origin.py): set when an administrator, a user who manages
users or the host operator sets it, when a reset link another account made is used, and when an
administrator creates the account with a password; cleared when the person changes it themselves (to a
different one), uses a link they asked for, or joins by invitation or sign-up. When such an account is
made an administrator, on each route that does it, the password is made unusable, its sessions end, and a
reset link goes to the person's own inbox (or, when no email can go, to the promoting administrator to
hand over); so too when it held such a password in the 14 days before. An administrator whose current password
someone else set may not approve a held change (test_second_person_sign_in.py has what follows once they set their own).
Existing accounts are filled from the audit log once. test_password_origin_live.py drives the routes on a
running stack.
"""
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _kept_db import kept_database

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import user_management_api as um  # noqa: E402
from app.core import admin_grants  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core import endpoint_permissions as ep  # noqa: E402
from app.core import password_origin as po  # noqa: E402
from app.core import password_reset  # noqa: E402
from app.core import unproven_address  # noqa: E402
from app.core.models import (AdminGrant, AuditLog, PasswordResetToken, RoleEnum, User)
from app.core.security import hash_password, verify_password  # noqa: E402

pytestmark = pytest.mark.unit

PEPPER = "r" * 48 + ":password_reset"
OLD = "Old-Password-8x!"


@pytest.fixture
def db():
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture
def world(monkeypatch):
    """Stand-ins for what the routes need that is not the database; records what they would tell and
    send, and whose sessions they would end."""
    from app.core import rate_limiter
    out = SimpleNamespace(notices=[], revoked=[], sent=[], smtp=False)
    monkeypatch.setattr(api, "_notify_account_change",
                        lambda db, user, **kw: out.notices.append((user.username, kw["title"], kw["change"])))
    monkeypatch.setattr(api, "_notify_users", lambda *a, **k: None)
    monkeypatch.setattr(api, "_notify_credential_change", lambda *a, **k: None)
    monkeypatch.setattr(api, "_announce_admin_granted", lambda *a, **k: None)
    monkeypatch.setattr(api, "_announce_decided_change", lambda *a, **k: None)
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_user_cap", lambda db, **kw: None)
    monkeypatch.setattr(api, "removes_last_admin", lambda db, target: False)
    monkeypatch.setattr(um, "removes_last_admin", lambda db, target: False)

    async def detail(**kw):
        return {}
    monkeypatch.setattr(um, "get_user_detail", detail)
    monkeypatch.setattr(api, "_reset_pepper", lambda: PEPPER)
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, pw: None)
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: out.revoked.append(kw["user_id"]) or 0)
    monkeypatch.setattr(api, "_smtp_configured", lambda db: out.smtp)

    def send(db, user, base_url, *, created_by_id, to=None, note_html="", made_by_other=False):
        out.sent.append((user.username, created_by_id, to, note_html, made_by_other))
        return True
    monkeypatch.setattr(api, "_mint_and_send_reset", send)
    return out


def _user(db, name, role=RoleEnum.USER):
    """An account holding the password OLD, as its own, at an address an administrator gave it."""
    u = User(username=name, email=f"{name}@example.com", password_hash=hash_password(OLD), role=role,
             is_active=True, is_locked=False)
    unproven_address.give(u)
    db.add(u)
    db.commit()
    ep.grant_default_permissions_for_role(str(u.id), role, db)
    return u


def _request():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.44"),
                           base_url="https://vault.example.com/")


def _marked(db, user):
    db.expire_all()
    u = db.get(User, user.id)
    marked = u.password_set_by_other_at is not None
    return (u.password_set_by if marked else None, marked)       # who set it stays after it ended (set_by_self)


def _audit(db, action):
    db.expire_all()
    return db.query(AuditLog).filter(AuditLog.action == action).all()


# --------------------------------------------------------------------------- where it is set and cleared

def test_a_password_someone_else_sets_is_marked_with_who_set_it(db, world):
    ada, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob")
    api._apply_credential_change(db, cc.PASSWORD, bob, {"password_hash": "h"}, actor_id=ada.id, actor_name="ada")
    db.commit()
    assert _marked(db, bob) == (ada.id, True)
    # The host operator: marked, with nobody named.
    api._apply_credential_change(db, cc.PASSWORD, bob, {"password_hash": "h"}, actor_id=None,
                                 actor_name=cc.HOST_OPERATOR)
    db.commit()
    assert _marked(db, bob) == (None, True)


def test_an_administrators_own_password_through_their_route_is_their_own(db, world):
    ada, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob", RoleEnum.ADMIN)
    po.set_by_other(ada, bob.id)
    db.commit()
    api._apply_credential_change(db, cc.PASSWORD, ada, {"password_hash": "h"}, actor_id=ada.id, actor_name="ada",
                                 for_someone_else=False)
    db.commit()
    assert _marked(db, ada) == (None, False)


def test_the_edit_route_marks_a_password_an_administrator_set(db, world):
    ada, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob")
    run_coroutine(api.update_user(user_id=bob.id, user_update=api.UserUpdate(password="Admin-Chosen-8x!"),
                                  current_user=ada, db=db, request=_request()))
    assert _marked(db, bob) == (ada.id, True)


def test_an_approved_request_marks_the_password_as_the_askers(db, world):
    alice, bob, carol = _user(db, "alice", RoleEnum.ADMIN), _user(db, "bob", RoleEnum.ADMIN), _user(db, "carol")
    change = cc.hold(db, kind=cc.PASSWORD, target_id=carol.id, requester_id=alice.id, requester_name="alice",
                     summary="s", payload={"password_hash": hash_password("Chosen-By-Alice-1!")})
    db.commit()
    api._approve_credential_change(db, change, carol, approver=bob)
    assert _marked(db, carol) == (alice.id, True)


def _link(db, target, *, created_by, made_by_other):
    token, prefix = password_reset.mint_reset_token()
    db.add(PasswordResetToken(user_id=target.id, token_prefix=prefix,
                              token_hash=password_reset.hash_reset_token(token, PEPPER),
                              expires_at=datetime.utcnow() + timedelta(minutes=5), created_by=created_by,
                              made_by_other=made_by_other))
    db.commit()
    return token


def _use(db, token):
    body = api.ResetPasswordRequest(new_password="Chosen-With-A-Link-1!")
    return run_coroutine(api.do_reset(token=token, body=body, request=_request(), db=db))


@pytest.mark.parametrize("made,expected", [
    ("by another account", "maker"),
    ("by another account, before the column", "maker"),
    ("by another account since deleted", "nobody named"),
    ("by the person", None),
    ("by the person, before the column", None),
    ("by the person, named, before the column", None),
    ("on the host", None),
])
def test_a_reset_link_used_marks_the_password_as_its_makers_or_the_persons(db, world, made, expected):
    ada, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)      # an earlier password someone else set: a link of their own clears it
    db.commit()
    created_by, made_by_other = {"by another account": (ada.id, True),
                                 "by another account, before the column": (ada.id, None),
                                 "by another account since deleted": (None, True),
                                 "by the person": (None, False), "by the person, before the column": (None, None),
                                 "by the person, named, before the column": (bob.id, None),
                                 "on the host": (None, False)}[made]
    monkey = pytest.MonkeyPatch()
    monkey.setattr(api, "_reset_link_refusal", lambda *a, **k: None)
    try:
        assert _use(db, _link(db, bob, created_by=created_by, made_by_other=made_by_other)) == {"ok": True}
    finally:
        monkey.undo()
    assert _marked(db, bob) == {"maker": (ada.id, True), "nobody named": (None, True), None: (None, False)}[expected]
    (row,) = _audit(db, "password_reset_completed")
    assert row.details == {"link_made_by_other": expected is not None}


def test_an_account_an_administrator_creates_holds_a_password_the_administrator_set(db, world):
    ada = _user(db, "ada", RoleEnum.ADMIN)
    for name, role in (("bob", RoleEnum.USER), ("root2", RoleEnum.ADMIN)):
        made = run_coroutine(api.create_user(user_create=api.UserCreate(username=name, password="Admin-Chosen-8x!",
                                                                        role=role),
                                             current_user=ada, db=db, request=_request()))
        assert _marked(db, made) == (ada.id, True)
        # Created as an administrator: nothing is taken back (only a promotion does that).
        assert verify_password("Admin-Chosen-8x!", db.get(User, made.id).password_hash)


def _ended(db, user):
    db.expire_all()
    return db.get(User, user.id).password_set_by_other_ended_at


def test_the_persons_own_change_clears_it_but_the_same_password_again_does_not(db, world):
    """The person's own change clears the mark and records when the password someone else set ended (whoever set it
    could have made the change, signed in as them); the same password again does neither, and a change to a
    password already their own records nothing."""
    ada, bob, cid = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob"), _user(db, "cid")
    po.set_by_other(bob, ada.id)
    db.commit()
    run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=OLD, new_password=OLD),
                                         request=_request(), current_user=bob, db=db))
    assert _marked(db, bob) == (ada.id, True), "the same password again: whoever set it still knows it"
    assert _ended(db, bob) is None
    before = datetime.utcnow()
    run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=OLD, new_password="Mine-Now-8x!"),
                                         request=_request(), current_user=bob, db=db))
    assert _marked(db, bob) == (None, False)
    assert before <= _ended(db, bob) <= datetime.utcnow()
    run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=OLD, new_password="Hers-Too-8x!"),
                                         request=_request(), current_user=cid, db=db))
    assert _ended(db, cid) is None


def test_the_end_of_a_password_someone_else_set_is_recorded_wherever_the_person_sets_their_own(db, world):
    """Every way the person sets their own password in place of one someone else set records when: a reset link they
    asked for, their own password through an administrator's route. Someone else setting it records nothing (the
    mark refuses meanwhile), nor does a link another account made."""
    ada, bob, cid, dee = (_user(db, "ada", RoleEnum.ADMIN), _user(db, "bob"), _user(db, "cid"),
                          _user(db, "dee", RoleEnum.ADMIN))
    for person in (bob, cid, dee):
        po.set_by_other(person, ada.id, datetime.utcnow() - timedelta(days=30))
    db.commit()
    assert _use(db, _link(db, bob, created_by=None, made_by_other=False)) == {"ok": True}
    assert _marked(db, bob) == (None, False) and _ended(db, bob) is not None
    assert _use(db, _link(db, cid, created_by=ada.id, made_by_other=True)) == {"ok": True}
    run_coroutine(api.update_user(user_id=cid.id, user_update=api.UserUpdate(password="Admin-Chosen-8x!"),
                                  current_user=ada, db=db, request=_request()))
    assert _marked(db, cid) == (ada.id, True) and _ended(db, cid) is None
    api._apply_credential_change(db, cc.PASSWORD, dee, {"password_hash": "h"}, actor_id=dee.id, actor_name="dee",
                                 for_someone_else=False)
    db.commit()
    assert _marked(db, dee) == (None, False) and _ended(db, dee) is not None


def test_a_password_nobody_knows_is_marked_for_its_own_hash_only():
    """The mark says nobody can type a password for this account, and it is a digest of the hash it was given for:
    any other hash on the account (whoever wrote it, whatever release) is a password somebody set, and the mark no
    longer speaks."""
    user = SimpleNamespace(password_hash="argon2:random-one", password_nobody_knows=None)
    assert po.nobody_knows(user) is False
    po.mark_nobody_knows(user)
    assert po.nobody_knows(user) is True and len(user.password_nobody_knows) == 64
    assert "random-one" not in user.password_nobody_knows
    kept = user.password_nobody_knows
    user.password_hash = "argon2:a-real-one"
    assert po.nobody_knows(user) is False and user.password_nobody_knows == kept
    user.password_hash = "argon2:random-one"
    assert po.nobody_knows(user) is True
    for odd in (None, "", 7):
        user.password_nobody_knows = odd
        assert po.nobody_knows(user) is False
    assert po.nobody_knows(SimpleNamespace(password_hash="x")) is False      # a row from before the column


def test_the_known_time_falls_back_to_when_the_password_was_set_for_an_upgraded_account():
    """``password_known_since`` is a newer column than ``password_set_by``. An account upgraded from a release
    before it, whose password someone else set, has the new column empty. ``known_since`` must still say the time
    somebody else may have known the password, so a promotion takes back what was added in it and judges the
    address: it reads ``password_set_by_other_at``. A password nobody can type (a provider's people) names no such
    time, and a closed window (the person's own password long since) names none."""
    set_at = datetime(2026, 12, 1, 9, 0, 0)
    upgraded = SimpleNamespace(password_set_by_other_at=set_at, password_set_by_other_ended_at=None,
                               password_known_since=None, password_nobody_knows=None)
    assert po.is_set_by_other(upgraded) is True
    assert po.known_since(upgraded) == set_at                 # the fallback the upgrade relies on
    # The column, once filled, is what is read; the fallback does not override it.
    filled = datetime(2026, 12, 10, 9, 0, 0)
    assert po.known_since(SimpleNamespace(**{**upgraded.__dict__, "password_known_since": filled})) == filled
    # A password of random bytes nobody learnt: no such time, even with the column empty.
    nobody = SimpleNamespace(**{**upgraded.__dict__, "password_nobody_knows": "d" * 64})
    assert po.known_since(nobody) is None
    # The person's own password, one somebody else set having ended well over the window ago: no such time.
    over = SimpleNamespace(password_set_by_other_at=None, password_known_since=set_at, password_nobody_knows=None,
                           password_set_by_other_ended_at=datetime(2026, 11, 1, 9, 0, 0))
    assert po.lately_set_by_other(over, now=datetime(2026, 12, 20, 9, 0, 0)) is False
    assert po.known_since(over, now=datetime(2026, 12, 20, 9, 0, 0)) is None


# --------------------------------------------------------------------------- at promotion

def _patch_users(db, actor, target, **more):
    return run_coroutine(api.update_user(user_id=target.id, user_update=api.UserUpdate(role=RoleEnum.ADMIN, **more),
                                         current_user=actor, db=db, request=_request()))


def _put_user_management(db, actor, target, **more):
    return run_coroutine(um.update_user(user_id=target.id, request=_request(), current_user=actor, db=db,
                                        update_data=um.UserUpdateRequest(role=RoleEnum.ADMIN, **more)))


def _patch_role(db, actor, target, **more):
    return run_coroutine(um.change_user_role(
        user_id=target.id, request=um.ChangeRoleRequest(new_role=RoleEnum.ADMIN, **more), current_user=actor, db=db,
        http_request=_request()))


PROMOTE = {"PATCH /users/{id}": _patch_users, "PUT /api/user-management/users/{id}": _put_user_management,
           "PATCH /api/user-management/users/{id}/role": _patch_role}


def _answer(r):
    if isinstance(r, dict):
        return r.get("promotion_password_reset")
    if hasattr(r, "body"):
        import json
        return json.loads(r.body).get("promotion_password_reset")
    return r.promotion_password_reset


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_a_promotion_takes_back_a_password_someone_else_set_and_emails_a_link(db, world, route):
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    db.commit()
    world.smtp = True
    answer = _answer(PROMOTE[route](db, carol, bob))
    db.expire_all()
    after = db.get(User, bob.id)
    assert after.role == RoleEnum.ADMIN
    assert not verify_password(OLD, after.password_hash), "the password someone else set no longer works"
    assert po.nobody_knows(after), "and it is marked as a password nobody can type"
    assert world.revoked.count(bob.id) >= 1, "their sessions end"
    assert _marked(db, bob) == (ada.id, True), "marked until they set their own"
    (row,) = _audit(db, "password_reset_at_promotion")
    assert (row.user_id, row.resource_id, row.status) == (carol.id, str(bob.id), "success")
    assert row.details["target_username"] == "bob" and row.details["password_set_by"] == "ada"
    assert row.details["reason"] == "set_by_other"
    # A link of the self-service kind to their own address: only their inbox chooses the new password.
    ((who, created_by, to, note, made_by_other),) = world.sent
    assert (who, created_by, to, made_by_other) == ("bob", None, "bob@example.com", False)
    assert "You were made an administrator" in note
    assert answer == {"emailed": True, "reset_link": None, "expires_in_minutes": None, "why": "set_by_other",
                      "says": "ada had set bob's password, so it no longer works. A link to choose a new one was "
                              "emailed to them."}
    (change,) = [n[2] for n in world.notices if n[:2] == ("bob", "Your password was reset")]
    assert "A link to choose a new one was sent to your email address." in change


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_without_email_the_promoting_administrator_gets_a_link_to_hand_over(db, world, route):
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    db.commit()
    answer = _answer(PROMOTE[route](db, carol, bob))
    assert world.sent == []
    # No public address is configured here, so the link comes back relative, for the page to complete from its
    # own address (emailed links are built on the configured address only, never on the request's).
    assert answer["emailed"] is False and answer["reset_link"].startswith("/?reset=")
    assert answer["expires_in_minutes"]
    (link,) = db.query(PasswordResetToken).filter(PasswordResetToken.user_id == bob.id).all()
    assert (link.created_by, link.made_by_other) == (carol.id, True), "judged again when used"
    (minted,) = _audit(db, "password_reset_link_minted")
    assert minted.user_id == carol.id and minted.details["at_promotion"] is True
    (change,) = [n[2] for n in world.notices if n[:2] == ("bob", "Your password was reset")]
    assert "The administrator who made you one has a link for you to choose a new one." in change


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_a_promotion_whose_link_cannot_be_made_says_what_was_done(db, world, monkeypatch, route):
    """The link is made after the promotion's commit, in the account's turn at its sessions. Where that wait runs out
    the promotion stands: "try again" would find an administrator already, and nobody would have a link."""
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    db.commit()
    of_bob = bob.id

    def ran_out(*a, **k):
        raise sa.exc.OperationalError("SELECT pg_advisory_xact_lock", {}, Exception("lock timeout"))
    monkeypatch.setattr(api, "_add_reset_token", ran_out)
    assert _answer(PROMOTE[route](db, carol, bob)) == {
        "emailed": False, "reset_link": None, "expires_in_minutes": None, "why": "set_by_other",
        "says": "ada had set bob's password, so it no longer works. No link to choose a new one could be made: set a "
                "password for them."}
    db.expire_all()
    assert db.get(User, of_bob).role == RoleEnum.ADMIN
    assert _audit(db, "password_reset_link_minted") == []
    (change,) = [n[2] for n in world.notices if n[:2] == ("bob", "Your password was reset")]
    assert "Ask an administrator to set a new one." in change


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_a_promotion_link_is_handed_over_after_an_administrators_recent_change_of_the_address(db, world, route):
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    # Within 14 days an administrator moved the address. A self-service link goes to the one before. The one to an
    # administrator's account goes to neither: the new one waits its days, and the one before may be mistyped.
    row = cc.record_made(db, kind=cc.EMAIL, target_id=bob.id, requester_id=ada.id, requester_name="ada",
                         now=cc.utcnow() - timedelta(days=3))
    row.payload = cc.applied_email_payload({"old_email": "bob@example.com", "new_email": "bob@new.example.org"})
    bob.email = "bob@new.example.org"
    db.commit()
    world.smtp = True
    answer = _answer(PROMOTE[route](db, carol, bob))
    assert world.sent == [] and answer["emailed"] is False and answer["reset_link"]
    (row,) = _audit(db, "password_reset_link_minted")
    assert row.user_id == carol.id


def test_a_link_goes_to_the_promoting_administrator_when_the_address_was_just_changed(db, world, monkeypatch):
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    db.commit()
    world.smtp = True
    # An administrator moved the address within 14 days and there was none before: nothing may be sent.
    monkeypatch.setattr(api, "_self_service_reset_destination", lambda db, user: None)
    answer = _answer(_patch_role(db, carol, bob))
    assert world.sent == [] and answer["reset_link"]


def _own_after_one_set_by(db, person, setter_id, ago):
    """``person`` replaced a password that ``setter_id`` had set with one of their own, ``ago`` before now."""
    po.set_by_other(person, setter_id, datetime.utcnow() - ago - timedelta(days=1))
    po.set_by_self(person, datetime.utcnow() - ago)
    db.commit()
    return person.password_set_by_other_ended_at


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_a_promotion_takes_back_a_password_that_lately_replaced_one_set_by_someone_else(db, world, route):
    ada, carol, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    replaced = _own_after_one_set_by(db, bob, ada.id, timedelta(days=13, hours=23))
    assert _marked(db, bob) == (None, False), "it counts as his own"
    world.smtp = True
    before = datetime.utcnow()
    answer = _answer(PROMOTE[route](db, carol, bob))
    db.expire_all()
    after = db.get(User, bob.id)
    assert after.role == RoleEnum.ADMIN and not verify_password(OLD, after.password_hash)
    assert po.nobody_knows(after) and world.revoked.count(bob.id) >= 1
    assert _marked(db, bob) == (ada.id, True), "marked until they set their next one"
    assert after.password_set_by_other_ended_at >= before, "and the 14 days count from the promotion"
    (row,) = _audit(db, "password_reset_at_promotion")
    assert row.details == {"target_username": "bob", "reason": "lately_set_by_other", "password_set_by": "ada",
                           "password_replaced_at": replaced.isoformat() + "Z"}
    ((who, created_by, to, note, made_by_other),) = world.sent
    assert (who, created_by, to, made_by_other) == ("bob", None, "bob@example.com", False)
    said = ("You were made an administrator. In the last 14 days your account may have had a password that someone "
            "else set, so yours was reset")
    assert f"{said}: choose a new one with this link." in note
    assert answer == {"emailed": True, "reset_link": None, "expires_in_minutes": None, "why": "lately_set_by_other",
                      "says": "In the last 14 days bob may have had a password that ada set, so the present one no "
                              "longer works. A link to choose a new one was emailed to them."}
    (change,) = [n[2] for n in world.notices if n[:2] == ("bob", "Your password was reset")]
    assert change == (f"{said} and you were signed out everywhere. A link to choose a new one was sent to your email "
                      "address.")


def test_without_email_the_link_for_such_a_password_is_handed_over_and_a_second_promotion_resets_again(db, world):
    carol, bob = _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    _own_after_one_set_by(db, bob, None, timedelta(days=2))      # by the host's operator, or an account deleted since
    answer = _answer(_patch_role(db, carol, bob))
    assert answer["emailed"] is False and answer["reset_link"].startswith("/?reset=")
    (row,) = _audit(db, "password_reset_at_promotion")
    assert row.details["password_set_by"] is None
    (change,) = [n[2] for n in world.notices if n[:2] == ("bob", "Your password was reset")]
    assert "In the last 14 days your account may have had a password that someone else set" in change
    # He chooses his own, is an ordinary user again and is made an administrator once more, all in those days.
    bob = db.get(User, bob.id)
    bob.password_hash, bob.role = hash_password(OLD), RoleEnum.USER
    po.set_by_self(bob)
    db.commit()
    assert _answer(_patch_role(db, carol, bob)) is not None
    assert not verify_password(OLD, db.get(User, bob.id).password_hash)


@pytest.mark.parametrize("before", ["never one set by someone else", "one that ended 14 days ago"])
@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_a_promotion_leaves_a_password_of_the_persons_own_where_it_is_told_to(db, world, route, before):
    """The administrator took the tick away: the password stays, and the log says that and by whom. Their sessions end
    as at every promotion (_record_admin_grant)."""
    carol, bob = _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    if before == "one that ended 14 days ago":
        _own_after_one_set_by(db, bob, carol.id, timedelta(days=14, minutes=1))
    answer = _answer(PROMOTE[route](db, carol, bob, choose_new_password=False))
    assert answer is None
    assert verify_password(OLD, db.get(User, bob.id).password_hash)
    assert po.nobody_knows(db.get(User, bob.id)) is False
    assert _audit(db, "password_reset_at_promotion") == [] and world.sent == []
    (row,) = _audit(db, "password_kept_at_promotion")
    assert (row.user_id, row.resource_id) == (carol.id, str(bob.id))
    assert row.details == {"target_username": "bob", "reason": "asked"} and bob.id in world.revoked


def test_the_users_list_says_whose_password_it_is(db, world, monkeypatch):
    from app.core import sign_in_lockout
    # What else the list reads: the sign-in locks (none).
    monkeypatch.setattr(sign_in_lockout, "blocks_by_user", lambda db, ids: {})
    ada, bob, carol = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob"), _user(db, "carol")
    po.set_by_other(bob, ada.id)
    po.set_by_other(carol, None)
    db.commit()
    ended = _own_after_one_set_by(db, _user(db, "dan"), ada.id, timedelta(days=3))
    _own_after_one_set_by(db, _user(db, "eve"), ada.id, timedelta(days=15))
    people = {u.username: u for u in run_coroutine(api.list_users(current_user=ada, db=db))}
    listed = {name: u.password_set_by_other for name, u in people.items()}
    assert listed["ada"] is None
    assert listed["bob"]["by"] == "ada" and listed["bob"]["at"].endswith("Z")
    assert listed["carol"]["by"] is None
    assert listed["dan"] is None and listed["eve"] is None
    # And who held one until lately: making them an administrator resets their password too.
    lately = {name: u.password_lately_set_by_other for name, u in people.items()}
    assert lately == {"ada": None, "bob": None, "carol": None, "eve": None,
                      "dan": {"by": "ada", "ended_at": ended.isoformat() + "Z"}}


# --------------------------------------------------------------------------- at approval

def test_a_password_set_with_nobody_named_still_counts(db, world):
    # The host operator set it, or whoever set it has since been deleted: nobody is named, and it is still
    # someone else's.
    carol, bob = _user(db, "carol", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, None)
    db.commit()
    assert po.is_set_by_other(bob)
    assert _answer(_patch_role(db, carol, bob)) is not None
    assert not verify_password(OLD, db.get(User, bob.id).password_hash)
    (row,) = _audit(db, "password_reset_at_promotion")
    assert row.details["password_set_by"] is None


def _independent(db, *names):
    """Administrators of long standing, none made by another (as the host tool would have made them)."""
    out = []
    for name in names:
        u = _user(db, name, RoleEnum.ADMIN)
        admin_grants.record(db, u.id, granted_by_id=None, granted_by_name=cc.HOST_OPERATOR)
        db.query(AdminGrant).filter(AdminGrant.user_id == u.id).update(
            {AdminGrant.granted_at: datetime.utcnow() - timedelta(days=30)})
        db.commit()
        out.append(u)
    return out


def test_the_rule_refuses_an_approver_whose_password_someone_else_set():
    kw = dict(requester_id="r", approver_grant=None, requester_grant=None, changed=set(),
              requested_at=datetime.utcnow(), target_id="t")
    assert cc.refusal_reason("a", approver_sign_in=None, **kw) is None
    assert cc.refusal_reason("a", approver_sign_in=cc.PASSWORD_NOT_OWN, **kw) == cc.PASSWORD_NOT_OWN
    # The rules before it keep their precedence.
    assert cc.refusal_reason("r", approver_sign_in=cc.PASSWORD_NOT_OWN, **kw) == cc.ASKED


def test_an_administrator_holding_a_password_someone_else_set_may_not_approve(db, world):
    alice, bob = _independent(db, "alice", "bob")
    carol = _user(db, "carol")
    cc.record_made(db, kind=cc.EMAIL, target_id=carol.id, requester_id=alice.id, requester_name="alice")
    db.commit()
    change = cc.hold(db, kind=cc.RESET_LINK, target_id=carol.id, requester_id=alice.id, requester_name="alice",
                     summary="s", payload={"delivery": "copy"})
    db.commit()
    assert cc.approval_refusal(db, change, bob.id) is None
    po.set_by_other(bob, alice.id)
    db.commit()
    assert cc.approval_refusal(db, change, bob.id) == cc.PASSWORD_NOT_OWN
    assert [a.username for a in cc.approvers(db, alice.id, change)] == []
    # The approve route refuses it, saying why.
    with pytest.raises(HTTPException) as refused:
        run_coroutine(api.approve_credential_request(change_id=change.id, request=_request(), current_user=bob,
                                                     db=db))
    assert refused.value.status_code == 403
    assert "Your current password was set by someone else" in refused.value.detail
    # A second change nobody else may approve is refused, naming the rule.
    with pytest.raises(cc.NoApprover) as none:
        cc.decide(db, requester_id=alice.id, target_id=carol.id)
    assert none.value.refusals == [("bob", cc.PASSWORD_NOT_OWN)]
    assert api._no_approver_text(none.value.refusals, "carol") == "bob holds a password someone else set"
    assert api._approval_refusal_text(cc.PASSWORD_NOT_OWN, "alice", short=True) == \
        "You cannot approve this: your password was set by someone else."


# --------------------------------------------------------------------------- existing accounts, from the log

def _row(db, action, when, *, by=None, username=None, resource=None, details=None, status="success"):
    db.add(AuditLog(action=action, status=status, user_id=by.id if by is not None else None,
                    username=username if username is not None else (by.username if by is not None else None),
                    resource_type="user" if resource is not None else None,
                    resource_id=str(resource.id) if resource is not None else None, details=details or {},
                    timestamp=when))


def test_existing_accounts_are_filled_from_the_audit_log(db):
    t = datetime(2026, 1, 1)
    ada, gone = User(username="ada", password_hash="x", role=RoleEnum.ADMIN), User(username="gone", password_hash="x")
    bea = User(username="bea", password_hash="x", role=RoleEnum.ADMIN)
    names = ("created", "set", "set_then_own", "host_set", "linked", "self_link", "approved", "invited", "nothing",
             "host_link", "failed_set", "set_by_gone", "approved_named", "approved_link", "linked_then_own",
             "own_route", "linked_by_gone", "asked_after_link")
    people = {n: User(username=n, password_hash="x") for n in names}
    db.add_all([ada, bea, gone, *people.values()])
    db.commit()
    p = people
    _row(db, "user_created", t, by=ada, resource=p["created"], details={"created_username": "created"})
    _row(db, "user_updated", t, by=ada, resource=p["set"], details={"changes": {"password": "changed"}})
    _row(db, "user_updated", t, by=ada, resource=p["set_then_own"], details={"changes": {"password": "changed"}})
    _row(db, "self_account_update", t + timedelta(days=1), by=p["set_then_own"], details={"fields": ["password"]})
    _row(db, "user_updated", t, username=cc.HOST_OPERATOR, resource=p["host_set"],
         details={"changes": {"password": "changed"}, "by": "host operator"})
    _row(db, "password_reset_link_minted", t, by=ada, details={"target_user_id": str(p["linked"].id)})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["linked"])
    _row(db, "user_updated", t, by=ada, resource=p["self_link"], details={"changes": {"password": "changed"}})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["self_link"])   # asked for by the person
    _row(db, "credential_change_approved", t, by=ada, resource=p["approved"],
         details={"kind": "password", "requested_by": "gone"})
    _row(db, "credential_change_approved", t, by=ada, resource=p["approved_named"],
         details={"kind": "password", "requested_by": "bea"})
    # A link an administrator approved is handed to that administrator: its maker.
    _row(db, "credential_change_approved", t, by=ada, resource=p["approved_link"],
         details={"kind": "reset_link", "requested_by": "bea"})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["approved_link"])
    # Another account's link used, then later one the person asked for (which leaves no row of its own).
    _row(db, "password_reset_link_minted", t, by=ada, details={"target_user_id": str(p["linked_then_own"].id)})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["linked_then_own"])
    _row(db, "password_reset_completed", t + timedelta(days=2), by=p["linked_then_own"])
    # Their own, through an administrator's route.
    _row(db, "user_updated", t, by=p["own_route"], resource=p["own_route"], details={"changes": {"password": "changed"}})
    _row(db, "account_invitation_accepted", t, by=p["invited"])
    # The row of a used link says whose the password became: a link whose maker's account was deleted since (its row
    # names nobody now); a link the person asked for after an administrator's (which leaves no row naming them).
    _row(db, "password_reset_link_minted", t, username="gone", details={"target_user_id": str(p["linked_by_gone"].id)})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["linked_by_gone"],
         details={"link_made_by_other": True})
    _row(db, "password_reset_link_minted", t, by=ada, details={"target_user_id": str(p["asked_after_link"].id)})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["asked_after_link"],
         details={"link_made_by_other": False})
    _row(db, "password_reset_link_minted", t, username=cc.HOST_OPERATOR, details={"target_user_id": str(p["host_link"].id)})
    _row(db, "password_reset_completed", t + timedelta(hours=1), by=p["host_link"])
    _row(db, "user_updated", t, by=ada, resource=p["failed_set"], details={"changes": {"password": "changed"}},
         status="failure")
    _row(db, "user_updated", t, by=gone, resource=p["set_by_gone"], details={"changes": {"password": "changed"}})
    # A row that changed something else says nothing about the password.
    _row(db, "user_updated", t + timedelta(days=2), by=ada, resource=p["nothing"], details={"changes": {"email": "x"}})
    db.commit()
    gone_id = gone.id
    db.execute(User.__table__.delete().where(User.__table__.c.id == gone_id))
    db.commit()
    assert po.backfill_from_audit(db) == 9
    db.expire_all()
    got = {n: (db.get(User, u.id).password_set_by, db.get(User, u.id).password_set_by_other_at) for n, u in p.items()}
    assert got == {
        "created": (ada.id, t), "set": (ada.id, t), "set_then_own": (None, None), "host_set": (None, t),
        "linked": (ada.id, t + timedelta(hours=1)), "self_link": (None, None),
        # Set as the one who asked chose it; whose account is gone, so nobody is named.
        "approved": (None, t), "invited": (None, None), "nothing": (None, None), "host_link": (None, None),
        "failed_set": (None, None), "set_by_gone": (None, t), "approved_named": (bea.id, t),
        "approved_link": (ada.id, t + timedelta(hours=1)), "linked_then_own": (None, None), "own_route": (None, None),
        "linked_by_gone": (None, t + timedelta(hours=1)), "asked_after_link": (None, None)}
    assert gone_id not in {v[0] for v in got.values()}


def test_the_boot_adds_the_columns_and_fills_them_once():
    source = (Path(__file__).resolve().parent.parent / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    body = source[source.index("def _run_lightweight_migrations():"):source.index("def _verify_retired_object_id_triggers")]
    assert body.count("password_origin.add_columns_once(db)") == 1
    assert "ADD COLUMN IF NOT EXISTS password_set_by UUID REFERENCES users(id) ON DELETE SET NULL" in po.COLUMNS_DDL
    assert "ADD COLUMN IF NOT EXISTS password_set_by_other_at TIMESTAMP" in po.COLUMNS_DDL


def test_the_columns_are_filled_only_when_they_are_added(monkeypatch):
    ran = []
    fake = SimpleNamespace(execute=lambda stmt, *a: ran.append(str(stmt)))
    monkeypatch.setattr(po, "backfill_from_audit", lambda db: ran.append("backfill") or 3)
    monkeypatch.setattr(po, "columns_exist", lambda db: True)
    assert po.add_columns_once(fake) is None and ran == []
    monkeypatch.setattr(po, "columns_exist", lambda db: False)
    assert po.add_columns_once(fake) == 3
    assert ran[-2:] == [po.COLUMNS_DDL, "backfill"]


def test_existing_accounts_get_the_end_of_a_password_someone_else_set_from_the_audit_log(db, monkeypatch):
    """At the upgrade each account gets the time of its latest own change of its password, or of one taken back at a
    promotion, in the 14 days before the upgrade, whatever the rows before it say: one someone else set, nothing (they
    may be archived or gone), or a password the person chose (an account made by sign-up or from an invitation waits
    too). Not one whose own change is older (it held nothing), nor one someone else set it for (the mark refuses it),
    nor one the rows say nothing of: with the rows of the 14 days before the upgrade all there, those accounts are
    held by nothing."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "audit_log_retention_days", 0)
    now = datetime(2026, 12, 19, 12, 0)
    ada = User(username="ada", password_hash="x", role=RoleEnum.ADMIN)
    names = ("lately_own", "own_unknown_before", "signed_up", "invited", "set_now", "untouched", "long_own",
             "linked_by_ada", "taken_back", "asked_after_ada", "linked_by_gone")
    p = {n: User(username=n, password_hash="x") for n in names}
    db.add_all([ada, *p.values()])
    db.commit()
    _row(db, "user_updated", now - timedelta(days=30), by=ada, resource=p["lately_own"],
         details={"changes": {"password": "changed"}})
    _row(db, "self_account_update", now - timedelta(days=3), by=p["lately_own"], details={"fields": ["password"]})
    _row(db, "password_reset_completed", now - timedelta(days=5), by=p["own_unknown_before"])
    _row(db, "account_self_signup", now - timedelta(days=60), by=p["signed_up"], resource=p["signed_up"])
    _row(db, "self_account_update", now - timedelta(days=2), by=p["signed_up"], details={"fields": ["password"]})
    _row(db, "account_invitation_accepted", now - timedelta(days=60), by=p["invited"])
    _row(db, "self_account_update", now - timedelta(days=2), by=p["invited"], details={"fields": ["password"]})
    _row(db, "user_updated", now - timedelta(days=1), by=ada, resource=p["set_now"],
         details={"changes": {"password": "changed"}})
    _row(db, "user_created", now - timedelta(days=90), by=ada, resource=p["long_own"])
    _row(db, "self_account_update", now - timedelta(days=40), by=p["long_own"], details={"fields": ["password"]})
    _row(db, "password_reset_link_minted", now - timedelta(days=4), by=ada,
         details={"target_user_id": str(p["linked_by_ada"].id)})
    _row(db, "password_reset_completed", now - timedelta(days=4, hours=-1), by=p["linked_by_ada"])
    _row(db, "user_updated", now - timedelta(days=30), by=ada, resource=p["taken_back"],
         details={"changes": {"password": "changed"}})
    _row(db, "password_reset_at_promotion", now - timedelta(days=2), by=ada, resource=p["taken_back"])
    # ada set it and made a link; the person later used one they asked for (no row names it): their own change.
    _row(db, "user_updated", now - timedelta(days=30), by=ada, resource=p["asked_after_ada"],
         details={"changes": {"password": "changed"}})
    _row(db, "password_reset_link_minted", now - timedelta(days=10), by=ada,
         details={"target_user_id": str(p["asked_after_ada"].id)})
    _row(db, "password_reset_completed", now - timedelta(days=3), by=p["asked_after_ada"],
         details={"link_made_by_other": False})
    # A link made by an account deleted since: not the person's own change.
    _row(db, "password_reset_link_minted", now - timedelta(days=5), username="gone",
         details={"target_user_id": str(p["linked_by_gone"].id)})
    _row(db, "password_reset_completed", now - timedelta(days=5, hours=-1), by=p["linked_by_gone"],
         details={"link_made_by_other": True})
    db.commit()
    po.backfill_from_audit(db)
    db.commit()
    assert po.fill_ended_at_upgrade(db, now) == 6
    db.commit()
    db.expire_all()
    assert {n: db.get(User, u.id).password_set_by_other_ended_at for n, u in p.items()} == {
        "lately_own": now - timedelta(days=3), "own_unknown_before": now - timedelta(days=5),
        "signed_up": now - timedelta(days=2), "invited": now - timedelta(days=2), "set_now": None, "untouched": None,
        "long_own": None, "linked_by_ada": None, "taken_back": now - timedelta(days=2),
        "asked_after_ada": now - timedelta(days=3), "linked_by_gone": None}


def test_the_end_at_the_upgrade_is_the_latest_own_change_whatever_came_before(db, monkeypatch):
    """sam's password was set by ada 30 days before the upgrade; 20 days before it he "changed" it to the same one (the
    release then wrote his change and kept the mark), and 3 days before it to one of his own: he waits from that last
    change. kim signed up 100 days before; an administrator whose account has been deleted since set her password 30
    days before (the row names nobody now); she changed it 3 days before: she waits from her change. lou changed his
    own 20 days before: that holds nothing. Mutations: an own change counted only after someone else's or nothing, any
    own change recorded however old: caught."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "audit_log_retention_days", 0)
    now = datetime(2026, 12, 19, 12, 0)
    ada = User(username="ada", password_hash="x", role=RoleEnum.ADMIN)
    sam, kim, lou = (User(username=n, password_hash="x") for n in ("sam", "kim", "lou"))
    db.add_all([ada, sam, kim, lou])
    db.commit()
    _row(db, "user_updated", now - timedelta(days=30), by=ada, resource=sam,
         details={"changes": {"password": "changed"}})
    _row(db, "self_account_update", now - timedelta(days=20), by=sam, details={"fields": ["password"]})
    _row(db, "self_account_update", now - timedelta(days=3), by=sam, details={"fields": ["password"]})
    _row(db, "account_self_signup", now - timedelta(days=100), by=kim, resource=kim)
    _row(db, "user_updated", now - timedelta(days=30), username="gone", resource=kim,
         details={"changes": {"password": "changed"}})
    _row(db, "self_account_update", now - timedelta(days=3), by=kim, details={"fields": ["password"]})
    _row(db, "self_account_update", now - timedelta(days=20), by=lou, details={"fields": ["password"]})
    db.commit()
    assert po.fill_ended_at_upgrade(db, now) == 2
    db.commit()
    db.expire_all()
    got = {u.username: db.get(User, u.id) for u in (ada, sam, kim, lou)}
    assert {n: u.password_set_by_other_ended_at for n, u in got.items()} == {
        "ada": None, "sam": now - timedelta(days=3), "kim": now - timedelta(days=3), "lou": None}
    since = now - timedelta(days=po.ENDED_WINDOW_DAYS)
    assert {n: po.set_by_other_ended_since(u, since) for n, u in got.items()} == {
        "ada": False, "sam": True, "kim": True, "lou": False}


def test_an_audit_row_with_no_time_does_not_stop_the_fill(db, monkeypatch):
    """The vault writes every audit row with a time, but restored or hand-made rows may lack one. ann's own change and
    the take-back of her password have none: the fill finishes and records nothing for her (such a row says nothing of
    the 14 days before the upgrade), and still records bea's own change of 3 days before. Were the fill to fail, the
    column would not be added and every start would fail the same way. Mutation: the time compared unchecked: caught."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "audit_log_retention_days", 0)
    now = datetime(2026, 12, 19, 12, 0)
    ann, bea = (User(username=n, password_hash="x") for n in ("ann", "bea"))
    db.add_all([ann, bea])
    db.commit()
    _row(db, "self_account_update", now - timedelta(days=3), by=ann, details={"fields": ["password"]})
    _row(db, "password_reset_at_promotion", now - timedelta(days=2), resource=ann)
    _row(db, "self_account_update", now - timedelta(days=3), by=bea, details={"fields": ["password"]})
    db.commit()
    db.query(AuditLog).filter((AuditLog.user_id == ann.id) | (AuditLog.resource_id == str(ann.id))).update(
        {AuditLog.timestamp: None}, synchronize_session=False)
    db.commit()
    assert db.query(AuditLog).filter(AuditLog.timestamp.is_(None)).count() == 2
    assert po.fill_ended_at_upgrade(db, now) == 1
    db.commit()
    db.expire_all()
    assert {u.username: db.get(User, u.id).password_set_by_other_ended_at for u in (ann, bea)} == {
        "ann": None, "bea": now - timedelta(days=3)}


@pytest.mark.parametrize("gone", ["a pass deleted rows of those days", "a pass that does not say what it deleted",
                                  "the deployment keeps rows 7 days", "nothing deleted", "rows deleted before"])
def test_when_rows_of_the_14_days_before_the_upgrade_may_be_gone_accounts_wait_from_the_upgrade(db, monkeypatch,
                                                                                                gone):
    """When the audit rows that would show a recent end may have been deleted (the pruner says so, or the deployment
    keeps rows for less than 14 days), every account whose password is its own and typeable, with no end within the
    14 days, gets the upgrade time. Not an account whose password someone else set (refused as such), nor one whose
    password nobody can type, nor one whose end the rows show within the 14 days. Nothing is deleted within them
    (or only before them): the accounts are held by nothing, and an own change older than the 14 days records
    nothing."""
    from app.core.config import settings
    now = datetime(2026, 12, 19, 12, 0)
    monkeypatch.setattr(settings, "audit_log_retention_days", 7 if gone == "the deployment keeps rows 7 days" else 0)
    ada = User(username="ada", password_hash="x", role=RoleEnum.ADMIN)
    own, old_end, lately, theirs, nobody = (User(username=n, password_hash=hash_password(OLD)) for n in
                                            ("own", "old_end", "lately", "theirs", "nobody"))
    db.add_all([ada, own, old_end, lately, theirs, nobody])
    db.commit()
    po.set_by_other(theirs, ada.id, now - timedelta(days=40))
    nobody.password_hash = hash_password("random-bytes-nobody-keeps")
    po.mark_nobody_knows(nobody)
    _row(db, "user_updated", now - timedelta(days=50), by=ada, resource=old_end,
         details={"changes": {"password": "changed"}})
    _row(db, "self_account_update", now - timedelta(days=20), by=old_end, details={"fields": ["password"]})
    _row(db, "self_account_update", now - timedelta(days=6), by=lately, details={"fields": ["password"]})
    newest = {"a pass deleted rows of those days": now - timedelta(days=2),
              "rows deleted before": now - timedelta(days=15)}.get(gone)
    if gone != "nothing deleted" and gone != "the deployment keeps rows 7 days":
        details = {} if gone == "a pass that does not say what it deleted" else {
            "job": "audit_logs", "table": "audit_logs", "deleted": 40, "oldest": "2026-11-01T00:00:00Z",
            "newest": newest.isoformat() + "Z"}
        db.add(AuditLog(action="retention_pruned", status="success", resource_type="table", resource_id="audit_logs",
                        details=details, timestamp=now - timedelta(days=1)))
    db.commit()
    held = gone not in ("nothing deleted", "rows deleted before")
    assert po.fill_ended_at_upgrade(db, now) == (4 if held else 1)
    db.commit()
    db.expire_all()
    got = {u.username: db.get(User, u.id).password_set_by_other_ended_at
           for u in (ada, own, old_end, lately, theirs, nobody)}
    assert got == {"ada": now if held else None, "own": now if held else None,
                   "old_end": now if held else None, "lately": now - timedelta(days=6),
                   "theirs": None, "nobody": None}


def test_the_boot_adds_the_end_column_and_fills_it_once():
    source = (Path(__file__).resolve().parent.parent / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    body = source[source.index("def _run_lightweight_migrations():"):source.index("def _verify_retired_object_id_triggers")]
    assert body.count("password_origin.add_ended_column_once(db)") == 1
    # After the columns it reads.
    assert body.index("password_origin.add_columns_once(db)") < body.index("password_origin.add_ended_column_once(db)")
    assert po.ENDED_DDL == "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_set_by_other_ended_at TIMESTAMP"
    assert User.__table__.c.password_set_by_other_ended_at.nullable
    assert User.__table__.c.password_set_by_other_ended_at.server_default is None


def test_the_end_column_is_filled_only_when_it_is_added(monkeypatch):
    ran = []
    fake = SimpleNamespace(execute=lambda stmt, *a: ran.append(str(stmt)))
    monkeypatch.setattr(po, "fill_ended_at_upgrade", lambda db, now=None: ran.append("fill") or 4)
    monkeypatch.setattr(po, "ended_column_exists", lambda db: True)
    assert po.add_ended_column_once(fake) is None and ran == []
    monkeypatch.setattr(po, "ended_column_exists", lambda db: False)
    assert po.add_ended_column_once(fake) == 4
    assert ran[-2:] == [po.ENDED_DDL, "fill"]


def test_a_password_taken_back_at_a_promotion_leaves_the_record_that_the_account_had_one(db, world):
    """The account's password was set by somebody else: the promotion replaces it by one nobody knows. That the
    account has had a password stays on the account (the hash that said so is gone), and so does when the password
    someone else set ended, which no audit row is needed for; the account stays marked."""
    ada, bob = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id)
    db.commit()
    assert bob.had_a_password_at is None and bob.password_set_by_other_ended_at is None
    before = datetime.utcnow()
    assert api._take_back_password_at_promotion(db, bob, by=ada) == {"user_id": bob.id, "why": "set_by_other",
                                                                          "set_by": "ada"}
    db.commit()
    assert po.nobody_knows(bob) and bob.had_a_password_at is not None and po.has_had_one(bob)
    assert before <= _ended(db, bob) <= datetime.utcnow() and po.is_set_by_other(db.get(User, bob.id))
