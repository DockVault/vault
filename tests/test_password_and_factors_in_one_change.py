"""One change puts a stranger out: a new password, or a reset link, that takes the account's passkeys and other second
factors with it (offline, a real SQLite database; app/api/api_server.py _make_credential_change, do_reset,
app/core/credential_changes.py takes_the_factors).

Anna's password was stolen, and whoever has it added a passkey. A new password alone leaves the passkey, and a reset of
the second factor alone leaves the password. Each is a change to her sign-in details, so in a vault with one
administrator the second was refused, and with two it waited: the stranger stayed. The administrator now asks for both
in one step, and it is counted, held, approved and recorded as one change.
"""
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _vault_on_sqlite import every_table

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import auditor_rights, password_reset, session_end, webauthn_settings  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core.models import (ActiveSession, AuditLog, CredentialChange, PasswordResetToken, RoleEnum,  # noqa: E402
                             SecondFactorEnrollment, SecondFactorRecoveryCode, User,
                             UserEndpointPermission, WebAuthnCredential)
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit

PEPPER = "r" * 48 + ":password_reset"
NEW = "Chosen-By-Ada-8x!"


@pytest.fixture
def db(monkeypatch):
    from app.core import rate_limiter
    monkeypatch.setattr(session_end, "_redis", lambda: None)
    monkeypatch.setattr(api, "_force_close_after_commit", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_validate_password_policy", lambda db, pw: None)
    monkeypatch.setattr(api, "_reset_pepper", lambda: PEPPER)
    monkeypatch.setattr(password_reset, "pepper_ok", lambda pepper: True)
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (False, 15))
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    monkeypatch.setattr(api, "_smtp_configured", lambda db: True)
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.test")
    with every_table() as session:
        session.told = []
        monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: session.told.append((ids, kind, kw)))
        monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
        yield session


def _user(db, name, role=RoleEnum.USER, manages=False):
    user = User(username=name, email=f"{name}@example.com", password_hash="old", role=role, is_active=True,
                is_locked=False, sessions_ended=0, created_at=datetime.utcnow() - timedelta(days=90))
    db.add(user)
    db.commit()
    if manages or role == RoleEnum.ADMIN:
        db.add(UserEndpointPermission(user_id=user.id, endpoint_group="USER_MANAGE"))
        db.commit()
    return user


def _key(db, user, label, asked=False, added=None):
    key = WebAuthnCredential(id=uuid.uuid4(), user_id=user.id, credential_id=uuid.uuid4().bytes, public_key_cose=b"key",
                             cose_alg=-7, sign_count=0, rp_id="vault.example.test", uv_initialized=True,
                             discoverable=True, label=label, asked_after_password=asked,
                             created_at=added or datetime(2026, 12, 20, 9, 0))
    db.add(key)
    db.commit()
    return key


def _broken_into(db):
    """Anna's account as the stranger left it: her own authenticator app and recovery code, her asked-for passkey, the
    stranger's from the offer, and a session with it."""
    anna = _user(db, "anna")
    db.add(SecondFactorEnrollment(user_id=anna.id, method="totp", status="active", secret_enc="x", last_used_step=0,
                                  created_at=datetime.utcnow()))
    db.add(SecondFactorRecoveryCode(user_id=anna.id, code_prefix="abc", code_hash="h", created_at=datetime.utcnow()))
    _key(db, anna, "yubikey", asked=True)
    theirs = _key(db, anna, "Linux computer", added=datetime(2026, 12, 23, 9, 0))
    _session(db, anna, "the stranger's", theirs)
    return anna


def _session(db, user, plain, key=None):
    db.add(ActiveSession(session_token=hash_session_token(plain), user_id=user.id, ip_address="203.0.113.7",
                         expires_at=datetime.utcnow() + timedelta(days=1), channel="web",
                         passkey_id=str(key.id) if key else "none"))
    db.commit()


def _left(db, user):
    """What the account still holds that signs somebody in or stays signed in, and its password."""
    db.expire_all()
    return {"keys": db.query(WebAuthnCredential).filter_by(user_id=user.id, retired_at=None).count(),
            "app": db.query(SecondFactorEnrollment).filter_by(user_id=user.id).count(),
            "codes": db.query(SecondFactorRecoveryCode).filter_by(user_id=user.id).count(),
            "sessions": db.query(ActiveSession).filter_by(user_id=user.id, revoked=False).count()}


NOTHING = {"keys": 0, "app": 0, "codes": 0, "sessions": 0}


def _request():
    return SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.44"), method="POST",
                           url=SimpleNamespace(path="/"))


def _bare(route):
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return route


def _set_password(db, actor, target, **more):
    return run_coroutine(_bare(api.update_user)(user_id=target.id, user_update=api.UserUpdate(password=NEW, **more),
                                                current_user=actor, db=db, request=_request()))


def _reset_factor(db, actor, target):
    return run_coroutine(_bare(api.admin_reset_second_factor)(user_id=target.id, request=_request(),
                                                              current_user=actor, db=db))


def _link(db, actor, target, factors=True, route=None):
    return run_coroutine(_bare(route or api.admin_mint_reset_link)(
        user_id=target.id, request=_request(), options=api.ResetLinkOptions(remove_second_factors=factors),
        current_user=actor, db=db))


def _use(db, answer):
    return run_coroutine(api.do_reset(token=answer["reset_link"].split("?reset=")[1],
                                      body=api.ResetPasswordRequest(new_password="Annas-Own-9x!"),
                                      request=_request(), db=db))


def _rows(db, action):
    db.expire_all()
    return [r.details for r in db.query(AuditLog).order_by(AuditLog.timestamp).all() if r.action == action]


def test_with_one_administrator_one_step_leaves_the_stranger_nothing(db):
    """Mutations: the factors left; only the passkeys that sign in alone retired; the change recorded twice."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    answer = _set_password(db, ada, anna, remove_second_factors=True)
    assert answer.second_factors_removed is True and answer.passkeys_that_stay is None
    assert _left(db, anna) == NOTHING and anna.password_hash not in (None, "old")
    # She sets a factor up at her next sign-in, as after a reset.
    assert anna.second_factor_reset_at is not None
    (change,) = db.query(CredentialChange).all()
    assert (change.kind, change.status) == (cc.PASSWORD, cc.MADE)
    assert change.payload == {"email_at_change": "anna@example.com", "second_factors_removed": True}
    assert cc.label(*cc.what_of(change)) == "New password, second factors removed"
    # The activity log names both, and she is told of both in one notice, not of passkeys that stay.
    assert _rows(db, "second_factor_admin_reset") == [{"target_username": "anna", "via": "password"}]
    hers = [kw for ids, _kind, kw in db.told if ids == [str(anna.id)]]
    assert [kw["title"] for kw in hers] == ["Your password was changed and your second factor reset"]
    assert ("removed its passkeys and other second factors, and signed it out everywhere. You will set up a new second "
            "factor at your next sign-in. Your 2 passkeys no longer sign you in") in hers[0]["body"]


def test_in_two_steps_the_second_is_refused_and_the_refusal_names_the_lock(db):
    """The rule itself is as it was: with nobody to approve it, the second change is refused. What works at once is
    named in the refusal."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    first = _set_password(db, ada, anna)
    assert first.second_factors_removed is None
    assert [key["label"] for key in first.passkeys_that_stay] == ["yubikey", "Linux computer"]
    assert _left(db, anna) == {"keys": 2, "app": 1, "codes": 1, "sessions": 0}
    with pytest.raises(HTTPException) as refused:
        _reset_factor(db, ada, anna)
    assert refused.value.status_code == 409
    assert refused.value.detail.endswith(" python dockvault.py accounts. If a stranger may be signed in, lock the "
                                         "account now. That throws them out at once.")


def test_a_second_administrator_approves_both_as_one_and_reads_what_goes(db):
    """Mutations: the approval sets the password alone; the summary does not name the passkeys."""
    ada, bob, anna = _user(db, "ada", RoleEnum.ADMIN), _user(db, "bob", RoleEnum.ADMIN), _broken_into(db)
    cc.record_made(db, kind=cc.EMAIL, target_id=anna.id, requester_id=None, requester_name=cc.HOST_OPERATOR)
    db.commit()
    waiting = _set_password(db, ada, anna, remove_second_factors=True)
    assert waiting.status_code == 202
    assert b"set a new password and remove the passkeys and other second factors" in waiting.body
    assert b"lock the account now. That throws them out at once." in waiting.body
    assert _left(db, anna)["keys"] == 2 and anna.password_hash == "old"
    (held,) = db.query(CredentialChange).filter_by(status=cc.HELD).all()
    assert held.summary == ('A password the administrator chose. The account has 2 passkeys: "yubikey" (added on 20 '
                            'December 2026) and "Linux computer" (added on 23 December 2026), and an authenticator '
                            'app.')
    assert cc.request_label(*cc.what_of(held)) == "Set a new password and remove the passkeys and other second factors"

    done = api._approve_credential_change(db, held, anna, approver=bob)
    db.commit()
    assert done == {"second_factors_removed": True}
    assert _left(db, anna) == NOTHING and anna.password_hash != "old"
    assert db.query(CredentialChange).filter_by(status=cc.APPROVED).one().payload == {
        "email_at_change": "anna@example.com", "second_factors_removed": True}
    assert _rows(db, "credential_change_approved")[0]["second_factors_too"] is True
    assert _rows(db, "credential_change_held")[0]["second_factors_too"] is True


def test_a_reset_link_takes_them_when_it_is_made_and_again_when_it_is_used(db):
    """Until the link is used the old password still works, so whoever knows it can sign in and set a factor up again.
    Mutations: nothing taken when it is made; nothing taken when it is used; the sessions left when it is made."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    made = _link(db, ada, anna)
    assert made["second_factors_removed"] is True and _left(db, anna) == NOTHING and anna.password_hash == "old"
    assert db.query(CredentialChange).one().payload == {"email_at_change": "anna@example.com",
                                                        "second_factors_removed": True}
    told = [kw["body"] for ids, _kind, kw in db.told if ids == [str(anna.id)]]
    assert "Use the link now: until then your old password still works." in told[0]
    again = _key(db, anna, "another one")
    _session(db, anna, "the stranger's second", again)

    assert _use(db, made) == {"ok": True, "second_factors_removed": True}
    assert _left(db, anna) == NOTHING and anna.password_hash != "old"
    assert _rows(db, "password_reset_completed") == [{"link_made_by_other": True, "second_factors_too": True}]


def test_a_reset_link_without_the_choice_leaves_them_as_before(db):
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    made = _link(db, ada, anna, factors=False)
    assert "second_factors_removed" not in made and _left(db, anna)["keys"] == 2 and _left(db, anna)["sessions"] == 1
    assert _use(db, made).keys() == {"ok", "passkeys_that_stay", "passkeys_say"}
    assert _left(db, anna)["keys"] == 2
    assert _rows(db, "password_reset_completed") == [{"link_made_by_other": True}]


@pytest.mark.parametrize("expired", [False, True])
def test_a_link_the_person_asks_for_does_what_the_open_one_it_replaces_did(db, expired):
    """Anybody who knows the address can ask for a link, and it ends the one before it. What the administrator asked
    for goes over to it, or the stranger would undo it by asking. Not from a link that ran out: a link a person asks for
    takes no second factor away by itself. Mutations: not handed on; handed on from one that ran out."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    _link(db, ada, anna)
    _key(db, anna, "another one")
    if expired:
        db.query(PasswordResetToken).update({"expires_at": datetime.utcnow() - timedelta(minutes=1)})
        db.commit()
    link = api._mint_reset_link(db, anna, "https://vault.example.test", created_by_id=None)
    assert db.query(PasswordResetToken).filter_by(consumed_at=None).one().removes_factors is (not expired)
    _use(db, {"reset_link": link})
    assert _left(db, anna)["keys"] == (1 if expired else 0)


def test_a_link_that_was_used_hands_nothing_on(db):
    """It did what the administrator asked for. What the person sets up after it is theirs, and a link they ask for
    later takes none of it. Mutation: a used link that has not run out counted as open."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    _use(db, _link(db, ada, anna))
    assert db.query(PasswordResetToken).filter_by(removes_factors=True).one().consumed_at is not None
    _key(db, anna, "her new one", asked=True)
    link = api._mint_reset_link(db, anna, "https://vault.example.test", created_by_id=None)
    assert db.query(PasswordResetToken).filter_by(consumed_at=None).one().removes_factors is False
    _use(db, {"reset_link": link})
    assert _left(db, anna)["keys"] == 1


def test_only_who_may_reset_a_second_factor_may_ask_for_it(db):
    """The rules on who changes whose sign-in details are the ones of a password, a link and a reset: a user who manages
    users makes a link and resets no factor. Mutations: the link not asked who makes it; one's own not refused."""
    ada, anna, manager = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db), _user(db, "mia", manages=True)
    for route in (api.admin_mint_reset_link, api.admin_send_reset_link):
        with pytest.raises(HTTPException) as refused:
            _link(db, manager, anna, route=route)
        assert (refused.value.status_code, refused.value.detail) == (
            403, "Only an administrator removes somebody's passkeys and other second factors.")
        with pytest.raises(HTTPException) as own:
            _link(db, ada, ada, route=route)
        assert own.value.status_code == 400
    # Nor a temporary credential of an administrator, which every route here turns away before this too.
    lent = SimpleNamespace(id=ada.id, role=RoleEnum.ADMIN, _is_temp_session=True)
    with pytest.raises(HTTPException) as by_a_credential:
        api._refuse_the_factors_too(lent, anna)
    assert by_a_credential.value.status_code == 403 and api._refuse_the_factors_too(ada, anna) is None
    with pytest.raises(HTTPException) as alone:
        run_coroutine(_bare(api.update_user)(user_id=anna.id, user_update=api.UserUpdate(remove_second_factors=True),
                                             current_user=ada, db=db, request=_request()))
    assert alone.value.status_code == 400 and "with a new password" in alone.value.detail
    assert _left(db, anna)["keys"] == 2 and db.query(CredentialChange).count() == 0


def test_the_auditor_right_ends_as_at_a_reset_of_the_second_factor(db, monkeypatch):
    """A new password suspends the right, a reset of the second factor ends it: the two together end it.
    Mutation: told as the password, it was suspended, and came back by itself."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    kinds = []
    monkeypatch.setattr(auditor_rights, "after_credential_change", lambda db, target, kind, **kw: kinds.append(kind))
    _set_password(db, ada, anna, remove_second_factors=True)
    ben = _user(db, "ben")
    _link(db, ada, ben)
    cid = _user(db, "cid")
    _set_password(db, ada, cid)
    assert kinds == [cc.SECOND_FACTOR, cc.SECOND_FACTOR, cc.PASSWORD]


def test_the_auditor_right_ends_with_the_factor_the_used_link_takes(db, monkeypatch):
    """A right given after the link was made is bound to the factor set up since, which goes when the link is used.
    Mutations: the right left; ended by a link that takes no factor."""
    ada, anna, ben = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db), _user(db, "ben")
    with_the_factors, alone = _link(db, ada, anna), _link(db, ada, ben, factors=False)
    ended = []
    monkeypatch.setattr(auditor_rights, "after_own_factor_removed", lambda db, user: ended.append(user.username))
    _use(db, alone)
    assert ended == []
    _use(db, with_the_factors)
    assert ended == ["anna"]


@pytest.mark.parametrize("made", [True, False])
def test_an_email_that_does_not_go_says_what_is_left(db, monkeypatch, made):
    """The factors go in the transaction that makes the link. Where the link was made and only its email failed, they
    are gone, and the answer says both; where no link could be made, nothing is gone and the answer claims nothing."""
    ada, anna = _user(db, "ada", RoleEnum.ADMIN), _broken_into(db)
    if made:
        from app.core import email_actions
        monkeypatch.setattr(email_actions, "send_action_email", lambda *a, **k: False)
    else:
        monkeypatch.setattr(api, "_mint_reset_link", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no database")))
    result = api._make_credential_change(db, cc.RESET_LINK, anna, {"delivery": "email", "remove_second_factors": True},
                                         actor_id=ada.id, actor_name="ada", request=_request())
    assert result.get("email_sent") is False
    assert bool(result.get("second_factors_removed")) is made
    assert _left(db, anna)["keys"] == (0 if made else 2)
