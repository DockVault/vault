"""A rule begins to ask for a passkey that was only offered: its owner is told, once (app/api/api_server.py
_tell_of_a_passkey_a_rule_asks_for, _tell_those_a_rule_asks_a_passkey_of).

A passkey from the offer after a sign-in is not asked for after the password. A rule asks for it all the same: the role
must hold a passkey, or the account became an administrator's or an auditor's. Whoever stole a password may have added
that passkey, and from then on its rightful owner stops at it. They are told in the app and by email, in the words of
the other notice that a passkey is asked for: when the rule is saved, or at the latest where a sign-in stops there.
"""
import inspect
import types
import uuid
from datetime import datetime

import pytest

from _bare_api_env import set_bare_api_env
from _vault_on_sqlite import every_table

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import webauthn_settings  # noqa: E402
from app.core.models import RoleEnum, SecondFactorEnrollment, User, WebAuthnCredential  # noqa: E402

pytestmark = pytest.mark.unit

TITLE = "A passkey is asked for after your password"
MAC = '1 passkey: "Mac" (added on 3 December 2026)'
RULE = "The rules for your account ask for a passkey after your password from now on. Your account has "
ONE = (". Your password alone no longer signs you in. If the passkey is yours, add an authenticator app, or a passkey "
       "on a security key or another device, under Your account while you are still signed in. If you did not add it, "
       "tell an administrator at once, even if you can no longer sign in. They can lock your account at once, and then "
       "set a new password for you and remove the passkey.")


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    with every_table() as session:
        yield session


@pytest.fixture
def told(monkeypatch):
    """What each account was told in the app, and by email: [(id, title, text)], [(address, text)]."""
    said = types.SimpleNamespace(app=[], emails=[])
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        said.app.append((ids[0], title, body)) or list(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None:
                        said.emails.append((email, action_context["change"])))
    return said


@pytest.fixture
def rule(monkeypatch):
    """The roles that must hold a passkey, as a set the test changes."""
    roles = set()
    monkeypatch.setattr(webauthn_settings, "_role_rule_names", lambda user: webauthn_settings.role_name(user) in roles)
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user:
                        webauthn_settings.usable_passkeys(db, user.id, asked_for=True) > 0)
    return roles


def _account(db, name="anna", role=RoleEnum.USER):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=role, is_locked=False,
                is_active=True, sessions_ended=0)
    db.add(user)
    db.commit()
    return user


def _key(db, user, label="Mac", day=3, asked=False, **state):
    row = WebAuthnCredential(**{
        "id": uuid.uuid4(), "user_id": user.id, "credential_id": uuid.uuid4().bytes, "public_key_cose": b"key",
        "cose_alg": -7, "sign_count": 0, "rp_id": "vault.example.test", "uv_initialized": True, "discoverable": True,
        "label": label, "asked_after_password": asked, "created_at": datetime(2026, 12, day, 9), **state})
    db.add(row)
    db.commit()
    return row


def _tell(db, user):
    return api._tell_of_a_passkey_a_rule_asks_for(db, user)


def test_the_owner_is_told_once_in_the_app_and_by_email(db, told, rule):
    """Mutations: said at every sign-in; said before a rule asks; the email left out; the mark not written."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    key = _key(db, anna)
    assert _tell(db, anna) is False and told.app == [] and key.asked_told_at is None        # only offered
    rule.add("user")
    assert _tell(db, anna) is True
    assert told.app == [(str(anna.id), TITLE, RULE + MAC + ONE)]
    assert told.emails == [("anna@example.com", RULE + MAC + ONE)]
    db.refresh(key)
    assert key.asked_told_at is not None and key.asked_after_password is False    # the rule gone, it is as it was
    assert _tell(db, anna) is False and len(told.app) == len(told.emails) == 1


def test_the_words_are_those_of_the_notice_a_demand_sends(db, told, rule):
    """One text for both: what to do if the passkey is one's own, and whom to tell if it is not."""
    anna = _account(db)
    source = inspect.getsource(api._ask_for_the_passkey_a_demand_was_met_with)
    assert f'"{TITLE}"' in source and "what_to_do=_about_a_passkey_now_asked_for(db, user))" in source
    _account(db, "ada", RoleEnum.ADMIN)
    assert api._about_a_passkey_now_asked_for(db, anna) == ONE.split("signs you in. ")[1]


def test_each_passkey_is_said_once_and_a_later_one_names_itself(db, told, rule):
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _key(db, anna)
    _key(db, anna, "Linux computer", 23)
    _key(db, anna, "On a security key", 24, asked=True)          # its owner had it asked for: nothing new
    _key(db, anna, "Of long ago", 25, retired_at=datetime(2026, 12, 26))
    rule.add("user")
    assert _tell(db, anna) is True
    ((_id, _title, body),) = told.app
    assert '2 passkeys: "Mac" (added on 3 December 2026) and "Linux computer" (added on 23 December 2026).' in body
    assert "If they are yours, add an authenticator app" in body and "If you did not add one of them, tell" in body
    assert "security key" not in body.split(RULE)[1].split(". Your password")[0] and "long ago" not in body
    _key(db, anna, "Another", 27)
    assert _tell(db, anna) is True and '1 passkey: "Another"' in told.app[-1][2] and '"Mac"' not in told.app[-1][2]


@pytest.mark.parametrize("state", [{"rp_id": "old.example.test"}, {"cose_alg": -65535}, {"uv_initialized": False}],
                         ids=["made at another address", "of a kind no longer accepted", "never checked the person"])
def test_a_passkey_that_signs_in_no_more_is_not_said_to_be_asked_for(db, told, rule, state):
    """The sign-in does not ask for it, so its owner is neither warned of it nor told that it is theirs to keep. The one
    beside it that counts is named alone. Mutation: such a passkey named with it."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    dead = _key(db, anna, "Of the old vault", 2, **state)
    rule.add("user")
    assert _tell(db, anna) is False and told.app == []
    _key(db, anna)
    assert _tell(db, anna) is True
    assert told.app == [(str(anna.id), TITLE, RULE + MAC + ONE)]
    db.refresh(dead)
    assert dead.asked_told_at is None


def test_beside_an_authenticator_app_nothing_stops_and_nothing_is_said_until_it_is_gone(db, told, rule):
    """The app's code answers the sign-in. Mutation: said all the same."""
    anna = _account(db)
    _key(db, anna)
    app = SecondFactorEnrollment(id=uuid.uuid4(), user_id=anna.id, method="totp", status="active")
    db.add(app)
    db.commit()
    rule.add("user")
    assert _tell(db, anna) is False and told.app == []
    db.delete(app)
    db.commit()
    assert _tell(db, anna) is True


@pytest.mark.parametrize("who", ["an administrator", "an auditor"])
def test_whoever_becomes_one_whose_passkeys_are_all_asked_for_is_told(db, told, rule, monkeypatch, who):
    from app.core import auditor_rights
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _key(db, anna)
    if who == "an auditor":
        monkeypatch.setattr(auditor_rights, "open_grant", lambda db, user_id, lock=False:
                            types.SimpleNamespace(status="active") if user_id == anna.id else None)
    else:
        anna.role = RoleEnum.ADMIN
        db.commit()
    assert _tell(db, anna) is True and told.app[0][2] == RULE + MAC + ONE


def test_the_notice_of_a_new_administrator_says_it_and_the_sign_in_not_again(db, told, rule):
    """Mutation: the notice does not write that it told."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    key = _key(db, anna)
    assert "The next sign-in asks for it" not in api._passkeys_at_a_promotion(db, anna) and key.asked_told_at is None
    anna.role = RoleEnum.ADMIN
    db.commit()
    assert api._passkeys_at_a_promotion(db, anna).endswith(
        "The next sign-in asks for it. If it is not yours, tell an administrator at once.")
    assert _tell(db, anna) is False and told.app == []


def test_of_two_sign_ins_at_one_moment_one_tells(db, told, rule, monkeypatch):
    """Both read that nobody was told; what the database writes decides. Mutation: what was read decides."""
    anna = _account(db)
    _key(db, anna)
    rule.add("user")
    read = api._passkeys_a_rule_asks_for_now(db, anna)
    monkeypatch.setattr(api, "_passkeys_a_rule_asks_for_now", lambda db, user: read)
    assert [_tell(db, anna), _tell(db, anna)] == [True, False] and len(told.app) == len(told.emails) == 1


def test_a_failure_changes_nothing_about_the_sign_in(db, told, rule, monkeypatch):
    anna = _account(db)
    _key(db, anna)
    rule.add("user")

    def fails(*a, **k):
        raise RuntimeError("the database went away")
    monkeypatch.setattr(api, "_told_that_a_rule_asks_for", fails)
    assert _tell(db, anna) is False and told.app == []


def test_saving_the_rule_tells_everybody_it_asks(db, told, rule, monkeypatch):
    """Beside the request, one after another; nobody else. Mutation: only the first of them."""
    from contextlib import contextmanager
    from app.core import database

    @contextmanager
    def this_one():
        yield db
    monkeypatch.setattr(database, "get_db_context", this_one)
    monkeypatch.setattr(api, "REST_BETWEEN_TWO_TOLD", 0)
    monkeypatch.setattr(api.threading, "Thread", lambda target, **k: types.SimpleNamespace(start=target))
    _account(db, "ada", RoleEnum.ADMIN)
    anna, ben, carl = _account(db), _account(db, "ben"), _account(db, "carl")
    eve = _account(db, "eve", RoleEnum.EXTERNAL)
    for user in (anna, ben, eve):
        _key(db, user)
    _key(db, carl, asked=True)
    rule.add("user")
    api._tell_those_a_rule_asks_a_passkey_of()
    assert {who for who, _title, _body in told.app} == {str(anna.id), str(ben.id)}
    api._tell_those_a_rule_asks_a_passkey_of()
    assert len(told.app) == 2


@pytest.mark.parametrize("setting,value,roles,tells", [
    ("webauthn_mode", "required_for_roles", ("user",), True),
    ("webauthn_required_roles", ["user"], ("user",), True),
    ("webauthn_required_roles", [], (), False),
    ("webauthn_enrollment_grace_days", 3, ("user",), False),
], ids=["the mode", "the roles", "no role", "another setting"])
def test_the_save_of_the_rule_is_what_tells(monkeypatch, setting, value, roles, tells):
    """PUT /settings/sign-in/{setting}. Mutation: only the roles tell, not the mode."""
    from app.api import sign_in_settings_router as router
    called = []
    monkeypatch.setattr(api, "_tell_those_a_rule_asks_a_passkey_of", lambda: called.append(True))
    monkeypatch.setattr(webauthn_settings, "required_roles", lambda: roles)
    monkeypatch.setattr(webauthn_settings, "save_refusal", lambda db, key, value: None)
    monkeypatch.setattr(router, "refusal", lambda spec, value: None)
    monkeypatch.setattr(router, "limit_statements", lambda db: None)
    monkeypatch.setattr(router, "_step_up", lambda db, user, request: None)
    monkeypatch.setattr(router.run_admins, "refuse_settings", lambda db, user, keys: None)
    monkeypatch.setattr(router.registry, "refresh", lambda *a, **k: True)
    outcome = types.SimpleNamespace(status="applied")
    monkeypatch.setattr(router.setting_changes, "request", lambda db, key, value, actor: outcome)
    monkeypatch.setattr(router.setting_changes, "announce_outcome", lambda outcome, by: None)
    session = types.SimpleNamespace(commit=lambda: None, rollback=lambda: None)
    router.put_sign_in_setting(setting, router.SignInValue(value=value), None,
                               current_user=types.SimpleNamespace(username="ada"), db=session)
    assert called == ([True] if tells else [])
    outcome.status = "waiting"                              # another administrator approves it: nothing is asked yet
    del called[:]
    router.put_sign_in_setting(setting, router.SignInValue(value=value), None,
                               current_user=types.SimpleNamespace(username="ada"), db=session)
    assert called == []


@pytest.mark.parametrize("methods,alone,stops_at", [
    (["pwd"], True, "second_factor"), (["hwk", "user"], False, "password"), (["hwk", "user"], True, None),
], ids=["the password", "a passkey, the password next", "a passkey alone"])
def test_a_sign_in_that_stops_at_the_passkey_tells_at_the_latest(monkeypatch, methods, alone, stops_at):
    """For a rule that came some other way than a save here: a role changed, a file of settings. A sign-in that began
    with the passkey tells nothing. Mutations: told when the sign-in is whole, or at any step."""
    from app.services import sign_in
    told = []
    monkeypatch.setattr(api, "_tell_of_a_passkey_a_rule_asks_for", lambda db, user: told.append(user.username))
    monkeypatch.setattr(sign_in, "begin_pending", lambda db, result, stage, **k:
                        sign_in.PendingStep(stage, {"stage": stage}))
    monkeypatch.setattr(sign_in, "complete_sign_in", lambda db, result: "whole")
    monkeypatch.setattr(sign_in, "refuse_unless_the_account_may_sign_in", lambda db, user, ip: None)
    monkeypatch.setattr(sign_in, "refuse_without_the_provider", lambda db, result: None)
    monkeypatch.setattr(sign_in, "refuse_unless_the_provider_stands", lambda db, result: None)
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: True)
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user: {"state": "active", "in_effect": True})
    monkeypatch.setattr(api, "_passkey_requirement", lambda db, user: webauthn_settings.Requirement(False, False, None))
    monkeypatch.setattr(api, "AuditLogger", lambda db: types.SimpleNamespace(log_action=lambda **k: None))
    monkeypatch.setattr(sign_in, "a_passkey_meets_the_enrollment", lambda user: False)
    anna = types.SimpleNamespace(id=uuid.uuid4(), username="anna", role=RoleEnum.USER, passkey_required_since=None,
                                 password_hash="x", sso_only=False)
    result = sign_in.SignInResult(anna, methods, "203.0.113.9", user_verified=True, passwordless_allowed=alone)
    outcome = sign_in.finish(types.SimpleNamespace(), result)
    assert outcome == "whole" if stops_at is None else outcome.body == {"stage": stops_at}
    assert told == (["anna"] if stops_at == "second_factor" else [])
