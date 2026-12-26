"""What the owner of an account reads about its passkeys around a new password (offline, a real SQLite database;
app/api/api_server.py _passkeys_after_a_password, _passkeys_say, _before_a_new_password).

Anna's password was stolen, and whoever has it added a passkey. Where the sign-in with the password asks for a passkey
and hers is the stranger's, "sign in and remove it" locks her out: the change of the password ended her last session,
and the next sign-in stops at a passkey she does not have. The answer to the change, the notice, the email and the end
of a reset link say what the next sign-in asks for and whom to tell. The form says it before the change.
"""
import uuid
from datetime import datetime

import pytest
from fastapi import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _vault_on_sqlite import every_table

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import webauthn_settings  # noqa: E402
from app.core.models import RoleEnum, SecondFactorEnrollment, User, WebAuthnCredential  # noqa: E402

pytestmark = pytest.mark.unit

REQUEST = Request({"type": "http", "method": "GET", "path": "/", "raw_path": b"/", "query_string": b"", "headers": []})
MAC = '1 passkey: "Mac" (added on 3 December 2026)'
TWO = '2 passkeys: "Mac" (added on 3 December 2026) and "Linux computer" (added on 23 December 2026)'


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    with every_table() as session:
        yield session


@pytest.fixture
def told(monkeypatch):
    """The notices in the app, and the emails: (title, what it says) of each."""
    class Told(list):
        emails: list
    said = Told()
    said.emails = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, ntype, title, body=None, target=None, **_k:
                        said.append((title, body)) or list(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email, username=None, action_context=None:
                        said.emails.append(action_context["change"]))
    return said


def _account(db, name="anna", role=RoleEnum.USER, **state):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=role, is_locked=False,
                **{"is_active": True, "sessions_ended": 0, **state})
    db.add(user)
    db.commit()
    return user


def _key(db, user, label="Mac", day=3, asked=False, **state):
    db.add(WebAuthnCredential(**{
        "id": uuid.uuid4(), "user_id": user.id, "credential_id": uuid.uuid4().bytes, "public_key_cose": b"key",
        "cose_alg": -7, "sign_count": 0, "rp_id": "vault.example.test", "uv_initialized": True, "discoverable": True,
        "label": label, "asked_after_password": asked, "created_at": datetime(2026, 12, day, 9), **state}))
    db.commit()


def _sign_in_asks(monkeypatch, asks=True):
    """Whether a sign-in with the password asks for a second factor at all."""
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: asks)


def _says(db, user):
    return api._passkeys_that_stay(db, user).get("passkeys_say")


@pytest.mark.parametrize("keys,asks,says,before", [
    ([{}], False, "It still signs you in without the password. If you do not know it, sign in and remove it under Your "
                  "account.", None),
    ([{}, {"label": "Linux computer", "day": 23}], False,
     "They still sign you in without the password. If you do not know one of them, sign in and remove it under Your "
     "account.", None),
    # A second factor is demanded, and only passkeys from the offer are there: a sign-in with one of them makes it the
    # factor (_ask_for_the_passkey_a_demand_was_met_with), so whoever comes first decides.
    ([{}], True, "It still signs you in without the password. If you do not know it, sign in now and remove it under "
                 "Your account. If the sign-in asks for a passkey you do not have, tell an administrator at once.",
     f"Your account has {MAC}. A new password signs you out, and the next sign-in may ask for it. If you do not know "
     "it, remove it now, under Passkeys, before you change the password."),
    ([{"asked": True}], True, "It still signs you in without the password. The next sign-in asks for it. If it is not "
                              "yours, tell an administrator at once.",
     f"Your account has {MAC}. A new password signs you out, and the next sign-in asks for it. If it is not yours, "
     "tell an administrator at once, before you change the password."),
    # One of them comes after the password only: it is named all the same, since the sign-in asks for one of the two.
    ([{"asked": True}, {"label": "Linux computer", "day": 23, "asked": True, "discoverable": False}], True,
     "1 of them still signs you in without the password. The next sign-in asks for one of them. If none of them is "
     "yours, tell an administrator at once. If one is, sign in with it and remove the ones you do not know under Your "
     "account.",
     f"Your account has {TWO}. A new password signs you out, and the next sign-in asks for one of them. If none of "
     "them is yours, tell an administrator at once, before you change the password. If one is, remove the ones you do "
     "not know now, under Passkeys."),
    ([{"asked": True, "discoverable": False}], True, "The next sign-in asks for it. If it is not yours, tell an "
                                                     "administrator at once.",
     f"Your account has {MAC}. A new password signs you out, and the next sign-in asks for it. If it is not yours, "
     "tell an administrator at once, before you change the password."),
], ids=["offered", "two offered", "offered, a factor demanded", "asked for", "two asked for", "after the password"])
def test_every_place_says_what_the_next_sign_in_asks_for_and_what_can_be_done(db, told, monkeypatch, keys, asks, says,
                                                                              before):
    """The answer to the change, the notice, the email and the form in one: what each says is what the owner can do.
    Mutations: "sign in and remove it" where the passkey is asked for; the passkey left out that comes only after the
    password; the form that says nothing: caught."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    for key in keys:
        _key(db, anna, **key)
    _sign_in_asks(monkeypatch, asks)
    assert _says(db, anna) == says
    assert api._before_a_new_password(db, anna) == before
    api._remind_of_ssh_keys(db, anna, changed=True)
    ((title, body),) = told
    named = TWO if len(keys) == 2 else MAC
    assert title == "Your account keeps its passkeys" and told.emails == [body]
    assert body == ("Your password was changed. If you did not change it, tell an administrator at once. They can lock "
                    f"your account and set a new password for you. Your account has {named}. A new password does not "
                    "remove a passkey. " + says)


def test_an_authenticator_app_is_a_way_in_of_the_owners_own(db, monkeypatch):
    """Its code answers the sign-in in place of the passkey, so its owner gets in and removes what is not theirs. So
    does a vault whose sign-ins ask for no second factor."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna, ben = _account(db), _account(db, "ben")
    for user in (anna, ben):
        _key(db, user, asked=True)
    db.add(SecondFactorEnrollment(id=uuid.uuid4(), user_id=anna.id, method="totp", status="active"))
    db.commit()
    _sign_in_asks(monkeypatch)
    enters = ("It still signs you in without the password. If you do not know it, sign in and remove it under Your "
              "account.")
    assert _says(db, anna) == enters and api._before_a_new_password(db, anna) is None
    assert _says(db, ben) != enters
    _sign_in_asks(monkeypatch, False)
    assert _says(db, ben) == enters and api._before_a_new_password(db, ben) is None


@pytest.mark.parametrize("others,whom", [
    ([], "the person who runs the server"),
    ([{"is_locked": True}, {"is_active": False}], "the person who runs the server"),
    ([{"is_locked": True}, {}], "an administrator"),
], ids=["alone", "the others cannot act", "another can"])
def test_the_only_administrator_is_sent_to_who_can_help(db, told, monkeypatch, others, whom):
    """"Tell an administrator" helps nobody who is the only one. Whoever runs the server resets the account there; the
    lock is an administrator's. Mutation: the account itself counts as an administrator to tell: caught."""
    ada = _account(db, "ada", RoleEnum.ADMIN)
    for at, state in enumerate(others):
        locked = state.pop("is_locked", False)
        other = _account(db, f"admin{at}", RoleEnum.ADMIN, **state)
        other.is_locked = locked
    db.commit()
    _key(db, ada, asked=True)
    _sign_in_asks(monkeypatch)
    assert _says(db, ada) == f"The next sign-in asks for it. If it is not yours, tell {whom} at once."
    assert f"tell {whom} at once, before you change the password." in api._before_a_new_password(db, ada)
    lock = "lock your account at once, and then " if whom == "an administrator" else ""
    assert api._about_a_passkey_now_asked_for(db, ada).endswith(
        f"If you did not add it, tell {whom} at once, even if you can no longer sign in. They can {lock}set a new "
        "password for you and remove the passkey.")


@pytest.mark.parametrize("asked", [True, False], ids=["asked for", "not asked for"])
def test_the_notice_of_a_new_passkey_says_whom_to_tell_where_its_removal_asks_for_it(db, told, monkeypatch, asked):
    """"Remove it under Your account" asks for the account's second factor, and that is the stranger's passkey."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _key(db, anna, asked=asked)
    _sign_in_asks(monkeypatch, asked)
    api._passkey_notice(db, anna, "A passkey was added to your account", "You added a passkey.",
                        may_ask_for_a_passkey=True)
    ((_title, body),) = told
    more = " If that asks for a passkey you do not have, tell an administrator at once." if asked else ""
    assert body == ("You added a passkey. If you did not do this, remove it under Your account and change your "
                    "password." + more)
    assert told.emails == [body]


def test_the_two_notices_of_a_passkey_that_begins_to_be_asked_for_say_it():
    """Of a passkey added, and of the switch beside one."""
    import inspect
    for function, title in ((api.passkey_register_verify, "A passkey was added to your account"),
                            (api.ask_for_my_passkey_after_the_password, "A passkey is asked for after your password")):
        source = inspect.getsource(function)
        call = source[source.index(f'"{title}"'):]
        assert "may_ask_for_a_passkey=True" in call[:call.index(")\n")], title


def test_a_new_administrator_whose_passkeys_are_all_asked_for_reads_the_same(db, monkeypatch):
    _account(db, "ben", RoleEnum.ADMIN)
    ada = _account(db, "ada", RoleEnum.ADMIN)
    _key(db, ada, asked=True)
    _sign_in_asks(monkeypatch)
    assert api._passkeys_at_a_promotion(db, ada) == (
        f" Your account has {MAC}. The next sign-in asks for it. If it is not yours, tell an administrator at once.")


def test_the_list_of_ones_own_passkeys_carries_what_the_form_says(db, monkeypatch):
    """GET /users/me/passkeys, which the page reads as Your account opens."""
    _account(db, "ada", RoleEnum.ADMIN)
    anna = _account(db)
    _sign_in_asks(monkeypatch)
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user, **k: {
        "required": True, "in_effect": True, "state": "required", "source": "vault"})
    monkeypatch.setattr(api, "_current_session_token", lambda request: None)

    def before():
        return run_coroutine(api.list_my_passkeys(request=REQUEST, current_user=anna, db=db))["before_a_new_password"]
    assert before() is None
    _key(db, anna, asked=True)
    assert before() == api._before_a_new_password(db, anna) and "asks for it" in before()
    anna.sso_only = True                                 # no password of its own to change
    db.commit()
    assert before() is None
