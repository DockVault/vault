""" "Has this person a second factor" is two questions (app/core/active_factors.py): what can they show now, and what do
they owe after their password. A passkey taken from the vault's offer after a sign-in answers the first with yes and the
second with no. This file holds the list of every place in the server that asks about somebody's factors, with the
question each means, so that a new one cannot be written without saying which; and what an offered key changes and
does not change at each kind of place. Offline."""
import ast
import types
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import active_factors as af                                                          # noqa: E402
from app.core import webauthn_settings as wss                                                      # noqa: E402
from app.core.models import (AuditorGrant, RoleEnum, SecondFactorEnrollment, SystemSetting, User,   # noqa: E402
                             WebAuthnCredential)
from test_passkey_routes import Harness, RP_ID, _call                                              # noqa: E402
from test_passkey_routes import _user as _account                                                  # noqa: E402

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent

# --------------------------------------------------------------------------- the list

SHOWN = "shown"          # does the person hold anything they could show now? every key that can be used, and a code
OWED = "owed"            # must somebody who typed the password show more? a code, or a key that is asked for
BOTH = "both"            # the place asks both, each where it says so
EVERY_KEY = "every key"  # what a reset takes, a role's rule, the careful side: whatever was said when a key was made
ONLY_SHOWS = "only shows"        # a list, a number or a name for a page; decides nothing
THE_CODE = "the code"    # the authenticator app alone, never a passkey
THE_KEY = "the key"      # one key that is being made, used, named or removed
CARRIES = "carries"      # passes on what another place in this list decides

API, WSS = "app/api/api_server.py", "app/core/webauthn_settings.py"
PLACES = {
    # what everything else reads
    ("app/core/active_factors.py", "ActiveFactors.owed_after_password"): OWED,
    ("app/core/active_factors.py", "active_factors"): CARRIES,          # the counts below, and the code
    ("app/core/active_factors.py", "_passkey_count"): SHOWN,
    ("app/core/active_factors.py", "_asked_passkey_count"): OWED,
    (WSS, "usable_passkeys"): BOTH,                     # shown, unless its caller asks for the owed ones
    (WSS, "_keys_of"): CARRIES,
    # a sign-in with the password
    (API, "_second_factor_effective"): OWED,
    (API, "_second_factor_to_set_up_again"): OWED,      # a factor that lapsed is set up again; an offered key was none
    (API, "_why_a_factor_is_set_up_again"): OWED,
    (API, "_sf_login_methods"): SHOWN,                  # what may answer a second step asked for some other reason
    ("app/services/sign_in.py", "holds_a_factor"): OWED,
    ("app/services/sign_in.py", "finish"): BOTH,        # the owed one through holds_a_factor; the role's rule: every key
    ("app/services/sign_in.py", "refuse_enrollment_before_the_accounts_factor"): OWED,
    ("app/services/sign_in.py", "administration_owes_a_set_up"): EVERY_KEY,     # there every key is asked for
    ("app/services/sign_in.py", "_drop_a_set_up_left_half_way"): THE_CODE,
    ("app/services/sso_sign_in.py", "linked_on_the_providers_word"): OWED,
    ("app/sftp/sftp_server.py", "_mfa_sftp_requires_temp_cred"): OWED,
    # a step that asks for proof
    (API, "_sf_requirement_for"): BOTH,                 # shown; managing one's own factors asks what is owed first
    (API, "_sf_step_up_methods"): SHOWN,
    ("app/core/fixed_step_up.py", "requirement"): SHOWN,
    ("app/core/fixed_step_up.py", "_requirement"): BOTH,        # owed; the compliance steps take whoever can show one
    (API, "_a_passkey_confirms_alone"): THE_KEY,
    ("app/core/rooms.py", "set_second_factor"): SHOWN,
    # what the owner changes about their own factors
    (API, "_factor_before_another_from_a_session"): OWED,
    (API, "_passkey_first_proof_kind"): BOTH,           # the owed one first, then the password, then what can be shown
    (API, "_passkey_last_factor_refusal"): BOTH,        # a demand is met by the owed ones; a role's rule by every key
    ("app/api/sso_router.py", "start_link"): OWED,
    # the offer after a sign-in, and the switch beside each key
    ("app/core/passkey_offer.py", "for_account"): OWED,     # whoever owes a factor adds a passkey with it
    ("app/api/passkey_offer_router.py", "offer_a_passkey"): EVERY_KEY,          # the limit of keys an account may hold
    (API, "ask_for_my_passkey_after_the_password"): OWED,
    (API, "_passkey_asked_refusal"): SHOWN,             # something to fall back on, should the device be lost
    (API, "_passkey_public"): ONLY_SHOWS,
    (API, "get_my_second_factor"): ONLY_SHOWS,
    (API, "enroll_totp"): THE_CODE,
    (API, "confirm_totp"): THE_CODE,
    (API, "acknowledge_recovery_codes"): THE_CODE,
    (API, "disable_second_factor"): THE_CODE,
    (API, "_why_the_second_factor_stays"): THE_CODE,
    (API, "change_authenticator"): THE_CODE,
    (API, "confirm_authenticator_change"): THE_CODE,
    (API, "regenerate_recovery_codes"): THE_CODE,
    (API, "_sf_enrollment"): THE_CODE,
    (API, "_authenticator_app_older_than"): THE_CODE,
    ("app/core/second_factor.py", "_active_enrollment"): THE_CODE,
    ("app/core/second_factor.py", "_verify_totp"): THE_CODE,
    # one key: made, listed, named, confirmed, used
    (API, "_passkeys_of"): CARRIES,
    (API, "_passkey_of"): THE_KEY,
    (API, "passkey_register_options"): THE_KEY,
    (API, "passkey_register_verify"): OWED,             # a key from the offer is asked for only beside another factor
    (API, "list_my_passkeys"): ONLY_SHOWS,
    (API, "_passkey_vouchers"): THE_KEY,
    (API, "confirm_my_passkey"): THE_KEY,
    (API, "_passkey_named_by"): THE_KEY,
    (API, "_passkey_challenge_for"): THE_KEY,
    (API, "passkey_sign_in_verify"): THE_KEY,
    (API, "_passkey_removal_says"): OWED,               # does the password go alone once this key is gone?
    (API, "_passkey_only_factor_says"): BOTH,           # one key is asked for, and there is nothing else to show
    (API, "_passkeys_by_name"): ONLY_SHOWS,             # after a new password, at a held set-up, at a promotion
    (API, "_passkey_in_the_way"): OWED,                 # does the next sign-in stop at a passkey?
    (API, "_passkeys_after_a_password"): OWED,          # which of them does it ask for?
    ("app/core/passkey_sessions.py", "<module>"): THE_KEY,  # with which key a session was made
    ("app/core/passkey_sessions.py", "still_there"): THE_KEY,       # is the one a sign-in began with still held?
    # a demand for a factor that the password alone would still lead to setting up: the offered key becomes it
    (API, "_demand_left_open_beside"): OWED,
    (API, "_ask_for_the_passkey_a_demand_was_met_with"): THE_KEY,
    # a rule that asks for an offered key: its owner is told once
    (API, "_passkeys_a_rule_asks_for_now"): OWED,
    (API, "_told_that_a_rule_asks_for"): THE_KEY,
    (API, "_tell_those_a_rule_asks_a_passkey_of._run"): THE_KEY,
    (API, "login._finish"): THE_KEY,                          # the one the held sign-in began with
    # what an administrator, or the server's operator, does to somebody's factors
    (API, "_make_credential_change"): BOTH,             # a removal asks what was owed
    (API, "_take_the_second_factors"): BOTH,            # a reset takes every key; a promotion some: is one still owed?
    ("app/core/added_meanwhile.py", "found"): ONLY_SHOWS,           # and names them first
    (API, "_the_factors_held"): ONLY_SHOWS,             # what such a change takes, for whoever approves it
    (API, "admin_reset_second_factor"): EVERY_KEY,
    (API, "admin_list_passkeys"): ONLY_SHOWS,
    (API, "list_users"): ONLY_SHOWS,
    (API, "_passkey_tally"): ONLY_SHOWS,
    (API, "_passkeys_only_used"): OWED,                 # On or Off beside each person: does the password go alone?
    (API, "_passkeys_held"): ONLY_SHOWS,
    ("app/core/run_admins.py", "listing"): THE_CODE,    # a temporary administrator holds an app and nothing else
    ("app/core/host_operator.py", "_describe"): ONLY_SHOWS,
    ("app/core/host_operator.py", "passkey_addresses"): OWED,       # who is left with none sets one up again
    # the rules of a role, and of the vault
    (WSS, "requirement"): EVERY_KEY,
    (WSS, "_last_administrator_refusal"): EVERY_KEY,
    (WSS, "why_none_can_be_used"): EVERY_KEY,
    (WSS, "why_its_factor_lapsed"): OWED,
    (WSS, "only_lapsed_passkeys"): OWED,
    (WSS, "only_a_passkey"): OWED,
    (WSS, "password_alone_beside_a_passkey"): ONLY_SHOWS,           # beside the setting that would ask for them
    (WSS, "never_verified"): ONLY_SHOWS,
    (WSS, "made_at_another_address"): ONLY_SHOWS,
    (WSS, "unattested_count"): ONLY_SHOWS,
    (WSS, "owners_of_keys_of"): ONLY_SHOWS,
    (WSS, "fill_the_addresses_not_recorded"): THE_KEY,
    (WSS, "<module>"): EVERY_KEY,                       # the statements that retire keys from before a reset
    ("app/api/sign_in_settings_router.py", "get_sign_in_settings"): ONLY_SHOWS,
    ("app/api/sign_in_settings_router.py", "_keys_of"): ONLY_SHOWS,
    ("app/api/sign_in_settings_router.py", "_tell_the_owners_of_keys_of_a_removed_algorithm"): ONLY_SHOWS,
    ("app/api/sign_in_settings_router.py", "_tell_the_accounts_with_only_a_passkey"): OWED,
    # the careful side, and an auditor's right
    ("app/services/sso_sign_in.py", "set_up_its_own_factor"): EVERY_KEY,
    ("app/services/sso_sign_in.py", "accounts_that_set_up_a_factor"): EVERY_KEY,
    ("app/services/sso_sign_in.py", "_email_match"): CARRIES,
    ("app/services/sso_sign_in.py", "confirmed_address_wanted"): CARRIES,
    ("app/services/sso_sign_in.py", "confirmed_address_wanted_among"): CARRIES,
    ("app/services/sso_freshness.py", "what_stops"): EVERY_KEY,
    ("app/core/auditor_rights.py", "active_totp"): THE_CODE,
    ("app/core/auditor_rights.py", "passkey_ids"): EVERY_KEY,       # an auditor's keys are bound to the right
    ("app/core/auditor_rights.py", "passkeys_named"): ONLY_SHOWS,   # and named to whoever approves it
    # the tables themselves: made, erased, pruned, described
    (API, "_run_lightweight_migrations"): THE_KEY,
    ("app/core/models.py", "SecondFactorEnrollment"): THE_CODE,
    ("app/core/models.py", "WebAuthnCredential"): THE_KEY,
    ("app/core/working_records.py", "prune_retired_passkeys"): THE_KEY,
    ("app/core/person_erase.py", "<module>"): EVERY_KEY,
    ("app/core/recording_notice.py", "<module>"): ONLY_SHOWS,
    ("app/core/crypto_stores.py", "<module>"): ONLY_SHOWS,
}

# How a place asks: by one of these names, or by a table's name in a statement.
_ASKS_WHAT_IS_OWED = {"owed_after_password", "passkey_owed", "asked_after_the_password", "why_its_factor_lapsed",
                      "only_lapsed_passkeys", "only_a_passkey", "holds_a_factor", "asked_for"}
_ASKS = _ASKS_WHAT_IS_OWED | {
    "active_factors", "can_be_shown", "usable_passkeys", "why_none_can_be_used", "WebAuthnCredential",
    "SecondFactorEnrollment", "set_up_its_own_factor", "accounts_that_set_up_a_factor", "_keys_of", "_passkeys_of",
    "_sf_enrollment"}
_TABLES = ("webauthn_credentials", "second_factor_enrollments")


def _places(source: str) -> dict:
    """{function: the names it asks by} in ``source``; "<module>" for what stands outside every function."""
    found = {}

    def walk(node, name):
        for child in ast.iter_child_nodes(node):
            inner = name
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = f"{name}.{child.name}" if name else child.name
            asked = None
            if isinstance(child, ast.Name) and child.id in _ASKS:
                asked = child.id
            elif isinstance(child, ast.Attribute) and child.attr in _ASKS - {"asked_for"}:
                asked = child.attr
            elif isinstance(child, ast.keyword) and child.arg == "asked_for":
                asked = child.arg
            elif isinstance(child, ast.Constant) and isinstance(child.value, str) and any(t in child.value for t in _TABLES):
                asked = "a statement"
            if asked:
                found.setdefault(inner or "<module>", set()).add(asked)
            walk(child, inner)

    walk(ast.parse(source), "")
    return found


def _every_place() -> dict:
    files = [*sorted((ROOT / "app").rglob("*.py")), ROOT / "dockvault.py", *sorted((ROOT / "scripts").rglob("*.py"))]
    return {(f.relative_to(ROOT).as_posix(), name): asked for f in files
            for name, asked in _places(f.read_text(encoding="utf-8")).items()}


def test_every_place_that_asks_about_a_factor_says_which_question_it_means():
    """A new place that reads somebody's factors fails here until it stands in PLACES with its question. Which one?
    If somebody who typed the password should go on without the passkey they took from the vault's offer, it is
    OWED. If anything the person can put forward will do, it is SHOWN."""
    found = _every_place()
    assert not set(found) - set(PLACES), "say in PLACES which question these ask: %s" % sorted(set(found) - set(PLACES))
    assert not set(PLACES) - set(found), "these ask nothing any more: %s" % sorted(set(PLACES) - set(found))


def test_a_place_asks_the_question_the_list_says():
    found = _every_place()
    for place, question in PLACES.items():
        owed = bool(found[place] & _ASKS_WHAT_IS_OWED)
        if question in (OWED, BOTH):
            assert owed, f"{place} is said to ask what is owed, and asks only {sorted(found[place])}"
        elif question in (SHOWN, EVERY_KEY, THE_CODE, THE_KEY):
            assert not owed, f"{place} is said to ask {question}, and asks {sorted(found[place])}"


def test_the_one_name_for_both_questions_is_gone():
    assert not hasattr(af.ActiveFactors(), "any")
    for file in [*(ROOT / "app").rglob("*.py")]:
        text = file.read_text(encoding="utf-8")
        assert "factors.any" not in text and "active_factors(db, user.id).any" not in text, file


def test_the_scan_finds_a_new_place():
    """The check itself: a function that asks is found by its name, whichever way it asks."""
    assert _places("def f(db):\n    return active_factors(db, 1).code\n") == {"f": {"active_factors"}}
    assert _places("class A:\n    def g(self, db):\n        return db.query(m.WebAuthnCredential).count()\n") == {
        "A.g": {"WebAuthnCredential"}}
    assert _places("def h(db):\n    db.execute('SELECT 1 FROM webauthn_credentials')\n") == {"h": {"a statement"}}
    assert _places("def k(w):\n    return w.usable_passkeys(1, 2, asked_for=True)\n") == {"k": {"usable_passkeys", "asked_for"}}


# --------------------------------------------------------------------------- what is owed, account by account

@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


def _person(db, name, role=RoleEnum.USER, **extra):
    user = User(username=name, email=f"{name}@example.com", password_hash="x", role=role, is_active=True,
                is_locked=False, **extra)
    db.add(user)
    db.commit()
    return user


def _key(db, user, asked=False, **extra):
    row = WebAuthnCredential(**{**dict(id=uuid.uuid4(), user_id=user.id, credential_id=uuid.uuid4().bytes,
                                       public_key_cose=b"pk", cose_alg=-7, rp_id=RP_ID, uv_initialized=True,
                                       created_at=datetime.utcnow(), asked_after_password=asked), **extra})
    db.add(row)
    db.commit()
    return row


@pytest.fixture(autouse=True)
def _at_a_name(monkeypatch):
    monkeypatch.setattr(wss, "address_now", lambda: RP_ID)


def _owes(db, user):
    held = af.active_factors(db, user.id)
    assert held.can_be_shown
    return held.owed_after_password


def test_an_offered_key_can_be_shown_and_is_not_owed(db):
    plain, offered, before, chosen, both = (_person(db, n) for n in ("plain", "offered", "before", "chosen", "both"))
    _key(db, offered)
    _key(db, before, asked=None)                    # made before the vault kept the answer
    _key(db, chosen, asked=True)
    _key(db, both)
    _key(db, both, asked=None)
    assert af.active_factors(db, plain.id) == af.ActiveFactors()
    held = af.active_factors(db, offered.id)
    assert (held.passkeys, held.can_be_shown, held.owed_after_password, held.code) == (1, True, False, False)
    assert _owes(db, before) and _owes(db, chosen) and _owes(db, both)
    assert af.active_factors(db, both.id).passkeys == 2 and af.active_factors(db, both.id).asked_passkeys == 1


def test_a_code_is_owed_whatever_the_key_is(db):
    user = _person(db, "coded")
    _key(db, user)
    db.add(SecondFactorEnrollment(user_id=user.id, method="totp", status="active"))
    db.commit()
    assert _owes(db, user) and not af.active_factors(db, user.id).passkey_owed


def test_an_administrators_and_an_auditors_offered_key_is_owed_from_the_day_they_are_one(db):
    user = _person(db, "rises")
    _key(db, user)
    assert not _owes(db, user)
    user.role = RoleEnum.ADMIN
    db.commit()
    assert _owes(db, user)                          # judged now; nothing was written on the key
    assert db.query(WebAuthnCredential).one().asked_after_password is False
    user.role = RoleEnum.USER
    db.commit()
    assert not _owes(db, user)
    for status, owed in (("proposed", False), ("active", True), ("suspended", True), ("ended", False)):
        db.query(AuditorGrant).delete()
        db.add(AuditorGrant(user_id=user.id, username_at_grant="rises", status=status, proposed_by=user.id,
                            proposed_by_username="root", proposed_at=datetime.utcnow()))
        db.commit()
        assert _owes(db, user) is owed, status


def test_a_role_that_must_hold_a_passkey_owes_every_key(db, monkeypatch):
    user, other = _person(db, "held"), _person(db, "guest", role=RoleEnum.EXTERNAL)
    _key(db, user)
    _key(db, other)
    monkeypatch.setattr(wss, "mode", lambda: wss.REQUIRED_FOR_ROLES)
    monkeypatch.setattr(wss, "required_roles", lambda: ("user",))
    assert _owes(db, user) and not _owes(db, other)
    user.passkey_requirement_cleared_at = datetime.utcnow()     # lifted for this account by the server's operator
    db.commit()
    assert not _owes(db, user)


def test_a_vault_that_moves_sends_nobody_to_set_up_a_factor_they_never_had_to_have(db, monkeypatch):
    offered, before, mixed = _person(db, "offered"), _person(db, "before"), _person(db, "mixed")
    _key(db, offered)
    _key(db, before, asked=None)
    _key(db, mixed, asked=None)
    _key(db, mixed, rp_id="new.example.test")
    assert wss.only_a_passkey(db)["owners"] == [before.id, mixed.id]
    monkeypatch.setattr(wss, "address_now", lambda: "new.example.test")
    assert [wss.only_lapsed_passkeys(db, u.id) for u in (offered, before, mixed)] == [False, True, True]
    assert wss.why_none_can_be_used(db, offered.id) == wss.PASSKEYS_AT_ANOTHER_ADDRESS      # the page's words keep
    assert wss.why_its_factor_lapsed(db, offered.id) is None
    from app.core import host_operator
    import dockvault as tool
    counted = tool._holders_of_passkeys_elsewhere(host_operator.passkey_addresses(db)["holders"], "new.example.test")
    assert counted == (3, 2)                        # three hold a key made elsewhere, two set a factor up again
    monkeypatch.setattr(wss, "enabled", lambda: False)
    assert [wss.only_lapsed_passkeys(db, u.id) for u in (offered, before)] == [False, True]


def test_sftp_under_temporary_credentials_only_is_as_before_the_offer(db):
    from app.sftp import sftp_server as S
    db.add(SystemSetting(key="global", value={"mfa_sftp_policy": "temp_credential_only"}))
    offered, before = _person(db, "offered"), _person(db, "before")
    assert S._mfa_sftp_requires_temp_cred(db, offered) is False
    _key(db, offered)
    _key(db, before, asked=None)
    assert S._mfa_sftp_requires_temp_cred(db, offered) is False
    assert S._mfa_sftp_requires_temp_cred(db, before) is True
    offered.role = RoleEnum.ADMIN
    db.commit()
    assert S._mfa_sftp_requires_temp_cred(db, offered) is True


def test_a_provider_and_a_held_sign_in_take_an_offered_key_for_no_factor(db, monkeypatch):
    """Where the account holds a factor of its own, a provider that linked it by address is not believed about its
    own, and a held sign-in sets nothing up before that factor is given. An offered key is none: such an account goes
    on as one without. Mutation: sign_in.holds_a_factor or the provider's question asked of what can be shown."""
    from fastapi import HTTPException
    from app.services import sign_in, sso_sign_in
    offered, before, shown = _person(db, "offered"), _person(db, "before"), _person(db, "shown")
    _key(db, offered)
    _key(db, before, asked=None)
    assert [sign_in.holds_a_factor(db, u) for u in (offered, before, shown)] == [False, True, False]
    by_address = types.SimpleNamespace(linked_by=sso_sign_in.LINKED_BY_EMAIL)
    assert [sso_sign_in.linked_on_the_providers_word(db, u, by_address) for u in (offered, before)] == [False, True]
    monkeypatch.setattr(sign_in, "methods_so_far", lambda pending: [sign_in.PASSWORD])
    monkeypatch.setattr(sign_in, "provider_of", lambda pending: None)
    sign_in.refuse_enrollment_before_the_accounts_factor(db, offered, {"held": True})
    with pytest.raises(HTTPException) as refused:
        sign_in.refuse_enrollment_before_the_accounts_factor(db, before, {"held": True})
    assert refused.value.status_code == 401 and "second factor first" in refused.value.detail


# --------------------------------------------------------------------------- at the routes

def _row(user, asked=False, **extra):
    now = datetime.utcnow()
    return types.SimpleNamespace(**{**dict(
        id=uuid.uuid4(), user_id=user.id, credential_id=uuid.uuid4().bytes, public_key_cose=b"pk", cose_alg=-7,
        sign_count=0, transports=["internal"], aaguid=None, attested=False, backup_eligible=False, backup_state=False,
        uv_initialized=True, discoverable=True, label="laptop", created_at=now - timedelta(days=1), last_used_at=None,
        created_by_session=None, provisional_until=None, retired_at=None, prf_slot_id=None, rp_id=RP_ID,
        asked_after_password=asked), **extra})


def _policy(monkeypatch, S, **values):
    monkeypatch.setattr(S, "_global_settings_blob", lambda db: values)


def test_a_password_sign_in_goes_on_without_the_offered_key_and_a_policy_still_wants_a_real_factor(monkeypatch):
    h = Harness(monkeypatch, _account())
    h.rows().append(_row(h.user))
    _policy(monkeypatch, h.S)
    assert h.S._second_factor_effective(h.db, h.user)["in_effect"] is False
    assert h.S._login_second_factor_in_effect(h.db, h.user) is False
    # The policy wants one: the offered key does not meet it, and the sign-in goes on to set one up.
    _policy(monkeypatch, h.S, mfa_mode="required")
    state = h.S._second_factor_effective(h.db, h.user)
    assert state["required"] and state["state"] == "pending"
    from app.services import sign_in
    assert sign_in.second_factor_due(h.user, [sign_in.PASSWORD], factor_in_effect=True, enrollment_pending=True) == sign_in.ENROLL
    # The key itself, which verified the person, is a whole sign-in as it always was.
    assert sign_in.second_factor_due(h.user, [sign_in.HARDWARE_KEY], factor_in_effect=True, enrollment_pending=True,
                                     passwordless_allowed=True, user_verified=True) == sign_in.DONE
    # A key from before the offer meets the policy as before.
    h.rows()[0].asked_after_password = None
    assert h.S._second_factor_effective(h.db, h.user)["state"] == "setup"


def test_the_password_alone_adds_a_second_passkey_and_an_authenticator_beside_an_offered_one(monkeypatch):
    h = Harness(monkeypatch, _account())
    h.rows().append(_row(h.user))
    status, body = _call(h.S, "POST", "/users/me/passkeys/register/options", {"current_password": "pw"})
    assert status == 200, body
    asked = []
    monkeypatch.setattr(h.S, "_enforce_step_up", lambda *a: asked.append(a[-1]))
    h.S._factor_before_another_from_a_session(h.db, h.user, types.SimpleNamespace(), None)
    assert asked == []
    h.rows()[0].asked_after_password = None
    h.S._factor_before_another_from_a_session(h.db, h.user, types.SimpleNamespace(), None)
    assert asked == ["account.second_factor"]


def test_what_may_be_removed(monkeypatch):
    h = Harness(monkeypatch, _account())
    offered, real = _row(h.user), _row(h.user, asked=None)
    _policy(monkeypatch, h.S, mfa_mode="required")
    h.rows().append(offered)
    assert h.S._passkey_last_factor_refusal(h.db, h.user, offered) is None      # it met no demand
    h.rows().append(real)
    said = h.S._passkey_last_factor_refusal(h.db, h.user, real)
    # What would be left meets none, and the way out that is said works: the other passkey is made a second factor.
    assert said == ("A second factor is required for your account, and this is its last one. First turn on \"Also ask "
                    "for a passkey after my password\" beside your other passkey, or set up an authenticator app.")
    page = (Path(__file__).resolve().parents[1] / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "'Also ask for a passkey after my password'));" in page              # as the switch is called
    assert h.S._passkey_asked_refusal(h.db, h.user, offered, True) is None
    assert h.S._passkey_asked_refusal(h.db, h.user, real, False) == said        # and at the switch of this one
    second = _row(h.user)
    h.rows().append(second)
    assert "beside another of your passkeys, or" in h.S._passkey_last_factor_refusal(h.db, h.user, real)
    offered.asked_after_password = None
    assert h.S._passkey_last_factor_refusal(h.db, h.user, real) is None
    # With none beside it, or for an account whose password nobody types, for which nothing is asked for after it.
    offered.asked_after_password = False
    h.user.sso_only = True
    add = "Add another passkey or set up an authenticator app first."
    assert h.S._passkey_last_factor_refusal(h.db, h.user, real).endswith(add)
    h.user.sso_only = False
    h.rows()[:] = [real]
    assert h.S._passkey_last_factor_refusal(h.db, h.user, real).endswith(add)
    h.rows()[:] = [offered, real]
    _policy(monkeypatch, h.S)
    assert h.S._passkey_last_factor_refusal(h.db, h.user, real) is None


def test_an_administrators_removal_of_an_offered_key_forces_no_set_up(monkeypatch):
    from app.core import credential_changes as cc
    for asked, marked in ((False, False), (None, True)):
        h = Harness(monkeypatch, _account())
        row = _row(h.user, asked=asked)
        h.rows().append(row)
        monkeypatch.setattr(h.S, "_revoke_sessions", lambda *a, **k: None)
        monkeypatch.setattr(h.S.sign_in, "spend_sign_ins_under_way", lambda *a: None)
        done = h.S._make_credential_change(h.db, cc.PASSKEY, h.user, {"passkey_id": str(row.id)}, actor_id=uuid.uuid4(),
                                           actor_name="root", for_someone_else=True)
        assert row.retired_at is not None and done["left_without_a_factor"] is marked
        assert (h.user.second_factor_reset_at is not None) is marked


def test_an_administrator_taking_the_real_key_away_leaves_the_next_one_to_be_set_up(monkeypatch):
    """The offered key that is left is asked for by nobody, so it is no answer to a factor somebody else took: the
    account sets one up again, as an account left with nothing does."""
    from app.core import credential_changes as cc
    h = Harness(monkeypatch, _account())
    real, offered = _row(h.user, asked=None), _row(h.user)
    h.rows().extend([real, offered])
    monkeypatch.setattr(h.S, "_revoke_sessions", lambda *a, **k: None)
    monkeypatch.setattr(h.S.sign_in, "spend_sign_ins_under_way", lambda *a: None)
    done = h.S._make_credential_change(h.db, cc.PASSKEY, h.user, {"passkey_id": str(real.id)}, actor_id=uuid.uuid4(),
                                       actor_name="root", for_someone_else=True)
    assert done["left_without_a_factor"] is True and h.user.second_factor_reset_at is not None
    # It still signs in, and becomes the factor at its first sign-in: whoever took the real one away is told of it by
    # its name and its day, and so is the owner, in place of "your account's last second factor".
    assert done["passkeys_that_stay"] == [{"label": offered.label, "created_at": offered.created_at.isoformat() + "Z",
                                           "alone": True, "asked": False}]
    title, said = h.S._credential_change_notice(cc.PASSKEY, done)
    assert title == "A passkey was removed from your account"
    named = f'"{offered.label}"' if offered.label else "one without a name"
    assert f"Your account still has 1 passkey: {named} (added on {h.S._cc_date(offered.created_at)}). It signs in" in said
    assert "remove any you do not recognise" in said and "your account's last second factor" not in said


def test_a_sentence_names_the_passkeys_with_their_day_and_counts_the_rest():
    from app.api import api_server as S
    key = lambda label, day: {"label": label, "created_at": f"2026-12-{day:02d}T23:59:00Z"}
    assert S._passkeys_in_words([key("Mac", 3)]) == '1 passkey: "Mac" (added on 3 December 2026)'
    assert S._passkeys_in_words([key("Mac", 3), {"label": "", "created_at": None}]) == \
        '2 passkeys: "Mac" (added on 3 December 2026) and one without a name'
    many = S._passkeys_in_words([key(f"k{n}", n) for n in range(1, 8)])
    assert many.startswith('7 passkeys: "k1" (added on 1 December 2026), "k2"') and many.endswith(" and 2 more")


def test_the_page_is_told_what_is_held_and_whether_it_is_owed(monkeypatch):
    h = Harness(monkeypatch, _account())
    monkeypatch.setattr(h.S, "_an_auditor_right_ends_with_the_app", lambda *a: False)
    h.rows().append(_row(h.user))
    status, body = _call(h.S, "GET", "/users/me/second-factor")
    assert status == 200 and body["passkeys"] == 1 and body["owed_after_password"] is False
    h.rows()[0].asked_after_password = None
    status, body = _call(h.S, "GET", "/users/me/second-factor")
    assert status == 200 and body["passkeys"] == 1 and body["owed_after_password"] is True
