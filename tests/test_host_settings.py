"""People's sign-in rules read and set from the host, offline on a real database (python -m app.core.host_operator
settings show|set; app/core/host_settings.py).

Each test runs the whole command, as an operator's tooling does, and reads the answer from the last line of standard
output. What it set is then asked of the code that applies the rule. A refusal is compared with the one the web's
Settings gives the same change.
"""
import io
import json
import uuid

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import HOST, _host, _person, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import account_policy, host_operator, host_settings, one_at_a_time, password_policy  # noqa: E402
from app.core import policy_settings, run_admins, second_factor_policy, settings_store  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.second_factor_actions import ACTION_KEYS  # noqa: E402

pytestmark = pytest.mark.unit

NOTHING = " Nothing was changed."
UNSET = {
    "password_min_length": 8, "require_uppercase": False, "require_lowercase": False, "require_numbers": False,
    "require_special": False, "session_timeout": settings.jwt_access_token_expire_minutes,
    "session_renewal_max_hours": api.SESSION_RENEWAL_DEFAULT_HOURS, "mfa_mode": "optional",
    "mfa_required_group_ids": [], "mfa_required_user_ids": [], "mfa_allowed_methods": ["totp"],
    "mfa_email_code_ttl_minutes": 5, "mfa_sftp_policy": "allow", "login_identifier": "username",
    "email_requirement": "required", "passkey_offer": False}
RULES = {key: {"require_otp": key in ("login", "account.second_factor"), "require_password": False}
         for key in ACTION_KEYS}
# Another value of each, which the checks take.
OTHER = {
    "password_min_length": 14, "require_uppercase": True, "require_lowercase": True, "require_numbers": True,
    "require_special": True, "session_timeout": 45, "session_renewal_max_hours": 10, "mfa_mode": "required",
    "mfa_email_code_ttl_minutes": 9,
    "mfa_sftp_policy": "temp_credential_only", "login_identifier": "either", "email_requirement": "optional",
    "passkey_offer": True}


def _set(monkeypatch, capsys, given):
    monkeypatch.setattr("sys.stdin", io.StringIO(given if isinstance(given, str) else json.dumps(given)))
    answer, code, err = _host(capsys, "settings", "set")
    return answer, code, err


def _stored(w):
    with w.factory() as s:
        return settings_store.global_settings(s)


def _audit(w, *actions):
    with w.factory() as s:
        return [(r.username, r.action, r.status, r.details) for r in s.query(m.AuditLog).filter(
            m.AuditLog.action.in_(actions or ("settings_updated", "second_factor_actions_bulk_updated")))]


def _show(capsys):
    answer, code, _err = _host(capsys, "settings", "show")
    assert code == 0 and answer["ok"] is True, answer
    return answer["settings"]


def _in_settings(w, payload):
    """The refusal the web's Settings gives an administrator for the same change, or None when it takes it."""
    with w.factory() as s:
        try:
            api._validate_settings_payload(dict(payload), s)
        except HTTPException as refused:
            return refused.detail
        finally:
            s.rollback()


# --------------------------------------------------------------------------- show
def test_show_answers_each_rule_as_it_is_in_force(world, capsys):  # noqa: F811
    assert _show(capsys) == {**UNSET, "step_up_actions": RULES}
    with world.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, {
            "password_min_length": 3, "session_timeout": 0, "session_renewal_max_hours": 1, "mfa_mode": "nonsense",
            "note_max_chars": 500, "smtp_password": "plain"})
        s.add(m.SecondFactorAction(key="vault.delete", require_otp=True, require_password=True))
        s.commit()
    shown = _show(capsys)
    timeout = settings.jwt_access_token_expire_minutes
    assert shown == {**UNSET, "session_renewal_max_hours": max(1, -(-timeout // 60)), "step_up_actions": {
        **RULES, "vault.delete": {"require_otp": True, "require_password": True}}}
    assert not _audit(world), "reading leaves no row"


# --------------------------------------------------------------------------- set
def test_each_rule_is_set_and_applied(world, capsys, monkeypatch):  # noqa: F811
    with world.factory() as s:
        group = m.Group(id=uuid.uuid4(), name="Accounts")
        s.add(group)
        s.commit()
        other = {**OTHER, "mfa_required_group_ids": [str(group.id)],
                 "mfa_required_user_ids": [str(_person(world, "ada"))]}
    assert set(other) | {"mfa_allowed_methods"} == set(host_settings.KEYS), "one a rule, but the only method there is"
    offered = other.pop("passkey_offer")            # a row of its own: the test after this one
    for key, value in other.items():
        answer, code, _err = _set(monkeypatch, capsys, {key: value})
        assert (code, answer["changed"], answer["settings"][key]) == (0, [key], value), key
        assert _stored(world)[key] == value
    assert _show(capsys) == {**UNSET, **other, "step_up_actions": RULES} == answer["settings"]
    stored = _stored(world)
    assert password_policy.password_policy_errors("abcdefghijklmnop", stored)
    assert api._session_limits(stored)[0].total_seconds() == 45 * 60
    assert second_factor_policy.effective_policy(stored)["mfa_sftp_policy"] == "temp_credential_only"
    assert account_policy.effective_account_policy(stored)["login_identifier"] == "either"
    rows = _audit(world)
    assert [(who, status, d["by"], d["keys"]) for who, _a, status, d in rows] == [
        (HOST, "success", "host operator", [key]) for key in other]
    assert rows[0][3]["changes"] == {"password_min_length": {"old": None, "new": 14}}
    assert _set(monkeypatch, capsys, {"passkey_offer": offered})[0]["changed"] == ["passkey_offer"]


def test_whether_passkeys_are_offered_is_set_and_recorded_as_settings_records_it(  # noqa: F811
        world, capsys, monkeypatch):
    from app.core import settings_registry, webauthn_settings
    answer, code, _err = _set(monkeypatch, capsys, {"passkey_offer": True, "password_min_length": 12})
    assert (code, answer["changed"]) == (0, ["password_min_length", "passkey_offer"])
    assert _stored(world) == {"password_min_length": 12}, "a managed setting has a row of its own"
    settings_registry.refresh(world.factory)
    assert webauthn_settings.offers() is True
    (row,) = _audit(world, "setting_changed")
    assert (row[0], row[3]["key"], row[3]["old"], row[3]["new"]) == (HOST, "passkey_offer", False, True)
    # Refused in words, with nothing of the same request saved: no yes or no, and one the deployment holds.
    answer, code, _err = _set(monkeypatch, capsys, {"passkey_offer": "yes", "password_min_length": 20})
    assert code == 2 and "passkey_offer" in answer["error"] and answer["error"].endswith(NOTHING)
    monkeypatch.setattr(settings, "settings_locked_keys", "webauthn")
    assert _show(capsys)["passkey_offer"] is False
    answer, code, _err = _set(monkeypatch, capsys, {"passkey_offer": True})
    assert (code, answer["error"]) == (2, "passkey_offer is locked by the deployment." + NOTHING)
    assert _show(capsys)["password_min_length"] == 12


def test_which_steps_ask_for_more_is_set_and_applied(world, capsys, monkeypatch):  # noqa: F811
    asked = {"vault.delete": {"require_password": True}, "share.create": {"require_otp": True},
             "login": {"require_otp": True}}
    answer, code, _err = _set(monkeypatch, capsys, {"step_up_actions": asked})
    now = {**RULES, "vault.delete": {"require_otp": False, "require_password": True},
           "share.create": {"require_otp": True, "require_password": False}}
    assert (code, answer["changed"], answer["settings"]) == (0, ["step_up_actions"],
                                                             {**UNSET, "step_up_actions": now})
    with world.factory() as s:
        assert api.step_up_rules_in_force(s) == now
        assert {r.key for r in s.query(m.SecondFactorAction)} == {"vault.delete", "share.create"}
    assert _audit(world) == [(HOST, "second_factor_actions_bulk_updated", "success",
                              {"keys": ["vault.delete", "share.create"], "by": "host operator"})]


def test_what_show_answered_can_be_sent_back_with_one_value_changed(world, capsys, monkeypatch):  # noqa: F811
    shown = _show(capsys)
    answer, code, _err = _set(monkeypatch, capsys, shown)
    assert (code, answer["changed"], answer["settings"]) == (0, [], shown)
    assert _stored(world) == {} and not _audit(world), "nothing changed: nothing is saved, and nothing recorded"
    shown["require_numbers"] = True
    shown["step_up_actions"]["share.create"]["require_password"] = True
    answer, code, _err = _set(monkeypatch, capsys, shown)
    assert (code, answer["changed"], answer["settings"]) == (0, ["require_numbers", "step_up_actions"], shown)
    assert _stored(world) == {"require_numbers": True}
    assert [d["keys"] for _who, _a, _s, d in _audit(world)] == [["share.create"], ["require_numbers"]]


def test_what_else_is_saved_stays(world, capsys, monkeypatch):  # noqa: F811
    kept = {"note_max_chars": 500, "app_name": "Our files", "password_min_length": 9, "smtp_password": "sealed"}
    with world.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, kept)
        s.commit()
    assert _set(monkeypatch, capsys, {"password_min_length": 12})[1] == 0
    assert _stored(world) == {**kept, "password_min_length": 12}


# --------------------------------------------------------------------------- what is refused
@pytest.mark.parametrize("key", [
    "app_name", "smtp_password", "rate_limit_api_default", "password_reset_enabled", "admin_allowed_hosts",
    "allow_public_file_links", "tripwire_mode_response_hit", "webauthn_origins", "email_change_confirms_at"])
def test_any_other_setting_is_refused_by_its_name(world, capsys, monkeypatch, key):  # noqa: F811
    answer, code, err = _set(monkeypatch, capsys, {key: "SEEKRIT-7", "require_numbers": True})
    assert (answer, code) == ({"ok": False, "error": (
        f"settings set does not change {key}. It changes {host_settings.ALL}.{NOTHING}")}, 2)
    assert "SEEKRIT" not in err and _stored(world) == {} and not _audit(world)


def test_names_that_are_sent_are_said_back_only_as_names(world, capsys, monkeypatch):  # noqa: F811
    for given, said in (
            ({"b": 1, "a": 1}, "does not change a, b. It"),
            ({f"key{n}": 1 for n in range(9)}, "does not change key0, key1, key2, key3, key4 and 4 more. It"),
            ({"x y": 1, "a": 1}, "does not change a and 1 more. It"),
            ({"<b>hunter 2</b>": 1}, "does not change a name that does not read as a setting's. It"),
            ({"x" * 65: 1}, "does not change a name that does not read as a setting's. It")):
        answer, code, err = _set(monkeypatch, capsys, given)
        assert code == 2 and said in answer["error"], answer
        assert "hunter" not in answer["error"] + err and "x" * 65 not in answer["error"] + err


@pytest.mark.parametrize("given", [
    {"password_min_length": "12"}, {"password_min_length": -1}, {"require_numbers": 1}, {"require_special": None},
    {"session_timeout": True}, {"session_timeout": 43201}, {"session_timeout": 1.5}, {"session_renewal_max_hours": 721},
    {"session_timeout": 600, "session_renewal_max_hours": 2}, {"mfa_mode": "off"}, {"mfa_allowed_methods": ["email"]},
    {"mfa_allowed_methods": []}, {"mfa_sftp_policy": "deny"}, {"mfa_email_code_ttl_minutes": 61},
    {"password_min_length": 129}, {"mfa_required_user_ids": ["7f9d0f4e-0000-4000-8000-000000000001"]},
    {"mfa_required_user_ids": "ada"}, {"mfa_required_group_ids": ["7f9d0f4e-0000-4000-8000-000000000000"]},
    {"mfa_required_group_ids": "all"}, {"login_identifier": "phone"}, {"email_requirement": "maybe"},
])
def test_a_value_settings_refuses_is_refused_in_its_words(world, capsys, monkeypatch, given):  # noqa: F811
    refusal = _in_settings(world, given)
    assert refusal, "the web takes it"
    answer, code, _err = _set(monkeypatch, capsys, {**given, "require_uppercase": True,
                                                    "step_up_actions": {"share.create": {"require_otp": True}}})
    assert (answer, code) == ({"ok": False, "error": refusal.rstrip(".") + "." + NOTHING}, 2)
    assert _stored(world) == {} and _show(capsys) == {**UNSET, "step_up_actions": RULES} and not _audit(world)


@pytest.mark.parametrize("rules, said", [
    ([], host_settings.NOT_RULES), ("all", host_settings.NOT_RULES), (None, host_settings.NOT_RULES),
    ({"share.create": True}, host_settings.NOT_RULES), ({"share.create": {}}, host_settings.NOT_RULES),
    ({"share.create": {"require_otp": 1}}, host_settings.NOT_RULES),
    ({"share.create": {"require_otp": None}}, host_settings.NOT_RULES),
    ({"share.create": {"require_opt": True}}, host_settings.NOT_RULES),
    ({"share.make": {"require_otp": True}}, "step_up_actions has no action share.make. Its actions are login, "),
    ({"account.second_factor": {"require_otp": False}}, "account.second_factor must keep OTP required"),
])
def test_a_rule_that_does_not_read_is_refused(world, capsys, monkeypatch, rules, said):  # noqa: F811
    answer, code, _err = _set(monkeypatch, capsys, {"require_numbers": True, "step_up_actions": rules})
    assert code == 2 and answer["error"].startswith(said) and answer["error"].endswith(NOTHING), answer
    assert _stored(world) == {} and not _audit(world)


@pytest.mark.parametrize("text, said", [
    ("", host_settings.NO_INPUT), ("  \n", host_settings.NO_INPUT), ("{}", host_settings.NO_INPUT),
    ("require_numbers=true", "Standard input does not hold a JSON object." + NOTHING),
    ("[1]", "Standard input does not hold a JSON object." + NOTHING),
    ('{"mfa_mode": "\\ud800"}', host_settings.NOT_TEXT), ('{"login_identifier": "a\\u0000"}', host_settings.NOT_TEXT),
    ('{"mfa_mode": "\udce9"}', "Standard input is not text in UTF-8." + NOTHING)])
def test_what_is_no_json_object_with_a_rule_is_refused(world, capsys, monkeypatch, text, said):  # noqa: F811
    assert _set(monkeypatch, capsys, text)[:2] == ({"ok": False, "error": said}, 2)


def test_an_id_of_nobody_is_named_and_one_saved_already_is_taken(world, capsys, monkeypatch):  # noqa: F811
    """An id with a wrong character left out the person it was meant for, without a word. One whose account was deleted
    since it was saved is taken when the list is sent back: refused, nothing on the list could be changed any more."""
    ada, gone, nobody = str(_person(world, "ada")), str(uuid.uuid4()), str(uuid.uuid4())
    key = "mfa_required_user_ids"
    said = f"No account has the id {nobody} ({key}).{NOTHING}"
    for given in ([nobody], [ada, nobody]):
        assert _set(monkeypatch, capsys, {key: given})[:2] == ({"ok": False, "error": said}, 2)
    assert _stored(world) == {} and nobody in _in_settings(world, {key: [ada, nobody]})
    with world.factory() as s:
        settings_store.write(s, settings_store.GLOBAL, {key: [gone]})
        s.commit()
    answer, code, _err = _set(monkeypatch, capsys, {key: [gone, ada]})
    assert (code, answer["settings"][key]) == (0, [gone, ada])
    assert _set(monkeypatch, capsys, {key: [gone, nobody]})[:2] == ({"ok": False, "error": said}, 2)
    assert _set(monkeypatch, capsys, {key: []})[1] == 0 and _stored(world)[key] == []


def test_the_settings_are_read_under_their_lock_before_anything_is_checked(  # noqa: F811
        world, capsys, monkeypatch):
    """What a change is checked against and merged into cannot be saved over meanwhile: the row is locked by the read
    whose value is then written. Unlocked, a save of an administrator's between the two would be lost."""
    read, seen = settings_store.fresh_global_settings, []

    def fresh(db, **how):
        seen.append(("read", how))
        return read(db, **how)
    checked, stored = api._validate_settings_payload, api.store_settings
    monkeypatch.setattr(settings_store, "fresh_global_settings", fresh)
    monkeypatch.setattr(api, "_validate_settings_payload", lambda *a, **k: seen.append("checked") or checked(*a, **k))
    monkeypatch.setattr(api, "store_settings", lambda *a, **k: seen.append("stored") or stored(*a, **k))
    assert _set(monkeypatch, capsys, {"require_numbers": True})[1] == 0
    assert [s for s in seen if s in ("checked", "stored") or s[1]] == [("read", {"lock": True}), "checked", "stored"]


def test_a_setting_the_deployment_locked_stays_as_it_is(world, capsys, monkeypatch):  # noqa: F811
    """None of these can be locked today (SETTINGS_LOCKED_KEYS): were one, the save's own check is what keeps it."""
    monkeypatch.setattr(policy_settings, "KEYS", (*policy_settings.KEYS, "mfa_mode"))
    locked = policy_settings.is_locked
    monkeypatch.setattr(policy_settings, "is_locked", lambda key: key == "mfa_mode" or locked(key))
    held = policy_settings.in_force
    monkeypatch.setattr(policy_settings, "in_force", lambda key, blob=None: (
        "optional" if key == "mfa_mode" else held(key, blob)))
    answer, code, _err = _set(monkeypatch, capsys, {"mfa_mode": "required", "require_numbers": True})
    assert (answer, code) == ({"ok": False, "error": "mfa_mode is locked by the deployment." + NOTHING}, 2)
    assert _stored(world) == {}
    assert _set(monkeypatch, capsys, {"mfa_mode": "optional", "require_numbers": True})[0]["changed"] == [
        "require_numbers"]


def test_a_save_whose_record_cannot_be_written_is_not_made(world, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "_settings_changes_for_audit", lambda before, after: 1 / 0)
    answer, code, _err = _set(monkeypatch, capsys, {
        "require_numbers": True, "step_up_actions": {"share.create": {"require_otp": True}}})
    assert (answer, code) == ({"ok": False, "error": (
        "The settings were not saved: their audit record could not be written." + NOTHING)}, 2)
    assert _show(capsys) == {**UNSET, "step_up_actions": RULES} and not _audit(world)


def test_of_a_save_that_is_refused_after_the_rules_were_written_nothing_stays(  # noqa: F811
        world, capsys, monkeypatch):
    def refuse(db, *_a, **_k):
        db.flush()
        assert db.query(m.SecondFactorAction).count() == 1      # it was written, and is not committed
        raise HTTPException(status_code=409, detail="Somebody else saved the settings.")
    monkeypatch.setattr(api, "store_settings", refuse)
    answer, code, _err = _set(monkeypatch, capsys, {
        "require_numbers": True, "step_up_actions": {"share.create": {"require_otp": True}}})
    assert (answer, code) == ({"ok": False, "error": "Somebody else saved the settings." + NOTHING}, 2)
    assert _show(capsys) == {**UNSET, "step_up_actions": RULES} and not _audit(world)


# --------------------------------------------------------------------------- a deployment without an administrator
def test_a_personal_deployment_with_no_administrator_of_its_own_can_change_them(  # noqa: F811
        world, capsys, monkeypatch):
    """Sign-in by address too, which is refused where a standing administrator without one would be shut out: a
    temporary administrator signs in at the administration by its name whatever the method."""
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    _person(world, "ada", email="ada@example.com")
    answer, code, _err = _set(monkeypatch, capsys, {"login_identifier": "email", "mfa_mode": "required"})
    assert (code, answer["changed"]) == (0, ["mfa_mode", "login_identifier"])
    assert _set(monkeypatch, capsys, {"login_identifier": "username"})[1] == 0
    with world.factory() as s:
        s.add(m.User(id=uuid.uuid4(), username="run", password_hash="x", role=m.RoleEnum.ADMIN, is_active=True,
                     is_locked=False, admin_run_id=uuid.uuid4().hex))
        s.commit()
    assert _set(monkeypatch, capsys, {"login_identifier": "email"})[1] == 0
    assert _set(monkeypatch, capsys, {"login_identifier": "username"})[1] == 0
    _person(world, "root", role=m.RoleEnum.ADMIN)
    answer, code, _err = _set(monkeypatch, capsys, {"login_identifier": "email"})
    on_the_page = _in_settings(world, {"login_identifier": "email"})
    assert code == 2 and answer["error"] == on_the_page.rstrip(".") + "." + NOTHING


def test_what_a_temporary_administrator_is_refused_there_is_what_the_host_changes(monkeypatch):
    """Each of them stays with the host, and the sentence of the refusal names the command."""
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    temporary = m.User(id=uuid.uuid4(), username="run", role=m.RoleEnum.ADMIN, admin_run_id=uuid.uuid4().hex)
    for key in (*host_settings.KEYS, host_settings.STEP_UP):
        assert not run_admins.may_set(temporary, key) and key in run_admins.SIGN_IN_AND_LINKS, key
    assert "settings set" in run_admins.NO_SETTINGS


# --------------------------------------------------------------------------- the command line
@pytest.mark.parametrize("argv, said", [
    (["settings"], host_operator.SETTINGS_WHAT),
    (["settings", "clear"], "clear goes with mail-server only. Nothing was done."),
    (["password-reset", "show"], "show goes with mail-server or settings only. Nothing was done."),
    (["settings", "set", "--to", "ada@example.com"], "--to goes with mail-server only. Nothing was done."),
])
def test_words_that_do_not_go_together_are_refused(world, capsys, argv, said):  # noqa: F811
    answer, code, _err = _host(capsys, *argv)
    assert code == 2 and said in answer["error"] and answer["ok"] is False


def test_a_change_waits_for_the_vaults_start_and_a_look_does_not(world, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(one_at_a_time, "ready_for", lambda version, engine=None: False)
    assert _set(monkeypatch, capsys, {"require_numbers": True})[:2] == (
        {"ok": False, "starting": True, "error": host_operator.STILL_STARTING}, 2)
    assert _show(capsys)["require_numbers"] is False
    assert _stored(world) == {}
