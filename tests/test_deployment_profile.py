"""DEPLOYMENT_PROFILE (app/core/deployment_profile.py), and the policies SETTINGS_LOCKED_KEYS may lock
(app/core/policy_settings.py), offline on a real database.

  * the start: a value that is not a profile, personal without ADMIN_SURFACE=on_demand, and each .env line that sets
    a pinned value to another stop it, in words that name the line; an unset value takes the preset's; standard
    takes any of them; the SFTP server does not start on a personal deployment;
  * standard and unset: every pinned policy reads what is saved, as before; nothing is locked by the profile;
  * the policies made lockable: listed in the group access_policy, locked by their group or key, never by *; a lock
    keeps the saved value (a save sending it back is taken, any other refused); without a lock the pages read and
    save them as before;
  * the preset, end to end: sign-up refused, in-app invitations refused while the host command's work, discovery by
    exact username only, reach only between contacts, public links and zero-knowledge only with the extra, SFTP
    refused at the server and at the web's credentials, each person's default limits (and after set-limits
    default), the privacy default, the Settings pages ("Set by your provider"), the host command's status;
  * the route walk: no route that writes, on either surface, changes a pinned value.
"""
import ast
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import paramiko
import pytest

import _given_session
from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _route_walk import served_routes  # noqa: E402
from test_contacts import _asgi, _befriend, _own, _req, _signed_in, town  # noqa: E402,F401
from test_host_accounts import PEPPER, _host, _named, _person, _rows, _vault, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import account_limits, policy_settings, settings_catalogue, settings_registry, surfaces  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import deployment_profile as P  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import config as config_module  # noqa: E402
from app.core.config import RuntimeBootstrapError, Settings, _validate_runtime_settings, settings  # noqa: E402

pytestmark = pytest.mark.unit

GIB, MIB = 1024 ** 3, 1024 ** 2
PRESET = {**P.STORED, **P.DISCOVERY}
# A value of every pinned setting that is not the preset's: what a deployment may have saved, and what a route is
# sent to try to change.
OTHER = {"signup_enabled": True, "invite_enabled": True, "sharing_enabled": False,
         "directory_search_scope": "same_department", "public_note_links_enabled": False,
         "public_file_links_enabled": False, "public_receivers_enabled": False, "zero_knowledge_enabled": False,
         "default_user_quota": 7, "max_vaults_per_user": 9, "max_file_size": 300, "storage_counts_stored_bytes": False,
         "default_zero_knowledge_entitled": True, "default_public_links_entitled": True,
         "directory_discovery": "prefix", "share_with_contacts_only": False, "default_findable_by": "nobody",
         "default_reachable_by": "anyone", "email_change_requires_verification": False}


def _save(w, **values):
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _stored(w) -> dict:
    rows = _rows(w, "system_settings", key="global")
    return dict(rows[0]["value"]) if rows else {}


def _preset_in_force() -> dict:
    """The preset as the readers give it: a file size of 0 (none of its own) is the deployment's MAX_FILE_SIZE_MB."""
    return {**PRESET, "max_file_size": P.FILE_SIZE_MB or settings.max_file_size_mb}


def _in_force(w) -> dict:
    """Every pinned setting's value in force, each through the reader its checks ask."""
    with w.factory() as db:
        blob = account_limits.stored_settings(db)
    d = account_limits.defaults(blob)
    pol = C.policy(blob=blob)
    from app.core.account_policy import effective_account_policy
    return {**{k: policy_settings.in_force(k, blob) for k in policy_settings.KEYS},
            "default_user_quota": d["storage"], "max_vaults_per_user": d["vaults"],
            "max_file_size": d["file_size_bytes"] // MIB, "storage_counts_stored_bytes": d["stored_counted"],
            "default_zero_knowledge_entitled": d["zero_knowledge_entitled"],
            "default_public_links_entitled": d["public_links_entitled"],
            "directory_discovery": pol.discovery, "share_with_contacts_only": pol.contacts_only,
            "default_findable_by": pol.findable, "default_reachable_by": pol.reachable,
            "email_change_requires_verification": effective_account_policy(blob)["email_change_requires_verification"]}


@pytest.fixture
def deployment(world, monkeypatch):
    """The world, with the profile, the surfaces and the lock set by the test (standard, combined, nothing locked)."""
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    monkeypatch.setattr(settings, "max_file_size_mb", 1000)
    monkeypatch.setattr(surfaces, "_declared", None)

    def profile(name, surface=None):
        monkeypatch.setattr(settings, "deployment_profile", name)
        monkeypatch.setattr(settings, "admin_surface", surface or ("on_demand" if name == P.PERSONAL else "combined"))
    profile(P.STANDARD)
    world.profile = profile
    world.lock = lambda tokens: monkeypatch.setattr(settings, "settings_locked_keys", tokens)
    return world


@pytest.mark.parametrize("profile, who", [(P.PERSONAL, "whoever runs this vault"), (P.STANDARD, "an administrator")])
def test_a_sign_in_refused_by_a_lock_names_who_can_help_here(deployment, profile, who):
    deployment.profile(profile)

    def said(scope, minutes=None):
        until = datetime.now(timezone.utc) + timedelta(minutes=minutes) if minutes else None
        return api._sign_in_lock_refusal(SimpleNamespace(scope=scope, locked_until=until)).detail
    assert said("administrator") == f"Your account is locked. Ask {who} to unlock it."
    for scope in ("address", "account"):
        assert said(scope, 5).endswith(f", or ask {who} to clear it.")
        assert said(scope).endswith(f". {who.capitalize()} can clear it.")


# --------------------------------------------------------------------------- the start

def _refused(**values):
    """What the start says when the settings hold ``values``: the message of the profile's refusal, or None."""
    try:
        _validate_runtime_settings(Settings(**values))
    except RuntimeBootstrapError as refused:
        assert refused.code == "deployment-profile-invalid", refused.code
        assert "Fix the line in .env, then restart the vault" in refused.safe_message
        return refused.safe_message
    return None


def test_the_setting_reads_in_any_case_and_standard_is_the_default():
    assert Settings().deployment_profile == "standard"
    assert Settings(deployment_profile=" Personal ").deployment_profile == "personal"
    assert Settings(deployment_profile="").deployment_profile == "standard"


@pytest.mark.parametrize("value", ["team", "personal-plus", "on_demand"])
def test_a_value_that_is_not_a_profile_stops_the_start_and_says_which_there_are(value):
    said = _refused(deployment_profile=value, admin_surface="on_demand")
    assert f"DEPLOYMENT_PROFILE must be one of standard, personal (it is '{value}')" in said


def test_personal_without_on_demand_stops_the_start_and_says_why():
    said = _refused(deployment_profile="personal")
    assert ("DEPLOYMENT_PROFILE=personal needs ADMIN_SURFACE=on_demand (it is 'combined'): a personal deployment's "
            "administration runs only on demand, from the host, never at the web address") in said
    assert _refused(deployment_profile="personal", admin_surface="on_demand") is None


@pytest.mark.parametrize("field, value, said", [
    ("directory_discovery", "prefix", "sets DIRECTORY_DISCOVERY to exact_username, and .env sets it to 'prefix'"),
    ("directory_discovery", "off", "sets DIRECTORY_DISCOVERY to exact_username, and .env sets it to 'off'"),
    ("share_with_contacts_only", False, "sets SHARE_WITH_CONTACTS_ONLY to true, and .env sets it to 'false'"),
    ("default_findable_by", "anyone", "sets DEFAULT_FINDABLE_BY to contacts, and .env sets it to 'anyone'"),
    ("default_findable_by", "nobody", "sets DEFAULT_FINDABLE_BY to contacts, and .env sets it to 'nobody'"),
    ("default_reachable_by", "anyone", "sets DEFAULT_REACHABLE_BY to contacts, and .env sets it to 'anyone'")])
def test_an_env_line_that_sets_a_pinned_value_to_another_stops_the_start_naming_it(field, value, said):
    message = _refused(deployment_profile="personal", admin_surface="on_demand", **{field: value})
    assert said in message and "remove the line" in message
    # The preset's own value written out is taken, and standard takes the other.
    assert _refused(deployment_profile="personal", admin_surface="on_demand", **{field: PRESET[field]}) is None
    assert _refused(**{field: value}) is None


@pytest.mark.parametrize("field", ["people_see_email", "people_see_phone", "people_outside_see_details"])
def test_an_env_line_that_shows_strangers_an_address_or_a_number_stops_a_personal_start(field, monkeypatch):
    message = _refused(deployment_profile="personal", admin_surface="on_demand", **{field: True})
    assert f"DEPLOYMENT_PROFILE=personal sets {field.upper()} to false, and .env sets it to 'true'" in message
    assert _refused(deployment_profile="personal", admin_surface="on_demand", **{field: False}) is None
    assert _refused(**{field: True}) is None, "standard takes it"
    # A line for the full name is no contradiction: there it is for an accepted contact only, whatever the line says.
    assert _refused(deployment_profile="personal", admin_surface="on_demand", people_see_full_name=True) is None


@pytest.mark.parametrize("name, value, what", [("RUN_SFTP", "1", "SFTP"), ("RUN_SFTP", "yes", "SFTP"),
                                               ("BRAND_ENABLE_SIGNUP", "true", "sign-up")])
def test_sftp_or_the_sign_up_ceiling_turned_on_in_env_stops_a_personal_start(monkeypatch, name, value, what):
    monkeypatch.setenv(name, value)
    said = _refused(deployment_profile="personal", admin_surface="on_demand")
    assert f"DEPLOYMENT_PROFILE=personal turns {what} off, and .env sets {name}={value}: remove the line" in said
    assert _refused() is None, "standard takes it"
    monkeypatch.setenv(name, "0")
    assert _refused(deployment_profile="personal", admin_surface="on_demand") is None


def test_unset_values_take_the_presets(deployment):
    assert Settings(deployment_profile="personal", admin_surface="on_demand").directory_discovery == "prefix"
    deployment.profile(P.PERSONAL)
    assert C.policy(blob={}) == C.Policy("exact_username", True, P.FINDABLE_DEFAULT, "contacts")


@pytest.mark.parametrize("profile, starts", [("personal", False), ("standard", True)])
def test_the_sftp_server_does_not_start_on_a_personal_deployment(monkeypatch, capsys, profile, starts):
    active = SimpleNamespace(deployment_profile=profile, plan_log_pull=False, log_token_pepper="")
    monkeypatch.setattr(config_module, "initialize_runtime", lambda **kw: active)
    from app.core import database
    monkeypatch.setattr(database, "initialize_consumers", lambda **kw: None)
    if starts:
        assert config_module.bootstrap_entrypoint("SFTP") is active
        return
    with pytest.raises(SystemExit) as stopped:
        config_module.bootstrap_entrypoint("SFTP")
    assert stopped.value.code == 1
    assert ("DockVault SFTP startup failed [deployment-profile-component]: DEPLOYMENT_PROFILE=personal offers no "
            "SFTP, so the SFTP server does not start here") in capsys.readouterr().err
    assert config_module.bootstrap_entrypoint("API") is active, "the web server starts"


# --------------------------------------------------------------------------- standard: as before

@pytest.mark.parametrize("value", ["standard", ""])
def test_standard_and_unset_read_every_pinned_policy_as_saved(deployment, value):
    deployment.profile(value)
    _save(deployment, **OTHER)
    assert _in_force(deployment) == OTHER
    blob = {"sharing_enabled": False}
    assert P.overlay(blob) is blob and not P.is_personal()
    assert not [k for k in P.PINNED if P.pins(k)]
    assert not [r for r in settings_catalogue.entries(current="0.37.0") if r.get("reason") == P.REASON]
    _save(deployment)
    shipped = _in_force(deployment)
    assert shipped["signup_enabled"] is False and shipped["invite_enabled"] is True
    assert shipped["sharing_enabled"] is True and shipped["directory_discovery"] == "prefix"
    assert (shipped["default_user_quota"], shipped["max_vaults_per_user"]) == (50, 50)


# --------------------------------------------------------------------------- the policies made lockable

def test_the_policies_are_listed_in_access_policy_and_locked_by_name_never_by_star(deployment):
    listed = {e.key: e for e in settings_registry.all_listed() if e.group == policy_settings.GROUP}
    assert set(listed) == set(policy_settings.KEYS) and not [e for e in listed.values() if e.by_star]
    assert not {f.key for f in settings_registry.all_fields()} & set(policy_settings.KEYS)
    for tokens, locked in (("", set()), ("*", set()), ("access_policy", set(policy_settings.KEYS)),
                           ("sharing_enabled, signup_enabled", {"sharing_enabled", "signup_enabled"})):
        deployment.lock(tokens)
        assert set(policy_settings.locked_keys()) == locked, tokens
    deployment.lock("access_policy")
    assert settings_registry.unknown_locked_tokens() == []


def test_the_policies_keep_the_page_level_and_release_they_had():
    """Listed now, each keeps the place it had as a field of its page: none moves behind Advanced, or shows as new."""
    E, A = settings_registry.ESSENTIAL, settings_registry.ADVANCED
    placed = {e.key: (e.page, e.level, e.since) for e in settings_registry.all_listed()
              if e.group == policy_settings.GROUP}
    assert placed == {"invite_enabled": ("accounts", E, "0.13.0"), "signup_enabled": ("accounts", A, "0.13.0"),
                      "sharing_enabled": ("sharing", E, "0.6.0"), "directory_search_scope": ("sftp", A, "0.6.0"),
                      "zero_knowledge_enabled": ("sftp", E, "0.6.0"),
                      "public_note_links_enabled": ("notelinks", E, "0.15.0"),
                      "public_file_links_enabled": ("notelinks", E, "0.23.0"),
                      "public_receivers_enabled": ("uploadlinks", E, "0.23.0")}


def test_env_example_documents_the_lock_group_of_the_policies():
    """SETTINGS_LOCKED_KEYS's help in .env.example names the group, each of its keys, and that * leaves it alone."""
    import pathlib
    text = (pathlib.Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    start = text.index("# The group access_policy")
    said = " ".join(line.strip().lstrip("#").strip() for line in text[start:start + 1200].splitlines())
    for key in policy_settings.KEYS:
        assert key in said, key
    assert "* does NOT cover this group: name access_policy or a key" in said


def _put(w, admin, body):
    import json
    with _signed_in(w, admin):
        status, _h, out, _t = _asgi("PUT", "/settings", json.dumps(body).encode())
    return status, out


def _get(w, admin):
    import json
    with _signed_in(w, admin):
        status, _h, out, _t = _asgi("GET", "/settings")
    assert status == 200, out
    return json.loads(out)


MOVED = {k: OTHER[k] for k in policy_settings.KEYS}


def test_without_a_lock_the_pages_read_and_save_the_moved_policies_as_before(deployment):
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment)
    shown = _get(deployment, root)
    assert {k: shown[k] for k in MOVED} == {k: policy_settings.in_force(k, {}) for k in MOVED}
    status, out = _put(deployment, root, MOVED)
    assert status == 200, out
    assert {k: _stored(deployment)[k] for k in MOVED} == MOVED
    assert {k: _get(deployment, root)[k] for k in MOVED} == MOVED
    deployment.lock("*")
    status, out = _put(deployment, root, {"sharing_enabled": True})
    assert status == 200 and _stored(deployment)["sharing_enabled"] is True, "* leaves them as they were"


def test_a_locked_policy_keeps_its_saved_value_and_takes_it_back(deployment):
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment, **MOVED, app_name="Before")
    deployment.lock("access_policy")
    page = _get(deployment, root)
    assert {k: page[k] for k in MOVED} == MOVED and set(page["access_policy_locked"]) == set(MOVED)
    for key, value in MOVED.items():
        other = (not value) if isinstance(value, bool) else "deployment"
        status, out = _put(deployment, root, {key: other})
        assert status == 400 and f"{key} is locked by the deployment".encode() in out, (key, out)
    # The whole page sent back, with another setting changed: taken, and what is saved stays as it was.
    status, out = _put(deployment, root, {**{k: page[k] for k in MOVED}, "app_name": "After"})
    assert status == 200, out
    assert _stored(deployment) == {**MOVED, "app_name": "After"}
    assert _in_force(deployment)["sharing_enabled"] is False, "the saved value holds under the lock"


# --------------------------------------------------------------------------- the preset

# Pinned, and a choice on a page rather than a listed setting: SETTINGS_LOCKED_KEYS does not take it, and the save
# itself refuses another value (account_policy.settle_email_change, tests/test_email_change_answers.py).
PINNED_FIELDS = {"email_change_requires_verification"}


def test_personal_reads_the_preset_whatever_is_saved_and_leaves_the_saved_row(deployment):
    _save(deployment, **OTHER)
    deployment.profile(P.PERSONAL)
    assert _in_force(deployment) == _preset_in_force()
    assert _stored(deployment) == OTHER, "nothing is written"
    assert {k for k in P.PINNED if settings_registry._LISTED.get(k)} == P.PINNED - PINNED_FIELDS, \
        "the others are listed"
    assert PINNED_FIELDS <= {f.key for f in settings_registry.all_fields()}, "and these are on a page"
    assert all(settings_registry.listed_locked(k) for k in P.PINNED - PINNED_FIELDS)
    assert P.DISCOVERY["default_findable_by"] == P.FINDABLE_DEFAULT == "contacts"
    assert (P.STORED["default_user_quota"], P.STORED["max_vaults_per_user"], P.STORED["max_file_size"]) == (1, 1, 0)


def test_the_union_with_settings_locked_keys(deployment):
    deployment.profile(P.PERSONAL)
    deployment.lock("rate_limits, audit_levels")
    assert all(settings_registry.listed_locked(k) for k in P.PINNED - PINNED_FIELDS)
    listed_rate = [e.key for e in settings_registry.all_listed() if e.group == "rate_limits"]
    assert listed_rate and all(settings_registry.listed_locked(k) for k in listed_rate), "what the operator lists holds"
    deployment.lock("")
    assert not [k for k in listed_rate if settings_registry.listed_locked(k)]


@pytest.fixture
def switched_on(monkeypatch):
    """Rooms and calls as an administrator saved them: both on."""
    monkeypatch.setattr(settings_registry._cache, "rows", {"rooms_enabled": (True, 1), "chat_calls_enabled": (True, 2)})


def test_rooms_and_calls_are_off_on_a_personal_deployment_whatever_is_saved_and_chats_stay(deployment, switched_on):
    """The people of a personal deployment share it with strangers: a room and a call need a workspace of one's own."""
    from app.core import calls, chat, rooms
    person = SimpleNamespace(is_active=True, role=m.RoleEnum.USER, id=None)
    assert settings_registry.resolve("rooms_enabled") is True and settings_registry.resolve("chat_calls_enabled") is True
    assert rooms.refusal(person) is None and calls.refusal(person) is None
    deployment.profile(P.PERSONAL)
    assert settings_registry.resolve("rooms_enabled") is False
    assert settings_registry.resolve("chat_calls_enabled") is False
    assert rooms.refusal(person) == "Secure rooms are turned off on this vault."
    assert calls.refusal(person) == calls.CALLS_OFF
    assert chat.refusal(person) is None, "people there may still message each other"
    deployment.profile(P.STANDARD)
    assert settings_registry.resolve("rooms_enabled") is True, "a deployment that leaves the profile finds its own value"


def test_nobody_turns_rooms_or_calls_on_inside_a_personal_deployment(deployment, switched_on):
    deployment.profile(P.PERSONAL)
    held_off = [key for key, value in P.REGISTERED.items() if value is False]
    assert set(P.REGISTERED) - set(held_off) == {"chat_reach", "calendar_readers"}, (
        "the test below, and tests/test_calendar_settings.py")
    for key in held_off:
        spec = settings_registry.spec_for(key)
        assert settings_registry.is_locked(spec), key
        with pytest.raises(settings_registry.SettingRefused, match="locked by the deployment"):
            settings_registry.store(None, key, True)
        row, = settings_registry.describe([key])
        assert row["locked"] is True and row["value"] is False and row["source"] == "locked", row
        # The Settings pages' rows say why, in the profile's words, not the .env advice of a lock.
        assert row["pinned"] is True and row["locked_reason"] == P.REASON, row
    rows = {r["key"]: r for r in settings_catalogue.entries(current="0.40.0")}
    for key in held_off:
        assert rows[key]["locked"] and rows[key]["reason"] == P.REASON and rows[key]["value"] == "off", rows[key]
    assert not rows["chat_enabled"]["locked"]
    deployment.profile(P.STANDARD)
    assert not any(settings_registry.is_locked(settings_registry.spec_for(k)) for k in P.REGISTERED)
    row, = settings_registry.describe(["rooms_enabled"])
    assert row["pinned"] is False and row["locked_reason"] is None, row


def test_whom_the_chat_reaches_is_held_at_the_directorys_rules_whatever_is_stored(deployment, monkeypatch):
    """A value an administrator saved before the profile held it is not in force, and none is taken. Mutation: the
    setting left out of what the profile holds: caught."""
    monkeypatch.setattr(settings_registry._cache, "rows", {"chat_reach": ("everyone", 1)})
    deployment.profile(P.PERSONAL)
    row, = settings_registry.describe(["chat_reach"])
    assert (row["value"], row["locked"], row["pinned"], row["locked_reason"]) == ("directory", True, True, P.REASON)
    for value in ("everyone", "contacts", "directory"):
        with pytest.raises(settings_registry.SettingRefused, match="locked by the deployment"):
            settings_registry.store(None, "chat_reach", value)
    entry = {r["key"]: r for r in settings_catalogue.entries(current="0.41.0")}["chat_reach"]
    assert entry["locked"] and entry["reason"] == P.REASON, entry
    deployment.profile(P.STANDARD)
    row, = settings_registry.describe(["chat_reach"])
    assert (row["value"], row["locked"]) == ("everyone", False), row


def test_a_locked_room_setting_says_the_lock_keeps_its_default(deployment, monkeypatch):
    """No .env line sets a room setting: locked with SETTINGS_LOCKED_KEYS, it keeps its default, and its row says so
    instead of naming an .env line it does not have."""
    deployment.profile(P.STANDARD)
    monkeypatch.setattr(settings, "settings_locked_keys", "rooms_enabled")
    row, = settings_registry.describe(["rooms_enabled"])
    assert row["locked"] is True and row["pinned"] is False and row["env"] is None, row
    assert row["locked_reason"] == settings_catalogue.kept_at_default_reason()


def test_the_room_settings_are_held_off_in_the_catalogue_where_the_profile_holds_rooms_off(deployment):
    """Where the profile holds rooms off, the other room settings change nothing: the pages do not draw them, and the
    Settings search offered them anyway, from the catalogue, going to a row that never came. The catalogue marks them
    held off (the search leaves them out); the switch itself stays, locked, with the profile's reason."""
    from app.core import room_settings as rs
    deployment.profile(P.PERSONAL)
    rows = {r["key"]: r for r in settings_catalogue.entries(current="0.40.0")}
    assert {k for k, r in rows.items() if r.get("held_off")} == set(rs.KEYS) - {rs.ENABLED}
    assert rows[rs.ENABLED]["locked"] and rows[rs.ENABLED]["reason"] == P.REASON and "held_off" not in rows[rs.ENABLED]
    deployment.profile(P.STANDARD)
    assert not [r for r in settings_catalogue.entries(current="0.40.0") if r.get("held_off")]


def test_the_settings_pages_show_the_preset_set_by_your_provider_and_take_it_back(deployment):
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment, **OTHER, app_name="Before")
    deployment.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    rows = {r["key"]: r for r in settings_catalogue.entries(current="0.37.0")}
    for key in P.PINNED:
        assert rows[key]["locked"] and rows[key]["reason"] == P.REASON and rows[key]["value"] == P.shown(key), key
    assert not [k for k, r in rows.items() if r.get("reason") == P.REASON and k not in P.PINNED | set(P.REGISTERED)]
    page = _get(deployment, root)
    assert {k: page[k] for k in P.STORED if k in page} == {k: v for k, v in P.STORED.items() if k in page}
    assert {k: page[k] for k in P.DISCOVERY} == P.DISCOVERY
    assert page["deployment_profile"] == "personal" and set(page["access_policy_locked"]) == set(MOVED)
    sent = {k: page[k] for k in PRESET if k in page}
    assert set(sent) == set(PRESET), set(PRESET) - set(sent)
    status, out = _put(deployment, root, {**sent, "app_name": "After"})
    assert status == 200, out
    assert _stored(deployment) == {**OTHER, "app_name": "After"}


def test_sign_up_is_refused_on_a_personal_deployment(deployment, town):
    import json
    _save(deployment, signup_enabled=True)
    body = json.dumps({"username": "newcomer", "password": "Accept-Passw0rd!123x",
                       "email": "newcomer@example.com"}).encode()
    status, _h, out, _t = _asgi("POST", "/auth/signup", body)
    assert status != 404, ("standard: the switch is on", out)
    deployment.profile(P.PERSONAL)
    status, _h, out, _t = _asgi("POST", "/auth/signup", body)
    assert status == 404, out
    with deployment.factory() as db:
        assert api._account_policy(db)["signup_enabled"] is False and not api._signup_allowed()


def test_in_app_invitations_are_refused_while_the_host_commands_work(deployment, town, capsys):
    import json
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment, invite_enabled=True)
    body = json.dumps({"username": "newcomer", "email": "newcomer@example.com", "role": "user"}).encode()
    with _signed_in(deployment, root):
        status, _h, out, _t = _asgi("POST", "/invites", body)
    assert status in (200, 201), ("standard: an administrator invites", out)
    deployment.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    with _signed_in(deployment, root):
        status, _h, out, _t = _asgi("POST", "/invites", body)
    assert status == 400 and b"Invitations are disabled for this deployment." in out
    answer, code, _err = _host(capsys, "invite", "--email", "other@example.com", "--ttl-hours", "24")
    assert code == 0 and answer["ok"] and answer["token"], answer


def test_discovery_is_by_exact_username_only(deployment, town):
    w = town
    _vault(w, w.bob, "Bob's")
    _save(w, directory_discovery="prefix")
    with _signed_in(w, w.bob):
        assert b'"ada"' in _asgi("GET", "/users/search", b"", b"q=ad")[2], "standard: a prefix finds her"
    deployment.profile(P.PERSONAL)
    _own(w, w.ada, findable_by="anyone")
    with _signed_in(w, w.bob):
        status, _h, out, _t = _asgi("GET", "/users/search", b"", b"q=ad")
        assert status == 200 and out == b"[]", out
        assert b'"ada"' in _asgi("GET", "/users/search", b"", b"q=ada")[2], "her exact username finds her"
        assert b'"ada"' not in _asgi("GET", "/users/search", b"", b"q=ada%40example.com")[2], "never her address"


def test_a_person_who_chose_nothing_is_found_by_their_contacts_only_until_they_turn_it_on(deployment, town):
    """Under personal a person who never chose is found by no stranger, even by their exact username, and by each
    accepted contact, by exact username, in the picker's suggestions and through the contacts lookup; once they set
    findable_by to anyone (PUT /account/privacy) a stranger finds them by their exact username, and once they set it
    to nobody their contacts no longer find them. Under standard nothing changes."""
    import json
    w = town
    _vault(w, w.bob, "Bob's")
    _vault(w, w.cy, "Cy's")
    _save(w, directory_discovery="exact_username")

    def found(by):
        """Whether ``by`` finds ada: (the search by her exact username, the picker's suggestions as ``by`` types the
        start of it, the contacts lookup)."""
        with _signed_in(w, by):
            exact = _asgi("GET", "/users/search", b"", b"q=ada")
            picker = _asgi("GET", "/users/search", b"", b"q=ad")
            lookup = _asgi("GET", "/contacts/lookup", b"", b"username=ada")
        assert exact[0] == 200 and picker[0] == 200 and lookup[0] == 200, (exact, picker, lookup)
        return tuple(b'"ada"' in answer[2] for answer in (exact, picker, lookup))

    def choose(findable_by):
        with _signed_in(w, w.ada):
            status, _h, out, _t = _asgi("PUT", "/account/privacy", json.dumps({"findable_by": findable_by}).encode())
        assert status == 200, out

    assert found(w.cy) == (True, False, True), "standard: a stranger finds a person who chose nothing"
    _befriend(w, w.ada, w.bob)
    deployment.profile(P.PERSONAL)
    with w.factory() as db:
        assert db.get(m.User, w.ada).findable_by is None, "she never chose"
        assert C.privacy_answer(db.get(m.User, w.ada), C.policy(db))["in_force"]["findable_by"] == "contacts"
    assert found(w.cy) == (False, False, False), "personal: no stranger finds a person who chose nothing"
    assert found(w.bob) == (True, True, True), "her accepted contact finds her, and can pick her"
    choose("anyone")
    assert found(w.cy) == (True, False, True), "she turned it on: a stranger finds her by her exact username"
    assert found(w.bob) == (True, True, True)
    choose("nobody")
    assert found(w.bob) == (False, False, False), "she chose nobody: her contact no longer finds her"
    assert found(w.cy) == (False, False, False)


def test_people_reach_only_their_contacts_and_find_by_the_privacy_default(deployment, town):
    w = town
    with w.factory() as db:
        actor = db.get(m.User, w.ada)
        assert C.may_reach(db, actor, [w.bob], C.policy(db)) == {str(w.bob)}, "standard: anyone they may find"
    deployment.profile(P.PERSONAL)
    with w.factory() as db:
        actor = db.get(m.User, w.ada)
        pol = C.policy(db)
        assert pol.contacts_only and pol.findable == P.FINDABLE_DEFAULT
        assert C.may_reach(db, actor, [w.bob], pol) == set()
    _befriend(w, w.ada, w.bob)
    with w.factory() as db:
        assert C.may_reach(db, db.get(m.User, w.ada), [w.bob], C.policy(db)) == {str(w.bob)}
        answer = C.privacy_answer(db.get(m.User, w.cy), C.policy(db))
    assert answer["in_force"]["findable_by"] == P.FINDABLE_DEFAULT and answer["in_force"]["reachable_by"] == "contacts"
    # The default decided for these deployments: findable by their contacts, by a stranger only once the person turns
    # it on. Changing it is the one line FINDABLE_DEFAULT, and this one.
    assert P.FINDABLE_DEFAULT == "contacts"
    _vault(w, w.ada, "Ada's")
    with _signed_in(w, w.ada):
        assert b'"cy"' not in _asgi("GET", "/users/search", b"", b"q=cy")[2], "no stranger finds cy, who chose nothing"
    _own(w, w.cy, findable_by="anyone")
    with _signed_in(w, w.ada):
        assert b'"cy"' in _asgi("GET", "/users/search", b"", b"q=cy")[2], "a stranger finds cy by exact username"
    _own(w, w.cy, findable_by="nobody")
    with w.factory() as db:
        assert C.privacy_answer(db.get(m.User, w.cy), C.policy(db))["in_force"]["findable_by"] == "nobody", \
            "a person turns it off"
    with _signed_in(w, w.ada):
        assert b'"cy"' not in _asgi("GET", "/users/search", b"", b"q=cy")[2], "and is then found by nobody"


def test_public_links_and_zero_knowledge_only_with_the_extra(deployment, capsys):
    ada = _person(deployment, "ada")
    _save(deployment, zero_knowledge_enabled=False, public_note_links_enabled=False, public_file_links_enabled=False,
          public_receivers_enabled=False)
    with deployment.factory() as db:
        assert account_limits.entitlements(db, db.get(m.User, ada))["entitlements"] == {
            "zero_knowledge": False, "public_links": False}, "standard: the deployment's switches are off"
    deployment.profile(P.PERSONAL)
    with deployment.factory() as db:
        got = account_limits.entitlements(db, db.get(m.User, ada))
    assert got == {"entitlements": {"zero_knowledge": False, "public_links": False},
                   "entitled": {"zero_knowledge": False, "public_links": False}}
    answer, code, _err = _host(capsys, "set-entitlements", *_named("ada"), "--zero-knowledge", "on",
                               "--public-links", "on")
    assert code == 0, answer
    with deployment.factory() as db:
        assert account_limits.entitlements(db, db.get(m.User, ada))["entitlements"] == {
            "zero_knowledge": True, "public_links": True}, "offered, for the person given them"


def test_each_persons_default_limits_and_set_limits_default(deployment, capsys):
    """Under the personal profile each person has one vault and 1 GB of storage in total, and no file size of their
    own: the largest file is the deployment's ceiling (MAX_FILE_SIZE_MB), whatever was saved before."""
    _save(deployment, default_user_quota=7, max_vaults_per_user=9, max_file_size=300)
    ada = _person(deployment, "ada")
    deployment.profile(P.PERSONAL)
    ceiling = settings.max_file_size_mb * MIB
    with deployment.factory() as db:
        limits = account_limits.effective_limits(db, db.get(m.User, ada), exempt=False)
    assert (limits.storage_bytes, limits.vaults, limits.file_size_bytes) == (GIB, 1, ceiling) and limits.stored_counted
    answer, code, _err = _host(capsys, "set-limits", *_named("ada"), "--storage-gb", "25", "--vaults", "10",
                               "--file-size-mb", "500")
    assert code == 0 and answer["limits"] == {"storage_bytes": 25 * GIB, "vaults": 10,
                                              "file_size_bytes": 500 * MIB}, answer
    answer, code, _err = _host(capsys, "set-limits", *_named("ada"), "--storage-gb", "default", "--vaults",
                               "default", "--file-size-mb", "default")
    assert code == 0 and answer["limits"] == {"storage_bytes": GIB, "vaults": 1, "file_size_bytes": ceiling}


def test_the_profiles_defaults_are_one_vault_one_gb_and_no_file_size_of_its_own():
    """The personal profile's own defaults: one vault, 1 GB in total, and a file as large as that (no per-file limit below the
    deployment's ceiling: 0, as the upload policy reads it). The Settings pages say so in words, never "0 MB"."""
    assert (P.STORAGE_GB, P.VAULTS, P.FILE_SIZE_MB) == (1, 1, 0)
    assert (P.STORED["default_user_quota"], P.STORED["max_vaults_per_user"], P.STORED["max_file_size"]) == (1, 1, 0)
    assert P.shown("default_user_quota") == "up to 1 GB in total"
    assert P.shown("max_vaults_per_user") == "1"
    assert P.shown("max_file_size") == "no limit per file below the deployment's largest file (MAX_FILE_SIZE_MB)"
    assert "0 MB" not in P.shown("max_file_size")


def test_a_file_size_of_its_own_is_still_said_in_mb(monkeypatch):
    monkeypatch.setitem(P.STORED, "max_file_size", 250)
    assert P.shown("max_file_size") == "250 MB"


def test_sftp_is_refused_at_the_server(deployment, monkeypatch):
    from app.sftp import sftp_server
    opened = []

    def context():
        opened.append(True)
        raise RuntimeError("asked the database")
    monkeypatch.setattr(sftp_server, "get_db_context", context)
    monkeypatch.setattr(sftp_server, "_sftp_key_throttled", lambda *a: False)
    server = sftp_server.SFTPServer("192.0.2.7")
    assert server.get_allowed_auths("ada") == "password,publickey"
    assert server.check_auth_password("ada", "x") == paramiko.AUTH_FAILED and opened, "standard: it asks"
    deployment.profile(P.PERSONAL)
    opened.clear()
    assert server.get_allowed_auths("ada") == "none"
    assert server.check_auth_password("ada", "x") == paramiko.AUTH_FAILED
    assert server.check_auth_password("temp_x", "x") == paramiko.AUTH_FAILED
    assert server.check_auth_publickey("ada", SimpleNamespace(get_base64=lambda: "AAAA")) == paramiko.AUTH_FAILED
    assert opened == [], "refused before anything is looked up"


def test_no_route_mints_a_temporary_credential_and_none_signs_in(deployment, town, monkeypatch):
    """The administrator's mint for an account, the desktop's sync credential and the service under both refuse on a
    personal deployment and write nothing, and the desktop's sync pre-flight says so in the sync credential's own
    words; a temporary credential signs in nowhere, one made before included."""
    import json
    from fastapi import Depends, HTTPException
    from app.api import user_management_api as uma
    from app.services import auth_service as A
    w = town
    # No cap, so that a mint that went ahead would make its row on SQLite (the cap takes a PostgreSQL lock).
    _save(w, max_temp_creds_per_user=0)
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    with w.factory() as db:
        device = m.Device(user_id=w.ada, label="laptop", secret_hash="0" * 64)
        db.add(device)
        db.commit()
        device_id = device.id

    def admin_dep(db=Depends(api.get_db)):
        return db.get(m.User, root)

    def device_dep(db=Depends(api.get_db)):
        device = db.get(m.Device, device_id)
        return api.DevicePrincipal(device, secret_hash=device.secret_hash)
    deployment.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    api.app.dependency_overrides[uma.get_current_user] = admin_dep
    api.app.dependency_overrides[api.get_current_device_principal] = device_dep
    try:
        with _signed_in(w, root):
            status, _h, out, _t = _asgi("POST", f"/api/user-management/users/{w.ada}/temp-credentials",
                                        ('{"user_id": "%s"}' % w.ada).encode())
            assert status == 403 and P.NO_TEMPORARY_CREDENTIALS.encode() in out, (status, out)
            status, _h, out, _t = _asgi("POST", "/device/sync-credential", ('{"vault_id": "%s"}' % uuid.uuid4()).encode())
            assert status == 403 and b"sftp-not-offered" in out, (status, out)
            refusal = json.loads(out)["detail"]
            # Asked first, the pre-flight gives the same answer: not "not ready" (this deployment has no host key), which
            # would keep the desktop waiting for a sync that never comes.
            assert not api._sftp_host_key_available()
            status, _h, out, _t = _asgi("GET", "/device/sync-preflight")
            assert status == 200, (status, out)
            assert json.loads(out) == {"status": refusal["reason"], "message": refusal["message"]}, out
    finally:
        api.app.dependency_overrides.pop(uma.get_current_user, None)
        api.app.dependency_overrides.pop(api.get_current_device_principal, None)
    assert _rows(w, "temporary_credentials") == []
    # The service refuses too, whichever route reaches it.
    with w.factory() as db:
        svc = A.AuthService(db)
        with pytest.raises(HTTPException) as refused:
            svc.create_temporary_credential(w.ada)
        assert refused.value.status_code == 403 and refused.value.detail == P.NO_TEMPORARY_CREDENTIALS
        with pytest.raises(HTTPException) as refused:
            svc.mint_device_sync_credential(db.get(m.Device, device_id), uuid.uuid4())
        assert refused.value.status_code == 403 and refused.value.detail["reason"] == "sftp-not-offered"
        # Nor does an approval add an SSH key asked for before.
        from app.core import credential_changes as cc
        with pytest.raises(HTTPException) as refused:
            api._make_credential_change(db, cc.SSH_KEY, db.get(m.User, w.ada),
                                        {"name": "k", "public_key": "ssh-ed25519 AAAA", "fingerprint": "SHA256:x"},
                                        actor_id=root, actor_name="root")
        assert refused.value.status_code == 403 and refused.value.detail == P.SFTP_OFF
    assert _rows(w, "temporary_credentials") == [] and _rows(w, "user_ssh_keys") == []

    # Signing in with one: the web's sign-in never asks the service, and the service refuses before it looks.
    asked = []
    real = A.AuthService.authenticate_temporary_credential
    monkeypatch.setattr(A.AuthService, "authenticate_temporary_credential",
                        lambda self, *a, **k: asked.append(True) or real(self, *a, **k))
    surfaces.serve_as(surfaces.USER)
    status, _h, out, _t = _asgi("POST", "/auth/login", b'{"username": "temp_0123456789ab", "password": "x"}')
    assert status == 401 and asked == [], (status, out)

    class NoLookups:
        def query(self, *a, **k):
            raise AssertionError("looked a credential up")
    with pytest.raises(A.InvalidCredentialsError):
        real(A.AuthService(NoLookups()), "temp_0123456789ab", "x", "192.0.2.7")
    # Standard asks the service, as before.
    deployment.profile(P.STANDARD)
    _asgi("POST", "/auth/login", b'{"username": "temp_0123456789ab", "password": "x"}')
    assert asked == [True]


def test_the_web_makes_no_sftp_credential(deployment, town, monkeypatch):
    from app.core import endpoint_permissions
    w = town
    # Past the permission and the step-up, so that the answer is the profile's own refusal.
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    deployment.profile(P.PERSONAL)
    with _signed_in(w, w.ada):
        status, _h, out, _t = _asgi("POST", "/auth/temp-credentials", b"{}")
        assert status == 403 and P.NO_TEMPORARY_CREDENTIALS.encode() in out, out
        status, _h, out, _t = _asgi("POST", f"/users/{w.ada}/ssh-keys",
                                    b'{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== ada", "name": "k"}')
        assert status == 403 and P.SFTP_OFF.encode() in out, out
    assert _rows(w, "temporary_credentials") == [] and _rows(w, "user_ssh_keys") == []
    from app.routers import info
    features = run_coroutine(info.get_features()) if hasattr(info, "get_features") else None
    if features is not None:
        assert features["services"]["sftp_enabled"] is False and features["signup"]["enabled"] is False


def test_status_reports_the_profile(deployment, capsys, monkeypatch):
    # status reads the container's settings afresh, from its environment.
    monkeypatch.delenv("DEPLOYMENT_PROFILE", raising=False)
    answer, code, _err = _host(capsys, "status")
    assert code == 0 and answer["profile"] == "standard"
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "personal")
    answer, code, _err = _host(capsys, "status")
    assert code == 0 and answer["profile"] == "personal"


# --------------------------------------------------------------------------- accounts and limits: from the host

LIMITS = {"storage_quota_gb": 9, "vault_limit": 4, "file_size_limit_mb": 50, "zero_knowledge_entitled": False,
          "public_links_entitled": False}
LIMIT_COLUMNS = ("storage_quota_bytes", "vault_limit", "file_size_limit_bytes", "zero_knowledge_entitled",
                 "public_links_entitled")


def test_the_administration_makes_no_account_and_sets_no_persons_limits_on_a_personal_deployment(deployment, town,
                                                                                                 monkeypatch):
    """The host command makes a personal deployment's accounts (invite) and sets a person's limits and extras
    (set-limits, set-entitlements): POST /users is refused, and so is PATCH /users/{id} naming any of them, before
    anything is written; an edit that names none of them goes on. Under standard both are as they were."""
    import json
    from app.core import endpoint_permissions
    w = town
    # Past the permission and the step-up, so that the answer is the profile's own refusal.
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    new = json.dumps({"username": "newcomer", "email": "newcomer@example.com", "password": "Accept-Passw0rd!123x",
                      "role": "user"}).encode()

    def ada():
        return _rows(w, "users", id=w.ada)[0]
    before = {c: ada()[c] for c in LIMIT_COLUMNS}
    deployment.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    with _signed_in(w, root):
        status, _h, out, _t = _asgi("POST", "/users", new)
        assert status == 403 and json.loads(out)["detail"] == P.ACCOUNTS_FROM_HOST, (status, out)
        for field, value in [*LIMITS.items(), ("storage_quota_gb", None), ("vault_limit", "inherit")]:
            status, _h, out, _t = _asgi("PATCH", f"/users/{w.ada}",
                                        json.dumps({field: value, "email": "changed@example.com"}).encode())
            assert status == 403 and json.loads(out)["detail"] == P.LIMITS_FROM_HOST, (field, status, out)
        assert ada()["email"] == "ada@example.com" and {c: ada()[c] for c in LIMIT_COLUMNS} == before, "nothing written"
        # With every place of the plan taken, the profile's refusal still comes first: the administrator is told
        # where accounts and limits come from, not that the plan is full.
        unlimited = settings.plan_max_users
        monkeypatch.setattr(settings, "plan_max_users", 1)
        status, _h, out, _t = _asgi("POST", "/users", new)
        assert status == 403 and json.loads(out)["detail"] == P.ACCOUNTS_FROM_HOST, (status, out)
        status, _h, out, _t = _asgi("PATCH", f"/users/{w.sid}", b'{"is_active": true, "vault_limit": 4}')
        assert status == 403 and json.loads(out)["detail"] == P.LIMITS_FROM_HOST, (status, out)
        assert _rows(w, "users", id=w.sid)[0]["is_active"] is False
        monkeypatch.setattr(settings, "plan_max_users", unlimited)
        status, _h, out, _t = _asgi("PATCH", f"/users/{w.ada}", b'{"email": "ada2@example.com"}')
        assert status == 200, out
    assert ada()["email"] == "ada2@example.com" and {c: ada()[c] for c in LIMIT_COLUMNS} == before
    assert _rows(w, "users", username="newcomer") == []
    assert "host_operator invite" in P.ACCOUNTS_FROM_HOST
    assert "set-limits" in P.LIMITS_FROM_HOST and "set-entitlements" in P.LIMITS_FROM_HOST
    assert P.PERSON_LIMIT_FIELDS == set(LIMITS) and P.PERSON_LIMIT_FIELDS <= set(api.UserUpdate.model_fields)

    deployment.profile(P.STANDARD)
    surfaces.serve_as(surfaces.ADMIN)
    with _signed_in(w, root):
        # The same full plan under standard: the plan's own refusal, so the one above was the profile's.
        monkeypatch.setattr(settings, "plan_max_users", 1)
        status, _h, out, _t = _asgi("POST", "/users", new)
        assert status == 400 and json.loads(out)["detail"].startswith("Your plan allows up to 1 user"), (status, out)
        status, _h, out, _t = _asgi("PATCH", f"/users/{w.sid}", b'{"is_active": true}')
        assert status == 400 and json.loads(out)["detail"].startswith("Your plan allows up to 1 user"), (status, out)
        assert _rows(w, "users", id=w.sid)[0]["is_active"] is False
        monkeypatch.setattr(settings, "plan_max_users", unlimited)
        status, _h, out, _t = _asgi("PATCH", f"/users/{w.ada}", json.dumps(LIMITS).encode())
        assert status == 200, out
        status, _h, out, _t = _asgi("POST", "/users", new)
        assert status in (200, 201), out
    assert {c: ada()[c] for c in LIMIT_COLUMNS} == {"storage_quota_bytes": 9 * GIB, "vault_limit": 4,
                                                     "file_size_limit_bytes": 50 * MIB,
                                                     "zero_knowledge_entitled": False, "public_links_entitled": False}
    assert len(_rows(w, "users", username="newcomer")) == 1


# --------------------------------------------------------------------------- each start records the profile

@pytest.fixture
def starts(deployment, monkeypatch):
    """One start of the vault, with the profile given: its once-only step that records the profile, on the world's
    database (the world's get_db_context). ``bootstrap`` is what the start's first step said of the first
    administrator: "seeded" when this start made the database, else "already-bootstrapped"."""
    monkeypatch.delenv("RUN_SFTP", raising=False)

    def start(profile, bootstrap="already-bootstrapped"):
        deployment.profile(profile)
        api._record_the_deployment_profile(bootstrap)
    deployment.start = start
    return deployment


def _profile_changed(w):
    return [r["details"] for r in _rows(w, "audit_logs", action="deployment_profile_changed")]


def _profile_recorded(w):
    rows = _rows(w, "system_settings", key=P.RECORD_KEY)
    return rows[0]["value"] if rows else None


def test_a_start_that_leaves_personal_says_so_in_activity_and_warns_what_opens_again(starts, capsys):
    w = starts
    _save(w, signup_enabled=True, invite_enabled=False, default_user_quota=7, max_vaults_per_user=9,
          max_file_size=300, storage_counts_stored_bytes=False, zero_knowledge_enabled=False,
          default_zero_knowledge_entitled=False, public_note_links_enabled=True, public_file_links_enabled=False,
          public_receivers_enabled=True, default_public_links_entitled=True, directory_discovery="off",
          share_with_contacts_only=False, default_findable_by="contacts", default_reachable_by="anyone")
    markers = _rows(w, "data_requirements")
    w.start(P.PERSONAL, bootstrap="seeded")
    assert _profile_recorded(w) == {"profile": "personal"} and _profile_changed(w) == []
    assert capsys.readouterr().out == "", "a deployment's first record says nothing"
    w.start(P.STANDARD)
    assert _profile_recorded(w) == {"profile": "standard"}
    assert _profile_changed(w) == [{"old": "personal", "new": "standard"}]
    said = capsys.readouterr().out
    assert "[OK] DEPLOYMENT_PROFILE is standard from this start (the last start ran personal)" in said
    # Each value as it is in force now, the stored one: none of them the preset's.
    assert ("DEPLOYMENT_PROFILE is no longer personal, so what it held is the deployment's own again, as stored or "
            "from .env. Sign-up on and invitations off. Each person's default limits: 7 GB of storage, 9 vaults, 300 "
            "MB per file, and the storage limit does not count what their vaults store. Zero-knowledge vaults off, "
            "and a person is not given them by default. Public note links on, file links off and upload links on, "
            "and a person is given public links by default. A person's own limits and extras stay as set. Discovery "
            "off, contacts-only sharing off; a person who chose nothing is findable by contacts and reachable by "
            "anyone. Secure rooms on and calls off. Temporary credentials are offered again, and SFTP wherever the "
            "deployment runs it (RUN_SFTP, or "
            "the split layout's SFTP container).") in said
    w.start(P.STANDARD)
    assert len(_profile_changed(w)) == 1 and capsys.readouterr().out == "", "the next start runs the same: nothing"
    w.start(P.PERSONAL)
    assert _profile_changed(w)[-1] == {"old": "standard", "new": "personal"}
    said = capsys.readouterr().out
    assert "is personal from this start (the last start ran standard)" in said and "no longer personal" not in said
    # The record of personal keeps the row that stops an earlier release, which knows no profile
    # (app/core/rollback_markers.py); the narrower discovery saved above keeps its own (lost on an earlier release
    # too, under either profile); nothing else does.
    added = [r["key"] for r in _rows(w, "data_requirements") if r not in markers]
    assert sorted(added) == ["deployment-profile-personal", "discovery-and-reach-narrowed"], added


def test_the_warning_names_the_values_a_deployment_never_set_as_they_are_in_force(starts, capsys):
    """Nothing stored: what the deployment's .env and the shipped defaults give, never the preset's values."""
    w = starts
    w.start(P.PERSONAL, bootstrap="seeded")
    w.start(P.STANDARD)
    said = capsys.readouterr().out
    from app.core import account_limits
    with w.factory() as db:
        limits = account_limits.defaults(account_limits.stored_settings(db))
    assert "SFTP wherever the deployment runs it" in said
    assert f"{limits['file_size_bytes'] // (1024 * 1024)} MB per file" in said
    assert "Discovery prefix, contacts-only sharing off; a person who chose nothing is findable by anyone and " \
           "reachable by anyone." in said


def test_a_database_an_earlier_release_made_ran_standard(starts, capsys):
    """A database with no record and an account in it was made by a release before the setting, which ran standard:
    its first start under personal says so in Activity (and warns of nothing), and under standard writes the record
    alone."""
    w = starts
    _person(w, "someone")
    w.start(P.PERSONAL)
    assert _profile_recorded(w) == {"profile": "personal"}
    assert _profile_changed(w) == [{"old": "standard", "new": "personal"}]
    said = capsys.readouterr().out
    assert "[OK] DEPLOYMENT_PROFILE is personal from this start (the last start ran standard)" in said
    assert "no longer personal" not in said


def test_an_earlier_releases_database_that_stays_standard_writes_the_record_alone(starts, capsys):
    w = starts
    _person(w, "someone")
    w.start(P.STANDARD)
    assert _profile_recorded(w) == {"profile": "standard"} and _profile_changed(w) == []
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("people, bootstrap", [(0, "already-bootstrapped"), (0, "seeded"), (1, "seeded")])
def test_a_database_this_start_made_ran_nothing_before(starts, capsys, people, bootstrap):
    """Made by this start (its first administrator seeded here, or no account in it at all): its first record, under
    either profile, writes nothing else."""
    w = starts
    if people:
        _person(w, "first", role=m.RoleEnum.ADMIN)
    w.start(P.PERSONAL, bootstrap=bootstrap)
    assert _profile_recorded(w) == {"profile": "personal"} and _profile_changed(w) == []
    assert capsys.readouterr().out == ""


def test_the_start_passes_what_its_first_step_said_of_the_first_administrator():
    import inspect
    import textwrap
    tree = ast.parse(textwrap.dedent(inspect.getsource(api.lifespan)))
    calls = [ast.unparse(n) for n in ast.walk(tree)
             if isinstance(n, ast.Call) and _call_name(n) == "_record_the_deployment_profile"]
    assert calls == ["_record_the_deployment_profile(_admin_bootstrap_status)"]


def test_a_deployment_standard_from_the_beginning_writes_the_record_and_nothing_else(starts, capsys):
    w = starts
    markers = _rows(w, "data_requirements")
    w.start(P.STANDARD, bootstrap="seeded")
    for _ in range(2):
        assert _profile_recorded(w) == {"profile": "standard"}
        assert _profile_changed(w) == [] and capsys.readouterr().out == ""
        w.start(P.STANDARD)
    assert _rows(w, "data_requirements") == markers


def test_the_record_and_its_activity_row_are_written_together_or_not_at_all(starts, capsys, monkeypatch):
    """One transaction: an Activity row that cannot be built leaves the last record as it was, so the next start
    says it again; and the start goes on."""
    from app.services.audit_logger import AuditLogger
    w = starts
    w.start(P.PERSONAL, bootstrap="seeded")
    real = AuditLogger.build_row

    def broken(self, **kw):
        raise RuntimeError("the row cannot be built")
    monkeypatch.setattr(AuditLogger, "build_row", broken)
    w.start(P.STANDARD)
    assert "The deployment profile of this start was not recorded (RuntimeError)" in capsys.readouterr().out
    assert _profile_recorded(w) == {"profile": "personal"} and _profile_changed(w) == []
    monkeypatch.setattr(AuditLogger, "build_row", real)
    w.start(P.STANDARD)
    assert _profile_changed(w) == [{"old": "personal", "new": "standard"}]


def test_a_warning_that_cannot_be_built_is_said_so_and_the_record_is_still_written(starts, capsys, monkeypatch):
    w = starts
    w.start(P.PERSONAL, bootstrap="seeded")
    capsys.readouterr()

    def broken(*args, **kw):
        raise RuntimeError("the values cannot be read")
    monkeypatch.setattr(P, "reopened", broken)
    w.start(P.STANDARD)
    said = capsys.readouterr().out
    assert "What a start that leaves DEPLOYMENT_PROFILE=personal opens again could not be read (RuntimeError)" in said
    assert "[OK] DEPLOYMENT_PROFILE is standard from this start (the last start ran personal)" in said
    assert "not recorded" not in said
    assert _profile_recorded(w) == {"profile": "standard"}
    assert _profile_changed(w) == [{"old": "personal", "new": "standard"}]


def test_the_audit_catalogue_labels_the_profiles_row():
    from app.core.audit_catalog import lookup
    entry = lookup("deployment_profile_changed")
    assert entry is not None and entry.category == "administration" and entry.automatic


# --------------------------------------------------------------------------- what GET /settings computes

# What GET /settings adds that is a setting (each value in force, read through its reader), and the views of the rate
# limits the deployment sets (refused by PUT /settings, as they always were). Every other key GET adds is in
# settings_registry.COMPUTED_KEYS, which a save leaves out: a key added to GET is one or the other.
SHOWN_SETTINGS = {"zero_knowledge_enabled", "force_zero_knowledge", "directory_search_scope", "default_user_quota",
                  "max_vaults_per_user", "force_no_remember_vault_password", "zk_idle_lock_minutes", "sharing_enabled",
                  "public_note_links_enabled", "public_note_link_user_cap", "public_file_links_enabled",
                  "public_receivers_enabled", "public_receiver_user_cap", "receiver_max_open_days",
                  "receiver_keep_days_after_close", "note_max_chars", "show_name_beside_logo",
                  "link_terminal_enabled", "tell_whats_new", "password_min_length"}
# The same, where the source names them by a constant or a loop's variable: the settings each stands for.
SHOWN_BY_NAME = {"account_limits.STORED_KEY": {account_limits.STORED_KEY},
                 "_key": set(account_limits.ENTITLEMENT_DEFAULTS.values()),
                 "key": set(api._RATE_LIMIT_API_SETTING_KEYS)}
RATE_LIMIT_VIEWS = {"rate_limit_api_enabled", "rate_limit_api_deployment_defaults", "rate_limit_settings"}
# The settings GET adds by the dozen, each from its reader.
SHOWN_BY_READER = {"contacts.values_in_force", "_temp_passcode_policy", "apply_signup_ceiling",
                   "_sfpol_get.effective_policy"}


def _reader_keys() -> dict:
    """The settings each reader of SHOWN_BY_READER gives, read from nothing saved."""
    from app.core import account_policy, second_factor_policy, temp_passcode_policy
    return {"contacts.values_in_force": set(C.values_in_force({})),
            "_temp_passcode_policy": set(temp_passcode_policy.effective_policy({})),
            "apply_signup_ceiling": set(account_policy.apply_signup_ceiling(
                account_policy.effective_account_policy(None), True)),
            "_sfpol_get.effective_policy": set(second_factor_policy.effective_policy(None))}


def _what_get_settings_adds():
    """By the source of get_settings: the keys it sets (``data[k] = ...``, ``data.update`` with a dict or keywords,
    ``data |= {...}``), the keys it sets only where absent (``data.setdefault``), and the readers whose dicts it takes
    whole. A key is its string, else the expression that names it; any other change of ``data`` is kept as written,
    so that it fails the comparison."""
    import inspect
    import textwrap
    tree = ast.parse(textwrap.dedent(inspect.getsource(api.get_settings)))
    assigned, if_absent, readers = set(), set(), set()

    def key(node):
        return node.value if isinstance(node, ast.Constant) else ast.unparse(node)

    def whole(value):
        if isinstance(value, ast.Dict):
            assigned.update("**" + ast.unparse(v) if k is None else key(k) for k, v in zip(value.keys, value.values))
        else:
            readers.add(ast.unparse(value.func) if isinstance(value, ast.Call) else ast.unparse(value))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Subscript) and ast.unparse(target.value) == "data":
                    assigned.add(key(target.slice))
                elif isinstance(node, ast.AugAssign) and ast.unparse(target) == "data":
                    whole(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and ast.unparse(node.func.value) == "data":
            if node.func.attr == "update":
                for arg in node.args:
                    whole(arg)
                assigned.update(k.arg or "**" + ast.unparse(k.value) for k in node.keywords)
            elif node.func.attr == "setdefault":
                if_absent.add(key(node.args[0]))
            elif node.func.attr not in ("get", "pop"):
                assigned.add(ast.unparse(node))
    return assigned, if_absent, readers


def test_every_key_get_settings_adds_is_a_setting_or_one_a_save_leaves_out():
    assigned, if_absent, readers = _what_get_settings_adds()
    assert settings_registry.COMPUTED_KEYS <= assigned, "GET sets each of them, over any copy the store kept"
    known = settings_registry.COMPUTED_KEYS | SHOWN_SETTINGS | set(SHOWN_BY_NAME) | RATE_LIMIT_VIEWS
    assert assigned | if_absent == known, (assigned | if_absent) ^ known
    assert readers == SHOWN_BY_READER == set(_reader_keys()), readers
    assert not settings_registry.COMPUTED_KEYS & (SHOWN_SETTINGS | set(SHOWN_BY_NAME) | RATE_LIMIT_VIEWS)
    # The save leaves out what GET computes: the one list, read there.
    import inspect
    assert "_registry.COMPUTED_KEYS" in inspect.getsource(api._validate_settings_payload)


@pytest.mark.parametrize("profile", [P.STANDARD, P.PERSONAL])
def test_every_key_the_settings_page_shows_is_a_setting_a_view_or_one_a_save_leaves_out(deployment, profile):
    """By what GET /settings answers, however a key is added: each is computed (COMPUTED_KEYS), a view of the rate
    limits, or a setting a reader names (or the profile's preset puts in place of what is saved); and a save of the
    whole page, as a settings page sends it, stores none of the computed ones."""
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    deployment.profile(profile)
    surfaces.serve_as(surfaces.ADMIN)
    page = _get(deployment, root)
    settings_keys = SHOWN_SETTINGS.union(P.STORED, *SHOWN_BY_NAME.values(), *_reader_keys().values())
    assert settings_registry.COMPUTED_KEYS <= set(page)
    assert set(page) - settings_registry.COMPUTED_KEYS - RATE_LIMIT_VIEWS - settings_keys == set()
    status, out = _put(deployment, root, {k: v for k, v in page.items() if k not in RATE_LIMIT_VIEWS})
    assert status == 200, out
    assert set(_stored(deployment)) & settings_registry.COMPUTED_KEYS == set()
    assert set(_stored(deployment)) <= settings_keys

@pytest.mark.parametrize("profile", [P.STANDARD, P.PERSONAL])
def test_a_save_takes_what_the_page_computes_and_stores_none_of_it(deployment, profile):
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment, app_name="Before")
    deployment.profile(profile)
    surfaces.serve_as(surfaces.ADMIN)
    page = _get(deployment, root)
    computed = {k: page[k] for k in settings_registry.COMPUTED_KEYS}
    assert computed["deployment_profile"] == profile
    status, out = _put(deployment, root, {**computed, "app_name": "After"})
    assert status == 200, out
    assert _stored(deployment) == {"app_name": "After"}
    # Other values than GET's, too: none of them is a setting, whatever it says.
    other = {k: ("personal" if k == "deployment_profile" else ["x"] if isinstance(v, list) else 1)
             for k, v in computed.items()}
    status, out = _put(deployment, root, {**other, "app_name": "Again"})
    assert status == 200, out
    assert _stored(deployment) == {"app_name": "Again"}
    assert _get(deployment, root)["deployment_profile"] == profile
    # The .env line, in any other spelling, is refused, as a key only .env sets.
    for key in ("DEPLOYMENT_PROFILE", "Deployment_Profile"):
        status, out = _put(deployment, root, {key: P.PERSONAL})
        assert status == 400 and b"deployment environment" in out, (key, out)
    assert _stored(deployment) == {"app_name": "Again"}


# --------------------------------------------------------------------------- every reader goes through the overlay

APP = Path(__file__).resolve().parents[1] / "app"
# The calls that give the general settings as their readers must read them: under the personal profile, the preset in
# place of what is saved (deployment_profile.overlay, and what is built on it).
THROUGH_THE_OVERLAY = {"overlay", "_account_policy", "effective_account_policy"}
# What keeps the dict it is given: through the overlay when its first argument is.
THROUGH_WHEN_GIVEN = {"apply_signup_ceiling"}
# The calls that give the general settings as saved (a read of a key the source does not name counts on them).
AS_SAVED = {"stored_settings", "_settings_blob", "_global_settings_blob", "global_settings", "fresh_global_settings"}
# Where code reads a pinned key otherwise, and why that is right. Each must still read one: an entry left over fails.
READS_AS_SAVED = {
    ("api/api_server.py", "_validate_settings_payload"): "the body of a save, checked before it is stored",
    ("api/api_server.py", "store_settings"): "the body of a save",
    ("api/api_server.py", "_refuse_ids_of_nobody"): "the ids saved already, which a save may send back; none pinned",
    ("core/account_policy.py", "validate_account_policy"): "the body of a save",
    ("core/account_policy.py", "settle_email_change"): "the body of a save",
    ("core/note_link_policy.py", "validate_settings"): "the body of a save",
    ("core/receiver_policy.py", "validate_settings"): "the body of a save",
    ("api/api_server.py", "_seed_default_share_tags"):
        "whether an administrator saved the switch on (engaged with the feature), not the switch in force",
    ("api/api_server.py", "_seed_default_note_link_tags"):
        "whether an administrator saved the switch on (engaged with the feature), not the switch in force",
    ("api/api_server.py", "_seed_default_receiver_tags"):
        "whether an administrator saved the switch on (engaged with the feature), not the switch in force",
    ("api/api_server.py", "_invitation_switch_holds"): "the policy its callers read through the overlay (below)",
    ("core/contacts.py", "contract_problems"): "the .env values the start checks",
    ("core/deployment_profile.py", "setting_problems"): "the .env values the start checks",
    ("core/policy_settings.py", "settle"): "the body of a save",
    ("core/zero_knowledge_rules.py", "settle_switches"): "the body of a save",
    ("core/settings_bootstrap.py", "settings_to_add"):
        "whether a key is saved at all, so a fresh install adds only what is not: no value is read",
    ("api/api_server.py", "_setting_int"): "the key its caller names: the session timeout, no pinned one",
    ("services/auth_service.py", "_global_setting"): "the key its caller names (nothing calls it now)",
}


_SCOPES = ("FunctionDef", "AsyncFunctionDef", "Lambda", "ListComp", "SetComp", "DictComp", "GeneratorExp")
_COMPREHENSIONS = ("ListComp", "SetComp", "DictComp", "GeneratorExp")


def _module_name(rel: str) -> str:
    """``core/policy_settings.py`` -> ``app.core.policy_settings`` (a package's __init__ is the package)."""
    parts = rel[:-3].split("/")
    return ".".join(["app", *(parts[:-1] if parts[-1] == "__init__" else parts)])


def _call_name(node):
    f = node.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


class _Reads:
    """Every read of a pinned key in ``sources`` ({path under app/: source}) that does not go through the overlay:
    ``found`` is {(path, function): [line, ...]}.

    A read: ``x.get(KEY)`` (or pop, setdefault, and ``dict.get(x, KEY)``), ``x[KEY]``, ``KEY in x``,
    ``getattr(x, KEY)``, an attribute named as a discovery setting (the .env's), and a key of ``x`` (iterated, or its
    items) compared with KEY. KEY is what the source says it is: a string, a name bound to one here (or each member of
    what a loop takes it from), a constant of this module or of another (by its module, or imported by name), a
    collection of them, or a dict's keys or values. A read of a key the source does not name counts only on the
    settings as saved (AS_SAVED, and a name bound from it).

    It goes through the overlay when ``x`` is a call of THROUGH_THE_OVERLAY (or of THROUGH_WHEN_GIVEN on what is
    through it), every operand of ``(a or b)`` or ``(a if c else b)`` that is no literal is, or ``x`` is a name whose
    binding that reaches the read is such a call: the last one before it, not in a branch the read is not in, and no
    other in a loop around the read (a name bound by a loop, a ``with``, or as a parameter is not through it). What a
    function does to the dict afterwards (``x.update(...)``, ``x[k] = ...``) is not followed."""

    def __init__(self, sources):
        self.trees = {rel: ast.parse(src) for rel, src in sources.items()}
        self.modules = {_module_name(rel): rel for rel in self.trees}
        self.parents, self.top, self.imports = {}, {}, {}
        self._bound, self._values = {}, {}
        for rel, tree in self.trees.items():
            self.parents[rel] = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
            top = {}
            for node in tree.body:
                pairs = ([(t, node.value) for t in node.targets] if isinstance(node, ast.Assign) else
                         [(node.target, node.value)] if isinstance(node, ast.AnnAssign) and node.value else [])
                for target, value in pairs:
                    if isinstance(target, ast.Name):
                        top.setdefault(target.id, []).append(value)
            self.top[rel] = top
            imports, package = {}, _module_name(rel).split(".")
            if not rel.endswith("__init__.py"):
                package = package[:-1]
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        imports.setdefault(a.asname or a.name, set()).add(("module", a.name if a.asname else ""))
                elif isinstance(node, ast.ImportFrom):
                    base = ".".join(package[:len(package) - node.level + 1] + ([node.module] if node.module else [])) \
                        if node.level else node.module
                    for a in node.names:
                        full = f"{base}.{a.name}"
                        imports.setdefault(a.asname or a.name, set()).add(
                            ("module", full) if full in self.modules else ("name", base, a.name))
            self.imports[rel] = imports
        self.found = self._scan()

    # --------------------------------------------------------------------- what a key may be

    @staticmethod
    def _all(parts):
        return None if any(p is None for p in parts) else frozenset().union(*parts)

    def values(self, node, rel, depth=0):
        """The strings ``node`` may be (of a collection its members, of a dict its keys), or None when the source does
        not say."""
        if depth > 25:
            return None
        key = (rel, id(node))
        if key not in self._values:
            self._values[key] = self._values_of(node, rel, depth)
        return self._values[key]

    def _values_of(self, node, rel, depth):
        if isinstance(node, ast.Constant):
            return frozenset({node.value}) if isinstance(node.value, str) else frozenset()
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return self._all([self.values(e, rel, depth + 1) for e in node.elts])
        if isinstance(node, ast.Dict):
            return None if None in node.keys else self._all([self.values(k, rel, depth + 1) for k in node.keys])
        if isinstance(node, ast.Starred):
            return self.values(node.value, rel, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Sub, ast.BitAnd)):
            return self.values(node.left, rel, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
            return self._all([self.values(node.left, rel, depth + 1), self.values(node.right, rel, depth + 1)])
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in ("frozenset", "set", "tuple", "list", "sorted") \
                    and len(node.args) == 1:
                return self.values(node.args[0], rel, depth + 1)
            if isinstance(f, ast.Attribute) and f.attr == "keys" and not node.args:
                return self.values(f.value, rel, depth + 1)
            if isinstance(f, ast.Attribute) and f.attr == "values" and not node.args:
                return self.dict_values(f.value, rel, depth + 1)
            return None
        if isinstance(node, ast.Name):
            scope_binding = self._bindings_around(node, rel)
            if scope_binding is not None:
                return self._all([self._binding_values(b, rel, depth) for b in scope_binding])
            return self._global(rel, node.id, depth)
        if isinstance(node, ast.Attribute):
            return self._all([self._global(m, node.attr, depth) for m in self._modules_named(node.value, rel)] or
                             [None])
        return None

    def dict_values(self, node, rel, depth):
        """The strings the values of the dict ``node`` names may be, or None."""
        defs = self._definitions(node, rel, depth)
        if not defs or any(not isinstance(expr, ast.Dict) for expr, _erel in defs):
            return None
        return self._all([self._all([self.values(v, erel, depth + 1) for v in expr.values]) for expr, erel in defs])

    def _definitions(self, node, rel, depth):
        """The module-level expressions ``node`` (a module's name for one) is bound to: [(expr, path)], or []."""
        if depth > 25:
            return []
        if isinstance(node, ast.Name):
            if self._bindings_around(node, rel) is not None:
                return []
            return self._global_definitions(rel, node.id, depth)
        if isinstance(node, ast.Attribute):
            return [d for m in self._modules_named(node.value, rel)
                    for d in self._global_definitions(m, node.attr, depth)]
        return []

    def _global_definitions(self, rel, name, depth):
        if name in self.top[rel]:
            out = []
            for expr in self.top[rel][name]:
                deeper = self._definitions(expr, rel, depth + 1) if isinstance(expr, (ast.Name, ast.Attribute)) \
                    else []
                out.extend(deeper or [(expr, rel)])
            return out
        return [d for kind in self.imports[rel].get(name, ()) if kind[0] == "name" and kind[1] in self.modules
                for d in self._global_definitions(self.modules[kind[1]], kind[2], depth + 1)]

    def _global(self, rel, name, depth):
        """The strings the module-level ``name`` of ``rel`` may be: its own constant, or one it imports by name."""
        if name in self.top[rel]:
            return self._all([self.values(v, rel, depth + 1) for v in self.top[rel][name]])
        kinds = self.imports[rel].get(name)
        if not kinds or any(k[0] != "name" or k[1] not in self.modules for k in kinds):
            return None
        return self._all([self._global(self.modules[k[1]], k[2], depth + 1) for k in kinds])

    def _modules_named(self, node, rel):
        """The modules of app/ that ``node`` names (an alias imported in this file, or a dotted name)."""
        dotted = ast.unparse(node)
        if dotted in self.modules:
            return [self.modules[dotted]]
        if isinstance(node, ast.Name):
            kinds = self.imports[rel].get(node.id, ())
            return [self.modules[k[1]] for k in kinds if k[0] == "module" and k[1] in self.modules]
        return []

    # --------------------------------------------------------------------- where a name is bound

    def _scopes(self, node, rel):
        parents, out = self.parents[rel], []
        while node in parents:
            node = parents[node]
            if type(node).__name__ in _SCOPES:
                out.append(node)
        return out

    @staticmethod
    def _walk_scope(body):
        stack = list(body)
        while stack:
            node = stack.pop()
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.extend(node.decorator_list)
                continue
            if type(node).__name__ in ("Lambda", *_COMPREHENSIONS):
                continue
            stack.extend(ast.iter_child_nodes(node))

    @staticmethod
    def _targets(target, value, kind):
        """(name, kind, value) for each name ``target`` binds: ``assign`` (value: the expression), ``iter`` (value:
        what is iterated), ``iter-keys`` / ``iter-values`` (value: the dict whose items are iterated), ``other``."""
        if isinstance(target, ast.Name):
            if kind == "iter" and isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                    and value.func.attr == "items":
                return [(target.id, "other", None)]
            return [(target.id, kind, value)]
        if isinstance(target, (ast.Tuple, ast.List)):
            elts = target.elts
            if kind == "assign" and isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(elts) \
                    and not any(isinstance(e, ast.Starred) for e in elts):
                return [t for e, v in zip(elts, value.elts) for t in _Reads._targets(e, v, "assign")]
            if kind == "iter" and len(elts) == 2 and isinstance(value, ast.Call) \
                    and isinstance(value.func, ast.Attribute) and value.func.attr == "items" \
                    and all(isinstance(e, ast.Name) for e in elts):
                return [(elts[0].id, "iter-keys", value.func.value), (elts[1].id, "iter-values", value.func.value)]
        # Only a name stored to is bound (``x[k] = ...`` and ``x.a = ...`` bind nothing).
        return [(n.id, "other", None) for n in ast.walk(target)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]

    def bindings(self, scope, name):
        """[(where, kind, value)] for each binding of ``name`` in ``scope``, not in a scope inside it."""
        cache = (id(scope), name)
        if cache in self._bound:
            return self._bound[cache]
        out = []
        if type(scope).__name__ in _COMPREHENSIONS:
            for gen in scope.generators:
                out += [(gen, k, v) for n, k, v in self._targets(gen.target, gen.iter, "iter") if n == name]
        else:
            a = scope.args
            if any(x is not None and x.arg == name
                   for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]):
                out.append((scope, "arg", None))
            for node in self._walk_scope(scope.body if isinstance(scope.body, list) else [scope.body]):
                if isinstance(node, ast.Assign):
                    out += [(node, k, v) for t in node.targets for n, k, v in self._targets(t, node.value, "assign")
                            if n == name]
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name) \
                        and node.target.id == name:
                    good = isinstance(node, ast.AnnAssign) and node.value is not None
                    out.append((node, "assign" if good else "other", node.value if good else None))
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    out += [(node, k, v) for n, k, v in self._targets(node.target, node.iter, "iter") if n == name]
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    out += [(node, "other", None) for item in node.items if item.optional_vars is not None
                            for n in ast.walk(item.optional_vars)
                            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == name]
                elif isinstance(node, ast.NamedExpr) and node.target.id == name:
                    out.append((node, "assign", node.value))
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    out += [(node, "other", None) for a in node.names
                            if (a.asname or a.name.split(".")[0]) == name]
                elif isinstance(node, ast.ExceptHandler) and node.name == name:
                    out.append((node, "other", None))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
                    out.append((node, "other", None))
                elif isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
                    out.append((node, "other", None))
        self._bound[cache] = out
        return out

    def _bindings_around(self, node, rel):
        """The bindings of the name ``node`` in the innermost scope around it that binds it, or None (a global)."""
        for scope in self._scopes(node, rel):
            found = self.bindings(scope, node.id)
            if found:
                return found
        return None

    def _binding_values(self, binding, rel, depth):
        _where, kind, value = binding
        if kind == "assign":
            return self.values(value, rel, depth + 1)
        if kind in ("iter", "iter-keys"):
            return self.values(value, rel, depth + 1)
        if kind == "iter-values":
            return self.dict_values(value, rel, depth + 1)
        return None

    @staticmethod
    def _effect(where):
        """Where a binding takes effect: after its statement, or at a loop's or a with's target."""
        if isinstance(where, (ast.For, ast.AsyncFor)):
            return (where.target.lineno, where.target.col_offset)
        if isinstance(where, (ast.With, ast.AsyncWith)):
            return (where.lineno, where.col_offset)
        if isinstance(where, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):   # a parameter
            return (0, 0)
        return (where.end_lineno, where.end_col_offset)

    def _inside(self, node, ancestor, rel):
        parents = self.parents[rel]
        while node in parents:
            node = parents[node]
            if node is ancestor:
                return True
        return False

    def _dominates(self, where, node, rel):
        """Whether the binding ``where`` is in force at ``node`` whichever way the code ran to it."""
        if isinstance(where, (ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.FunctionDef, ast.AsyncFunctionDef,
                              ast.Lambda)):
            return self._inside(node, where, rel)
        parents = self.parents[rel]
        while not isinstance(where, ast.stmt) and where in parents:
            where = parents[where]
        holder = parents.get(where)
        if holder is None:
            return False
        for _field, value in ast.iter_fields(holder):
            if isinstance(value, list) and any(s is where for s in value):
                after = value[[id(s) for s in value].index(id(where)) + 1:]
                return any(s is node or self._inside(node, s, rel) for s in after)
        return False

    def reaching(self, node, rel):
        """The binding (where, kind, value) of the name ``node`` reads that is in force there, or None when that
        cannot be told: no binding here, the last one is in a branch, or a loop around the read binds it again."""
        for scope in self._scopes(node, rel):
            found = self.bindings(scope, node.id)
            if not found:
                continue
            if type(scope).__name__ in _COMPREHENSIONS:
                return found[0] if len(found) == 1 else None
            at = (node.lineno, node.col_offset)
            before = [b for b in found if self._effect(b[0]) < at]
            if not before:
                return None
            last = max(before, key=lambda b: self._effect(b[0]))
            if not self._dominates(last[0], node, rel):
                return None
            parents, loop = self.parents[rel], node
            while loop in parents and loop is not scope:
                loop = parents[loop]
                if isinstance(loop, (ast.For, ast.AsyncFor, ast.While)) and any(
                        b is not last and b[0] is not loop and self._inside(b[0], loop, rel) for b in found):
                    return None
            return last
        return None

    # --------------------------------------------------------------------- through the overlay, or as saved

    def through(self, node, rel, depth=0):
        if depth > 25:
            return False
        if isinstance(node, ast.BoolOp):
            return all(self.through(v, rel, depth + 1) for v in node.values if not isinstance(v, ast.Constant))
        if isinstance(node, ast.IfExp):
            return all(self.through(v, rel, depth + 1) for v in (node.body, node.orelse)
                       if not isinstance(v, ast.Constant))
        if isinstance(node, ast.Dict):
            return all(self.through(v, rel, depth + 1) for k, v in zip(node.keys, node.values) if k is None)
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in THROUGH_THE_OVERLAY:
                return True
            if name in THROUGH_WHEN_GIVEN or (name == "dict" and isinstance(node.func, ast.Name)):
                return len(node.args) == 1 and not node.keywords and self.through(node.args[0], rel, depth + 1) \
                    if name == "dict" else bool(node.args) and self.through(node.args[0], rel, depth + 1)
            return False
        if isinstance(node, ast.Name):
            binding = self.reaching(node, rel)
            return binding is not None and binding[1] == "assign" and self.through(binding[2], rel, depth + 1)
        return False

    def as_saved(self, node, rel, depth=0):
        if depth > 25:
            return False
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in AS_SAVED:
                return True
            return name in ("dict", *THROUGH_WHEN_GIVEN) and bool(node.args) and self.as_saved(node.args[0], rel,
                                                                                               depth + 1)
        if isinstance(node, (ast.BoolOp, ast.IfExp)):
            parts = node.values if isinstance(node, ast.BoolOp) else (node.body, node.orelse)
            return any(self.as_saved(v, rel, depth + 1) for v in parts)
        if isinstance(node, ast.Dict):
            return any(k is None and self.as_saved(v, rel, depth + 1) for k, v in zip(node.keys, node.values))
        if isinstance(node, ast.Name):
            binding = self.reaching(node, rel)
            return binding is not None and binding[1] == "assign" and self.as_saved(binding[2], rel, depth + 1)
        return False

    # --------------------------------------------------------------------- the reads

    def _sites(self, node, rel):
        """(receiver, the strings the key may be, or None) for each read ``node`` makes."""
        keys = lambda n: self.values(n, rel)  # noqa: E731
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("get", "pop", "setdefault"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "dict" and len(node.args) >= 2:
                return [(node.args[0], keys(node.args[1]))]
            return [(node.func.value, keys(node.args[0]))] if node.args else []
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            return [(node.value, keys(node.slice))]
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and node.attr in P.DISCOVERY:
            return [(node.value, frozenset({node.attr}))]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                and len(node.args) >= 2:
            name = keys(node.args[1])
            return [(node.args[0], name)] if name is not None else []
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right, op = node.left, node.comparators[0], node.ops[0]
            out = [(right, keys(left))] if isinstance(op, (ast.In, ast.NotIn)) else []
            if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
                for name, other in ((left, right), (right, left)):
                    binding = self.reaching(name, rel) if isinstance(name, ast.Name) else None
                    if binding is not None and binding[1] in ("iter", "iter-keys"):
                        source = binding[2]
                        if isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute) \
                                and source.func.attr == "keys":
                            source = source.func.value
                        if self.values(source, rel) is None:
                            out.append((source, keys(other) or frozenset()))
            return out
        return []

    def _scan(self):
        pinned = set(P.STORED) | set(P.DISCOVERY)
        found = {}
        for rel, tree in self.trees.items():
            for node in ast.walk(tree):
                for receiver, named in self._sites(node, rel):
                    if named is not None and not named & pinned:
                        continue
                    if self.values(receiver, rel) is not None:
                        continue    # a constant of the source (the preset itself, a list of keys): nothing saved
                    if named is None and not self.as_saved(receiver, rel):
                        continue
                    if self.through(receiver, rel):
                        continue
                    function = next((s for s in self._scopes(node, rel)
                                     if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
                    found.setdefault((rel, function.name if function is not None else "<module>"), []).append(
                        node.lineno)
        return found


def _app_sources():
    return {p.relative_to(APP).as_posix(): p.read_text(encoding="utf-8") for p in sorted(APP.rglob("*.py"))}


def _pinned_reads(sources=None):
    """Every read of a pinned key in app/ (or ``sources``) that does not go through the overlay (_Reads)."""
    return _Reads(_app_sources() if sources is None else sources).found


def test_no_code_reads_a_pinned_value_but_through_the_overlay():
    """A reader that took the saved value of a pinned setting would read, on a personal deployment, what the preset
    sets aside. Every read goes through deployment_profile.overlay (or what is built on it), or is listed with its
    reason in READS_AS_SAVED."""
    found = _pinned_reads()
    assert set(found) - set(READS_AS_SAVED) == set(), {k: v for k, v in found.items() if k not in READS_AS_SAVED}
    assert set(READS_AS_SAVED) - set(found) == set(), "listed, and no longer reading a pinned value"
    # The one listed for the policy it is passed: its callers read it through the overlay.
    tree = ast.parse((APP / "api" / "api_server.py").read_text(encoding="utf-8"))
    callers = [f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
               and any(isinstance(c, ast.Call) and ast.unparse(c.func) == "_invitation_switch_holds"
                       for c in ast.walk(f)) and f.name != "_invitation_switch_holds"]
    assert callers
    for caller in callers:
        assert "policy = _account_policy(db)" in ast.unparse(caller), caller.name
        assert "_invitation_switch_holds(policy, " in ast.unparse(caller), caller.name


# The ways a reader may take a pinned value as saved, each in a function the check above must find (the first part),
# and ways it reads one through the overlay, or none, that it must not (the functions named fine_).
IDIOMS = '''
import app.core.policy_settings as ps
from app.core import policy_settings
from app.core.account_limits import ENTITLEMENT_DEFAULTS, stored_settings
from app.core.account_policy import apply_signup_ceiling, effective_account_policy
from app.core.config import settings
from app.core.deployment_profile import overlay
from app.core.policy_settings import SHARING_KEY


def literal(db):
    return stored_settings(db).get("sharing_enabled")


def key_in_a_name(db):
    blob = stored_settings(db)
    k = "sharing_enabled"
    return blob.get(k)


def each_key(db):
    blob = stored_settings(db)
    return {k: blob.get(k) for k in policy_settings.KEYS}


def imported_constant(db):
    return stored_settings(db).get(SHARING_KEY)


def module_alias(db):
    return stored_settings(db)[ps.SHARING_KEY]


def unbound_get(db):
    return dict.get(stored_settings(db), "sharing_enabled")


def compared_items(db):
    return [v for k, v in stored_settings(db).items() if k == "sharing_enabled"]


def attribute_by_name():
    n = "directory_discovery"
    return getattr(settings, n)


def and_operand(db):
    raw = stored_settings(db)
    return (overlay(raw) and raw).get("sharing_enabled")


def loop_target(db):
    raw = stored_settings(db)
    blob = overlay(raw)
    for blob in (raw,):
        return blob.get("sharing_enabled")


def ceiling_over_saved(db):
    return apply_signup_ceiling(stored_settings(db), False)["invite_enabled"]


def ceiling_bound(db):
    policy = apply_signup_ceiling(stored_settings(db), True)
    return policy.get("invite_enabled")


def a_key_not_named(db, key):
    return stored_settings(db).get(key)


def overlay_in_a_branch(db, personal):
    blob = stored_settings(db)
    if personal:
        blob = overlay(blob)
    return blob.get("sharing_enabled")


def bound_again_in_a_loop(db):
    blob = overlay(stored_settings(db))
    out = []
    for _ in range(2):
        out.append(blob.get("sharing_enabled"))
        blob = stored_settings(db)
    return out


def defaults_values(db):
    blob = stored_settings(db)
    return [blob.get(k) for k in ENTITLEMENT_DEFAULTS.values()]


def unpacked(db):
    return {**stored_settings(db)}.get("sharing_enabled")


def fine_overlay(db):
    return overlay(stored_settings(db)).get("sharing_enabled")


def fine_bound_again(db):
    blob = stored_settings(db)
    blob = overlay(blob)
    return blob["sharing_enabled"]


def fine_or_empty(db):
    return (overlay(stored_settings(db)) or {}).get("sharing_enabled")


def fine_ceiling_over_overlay(db):
    policy = apply_signup_ceiling(effective_account_policy(stored_settings(db)), True)
    return policy["invite_enabled"]


def fine_not_pinned(db):
    return stored_settings(db).get("app_name")


def fine_each_key(db):
    blob = overlay(stored_settings(db))
    return {k: blob.get(k) for k in policy_settings.KEYS}


def fine_in_its_branch(db, personal):
    if personal:
        blob = overlay(stored_settings(db))
        return blob.get("sharing_enabled")
    return None


def fine_item_written(db):
    blob = overlay(stored_settings(db))
    blob["sharing_enabled"] = True
    return blob.get("sharing_enabled")
'''


def test_the_check_finds_each_way_a_reader_may_take_the_saved_value():
    """The check above is only as good as what it sees: each idiom of IDIOMS that reads a pinned value as saved is
    found, and none that reads it through the overlay (or reads no pinned key) is."""
    sources = {rel: (APP / rel).read_text(encoding="utf-8")
               for rel in ("core/policy_settings.py", "core/account_limits.py")}
    sources["services/idioms.py"] = IDIOMS
    found = {function for (rel, function) in _pinned_reads(sources) if rel == "services/idioms.py"}
    written = [f.name for f in ast.parse(IDIOMS).body if isinstance(f, ast.FunctionDef)]
    assert len(written) == 25
    assert found == {name for name in written if not name.startswith("fine_")}, (
        "missed", sorted(set(written) - found - {n for n in written if n.startswith("fine_")}),
        "taken for a saved read", sorted(n for n in found if n.startswith("fine_")))


# --------------------------------------------------------------------------- the route walk

WRITES = {"POST", "PUT", "PATCH", "DELETE"}
# Path parameters a route takes a setting's name in: each pinned key is tried there too.
NAMED = {"key", "setting", "name"}


def _write_routes():
    for path, route in served_routes(api.app.routes):
        for method in sorted((getattr(route, "methods", None) or set()) & WRITES):
            yield method, path


def _paths(path, own_id):
    """The path with its parameters filled: an account's id with the administrator's own, any other with a new id;
    a parameter that names a setting once with each pinned key as well."""
    def fill(p):
        p = re.sub(r"{user_id(?::[^}]*)?}", str(own_id), p)
        return re.sub(r"{([^}]+)}", lambda mt: str(uuid.uuid4()), p)
    params = re.findall(r"{([^}:]+)(?::[^}]*)?}", path)
    out = [path]
    for name in params:
        if name in NAMED:
            for key in sorted(P.PINNED):
                out.append(re.sub(r"{%s(?::[^}]*)?}" % re.escape(name), key, path, count=1))
    return [fill(p) for p in out]


# The modules whose routes resolve the signed-in account through a get_current_user of their own (each module's
# require_admin and require_interactive_admin build on it).
SIGN_IN_MODULES = ("app.api.api_server", "app.api.user_management_api", "app.api.email_studio_router",
                   "app.api.ecc_router", "app.api.dashboard_api")
# The dependencies a route takes before anyone is signed in (the sign-in, enrolment and second-factor stages): a
# route on them may answer 401 to a body that is no sign-in.
PRE_SIGN_IN = {"get_pre_auth_principal", "get_enrolling_principal", "_login_stage_token"}
# The router's own answer for a path it does not serve, as against a 404 a handler gives.
UNSERVED = b'{"detail":"Not Found"}'


def _send(method, path, body=b"", query=b"", content_type=b"application/json"):
    """One request through the whole app in raw ASGI, as _asgi sends it, but with a client that stays connected
    once its body is sent (a streaming answer listens for the client leaving): (status, body bytes)."""
    import asyncio
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": query, "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", content_type),
                             (b"authorization", b"Bearer t"), (b"x-requested-with", b"XMLHttpRequest")]}
        given = []

        async def receive():
            if not given:
                given.append(True)
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.Event().wait()

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    try:
        run_coroutine(drive(), timeout=30)
    except TimeoutError as overdue:
        # Which request: the walk sends thousands, and the harness's error names only where its thread waits.
        shown = body if len(body) <= 300 else body[:300] + b"..."
        raise TimeoutError(f"{method} {path} (query {query!r}, body {shown!r}): {overdue}") from overdue
    start = next(x for x in sent if x["type"] == "http.response.start")
    return start["status"], b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")


def _query(values) -> bytes:
    """``values`` as a query string or a form body: a switch as true or false."""
    from urllib.parse import urlencode
    return urlencode({k: (str(v).lower() if isinstance(v, bool) else v) for k, v in values.items()}).encode()


def _calls(dependant):
    for d in dependant.dependencies:
        yield d.call
        yield from _calls(d)


def _signs_in(route) -> bool:
    """Whether the route resolves a signed-in account or device (so, with the walk's sign-in, it never answers 401
    from its dependencies), and takes no pre-sign-in stage."""
    names = {getattr(c, "__name__", "") for c in _calls(route.dependant)}
    return (bool(names & {"get_current_user", "get_current_device_principal"}) and not names & PRE_SIGN_IN)


@pytest.fixture
def walk(deployment, town, monkeypatch):
    """A personal deployment whose stored settings hold other values than the preset's, an administrator signed in
    to every module's sign-in check and as a device of theirs, the second factor asked of nobody (so each route
    reaches its own checks), nothing sent out."""
    import importlib
    w = town
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_refuse_if_must_enroll", lambda *a, **k: None)
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    # Signed in through the overrides below, so with no session stored: a change of a way to sign in asks for it.
    monkeypatch.setattr(api, "_session_still_stands_in_the_turn", lambda *a, **k: None)
    from app.api import managed_settings_router
    monkeypatch.setattr(managed_settings_router, "_step_up", lambda *a, **k: None)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _save(w, **OTHER)
    deployment.profile(P.PERSONAL)

    from fastapi import Depends
    root = w.root

    def user_dep(db=Depends(api.get_db)):
        return db.get(m.User, root)

    with w.factory() as db:
        device = m.Device(user_id=root, label="walk", secret_hash="0" * 64)
        db.add(device)
        db.commit()
        device_id = device.id

    def device_dep(db=Depends(api.get_db)):
        device = db.get(m.Device, device_id)
        return api.DevicePrincipal(device, secret_hash=device.secret_hash)
    overrides = {api.get_current_device_principal: device_dep, **_given_session.answers()}
    for name in SIGN_IN_MODULES:
        overrides[importlib.import_module(name).get_current_user] = user_dep
    api.app.dependency_overrides.update(overrides)
    yield w
    for dep in overrides:
        api.app.dependency_overrides.pop(dep, None)


def test_a_request_of_the_walk_that_times_out_is_named_with_its_body(monkeypatch):
    """The walk sends thousands of requests; one that does not finish says which, with its body, beside where the
    harness's thread waits."""
    import sys

    def overdue(coro, timeout):
        coro.close()
        raise TimeoutError("the async body did not finish within 30 s; it waits here: <frames>")
    monkeypatch.setattr(sys.modules[__name__], "run_coroutine", overdue)
    with pytest.raises(TimeoutError) as refused:
        _send("POST", "/ecc/vaults/v1/retire-version", b'{"value": 3}')
    said = str(refused.value)
    assert said.startswith("POST /ecc/vaults/v1/retire-version (query b'', body b'{\"value\": 3}'): "), said
    assert said.endswith("it waits here: <frames>"), said
    with pytest.raises(TimeoutError) as long_body:
        _send("PUT", "/settings", b"x" * 1000)
    assert "b'" + "x" * 300 + "...'" in str(long_body.value)


@pytest.mark.parametrize("surface", [surfaces.ADMIN, surfaces.USER])
def test_no_route_that_writes_changes_a_pinned_value_on_either_surface(walk, surface):
    import json
    w = walk
    surfaces.serve_as(surface)
    before = {k: _stored(w).get(k) for k in PRESET}
    served = {(method, path): route for path, route in served_routes(api.app.routes)
              for method in (getattr(route, "methods", None) or set()) & WRITES}
    routes = list(_write_routes())
    assert ("PUT", "/settings") in routes and ("PUT", "/settings/managed/{key}") in routes and len(routes) > 200
    # Every pinned value changed at once, each alone, the preset itself (a whole-page save), and every one emptied;
    # then each in the shapes a one-setting route reads ({"value": v}, {"key": k, "value": v}), and one with the
    # ids routes ask in a body (the administrator's own account, some vault).
    bodies = ([OTHER] + [{key: value} for key, value in OTHER.items()] + [PRESET, {key: None for key in PRESET}]
              + [{"value": value} for value in OTHER.values()]
              + [{"key": key, "value": value} for key, value in OTHER.items()]
              + [{**OTHER, "user_id": str(w.root), "vault_id": str(uuid.uuid4()), "name": "walk",
                  "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== walk"}])
    ids = {"user_id": str(w.root), "vault_id": str(uuid.uuid4()), "name": "walk"}
    reached, refused_sign_in, tried, asked_otherwise = set(), set(), 0, set()
    with _signed_in(w, w.root):
        for method, path in routes:
            for concrete in _paths(path, w.root):
                for body in bodies:
                    status, out = _send(method, concrete, json.dumps(body).encode())
                    tried += 1
                    # Reached: the handler ran (not the router's 404 or 405, not a sign-in or a body refused before it).
                    if status not in (401, 405, 422) and not (status == 404 and out == UNSERVED):
                        reached.add((method, path))
                    if status == 401 and _signs_in(served[(method, path)]):
                        refused_sign_in.add((method, path, status, out[:200]))
                    stored = {k: _stored(w).get(k) for k in PRESET}
                    assert stored == before, (method, concrete, body, status, out[:300])
                    if status in (403, 404, 405) and body is OTHER:
                        break       # not there, or not for this person: no body changes that
                else:
                    # Every pinned value as a query (with the ids as the body), then as a form with the ids: a route
                    # that reads either changes nothing. The preset's values, which differ from those stored (so a
                    # route that wrote them would show), then the stored ones. In a path that names a pinned key,
                    # its value as "value" too.
                    named = [k for k in PRESET if f"/{k}/" in concrete + "/"]
                    for given in (PRESET, OTHER):
                        values = {**given, **({"value": given[named[0]]} if named else {})}
                        for query, sent, kind in ((_query(values), json.dumps(ids).encode(), b"application/json"),
                                                  (b"", _query({**values, **ids}),
                                                   b"application/x-www-form-urlencoded")):
                            status, out = _send(method, concrete, sent, query=query, content_type=kind)
                            tried += 1
                            asked_otherwise.add((method, path))
                            if status == 401 and _signs_in(served[(method, path)]):
                                refused_sign_in.add((method, path, status, out[:200]))
                            stored = {k: _stored(w).get(k) for k in PRESET}
                            assert stored == before, (method, concrete, kind, query[:120], status, out[:300])
            assert _in_force(w) == _preset_in_force(), (method, path)
    # Every route that signs someone in took the walk's administrator: none stopped at its sign-in check.
    assert refused_sign_in == set(), sorted(refused_sign_in)[:20]
    # The walk reached the routes it is for on the administration's surface: the settings, one setting, the
    # privacy defaults, and every route that mints a credential SFTP takes.
    if surface == surfaces.ADMIN:
        assert {("PUT", "/settings"), ("PUT", "/settings/managed/{key}"), ("PUT", "/account/privacy"),
                ("POST", "/auth/temp-credentials"), ("POST", "/api/user-management/users/{user_id}/temp-credentials"),
                ("POST", "/device/sync-credential"), ("POST", "/users/{user_id}/ssh-keys")} <= reached
        # And sent the values as a query and as a form to every route that did not refuse them outright: the
        # settings, and a route that takes no body.
        assert {("PUT", "/settings"), ("POST", "/admin/note-links/revoke-all")} <= asked_otherwise
    # And no route made an SFTP credential.
    assert _rows(w, "temporary_credentials") == [] and _rows(w, "user_ssh_keys") == []
    assert tried > len(routes)
