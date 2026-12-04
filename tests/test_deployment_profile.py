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
import re
import uuid
from types import SimpleNamespace

import paramiko
import pytest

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
         "default_reachable_by": "anyone"}


def _save(w, **values):
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _stored(w) -> dict:
    rows = _rows(w, "system_settings", key="global")
    return dict(rows[0]["value"]) if rows else {}


def _in_force(w) -> dict:
    """Every pinned setting's value in force, each through the reader its checks ask."""
    with w.factory() as db:
        blob = account_limits.stored_settings(db)
    d = account_limits.defaults(blob)
    pol = C.policy(blob=blob)
    return {**{k: policy_settings.in_force(k, blob) for k in policy_settings.KEYS},
            "default_user_quota": d["storage"], "max_vaults_per_user": d["vaults"],
            "max_file_size": d["file_size_bytes"] // MIB, "storage_counts_stored_bytes": d["stored_counted"],
            "default_zero_knowledge_entitled": d["zero_knowledge_entitled"],
            "default_public_links_entitled": d["public_links_entitled"],
            "directory_discovery": pol.discovery, "share_with_contacts_only": pol.contacts_only,
            "default_findable_by": pol.findable, "default_reachable_by": pol.reachable}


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
    ("default_findable_by", "nobody", "sets DEFAULT_FINDABLE_BY to anyone, and .env sets it to 'nobody'"),
    ("default_reachable_by", "anyone", "sets DEFAULT_REACHABLE_BY to contacts, and .env sets it to 'anyone'")])
def test_an_env_line_that_sets_a_pinned_value_to_another_stops_the_start_naming_it(field, value, said):
    message = _refused(deployment_profile="personal", admin_surface="on_demand", **{field: value})
    assert said in message and "remove the line" in message
    # The preset's own value written out is taken, and standard takes the other.
    assert _refused(deployment_profile="personal", admin_surface="on_demand", **{field: PRESET[field]}) is None
    assert _refused(**{field: value}) is None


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

def test_personal_reads_the_preset_whatever_is_saved_and_leaves_the_saved_row(deployment):
    _save(deployment, **OTHER)
    deployment.profile(P.PERSONAL)
    assert _in_force(deployment) == PRESET
    assert _stored(deployment) == OTHER, "nothing is written"
    assert {k for k in P.PINNED if settings_registry._LISTED.get(k)} == P.PINNED, "every pinned key is listed"
    assert all(settings_registry.listed_locked(k) for k in P.PINNED)
    assert P.DISCOVERY["default_findable_by"] == P.FINDABLE_DEFAULT == "anyone"
    assert (P.STORED["default_user_quota"], P.STORED["max_vaults_per_user"], P.STORED["max_file_size"]) == (2, 3, 100)


def test_the_union_with_settings_locked_keys(deployment):
    deployment.profile(P.PERSONAL)
    deployment.lock("rate_limits, audit_levels")
    assert all(settings_registry.listed_locked(k) for k in P.PINNED)
    listed_rate = [e.key for e in settings_registry.all_listed() if e.group == "rate_limits"]
    assert listed_rate and all(settings_registry.listed_locked(k) for k in listed_rate), "what the operator lists holds"
    deployment.lock("")
    assert not [k for k in listed_rate if settings_registry.listed_locked(k)]


def test_the_settings_pages_show_the_preset_set_by_your_provider_and_take_it_back(deployment):
    root = _person(deployment, "root", role=m.RoleEnum.ADMIN)
    _save(deployment, **OTHER, app_name="Before")
    deployment.profile(P.PERSONAL)
    surfaces.serve_as(surfaces.ADMIN)
    rows = {r["key"]: r for r in settings_catalogue.entries(current="0.37.0")}
    for key in P.PINNED:
        assert rows[key]["locked"] and rows[key]["reason"] == P.REASON and rows[key]["value"] == P.shown(key), key
    assert not [k for k, r in rows.items() if r.get("reason") == P.REASON and k not in P.PINNED]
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
    with _signed_in(w, w.bob):
        status, _h, out, _t = _asgi("GET", "/users/search", b"", b"q=ad")
        assert status == 200 and out == b"[]", out
        assert b'"ada"' in _asgi("GET", "/users/search", b"", b"q=ada")[2], "her exact username finds her"
        assert b'"ada"' not in _asgi("GET", "/users/search", b"", b"q=ada%40example.com")[2], "never her address"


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
    # The default decided for these deployments: findable by anyone who types the exact username, until the person
    # turns it off. Changing it is the one line FINDABLE_DEFAULT, and this one.
    assert P.FINDABLE_DEFAULT == "anyone"
    _vault(w, w.ada, "Ada's")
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
    _save(deployment, default_user_quota=7, max_vaults_per_user=9, max_file_size=300)
    ada = _person(deployment, "ada")
    deployment.profile(P.PERSONAL)
    with deployment.factory() as db:
        limits = account_limits.effective_limits(db, db.get(m.User, ada), exempt=False)
    assert (limits.storage_bytes, limits.vaults, limits.file_size_bytes) == (2 * GIB, 3, 100 * MIB) and limits.stored_counted
    answer, code, _err = _host(capsys, "set-limits", *_named("ada"), "--storage-gb", "25", "--vaults", "10",
                               "--file-size-mb", "500")
    assert code == 0 and answer["limits"] == {"storage_bytes": 25 * GIB, "vaults": 10,
                                              "file_size_bytes": 500 * MIB}, answer
    answer, code, _err = _host(capsys, "set-limits", *_named("ada"), "--storage-gb", "default", "--vaults",
                               "default", "--file-size-mb", "default")
    assert code == 0 and answer["limits"] == {"storage_bytes": 2 * GIB, "vaults": 3, "file_size_bytes": 100 * MIB}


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
    personal deployment and write nothing; a temporary credential signs in nowhere, one made before included."""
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
        return api.DevicePrincipal(db.get(m.Device, device_id))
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


def _send(method, path, body=b""):
    """One request through the whole app in raw ASGI, as _asgi sends it, but with a client that stays connected
    once its body is sent (a streaming answer listens for the client leaving): (status, body bytes)."""
    import asyncio
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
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
    run_coroutine(drive(), timeout=30)
    start = next(x for x in sent if x["type"] == "http.response.start")
    return start["status"], b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")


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
        return api.DevicePrincipal(db.get(m.Device, device_id))
    overrides = {api.get_current_device_principal: device_dep}
    for name in SIGN_IN_MODULES:
        overrides[importlib.import_module(name).get_current_user] = user_dep
    api.app.dependency_overrides.update(overrides)
    yield w
    for dep in overrides:
        api.app.dependency_overrides.pop(dep, None)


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
    reached, refused_sign_in, tried = set(), set(), 0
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
            assert _in_force(w) == PRESET, (method, path)
    # Every route that signs someone in took the walk's administrator: none stopped at its sign-in check.
    assert refused_sign_in == set(), sorted(refused_sign_in)[:20]
    # The walk reached the routes it is for on the administration's surface: the settings, one setting, the
    # privacy defaults, and every route that mints a credential SFTP takes.
    if surface == surfaces.ADMIN:
        assert {("PUT", "/settings"), ("PUT", "/settings/managed/{key}"), ("PUT", "/account/privacy"),
                ("POST", "/auth/temp-credentials"), ("POST", "/api/user-management/users/{user_id}/temp-credentials"),
                ("POST", "/device/sync-credential"), ("POST", "/users/{user_id}/ssh-keys")} <= reached
    # And no route made an SFTP credential.
    assert _rows(w, "temporary_credentials") == [] and _rows(w, "user_ssh_keys") == []
    assert tried > len(routes)
