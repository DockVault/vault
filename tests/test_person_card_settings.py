"""What people see about each other: the four settings (app/core/person_card_settings.py), offline.

They are managed settings on Accounts & Access with their neighbours' step-up and lock, each with an .env line, and
off when they cannot be read. A deployment whose people may be strangers to each other holds the address, the number
and people from outside off, whatever was saved.
"""
import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_contacts import town  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.core import config as config_module  # noqa: E402
from app.core import deployment_profile as profile  # noqa: E402
from app.core import person_card_settings as pcs  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

settings = config_module.settings
SHIPPED = {pcs.FULL_NAME: True, pcs.EMAIL: True, pcs.PHONE: False, pcs.OUTSIDE: False}


def test_the_four_are_managed_settings_on_accounts_and_access_with_their_neighbours_step_up():
    reg.all_specs()
    assert pcs.KEYS == tuple(SHIPPED)
    for key, default in SHIPPED.items():
        spec = reg.spec_for(key)
        assert (spec.kind, spec.default, spec.env, spec.page, spec.group, spec.step_up, spec.since) == (
            "bool", default, key, "accounts", "person_card", "admin.people.write", "0.41.0"), key
        assert spec.lockable and spec.editable == reg.ADMIN and spec.level == reg.ESSENTIAL
    # Whoever turns the number on is told whose number it is.
    assert "written their number down for administrators only" in reg.spec_for(pcs.PHONE).help


@pytest.mark.parametrize("key", list(SHIPPED))
def test_an_env_line_sets_the_deployments_value_and_a_saved_one_replaces_it_unless_locked(key, monkeypatch):
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    monkeypatch.setattr(reg._cache, "rows", {})
    assert reg.resolve(key) is SHIPPED[key]
    monkeypatch.setattr(settings, key, not SHIPPED[key])
    assert reg.resolve(key) is (not SHIPPED[key])
    monkeypatch.setattr(reg._cache, "rows", {key: (SHIPPED[key], 1)})
    assert reg.resolve(key) is SHIPPED[key], "an administrator's saved value replaces the .env line"
    for tokens in (key, pcs.GROUP, "*"):
        monkeypatch.setattr(settings, "settings_locked_keys", tokens)
        assert reg.resolve(key) is (not SHIPPED[key]), tokens
        with pytest.raises(reg.SettingRefused, match="locked by the deployment"):
            reg.store(None, key, True)


def test_one_that_cannot_be_read_is_off_and_takes_none_of_the_others_with_it(monkeypatch):
    real = reg.resolve
    for broken in pcs.KEYS:
        def resolve(key, _broken=broken):
            if key == _broken:
                raise RuntimeError("no database")
            return True
        monkeypatch.setattr(reg, "resolve", resolve)
        assert pcs.in_force() == pcs.Switches(*(key != broken for key in pcs.KEYS)), broken
    monkeypatch.setattr(reg, "resolve", lambda key: "true")
    assert pcs.in_force() == pcs.Switches(False, False, False, False), "only True turns one on"
    monkeypatch.setattr(reg, "resolve", real)


def test_a_personal_deployment_holds_the_address_the_number_and_people_from_outside_off(monkeypatch):
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    monkeypatch.setattr(reg._cache, "rows", {key: (True, n) for n, key in enumerate(pcs.KEYS)})
    assert pcs.in_force() == pcs.Switches(True, True, True, True)
    monkeypatch.setattr(settings, "deployment_profile", profile.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    assert pcs.in_force() == pcs.Switches(True, False, False, False)
    for key in (pcs.EMAIL, pcs.PHONE, pcs.OUTSIDE):
        row, = reg.describe([key])
        assert row["locked"] and row["pinned"] and row["locked_reason"] == profile.REASON and row["value"] is False


@pytest.mark.parametrize("tokens", ["profile_photos_enabled", "people", "*"])
def test_a_vault_that_locks_the_photos_says_in_env_whether_there_are_any(tokens, monkeypatch):
    """Before, a lock held them on and nothing could turn them off. Mutation: the setting without its .env line:
    caught."""
    from app.core import profile_photo_settings as photos
    monkeypatch.setattr(reg._cache, "rows", {photos.ENABLED: (True, 1)})
    monkeypatch.setattr(settings, "settings_locked_keys", tokens)
    assert photos.enabled() is True
    monkeypatch.setattr(settings, photos.ENABLED, False)
    assert photos.enabled() is False
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    assert photos.enabled() is True, "without a lock an administrator's saved value replaces the line"
