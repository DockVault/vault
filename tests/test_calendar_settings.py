"""The calendar's settings (app/core/calendar_settings.py), offline: whether there is one, and who can open what people
write in their events. Each has an .env line, a lock, a word for every choice on the page, and the readers' rule
(app/core/readers.py) follows the second."""
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import dockvault as dv  # noqa: E402

from app.core import calendar_settings as cals  # noqa: E402
from app.core import config as config_module  # noqa: E402
from app.core import deployment_profile, readers, run_admins, settings_catalogue  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
settings = config_module.settings
ENV = ("CALENDAR_ENABLED", "CALENDAR_READERS", "CALENDAR_RETENTION_DAYS")


@pytest.fixture(autouse=True)
def _as_shipped(monkeypatch):
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    monkeypatch.setattr(settings, "deployment_profile", "standard")
    monkeypatch.setattr(settings, "calendar_enabled", True)
    monkeypatch.setattr(settings, "calendar_readers", "choose_server")
    monkeypatch.setattr(settings, "calendar_retention_days", 0)
    monkeypatch.setattr(reg._cache, "rows", {})
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


def _saved(monkeypatch, **values):
    monkeypatch.setattr(reg._cache, "rows", {f"calendar_{key}": (value, 1) for key, value in values.items()})


def test_all_are_managed_settings_on_the_chats_page_under_a_heading_of_their_own():
    specs = [reg.spec_for(key) for key in cals.KEYS]
    assert [(s.kind, s.default) for s in specs] == [("bool", True), ("enum", "choose_server"), ("int", 0)]
    for spec in specs:
        assert (spec.env, spec.page, spec.group, spec.step_up, spec.since) == (
            spec.key, "chat", "calendar", "admin.chat.write", "0.43.0")
        assert spec.lockable and spec.editable == reg.ADMIN
        assert config_module.Settings.model_fields[spec.key].default == spec.default
        # Each is found by the settings' search, which finds a setting by its label and its help.
        assert spec.key in {row["key"] for row in settings_catalogue.entries(current="0.43.0")}
    assert specs[1].choices == readers.CHOICES
    # A shorter time deletes sooner, so it waits and is told apart from a longer one, "no end" being the longest.
    assert (specs[2].minimum, specs[2].maximum, specs[2].unlimited, specs[2].unit) == (30, 3650, 0, "days")
    assert reg.is_reduction(specs[2], 0, 400) and reg.is_reduction(specs[2], 400, 30)
    assert not reg.is_reduction(specs[2], 30, 400) and not reg.is_reduction(specs[2], 30, 0)


def test_the_env_line_a_saved_value_and_a_lock_decide_in_that_order(monkeypatch):
    monkeypatch.setattr(settings, "calendar_enabled", False)
    monkeypatch.setattr(settings, "calendar_readers", "nobody")
    assert cals.enabled() is False and readers.rule("event").allowed == ("nobody",)
    _saved(monkeypatch, enabled=True, readers="server")
    assert cals.enabled() is True and readers.rule("event").allowed == ("server",)
    for tokens in ("calendar_enabled,calendar_readers", "calendar", "*"):
        monkeypatch.setattr(settings, "settings_locked_keys", tokens)
        assert cals.enabled() is False and readers.rule("event").allowed == ("nobody",), tokens
        for key, value in ((cals.ENABLED, True), (cals.READERS, "server")):
            with pytest.raises(reg.SettingRefused, match="locked by the deployment"):
                reg.store(None, key, value)


@pytest.mark.parametrize("word", ["vault", "Server", "everyone", "true", ""])
def test_a_word_that_is_no_choice_stops_the_start_and_is_not_saved(word, monkeypatch):
    monkeypatch.setattr(settings, "calendar_readers", word)
    with pytest.raises(reg.SettingsContractError, match="CALENDAR_READERS is not valid"):
        reg.start(load_now=False)
    with pytest.raises(reg.SettingRefused):
        reg.store(None, cals.READERS, word)


def test_a_switch_that_cannot_be_read_is_off(monkeypatch):
    def broken(_key):
        raise RuntimeError("no database")
    monkeypatch.setattr(reg, "resolve", broken)
    assert cals.enabled() is False


def test_the_personal_profile_proposes_nobody_and_holds_it(monkeypatch):
    monkeypatch.setattr(settings, "deployment_profile", "personal")
    _saved(monkeypatch, readers="server")
    assert readers.rule("event") == (("nobody", "server"), "nobody"), "a value saved before the profile counts no more"
    with pytest.raises(reg.SettingRefused):
        reg.store(None, cals.READERS, "server")
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setenv("CALENDAR_READERS", "server")
    monkeypatch.setattr(settings, "calendar_readers", "server")
    assert any("CALENDAR_READERS" in said for said in deployment_profile.setting_problems(settings))
    monkeypatch.setattr(settings, "calendar_readers", "choose_nobody")
    assert not any("CALENDAR_READERS" in said for said in deployment_profile.setting_problems(settings))


def test_a_temporary_administrator_there_may_turn_the_calendar_off_but_not_say_who_reads(monkeypatch):
    monkeypatch.setattr(run_admins, "kept_from_people", lambda actor: True)
    assert run_admins.may_set(object(), cals.ENABLED) is True
    assert run_admins.may_set(object(), cals.READERS) is False


def test_a_fresh_volume_set_keeps_every_line_and_the_example_file_ships_the_defaults():
    assert dv.CALENDAR_ENV_KEYS == ENV

    def written(old):
        config = dv.new_set_config(old, "prefix-1", "dep-1")
        return dv.parse_env("\n".join(dv.build_env_lines(config)))
    old = {"CALENDAR_ENABLED": "false", "CALENDAR_READERS": "nobody", "CALENDAR_RETENTION_DAYS": "730"}
    kept = written(old)
    assert {name: kept.get(name) for name in old} == old
    assert not set(ENV) & set(written({}))
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.findall(r"^#? ?(CALENDAR_\w+=.*)$", text, re.M) == [
        "CALENDAR_ENABLED=true", "CALENDAR_READERS=choose_server", "CALENDAR_RETENTION_DAYS=0"]
    # Every choice is explained above the line.
    said = text[text.index("# The calendar (ADVANCED)"):text.index("# CALENDAR_READERS=")]
    assert re.findall(r"^#   (\w+) ", said, re.M) == ["server", "nobody", "choose_server", "choose_nobody"]


def test_the_page_draws_them_under_calendar_with_a_word_for_each_choice():
    js = (ROOT / "static" / "js" / "settings-retention.js").read_text(encoding="utf-8")
    groups = js[js.index("const CHAT_GROUPS = ["):]
    assert "['calendar', 'Calendar']" in groups[:groups.index("];")]
    words = js[js.index("calendar_readers: {"):]
    words = re.findall(r"^\s+(\w+): '([^']+)',$", words[:words.index("}")], re.M)
    assert tuple(key for key, _ in words) == readers.CHOICES
    # The two names people read everywhere else, and no others.
    assert all("Vault" in said or "Nobody else" in said for _, said in words)
