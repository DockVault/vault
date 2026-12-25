"""Whether people are offered to encrypt their notes (app/core/note_encryption_settings.py), offline.

One managed setting on Accounts & Access with its neighbours' step-up, an .env line and a lock. Off in code, so an
update changes nothing; written as ``offer`` at a new deployment's first start, unless its .env decides.
"""
import re
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import dockvault as dv  # noqa: E402
from _kept_db import kept_database  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import config as config_module  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import note_encryption_settings as nes  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
settings = config_module.settings
HELD_AS_SHIPPED = nes.HELD


@pytest.fixture(autouse=True)
def _as_shipped(monkeypatch):
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    monkeypatch.setattr(settings, "notes_encryption", "off")
    monkeypatch.setattr(reg._cache, "rows", {})
    monkeypatch.delenv("NOTES_ENCRYPTION", raising=False)
    monkeypatch.setattr(nes, "HELD", False)


def test_what_ships_can_offer_it_and_a_build_that_is_held_never_does(monkeypatch):
    """Held, neither a setting nor a new deployment's first start offers it. Mutation: the hold not asked."""
    assert HELD_AS_SHIPPED is False
    monkeypatch.setattr(nes, "HELD", True)
    monkeypatch.setattr(settings, "notes_encryption", "offer")
    assert nes.offered() is False
    with kept_database() as (make, _engine), make() as db:
        assert nes.seed_fresh(db) is False and _stored(db) == {}


def test_it_is_a_managed_setting_on_accounts_and_access_and_off_after_an_update():
    reg.all_specs()
    spec = reg.spec_for(nes.KEY)
    assert (spec.kind, spec.default, spec.env, spec.page, spec.group, spec.step_up, spec.since, spec.choices) == (
        "enum", "off", "notes_encryption", "accounts", "notes", "admin.people.write", "0.42.0", ("off", "offer"))
    assert spec.lockable and spec.editable == reg.ADMIN
    assert config_module.Settings.model_fields["notes_encryption"].default == "off"
    assert nes.offered() is False
    assert spec.help == (
        "People with an encryption key can have their notes encrypted in the browser, so the server cannot read them. "
        "While an encrypted note exists, this deployment cannot go back to 0.41 or older.")


def test_the_env_line_a_saved_value_and_a_lock_decide_as_for_the_other_settings(monkeypatch):
    monkeypatch.setattr(settings, "notes_encryption", "offer")
    assert nes.offered() is True
    monkeypatch.setattr(reg._cache, "rows", {nes.KEY: ("off", 1)})
    assert nes.offered() is False, "an administrator's saved value replaces the .env line"
    for tokens in ("notes_encryption", "notes", "*"):
        monkeypatch.setattr(settings, "settings_locked_keys", tokens)
        assert nes.offered() is True, tokens
        with pytest.raises(reg.SettingRefused, match="locked by the deployment"):
            reg.store(None, nes.KEY, "offer")


@pytest.mark.parametrize("word", ["on", "Offer", "required", "true", ""])
def test_a_word_that_is_neither_stops_the_start_and_is_not_saved(word, monkeypatch):
    """Mutation: the setting as text without choices: caught."""
    monkeypatch.setattr(settings, "notes_encryption", word)
    with pytest.raises(reg.SettingsContractError, match="NOTES_ENCRYPTION is not valid"):
        reg.start(load_now=False)
    with pytest.raises(reg.SettingRefused):
        reg.store(None, nes.KEY, word)


def test_one_that_cannot_be_read_offers_nothing(monkeypatch):
    def broken(_key):
        raise RuntimeError("no database")
    monkeypatch.setattr(reg, "resolve", broken)
    assert nes.offered() is False


def _stored(db):
    return {row.key: row.value for row in db.query(m.ManagedSetting).all()}


def test_a_new_deployment_offers_it_unless_its_env_or_a_stored_value_decides(monkeypatch):
    """Mutations: a line in .env, a lock or a stored value passed over: each caught."""
    with kept_database() as (make, _engine), make() as db:
        assert nes.seed_fresh(db) is True
        db.commit()
        assert _stored(db) == {nes.KEY: "offer"}
        db.query(m.ManagedSetting).update({m.ManagedSetting.value: "off"})
        db.commit()
        assert nes.seed_fresh(db) is False and _stored(db) == {nes.KEY: "off"}
        db.query(m.ManagedSetting).delete()
        db.commit()
        monkeypatch.setenv("NOTES_ENCRYPTION", "off")
        assert nes.seed_fresh(db) is False and _stored(db) == {}
        monkeypatch.delenv("NOTES_ENCRYPTION")
        monkeypatch.setattr(settings, "settings_locked_keys", "notes")
        assert nes.seed_fresh(db) is False and _stored(db) == {}


@pytest.mark.parametrize("status,written", [("seeded", {"notes_encryption": "offer"}), ("already-bootstrapped", {}),
                                            ("marked-existing", {}), ("error", {})])
def test_only_the_first_start_of_a_new_deployment_writes_it(status, written, monkeypatch):
    """Mutation: written whatever the start found: caught."""
    from contextlib import contextmanager

    from app.core import database
    with kept_database() as (make, _engine):
        @contextmanager
        def context():
            with make() as db:
                yield db
        monkeypatch.setattr(database, "get_db_context", context)
        monkeypatch.setattr(reg, "refresh", lambda *a, **k: True)
        api._seed_notes_encryption(status)
        with make() as db:
            assert _stored(db) == written
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    assert "_seed_notes_encryption(_admin_bootstrap_status)" in source


def test_a_fresh_volume_set_keeps_the_line_and_the_example_file_ships_the_default():
    assert dv.NOTES_ENV_KEYS == ("NOTES_ENCRYPTION",)
    base = {"env": "production"}
    kept = dv.new_set_config({"NOTES_ENCRYPTION": "offer"}, "prefix-1", "dep-1")
    assert kept["notes_encryption"] == "offer" and "notes_encryption" not in dv.new_set_config(base, "p-1", "d-1")
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.findall(r"^#? ?NOTES_ENCRYPTION=.*$", text, re.M) == ["# NOTES_ENCRYPTION=off"]


def test_the_page_draws_it_under_notes_with_a_word_for_each_choice():
    js = (ROOT / "static" / "js" / "settings-retention.js").read_text(encoding="utf-8")
    groups = js[js.index("const PEOPLE_GROUPS = ["):]
    assert "['notes', 'Notes']" in groups[:groups.index("];")]
    words = js[js.index("notes_encryption: {"):]
    words = words[:words.index("}")]
    assert re.findall(r"^\s+(\w+): '[^']+',$", words, re.M) == list(nes.CHOICES)
