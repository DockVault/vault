"""What's new after an update, the server's side (app/core/whats_new.py, app/api/whats_new_router.py): what a person is
told with GET /users/me/preferences, and what they have seen, kept by POST /users/me/whats-new.

Who is told, which highlights (by role, by the features of this vault and by its profile), since when for an account
with no record of its own, the card and the dot, the switch, and what may be written. On a throwaway SQLite database
with every table, against a file of texts of its own; the two tabs that write at once are PostgreSQL's
(tests/test_whats_new_pg.py).
"""
import inspect
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError

from _async_run import run_coroutine
from _route_walk import served_routes
from app.api import whats_new_router as routes
from app.api.user_management_api import get_current_user
from app.core import (account_limits, admin_power, calendar, calendar_settings, chat, config, data_requirements,
                      deployment_profile, group_calls, note_encryption_settings, profile_photo_settings, push_settings,
                      readers, rooms, settings_store, sftp_versions, surfaces, webauthn_settings, whats_new)
from app.core import endpoint_permissions, models as m
from app.services import hybrid_keys
from test_host_accounts import _insert, _person, _rows, _vault, api, world  # noqa: F401 -- the fixture is used below

pytestmark = pytest.mark.unit

TOUR = "welcome_tour_seen_at"
NOW = datetime.utcnow().replace(microsecond=0)
BEFORE, LATER = NOW - timedelta(days=30), NOW + timedelta(minutes=5)


def _highlight(name, who="everyone", needs=None, **more):
    return {"id": name, "short": f"the {name}", "title": name, "text": name, "picture": "photo", "for": who,
            **({"needs": needs} if needs else {}), **more}


TOLD = {"versions": [
    {"version": "0.41.0", "name": "Next", "highlights": [
        _highlight("plain"), _highlight("photo", needs=["photos"]), _highlight("terminal", needs=["links"]),
        _highlight("call", needs=["calls"]), _highlight("people", needs=["directory"]),
        _highlight("switch", "administrators"), _highlight("record", "administrators", ["administration-on-demand"])]},
    {"version": "0.43.0", "name": "Not here yet", "highlights": [_highlight("later")]},
    {"version": "0.42.0", "name": "After it", "highlights": [_highlight("after"), _highlight("room", needs=["rooms"])]},
    {"version": "0.40.0", "name": "Old", "date": "2026-12-21", "highlights": [_highlight("old")]}]}


@pytest.fixture
def vault(world, tmp_path, monkeypatch):  # noqa: F811
    """A vault that runs 0.42.0 and first started 0.41.0 and 0.42.0 with this file's texts; nobody is an outsider."""
    file = tmp_path / "whats-new.json"
    file.write_text(json.dumps(TOLD), encoding="utf-8")
    monkeypatch.setattr(whats_new, "FILE", file)
    whats_new.versions.cache_clear()
    v = SimpleNamespace(w=world, file=file, set=monkeypatch.setattr)
    _run(v, "0.42.0")
    _keep(v, whats_new.FIRST_STARTS, {"0.41.0": _z(NOW - timedelta(days=10)), "0.42.0": _z(NOW)})
    yield v
    whats_new.versions.cache_clear()


def _z(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(v, version):
    v.set(data_requirements, "running_version", lambda: version)


def _keep(v, key, value):
    with v.w.factory() as db:
        settings_store.write(db, key, value)
        db.commit()


def _settings(v, **values):
    _keep(v, "global", values)


def _somebody(v, name="ada", made=BEFORE, preferences=None, role=m.RoleEnum.USER):
    """An account made at ``made``; the welcome tour closed long ago unless ``preferences`` say otherwise."""
    who = _person(v.w, name, role=role)
    with v.w.factory() as db:
        db.get(m.User, who).created_at = made
        kept = {TOUR: _z(BEFORE)} if preferences is None else preferences
        if kept:
            db.add(m.UserPreference(user_id=who, preferences=kept))
        db.commit()
    return who


def _call(v, who, route, temporary=False):
    with v.w.factory() as db:
        user = db.get(m.User, who)
        if temporary:
            user._is_temp_session = True
        return route(user, db)


def _told(v, who, temporary=False):
    answer = _call(v, who, lambda u, db: run_coroutine(api.get_my_preferences(current_user=u, db=db)), temporary)
    return answer.get("whats_new")


def _say(v, who, temporary=False, **what):
    return _call(v, who, lambda u, db: routes.keep_whats_new(routes.WhatsNewSeen(**what), current_user=u, db=db),
                 temporary)


def _tag(v, kind, name="All", **rules):
    """A tag of links that everybody may use, unless ``rules`` say otherwise."""
    with v.w.factory() as db:
        tag = kind(name=name, **{"auto_enroll_new_users": True, **rules})
        db.add(tag)
        db.commit()
        return tag.id


def _state(v, who, name, blob=None):
    return _call(v, who, lambda u, db: whats_new.feature_state(name, db, u, blob or {}))


def _refused(status, call, *args, **how):
    with pytest.raises(HTTPException) as no:
        call(*args, **how)
    assert no.value.status_code == status, no.value.detail
    return no.value.detail


def _stored(v, who):
    rows = _rows(v.w, "user_preferences", user_id=who)
    return rows[0]["preferences"] if rows else None


# --------------------------------------------------------------------------- since when

def test_somebody_who_was_here_before_the_record_is_told_of_0_41_0_and_later_and_of_nothing_older(vault):
    told = _told(vault, _somebody(vault))
    assert (told["version"], told["since"], told["new"]) == ("0.42.0", None, ["0.42.0", "0.41.0"])
    assert told["dot"] is True
    assert list(told["items"]) == ["0.42.0", "0.41.0", "0.40.0"], "newest first, and none the vault does not run yet"


@pytest.mark.parametrize("made, since, new", [
    (NOW - timedelta(days=10, seconds=1), None, ["0.42.0", "0.41.0"]),
    (NOW - timedelta(days=10), "0.41.0", ["0.42.0"]),
    (NOW - timedelta(seconds=1), "0.41.0", ["0.42.0"]),
    (NOW, "0.42.0", []), (LATER, "0.42.0", [])])
def test_an_account_has_seen_the_versions_that_ran_when_it_was_made(vault, made, since, new):
    told = _told(vault, _somebody(vault, made=made))
    assert (told["since"], told["new"], told["dot"], told["card"] is None) == (since, new, bool(new), not new)


def test_while_the_tour_is_still_to_open_nobody_is_told_anything_and_closing_it_counts_as_having_seen(vault):
    old = _somebody(vault, preferences={})
    told = _told(vault, old)
    assert (told["since"], told["new"], told["dot"], told["card"]) == ("0.42.0", [], False, None)
    _call(vault, old, lambda u, db: api.mark_welcome_tour_seen(current_user=u, db=db))
    told = _told(vault, old)
    assert (told["since"], told["dot"], told["card"]) == ("0.42.0", False, None), "never both"
    _run(vault, "0.43.0")
    assert _told(vault, old)["new"] == ["0.43.0"], "and the next version is new to them"


def test_the_tour_does_not_open_on_the_administration_on_demand_so_nothing_waits_for_it_there(vault):
    boss = _somebody(vault, preferences={}, role=m.RoleEnum.ADMIN)
    vault.set(surfaces, "deployment_mode", lambda: surfaces.ON_DEMAND)
    vault.set(surfaces, "_declared", surfaces.USER)
    assert _told(vault, boss)["new"] == []
    vault.set(surfaces, "_declared", surfaces.ADMIN)
    assert _told(vault, boss)["new"] == ["0.42.0", "0.41.0"]


def test_a_vault_with_no_first_start_on_record_tells_nobody(vault):
    ada = _somebody(vault)
    for kept in ({}, {"0.41.0": "yesterday"}, {"next": _z(BEFORE)}, []):
        _keep(vault, whats_new.FIRST_STARTS, kept)
        assert _told(vault, ada)["new"] == [], kept


def test_the_first_start_of_a_version_is_kept_once(vault):
    with vault.w.factory() as db:
        whats_new.record_first_start(db)
        before = whats_new.first_starts(db)
        assert before["0.42.0"] == _z(NOW), "kept before: the first one stays"
        _run(vault, "0.43.0")
        whats_new.record_first_start(db)
        after = whats_new.first_starts(db)
    assert {k: v for k, v in after.items() if k != "0.43.0"} == before
    assert abs(datetime.strptime(after["0.43.0"], "%Y-%m-%dT%H:%M:%SZ") - datetime.now(timezone.utc).replace(
        tzinfo=None)) < timedelta(minutes=1)
    _run(vault, "dev")
    with vault.w.factory() as db:
        whats_new.record_first_start(db)
        assert whats_new.first_starts(db) == after


def test_the_start_keeps_it_before_it_makes_the_first_administrator():
    """The administrator a new vault is made with is a new account: made after the version's first start."""
    source = inspect.getsource(api.lifespan)
    kept = source.index("_keep_this_versions_first_start()")
    assert source.index("if _boot_done:") < kept < source.index("_admin_bootstrap_status = _seed_admin_user()")


def test_a_start_that_cannot_keep_it_goes_on(monkeypatch, capsys):
    def broken(db):
        raise RuntimeError("no database")
    monkeypatch.setattr(whats_new, "record_first_start", broken)
    api._keep_this_versions_first_start()
    assert "was not kept (RuntimeError)" in capsys.readouterr().out


# --------------------------------------------------------------------------- the card and the dot

def test_dismissing_puts_the_card_away_for_that_version_and_the_dot_stays_until_it_was_opened(vault):
    ada = _somebody(vault)
    assert _told(vault, ada)["card"] == {"words": ["the after", "the room"], "more": False}
    assert _say(vault, ada, dismissed="0.42.0") == {"seen": None, "dismissed": "0.42.0"}
    told = _told(vault, ada)
    assert (told["card"], told["dot"], told["new"]) == (None, True, ["0.42.0", "0.41.0"])
    # The card of the next version is a new one.
    _run(vault, "0.43.0")
    assert _told(vault, ada)["card"] == {"words": ["the later"], "more": False}
    assert _say(vault, ada, seen="0.43.0") == {"seen": "0.43.0", "dismissed": "0.42.0"}
    told = _told(vault, ada)
    assert (told["since"], told["new"], told["dot"], told["card"]) == ("0.43.0", [], False, None)


def test_the_card_names_three_things_and_says_when_there_are_more(vault):
    _settings(vault, public_file_links_enabled=True)
    _tag(vault, m.NoteLinkTag, allowed_targets=["file"])
    _run(vault, "0.41.0")
    ada = _somebody(vault)
    assert _told(vault, ada)["card"] == {"words": ["the plain", "the photo", "the terminal"], "more": True}
    assert _told(vault, ada)["items"]["0.41.0"][:3] == ["plain", "photo", "terminal"]


def test_the_switch_hides_dot_and_card_and_leaves_the_rest(vault):
    ada = _somebody(vault)
    before = _told(vault, ada)
    _settings(vault, tell_whats_new=False)
    assert _told(vault, ada) == {**before, "dot": False, "card": None}
    _settings(vault, tell_whats_new=True)
    assert _told(vault, ada) == before


def test_the_switch_is_a_setting_that_is_on_or_off(vault):
    for value in (True, False):
        whats_new.validate_settings({"tell_whats_new": value})
    for value in ("on", 1, None, []):
        with pytest.raises(ValueError):
            whats_new.validate_settings({"tell_whats_new": value})
        with vault.w.factory() as db:
            assert "true or false" in _refused(400, api._validate_settings_payload, {"tell_whats_new": value}, db)
    assert [whats_new.told(blob) for blob in (None, {}, {"tell_whats_new": True}, {"tell_whats_new": False})] == [
        True, True, True, False]


# --------------------------------------------------------------------------- which highlights

def test_what_is_for_administrators_is_told_only_while_their_power_applies(vault):
    ada, boss = _somebody(vault), _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    assert "switch" not in _told(vault, ada)["items"]["0.41.0"]
    assert "switch" in _told(vault, boss)["items"]["0.41.0"]
    # With the administration on demand an administrator is one only while it is open.
    vault.set(admin_power, "acts_as_interactive_admin", lambda user: False)
    told = _told(vault, boss)
    assert "switch" not in told["items"]["0.41.0"] and told["off"] == []


def test_an_administrator_is_told_of_theirs_also_after_they_looked_without_that_power(vault):
    """With the administration on demand the web app's address shows them nothing of theirs: having looked there is
    not having seen it."""
    boss = _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    vault.set(admin_power, "acts_as_interactive_admin", lambda user: False)
    _say(vault, boss, seen="0.42.0")
    assert _stored(vault, boss) == {TOUR: _z(BEFORE), whats_new.SEEN: "0.42.0"}
    assert _told(vault, boss)["new"] == [], "there they have seen everything"
    vault.set(admin_power, "acts_as_interactive_admin", lambda user: True)
    told = _told(vault, boss)
    assert (told["new"], told["since"], told["dot"]) == (["0.41.0"], None, True)
    assert told["first"] == "switch", "the window starts at theirs, after what they have seen"
    assert told["card"] == {"words": ["the switch"], "more": False}, "and the card names no more than that"
    assert _say(vault, boss, dismissed="0.42.0") == {"seen": "0.42.0", "dismissed": "0.42.0"}
    assert whats_new.SEEN_AS_ADMINISTRATOR not in _stored(vault, boss), "a card put away is not What's new opened"
    assert _say(vault, boss, seen="0.42.0") == {"seen": "0.42.0", "dismissed": "0.42.0"}
    assert _stored(vault, boss)[whats_new.SEEN_AS_ADMINISTRATOR] == "0.42.0"
    told = _told(vault, boss)
    assert (told["new"], told["since"], told["first"], told["dot"], told["card"]) == ([], "0.42.0", None, False, None)


def test_somebody_made_an_administrator_later_is_told_of_what_is_for_administrators(vault):
    ada = _somebody(vault)
    _say(vault, ada, seen="0.42.0", dismissed="0.42.0")
    with vault.w.factory() as db:
        db.get(m.User, ada).role = m.RoleEnum.ADMIN
        db.commit()
    told = _told(vault, ada)
    assert (told["new"], told["first"], told["dot"]) == (["0.41.0"], "switch", True)
    assert told["card"] is None, "they dismissed a later one"


def test_the_last_visit_is_the_earlier_of_the_two_where_something_for_administrators_is_new(vault):
    """The page draws "Everything above is new to you" by it."""
    vault.file.write_text(json.dumps({"versions": [
        {"version": v, "name": "x", "highlights": [_highlight(f"all-{i}"), _highlight(f"ours-{i}", "administrators")]}
        for i, v in enumerate(("0.42.0", "0.41.0"))]}), encoding="utf-8")
    whats_new.versions.cache_clear()
    kept = {TOUR: _z(BEFORE), whats_new.SEEN: "0.42.0", whats_new.SEEN_AS_ADMINISTRATOR: "0.41.0"}
    boss = _somebody(vault, "boss", role=m.RoleEnum.ADMIN, preferences=kept)
    told = _told(vault, boss)
    assert (told["since"], told["new"], told["first"]) == ("0.41.0", ["0.42.0"], "ours-0")
    # Both new: the window starts at the first of all.
    eve = _somebody(vault, "eve", role=m.RoleEnum.ADMIN)
    told = _told(vault, eve)
    assert (told["since"], told["new"], told["first"]) == (None, ["0.42.0", "0.41.0"], None)
    # The administrators' record says nothing to somebody who is none.
    bob = _somebody(vault, "bob", preferences={**kept, whats_new.SEEN: "0.41.0",
                                               whats_new.SEEN_AS_ADMINISTRATOR: "0.42.0"})
    told = _told(vault, bob)
    assert (told["since"], told["new"], told["first"]) == ("0.41.0", ["0.42.0"], None)


def test_a_feature_that_is_off_is_told_only_to_administrators_as_one_that_is_off(vault):
    ada, boss = _somebody(vault), _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    assert {"photo", "terminal", "call"}.isdisjoint(set(_told(vault, ada)["off"]))
    vault.set(profile_photo_settings, "enabled", lambda: False)
    told = _told(vault, ada)
    assert "photo" not in told["items"]["0.41.0"] and told["off"] == []
    told = _told(vault, boss)
    assert "photo" in told["items"]["0.41.0"] and {"photo", "call", "record"} <= set(told["off"])
    vault.set(profile_photo_settings, "enabled", lambda: True)
    assert "photo" not in _told(vault, boss)["off"] and "photo" in _told(vault, ada)["items"]["0.41.0"]


def test_the_card_names_nothing_that_is_off_because_it_cannot_say_so(vault):
    _run(vault, "0.41.0")
    boss = _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    vault.set(profile_photo_settings, "enabled", lambda: False)
    told = _told(vault, boss)
    assert {"photo", "terminal"} <= set(told["items"]["0.41.0"]) and {"photo", "terminal"} <= set(told["off"])
    assert told["card"] == {"words": ["the plain", "the people", "the switch"], "more": False}
    # A version of which everything is off here: the menu's dot says so, and no card with nothing to name.
    vault.file.write_text(json.dumps({"versions": [
        {"version": "0.41.0", "name": "x", "highlights": [_highlight("photo", needs=["photos"])]}]}), encoding="utf-8")
    whats_new.versions.cache_clear()
    told = _told(vault, boss)
    assert (told["off"], told["dot"], told["card"]) == (["photo"], True, None)


def test_a_personal_deployment_is_told_nothing_about_what_does_not_exist_there(vault):
    boss = _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    vault.set(profile_photo_settings, "enabled", lambda: False)
    everything = {h for ids in _told(vault, boss)["items"].values() for h in ids}
    assert {"photo", "people", "room"} <= everything
    vault.set(deployment_profile, "is_personal", lambda: True)
    told = _told(vault, boss)
    left = {h for ids in told["items"].values() for h in ids}
    assert told["off"] == [], "what is off is not there"
    assert not left & {"photo", "people", "room", "call", "record"} and {"plain", "switch", "after", "old"} <= left


def test_a_version_with_nothing_for_this_person_is_not_named(vault):
    vault.file.write_text(json.dumps({"versions": [
        {"version": "0.42.0", "name": "x", "highlights": [_highlight("only", "administrators")]},
        {"version": "0.41.0", "name": "x", "highlights": [_highlight("all")]}]}), encoding="utf-8")
    whats_new.versions.cache_clear()
    told = _told(vault, _somebody(vault))
    assert (list(told["items"]), told["new"], told["card"]) == (["0.41.0"], ["0.41.0"], {"words": ["the all"],
                                                                                         "more": False})


def test_nobody_reads_about_a_post_quantum_key_their_server_never_makes(vault):
    """With CRYPTO_REWRAP=off nobody gets one: a person is not told of it, and an administrator sees it as off here."""
    vault.file.write_text(json.dumps({"versions": [{"version": "0.41.0", "name": "x", "highlights": [
        _highlight("encryption-key", needs=["post-quantum-key"]), _highlight("plain")]}]}), encoding="utf-8")
    whats_new.versions.cache_clear()
    ada, boss = _somebody(vault), _somebody(vault, "boss", role=m.RoleEnum.ADMIN)
    vault.set(hybrid_keys, "rewrap_setting", lambda: "on-unlock")
    assert _told(vault, ada)["items"]["0.41.0"] == ["encryption-key", "plain"]
    vault.set(hybrid_keys, "rewrap_setting", lambda: "off")
    assert _told(vault, ada)["items"]["0.41.0"] == ["plain"]
    told = _told(vault, boss)
    assert "encryption-key" in told["items"]["0.41.0"] and told["off"] == ["encryption-key"]
    # The setting as it is read: the registry's value, the default making keys.
    assert hybrid_keys.FIRST_KEYS_SETTING == "on-unlock"


def test_every_feature_has_a_state_for_everybody(vault):
    for role in (m.RoleEnum.USER, m.RoleEnum.ADMIN):
        who = _somebody(vault, f"one-{role.value}", role=role)
        states = _call(vault, who, lambda u, db: {f: whats_new.feature_state(f, db, u, {}) for f in whats_new.FEATURES})
        assert set(states.values()) <= {whats_new.ON, whats_new.OFF, whats_new.ABSENT}
        assert states["directory"] == whats_new.ON


ON, OFF, ABSENT = whats_new.ON, whats_new.OFF, whats_new.ABSENT
NO = "no"
# What it takes for a passkey to be offered: passkeys on, the offer on, and an address one can be made at.
PASSKEY_OFFER = ("enabled", "offers", "passkeys_can_be_made")


@pytest.mark.parametrize("name, patches, blob, state", [
    ("photos", [(profile_photo_settings, "enabled", lambda: True)], {}, ON),
    ("push", [(push_settings, "enabled", lambda: False)], {}, OFF),
    ("chats", [(chat, "refusal", lambda u: None)], {}, ON),
    ("chats", [(chat, "refusal", lambda u: NO), ("chat", {"ENABLED": False})], {}, OFF),
    ("chats", [(chat, "refusal", lambda u: NO), ("chat", {"ENABLED": True})], {}, ABSENT),
    ("calls", [(chat, "refusal", lambda u: None), ("chat", {"CALLS": True})], {}, ON),
    ("calls", [(chat, "refusal", lambda u: None), ("chat", {"CALLS": False})], {}, OFF),
    ("calls", [(chat, "refusal", lambda u: NO), ("chat", {"ENABLED": True, "CALLS": True})], {}, ABSENT),
    ("group-calls", [(group_calls, "refusal", lambda u: None)], {}, ON),
    ("group-calls", [(group_calls, "refusal", lambda u: NO), (chat, "refusal", lambda u: None),
                     ("chat", {"CALLS": True, "GROUP_CALLS": False})], {}, OFF),
    ("group-calls", [(group_calls, "refusal", lambda u: NO), (chat, "refusal", lambda u: None),
                     ("chat", {"CALLS": True, "GROUP_CALLS": True})], {}, ABSENT),
    ("group-calls", [(group_calls, "refusal", lambda u: NO), (chat, "refusal", lambda u: None),
                     ("chat", {"CALLS": False, "GROUP_CALLS": True})], {}, OFF),
    ("rooms", [(rooms, "refusal", lambda u: None)], {}, ON),
    ("rooms", [(rooms, "refusal", lambda u: NO), ("room", {"ENABLED": False})], {}, OFF),
    ("rooms", [(rooms, "refusal", lambda u: NO), ("room", {"ENABLED": True})], {}, ABSENT),
    ("links", [], {"public_receivers_enabled": False, "public_file_links_enabled": False}, OFF),
    ("links", [], {"public_receivers_enabled": True, "public_file_links_enabled": True}, ABSENT),    # and no tag
    ("links", [], {"public_receivers_enabled": True, "link_terminal_enabled": False}, OFF),
    ("sftp", [(sftp_versions, "deployment_runs_sftp", lambda: True)], {}, ON),
    ("sftp", [(sftp_versions, "deployment_runs_sftp", lambda: False)], {}, OFF),
    ("sftp", [(sftp_versions, "deployment_runs_sftp", lambda: True), (deployment_profile, "sftp_closed", lambda: True)],
     {}, ABSENT),
    ("directory", [(deployment_profile, "is_personal", lambda: True)], {}, ABSENT),
    ("administration-on-demand", [(surfaces, "deployment_mode", lambda: surfaces.ON_DEMAND)], {}, ON),
    ("administration-on-demand", [(surfaces, "deployment_mode", lambda: surfaces.COMBINED)], {}, OFF),
    ("post-quantum-key", [(hybrid_keys, "rewrap_setting", lambda: "on-unlock")], {}, ON),
    ("post-quantum-key", [(hybrid_keys, "rewrap_setting", lambda: "off")], {}, OFF),
    ("zero-knowledge", [(api, "_zk_enabled", lambda db: True), (account_limits, "entitled", lambda *a, **k: True)], {},
     ON),
    ("zero-knowledge", [(api, "_zk_enabled", lambda db: True), (account_limits, "entitled", lambda *a, **k: False)], {},
     ABSENT),
    ("zero-knowledge", [(api, "_zk_enabled", lambda db: False)], {}, OFF),
    ("zero-knowledge", [(api, "_zk_enabled", lambda db: True), (api, "_allowed_vault_types", lambda: {"standard"})], {},
     OFF),
    ("calendar", [(calendar, "refusal", lambda u: None)], {}, ON),
    ("calendar", [(calendar, "refusal", lambda u: NO), (calendar_settings, "enabled", lambda: True)], {}, ABSENT),
    ("calendar", [(calendar, "refusal", lambda u: NO), (calendar_settings, "enabled", lambda: False)], {}, OFF),
    *[("calendar-choice", [(calendar, "refusal", lambda u, no=no: no), (calendar_settings, "enabled", lambda: False),
                           (readers, "for_page", lambda kind, who, n=n: {"choices": ["one"] * n})], {}, state)
      for no, n, state in ((None, 2, ON), (None, 1, ABSENT), (NO, 2, OFF))],
    *[("calendar-readers", [(calendar, "refusal", lambda u, no=no: no), (calendar_settings, "enabled", lambda: False),
                            (config.settings, "settings_locked_keys", locked),
                            (config.settings, "deployment_profile", profile)], {}, state)
      for no, locked, profile, state in ((None, "", "standard", ON), (NO, "", "standard", OFF),
                                         (None, "calendar_readers", "standard", ABSENT),
                                         (None, "", "personal", ABSENT))],
    *[(name, [(config.settings, "settings_locked_keys", locked), (config.settings, "deployment_profile", profile)],
       {}, state)
      for name, locked, profile, state in (
          ("notes-encryption-choice", "", "standard", ON),
          ("notes-encryption-choice", "notes_encryption", "standard", ABSENT),
          ("person-card-choice", "", "standard", ON), ("person-card-choice", "people_see_phone", "standard", ABSENT),
          ("person-card-choice", "*", "standard", ABSENT), ("person-card-choice", "", "personal", ABSENT))],
    ("notes-encryption", [(note_encryption_settings, "offered", lambda: True)], {}, ON),
    ("notes-encryption", [(note_encryption_settings, "offered", lambda: False)], {}, OFF),
    *[("passkey-offer", [(webauthn_settings, name, lambda on=name != missing: on) for name in PASSKEY_OFFER], {},
       OFF if missing else ON) for missing in (None, *PASSKEY_OFFER)],
])
def test_the_state_of_each_feature(vault, name, patches, blob, state):
    from app.core import chat_settings, room_settings
    for where, *what in patches:
        if where in ("chat", "room"):
            module = chat_settings if where == "chat" else room_settings
            values = {getattr(module, setting): value for setting, value in what[0].items()}
            vault.set(module, "value", lambda key, values=values: values.get(key))
        else:
            vault.set(where, *what)
    ada = _somebody(vault)
    assert _call(vault, ada, lambda u, db: whats_new.feature_state(name, db, u, blob)) == state


@pytest.mark.parametrize("offered", ["public_receivers_enabled", "public_file_links_enabled"])
def test_links_are_told_of_to_whoever_may_make_one(vault, offered):
    """As the page's own button has it: the kind is on, the account includes public links, and a tag lets them."""
    ada, bob = _somebody(vault), _somebody(vault, "bob")
    uploads = offered == "public_receivers_enabled"
    kind, more = (m.ReceiverTag, {}) if uploads else (m.NoteLinkTag, {"allowed_targets": ["note", "folder"]})
    blob = {name: name == offered for name in ("public_receivers_enabled", "public_file_links_enabled")}

    def both():
        return [_state(vault, who, "links", blob) for who in (ada, bob)]
    # A tag of the other kind, one that is off, and one that makes none a terminal can use.
    _tag(vault, m.NoteLinkTag if uploads else m.ReceiverTag, "other")
    _tag(vault, kind, "off", is_active=False, **more)
    _tag(vault, kind, "sealed", **({"kind_floor": "confidential"} if uploads else {"allowed_targets": ["note"]}))
    assert both() == [ABSENT, ABSENT]
    group = _insert(vault.w, "groups", name="Sales")
    _insert(vault.w, "user_groups", user_id=ada, group_id=group)
    _tag(vault, kind, "sales", auto_enroll_new_users=False, allowed_department_ids=[str(group)], **more)
    assert both() == [ON, ABSENT]
    _tag(vault, kind, "all but ada", blocked_user_ids=[str(ada)], **more)
    assert both() == [ON, ON]
    vault.set(account_limits, "entitled", lambda db, user, *a, **k: user.id != ada)
    assert both() == [ABSENT, ON]


def test_ssh_keys_are_told_of_to_whoever_has_sftp(vault):
    vault.set(sftp_versions, "deployment_runs_sftp", lambda: True)
    ada = _somebody(vault)
    for on, state in ((True, ON), (False, ABSENT)):
        with vault.w.factory() as db:
            db.get(m.User, ada).sftp_enabled = on
            db.commit()
        assert _state(vault, ada, "sftp") == state
    vault.set(sftp_versions, "deployment_runs_sftp", lambda: False)
    assert _state(vault, ada, "sftp") == OFF, "an administrator is told that the vault runs none, whatever theirs is"


def test_vault_groups_are_told_of_to_whoever_has_or_may_have_another_vault_than_the_main_one(vault):
    ada = _somebody(vault)
    may = {"make": None, "most": None, "counted": False}
    vault.set(endpoint_permissions, "endpoint_permission_denial",
              lambda db, user, name, kwargs=None: may["make"] if name == "VAULT_CREATE" else "asked of another")
    vault.set(account_limits, "main_vault_counted", lambda: may["counted"])

    def state(**now):
        may.update({"make": None, "most": None, "counted": False}, **now)
        with vault.w.factory() as db:
            db.get(m.User, ada).vault_limit = may["most"]
            db.commit()
        return _state(vault, ada, "vault-groups")
    assert [state(), state(most=1), state(most=2, counted=True)] == [ON, ON, ON]
    assert [state(make=NO), state(most=0), state(most=1, counted=True)] == [ABSENT, ABSENT, ABSENT]
    # Their main vault stands in no group, and a link's own vault is not on the page of vaults.
    main = _vault(vault.w, ada, "Main")
    _insert(vault.w, "default_vaults", user_id=ada, vault_id=main)
    drop = _vault(vault.w, ada, "Drop")
    _insert(vault.w, "receivers", owner_id=ada, vault_id=drop, kind="standard", token_hash="0" * 64, token_len=10)
    bob = _somebody(vault, "bob")
    theirs = _vault(vault.w, bob, "Bob's")
    assert [state(make=NO), state(most=1, counted=True)] == [ABSENT, ABSENT]
    _insert(vault.w, "vault_members", user_id=ada, vault_id=theirs, read_permission=True)
    assert [state(make=NO), state(most=1, counted=True)] == [ON, ON], "one that somebody shares with them will do"


def test_a_feature_whose_state_cannot_be_read_is_not_told_of(vault):
    def broken():
        raise RuntimeError("no answer")
    vault.set(profile_photo_settings, "enabled", broken)
    boss = _somebody(vault, role=m.RoleEnum.ADMIN)
    told = _told(vault, boss)
    assert "photo" not in told["items"]["0.41.0"] + told["off"] and "plain" in told["items"]["0.41.0"]


# --------------------------------------------------------------------------- who

def test_a_temporary_credential_and_somebody_from_outside_have_no_whats_new(vault):
    ada = _somebody(vault)
    assert _told(vault, ada, temporary=True) is None
    assert "temporary" in _refused(403, _say, vault, ada, temporary=True, seen="0.42.0")
    vault.set(rooms, "is_external", lambda user: True)
    assert _told(vault, ada) is None
    assert "people of this vault" in _refused(403, _say, vault, ada, seen="0.42.0")
    assert _stored(vault, ada) == {TOUR: _z(BEFORE)}


def test_what_is_told_names_nobody(vault):
    ada = _somebody(vault, "ada-lovelace")
    assert "ada-lovelace" not in json.dumps(_told(vault, ada))
    assert set(_told(vault, ada)) == {"version", "since", "items", "off", "new", "first", "dot", "card"}


def test_the_preferences_are_answered_whatever_happens_to_whats_new(vault):
    ada = _somebody(vault, preferences={"theme": "dark", TOUR: _z(BEFORE)})

    def broken(*a, **k):
        raise RuntimeError("no")
    vault.set(whats_new, "for_person", broken)
    answer = _call(vault, ada, lambda u, db: run_coroutine(api.get_my_preferences(current_user=u, db=db)))
    assert answer == {"theme": "dark", TOUR: _z(BEFORE)}


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"versions": [{"version": "next", "highlights": []}]}', "not json"])
def test_a_file_that_cannot_be_read_tells_nobody_anything(vault, text):
    vault.file.write_text(text, encoding="utf-8")
    whats_new.versions.cache_clear()
    told = _told(vault, _somebody(vault))
    assert (told["items"], told["new"], told["dot"], told["card"]) == ({}, [], False, None)


def test_a_vault_that_does_not_know_its_version_has_no_whats_new(vault):
    _run(vault, "unknown")
    ada = _somebody(vault)
    assert _told(vault, ada) is None
    assert _refused(400, _say, vault, ada, seen="0.42.0")


# --------------------------------------------------------------------------- what is kept

def test_only_a_version_this_vault_knows_is_kept_and_none_later_than_its_own(vault):
    ada = _somebody(vault)
    for version in ("0.43.0", "9.0.0", "0.39.9", "0.41", "v0.41.0", "0.42.0 ", "", "<b>", "0.41.0\n"):
        assert "does not know" in _refused(400, _say, vault, ada, seen=version), version
        assert _refused(400, _say, vault, ada, seen="0.42.0", dismissed=version), "one unknown keeps neither"
    assert _refused(400, _say, vault, ada) == "Say which version was seen or dismissed."
    assert _stored(vault, ada) == {TOUR: _z(BEFORE)}
    for bad in ({"seen": 41}, {"seen": ["0.41.0"]}, {"seen": "0.41.0", "theme": "dark"}):
        with pytest.raises(ValidationError):
            routes.WhatsNewSeen(**bad)
    # The running version is known also when the file has no entry for it.
    _run(vault, "0.42.7")
    assert _say(vault, ada, seen="0.42.7")["seen"] == "0.42.7"


def test_the_later_version_stays_and_the_other_preferences_with_it(vault):
    ada = _somebody(vault, preferences={"theme": "dark", TOUR: _z(BEFORE)})
    assert _say(vault, ada, seen="0.42.0", dismissed="0.41.0") == {"seen": "0.42.0", "dismissed": "0.41.0"}
    assert _say(vault, ada, seen="0.41.0") == {"seen": "0.42.0", "dismissed": "0.41.0"}, "a tab left open since then"
    assert _say(vault, ada, dismissed="0.42.0") == {"seen": "0.42.0", "dismissed": "0.42.0"}
    assert _say(vault, ada, dismissed="0.41.0") == {"seen": "0.42.0", "dismissed": "0.42.0"}
    assert _stored(vault, ada) == {"theme": "dark", TOUR: _z(BEFORE), whats_new.SEEN: "0.42.0",
                                   whats_new.DISMISSED: "0.42.0"}
    assert whats_new.later("0.9.0", "0.10.0") == "0.10.0", "compared as numbers"
    assert (whats_new.later(None, "0.9.0"), whats_new.later("x", None)) == ("0.9.0", None)


def test_an_account_without_preferences_gets_its_row_and_nobody_elses_is_touched(vault):
    ada, bob = _somebody(vault, preferences={}), _somebody(vault, "bob")
    _say(vault, ada, seen="0.42.0")
    assert _stored(vault, ada) == {whats_new.SEEN: "0.42.0"}
    assert _stored(vault, bob) == {TOUR: _z(BEFORE)} and _told(vault, bob)["dot"] is True


def test_a_row_another_request_made_meanwhile_keeps_what_it_holds(vault):
    ada = _somebody(vault, preferences={})

    def meanwhile(user, db):
        first = db.commit

        def commit():
            db.commit = first
            db.rollback()
            with vault.w.factory() as other:
                other.add(m.UserPreference(user_id=ada, preferences={"theme": "dark"}))
                other.commit()
            raise IntegrityError("INSERT", {}, Exception("duplicate key"))
        db.commit = commit
        return routes.keep_whats_new(routes.WhatsNewSeen(seen="0.42.0"), current_user=user, db=db)
    assert _call(vault, ada, meanwhile) == {"seen": "0.42.0", "dismissed": None}
    assert _stored(vault, ada) == {"theme": "dark", whats_new.SEEN: "0.42.0"}


def test_put_cannot_set_them_and_keeps_them_and_only_a_version_is_read(vault):
    ada = _somebody(vault)
    _say(vault, ada, seen="0.41.0")
    for key in (whats_new.SEEN, whats_new.SEEN_AS_ADMINISTRATOR, whats_new.DISMISSED):
        assert key not in api.PreferencesUpdate.model_fields
        assert api._sanitize_preferences({key: "0.41.0"}) == {key: "0.41.0"}
        for bad in ("0.41", "latest", "0.41.0<b>", 41, None, True):
            assert api._sanitize_preferences({key: bad}) == {}
    asked = api.PreferencesUpdate(theme="light", whats_new_seen="0.42.0")
    _call(vault, ada, lambda u, db: run_coroutine(api.update_my_preferences(asked, current_user=u, db=db)))
    assert _stored(vault, ada) == {TOUR: _z(BEFORE), whats_new.SEEN: "0.41.0", "theme": "light"}


def test_the_route_is_the_accounts_own_on_every_surface_and_adds_no_request(vault):
    found = [r for path, r in served_routes(api.app.router.routes) if path == "/users/me/whats-new"]
    assert [r.methods for r in found] == [{"POST"}]
    assert get_current_user in {d.call for d in found[0].dependant.dependencies}
    assert surfaces.ROUTES["POST /users/me/whats-new"] == surfaces.BOTH
