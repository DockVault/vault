"""The crypto policy settings, offline (app/core/crypto_policy.py).

Ten settings, each registered with the settings registry at level advanced under a step-up of its own, so the panel
lists it and SETTINGS_LOCKED_KEYS can name it or its group, and a value the policy refuses stops the start, naming the
.env line. Two an administrator may raise above .env in the panel; .env alone sets the rest. Their defaults are
what the vault writes today. Each rule reads the suite registry, so a suite or a wrap level added to the registry is
taken with no change to the policy. Nothing reads the settings to choose what to write in
this release: no module imports the policy. The settings are in config.py, documented in .env.example, written and
kept by dockvault.py, and said by its status.
"""
import ast
import copy
import importlib.util
import json
import re
import types
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import crypto_policy as cp  # noqa: E402
from app.core import crypto_suites  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core.config import Settings  # noqa: E402
from test_crypto_suites_new_entry import DUMMY_WRAP  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_FILE = ROOT / "docs" / "crypto-suites.json"

# What each setting is by default, as .env writes it.
ENV_DEFAULTS = {
    cp.ALLOWED_SUITES: "default", cp.PREFERRED_WRAP_SUITE: "p384-v2", cp.MIN_WRAP_SUITE: "p384-v2",
    cp.REQUIRE_PQ_FOR_NEW_VAULTS: "false", cp.REWRAP: "on-unlock", cp.REQUIRED_KEY_SUITES: "default",
    cp.ENVELOPE_KDF_COST: "600000", cp.PQ_EXPERIMENTAL: "off", cp.PQ_VAULT_OPT_IN: "owners-and-admins",
    cp.PROFILE: "default",
}

# The two an administrator may raise in the panel: a number and a switch, the kinds the registry's floor ranks.
RAISED = (cp.REQUIRE_PQ_FOR_NEW_VAULTS, cp.ENVELOPE_KDF_COST)

DUMMY_KEY = {
    "id": "0x0107", "name": "dv-key-dummy-v9", "kind": "key", "status": "allowed",
    "summary": "A key type no build has, added only by a test.",
    "components": [{"role": "kem", "alg": "dummy"}], "source": ["app/core/crypto_suites.py"],
}
DUMMY_LEVEL = {"name": "dummy-v9", "post_quantum": True, "summary": "A wrap level no build has, added by a test.",
               "suites": [DUMMY_WRAP["name"]]}


@pytest.fixture
def env(monkeypatch):
    """The deployment's settings at their defaults, which a test changes; no stored values."""
    settings = Settings.model_construct()
    settings.settings_locked_keys = ""
    monkeypatch.setattr(reg, "_cache", reg._Cache())
    monkeypatch.setattr(reg, "_deployment_settings", lambda: settings)
    for key in cp.KEYS:
        monkeypatch.delenv(key.upper(), raising=False)
    return settings


def _crypto_problems():
    return [p for p in reg.check_contract() if "CRYPTO_" in p or "crypto_" in p]


# What the registry lists as allowed because the web app reads it, and nothing in this release writes.
# The labels of a member row with no version-2 wrap are read and not yet written (no code retires a wrap yet).
READ_AND_NOT_WRITTEN = {"dv-envelope-v1",
                        "dv-sealed-secret-aes256gcm-v1", "dv-fingerprint-sha384", "dv-wrap-direct-none-label",
                        "dv-wrap-teampriv-none-label", "dv-wrap-index-none-label",
                        *crypto_suites.REGISTRY.wrap_level("mlkem1024-p384-v3").suites,
                        *crypto_suites.REGISTRY.wrap_level("note-mlkem1024-p384-v4").suites}


def _refused(key, value) -> str:
    """Why the policy refuses ``value`` of ``key``, given as .env gives it, or ''."""
    spec = reg.spec_for(key)
    why = reg.check_value(spec, reg._from_env(spec, value))
    return why or ""


def _dummy_registry():
    """The shipped registry with a key type, a direct wrap and a post-quantum wrap level no build has."""
    data = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))
    for suite in (DUMMY_KEY, DUMMY_WRAP):
        data["suites"].append(copy.deepcopy(suite))
    data["suites"].sort(key=lambda s: int(s["id"], 16))
    data["wrap_order"].append(copy.deepcopy(DUMMY_LEVEL))
    return crypto_suites.parse_registry(data)


def _dockvault():
    spec = importlib.util.spec_from_file_location("dockvault_crypto_policy", ROOT / "dockvault.py")
    dv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dv)
    return dv


# --------------------------------------------------------------------------- the settings

def test_there_are_ten_and_each_is_registered_lockable_advanced_and_two_raised_in_the_panel(env):
    assert len(cp.KEYS) == 10 and set(cp.KEYS) == set(ENV_DEFAULTS)
    for key in cp.KEYS:
        spec = reg.spec_for(key)
        assert spec is not None, key
        editable, floor = (reg.ADMIN, key) if key in RAISED else (reg.ENV_ONLY, None)
        assert (spec.env, spec.editable, spec.floor, spec.lockable, spec.group) == (key, editable, floor, True,
                                                                                   cp.GROUP), key
        assert spec.step_up == cp.STEP_UP == "admin.crypto_policy.write", key
        assert (spec.level, spec.page, spec.since) == (reg.ADVANCED, reg.MANAGED_PAGE, "0.38.1"), key
        assert spec.label and spec.help, key
        assert reg.check_value(spec, spec.default) is None, key
        assert reg._from_env(spec, Settings.model_fields[key].default) == spec.default, key
        assert reg.resolve(key) == spec.default, key
    assert "app.core.crypto_policy" in reg.SPEC_MODULES and cp.EDITABLE == RAISED
    assert {s.key for s in reg.all_specs() if s.group == cp.GROUP} == set(cp.KEYS)


def test_the_policy_and_the_detectors_arrived_in_the_first_published_release_and_show_as_new_after_0_37(env):
    # 0.38.0 was tagged but not published (docs/upgrade-matrix.json), so the Settings pages say New in 0.38.1. An
    # administrator coming from 0.37.0 still sees both marked new, on 0.38.1 and on the 0.39 line after it.
    from app.core import tripwire

    assert cp.SINCE == tripwire.MODE_SINCE == "0.38.1"
    for current in ("0.38.1", "0.39.0"):
        assert reg.is_new(cp.SINCE, current, "0.37.0") and reg.is_new(tripwire.MODE_SINCE, current, "0.37.0")
        assert reg.is_new(cp.SINCE, current, None)
    assert not reg.is_new(cp.SINCE, "0.40.0", "0.38.1")


def test_the_defaults_are_the_suites_the_vault_writes_today(env):
    r = crypto_suites.REGISTRY
    policy = cp.current()
    assert _crypto_problems() == []
    # Every suite the vault may write today, and nothing it only reads or has reserved.
    assert set(policy.allowed_suites) == {
        s.name for s in r.suites if s.status in ("preferred", "allowed")} - READ_AND_NOT_WRITTEN
    assert {"dv-wrap-direct-p384-gcm-v2", "dv-jwt-hs384"} <= set(policy.allowed_suites)
    assert not {"dv-wrap-direct-p384-aeskw-v1", "dv-wrap-direct-mlkem1024-p384-v3"} & set(policy.allowed_suites)
    assert policy.required_key_suites == ("dv-key-p384",)
    # The wrap level new wraps use, and the floor, are the level of the wraps the vault writes.
    assert policy.preferred_wrap_level == policy.min_wrap_level == "p384-v2"
    written = {s.name for kind in ("wrap-direct", "wrap-team", "wrap-teampriv", "wrap-index", "wrap-linktoken")
               for s in r.preferred(kind)}
    assert set(r.wrap_level("p384-v2").suites) == written
    assert policy.envelope_kdf_cost == 600000 == r.by_name("dv-envkdf-pbkdf2-sha256").params["iterations"]
    assert cp.kdf_writer_floor() == 600000
    assert (policy.require_pq_for_new_vaults, policy.rewrap, policy.pq_experimental) == (False, "on-unlock", "off")
    assert (policy.pq_vault_opt_in, policy.profile) == ("owners-and-admins", "default")
    assert policy.in_effect is False and cp.IN_EFFECT is False
    # This release makes the hybrid key and writes the version-2 envelope; it asks for no other key type, has no
    # signed key bundles, and writes no post-quantum wrap.
    assert (cp.ENVELOPE_V2_WRITER, cp.OTHER_KEY_TYPES_ASKED, cp.SIGNED_KEY_BUNDLES, cp.WRAP_V3_WRITER) == (
        True, False, False, False)


def test_the_default_offers_no_suite_that_no_code_writes():
    """The registry allows a suite some build may write; the report and the panel say what this one may. Each suite
    left out by name is one the registry has; the hybrid key and the version-2 envelope, which this release makes, are
    offered."""
    from app.core import security
    shipped = {s.name: s for s in crypto_suites.REGISTRY.suites}
    assert cp.NO_WRITER <= {name for name, s in shipped.items() if s.status == "allowed"}
    for name in READ_AND_NOT_WRITTEN:
        assert cp._not_written(shipped[name]), name
        assert f"{name} is a " in (cp.allowed_mismatch(ALL_ALLOWED.split(",") + [name]) or ""), name
    # What the two constants stand for, in the code itself.
    assert not security.is_sealed_secret(security.encrypt_secret("a secret"))
    page = (ROOT / "static" / "js" / "ecc_crypto.js").read_text(encoding="utf-8")
    assert "this.PRIV_ENVELOPE_WRITE_V1 = false;" in page
    made = {"dv-key-mlkem1024-p384-cg", "dv-envelope-v2"}
    assert made <= set(cp.default_allowed()) and not cp.NO_WRITER & set(cp.default_allowed())
    for name in made:
        assert cp.allowed_mismatch(ALL_ALLOWED.split(",") + [name]) is None, name


def test_the_report_names_each_setting_its_value_and_where_it_came_from(env, monkeypatch):
    monkeypatch.setenv("CRYPTO_PROFILE", "cnsa2")
    env.crypto_profile = "cnsa2"
    report = cp.report()
    assert report["in_effect"] is False
    assert [row["env"] for row in report["settings"]] == [key.upper() for key in cp.KEYS]
    rows = {row["key"]: row for row in report["settings"]}
    assert (rows[cp.PROFILE]["value"], rows[cp.PROFILE]["source"]) == ("cnsa2", reg.SOURCE_ENV)
    assert (rows[cp.REWRAP]["value"], rows[cp.REWRAP]["source"]) == ("on-unlock", reg.SOURCE_DEFAULT)
    assert report["required_key_suites"] == ["dv-key-p384"]
    assert report["wrap_levels"] == ["p384-v1", "p384-v2", "mlkem1024-p384-v3"]
    assert report["envelope_kdf_floor"] == 600000


# --------------------------------------------------------------------------- each refusal

ALL_ALLOWED = ",".join(s.name for s in crypto_suites.REGISTRY.suites
                       if s.status in ("preferred", "allowed") and s.name not in READ_AND_NOT_WRITTEN)
REFUSED = [
    (cp.ALLOWED_SUITES, "", "names no suite"),
    (cp.ALLOWED_SUITES, "default,dv-jwt-hs256", "default stands alone"),
    (cp.ALLOWED_SUITES, ALL_ALLOWED + ",dv-nothing", "dv-nothing is not a suite of the registry"),
    (cp.ALLOWED_SUITES, "dv-other," + ALL_ALLOWED + ",dv-nothing",
     "crypto_allowed_suites: dv-other, dv-nothing are not suites of the registry"),
    (cp.ALLOWED_SUITES, ALL_ALLOWED + ",dv-jwt-hs384", "names dv-jwt-hs384 twice"),
    (cp.PREFERRED_WRAP_SUITE, "p384-v9", "must name a wrap level of the registry: p384-v1, p384-v2"),
    (cp.MIN_WRAP_SUITE, "P384-V2", "must name a wrap level"),
    (cp.REQUIRE_PQ_FOR_NEW_VAULTS, True, "no post-quantum wrap level is usable"),
    (cp.REWRAP, "admin-run", "cannot be admin-run in this release, which starts no such run: on-unlock or off"),
    (cp.REWRAP, "sometimes", "must be one of off, on-unlock, admin-run"),
    (cp.REQUIRED_KEY_SUITES, "", "names no suite"),
    (cp.REQUIRED_KEY_SUITES, "default,dv-key-p384", "default stands alone"),
    (cp.REQUIRED_KEY_SUITES, "dv-key-p384,dv-key-p384", "names dv-key-p384 twice"),
    (cp.REQUIRED_KEY_SUITES, "dv-key-p384,dv-wrap-direct-p384-gcm-v2", "is not a key type of the registry"),
    (cp.REQUIRED_KEY_SUITES, "dv-key-p384,dv-key-pure-mlkem768", "dv-key-pure-mlkem768 is reserved"),
    (cp.ENVELOPE_KDF_COST, 10_000_001, "must be at most 10000000"),
    (cp.ENVELOPE_KDF_COST, True, "must be a whole number"),
    (cp.PQ_EXPERIMENTAL, "allow", "signed key bundles are not on, and no experimental wrap is written"),
    (cp.PQ_EXPERIMENTAL, "on", "must be one of off, allow"),
    (cp.PQ_VAULT_OPT_IN, "everyone", "must be one of owners-and-admins, admins-only"),
    (cp.PROFILE, "CNSA2", "must be one of default, cnsa2"),
]


@pytest.mark.parametrize("key,value,why", REFUSED)
def test_each_refusal_is_said_in_plain_words_and_stops_the_start_naming_the_env_line(env, key, value, why):
    assert why in _refused(key, value), _refused(key, value)
    setattr(env, key, value)
    problems = _crypto_problems()
    assert [p for p in problems if p.startswith(f"{key.upper()} is not valid (") and why in p], problems
    # The value in force stays the default until .env is fixed; the server does not start meanwhile.
    assert reg.deployment_value(reg.spec_for(key), env)[0] == reg.spec_for(key).default
    with pytest.raises(reg.SettingsContractError, match=key.upper()):
        reg.start(session_factory=lambda: pytest.fail("the start went past the contract"), load_now=False)


ACCEPTED = [
    (cp.ALLOWED_SUITES, ALL_ALLOWED), (cp.ALLOWED_SUITES, ALL_ALLOWED.replace(",dv-jwt-hs384", "")),
    (cp.MIN_WRAP_SUITE, "p384-v1"), (cp.REQUIRE_PQ_FOR_NEW_VAULTS, False), (cp.REQUIRED_KEY_SUITES, "dv-key-p384"),
    (cp.ENVELOPE_KDF_COST, 600000), (cp.ENVELOPE_KDF_COST, 10_000_000), (cp.PQ_VAULT_OPT_IN, "admins-only"),
    (cp.PROFILE, "cnsa2"), (cp.REWRAP, "on-unlock"), (cp.REWRAP, "off"),
]


@pytest.mark.parametrize("key,value", ACCEPTED)
def test_a_value_the_policy_takes_starts(env, key, value):
    """The control for the refusals: the same checks take a valid value of each kind."""
    assert _refused(key, value) == ""
    setattr(env, key, value)
    assert _crypto_problems() == []


# Values valid on their own that do not match this build's registry: said at the start, refused only once the policy
# is in effect (a later release's registry must not stop an upgrade over a setting that changes nothing).
MISMATCHED = [
    (cp.ALLOWED_SUITES, ALL_ALLOWED + ",dv-wrap-direct-p384-aeskw-v1",
     "dv-wrap-direct-p384-aeskw-v1 is legacy-read-only"),
    (cp.ALLOWED_SUITES, ALL_ALLOWED + ",dv-wrap-direct-mlkem1024-p384-v3",
     "dv-wrap-direct-mlkem1024-p384-v3 is a wrap this release reads and does not write"),
    (cp.ALLOWED_SUITES, ALL_ALLOWED + ",dv-envelope-v1", "dv-envelope-v1 is a format this release does not write"),
    (cp.ALLOWED_SUITES, ALL_ALLOWED.replace("dv-jwt-hs256,", ""), "leaves out dv-jwt-hs256"),
    (cp.PREFERRED_WRAP_SUITE, "p384-v1", "holds dv-wrap-direct-default-label, which is legacy-read-only"),
    (cp.PREFERRED_WRAP_SUITE, "mlkem1024-p384-v3",
     "holds dv-wrap-direct-mlkem1024-p384-v3, which is a wrap this release reads and does not write"),
    (cp.ENVELOPE_KDF_COST, 599999, "must be at least 600000, the registry's floor"),
]


@pytest.mark.parametrize("key,value,why", MISMATCHED)
def test_a_value_that_no_longer_matches_the_registry_is_said_at_the_start_and_refused_only_in_effect(
        env, monkeypatch, key, value, why):
    spec = reg.spec_for(key)
    setattr(env, key, value)
    if key == cp.PREFERRED_WRAP_SUITE:
        env.crypto_min_wrap_suite = value                               # the floor never above the preferred level
    assert _refused(key, value) == "" and _crypto_problems() == []
    assert [n for n in reg.notices(env) if why in n and "reported only" in n], reg.notices(env)
    assert [m for m in cp.mismatches({key: reg._from_env(spec, value)}) if why in m]
    monkeypatch.setattr(cp, "IN_EFFECT", True)
    assert why in _refused(key, value)
    assert [p for p in _crypto_problems() if p.startswith(f"{key.upper()} is not valid (") and why in p]
    assert reg.notices(env) == []


def test_an_explicit_list_that_leaves_out_a_suite_this_build_writes_names_the_suite_and_the_env_line(env):
    """An upgrade whose build writes a suite an explicit list leaves out says so at the start, and what to add where;
    it starts."""
    env.crypto_allowed_suites = ALL_ALLOWED.replace("dv-jwt-hs256,", "")
    assert _crypto_problems() == []
    assert reg.notices(env) == [
        "crypto_allowed_suites leaves out dv-jwt-hs256, which this build writes for session-token: a writer would "
        "have no suite of its own to choose. Add dv-jwt-hs256 to CRYPTO_ALLOWED_SUITES in .env, or set it to default "
        "(reported only in this release: beside calls, nothing reads it yet)"]


NOTE_AND_EVENT_SUITES = (
    "dv-wrap-note-p384-gcm-v4", "dv-wrap-notelink-p384-gcm-v4", "dv-wrap-event-p384-gcm-v4",
    "dv-wrap-answer-p384-gcm-v4", "dv-wrap-book-p384-gcm-v4", "dv-wrap-roster-p384-gcm-v4",
    "dv-wrap-notecopy-p384-gcm-v4", "dv-seal-item-key-v1")


def test_a_list_from_before_notes_and_events_were_encrypted_names_all_that_is_missing_at_once(env):
    """One start, one change of .env. It said one name a start, eight starts after an update to this release.
    Mutation: only the first name: caught."""
    new = NOTE_AND_EVENT_SUITES
    before = [name for name in ALL_ALLOWED.split(",") if name not in new]
    env.crypto_allowed_suites = ",".join(before)
    assert _crypto_problems() == []
    assert reg.notices(env) == [
        f"crypto_allowed_suites leaves out {', '.join(new)}, which this build writes for wrap-note, wrap-notelink, "
        "wrap-event, wrap-answer, wrap-book, wrap-roster, wrap-notecopy, field-seal: a writer would have no suite of its "
        "own to choose. Add them to CRYPTO_ALLOWED_SUITES in .env, or set it to default (reported only in this release: "
        "beside calls, nothing reads it yet)"]
    env.crypto_allowed_suites = ",".join([*before, *new])
    assert reg.notices(env) == []


def test_two_missing_suites_for_one_thing_name_that_thing_once(env):
    """Mutation: it is named for each of them: caught."""
    gone = ("dv-proof-key-change-v1", "dv-proof-registration-v1")
    env.crypto_allowed_suites = ",".join(name for name in ALL_ALLOWED.split(",") if name not in gone)
    [said] = reg.notices(env)
    assert said.startswith("crypto_allowed_suites leaves out ")
    assert all(name in said for name in gone) and "which this build writes for proof: a writer" in said


def test_names_that_do_not_belong_and_names_that_are_missing_are_said_together(env):
    env.crypto_allowed_suites = ("dv-envelope-v1," + ALL_ALLOWED.replace("dv-jwt-hs256,", "")
                                 + ",dv-wrap-direct-p384-aeskw-v1")
    [said] = reg.notices(env)
    assert said.startswith(
        "crypto_allowed_suites: dv-envelope-v1 is a format this release does not write, dv-wrap-direct-p384-aeskw-v1 "
        "is legacy-read-only, and only a preferred or allowed suite may be written. crypto_allowed_suites leaves out "
        "dv-jwt-hs256, which this build writes for session-token: ")


CALL_SUITES = ("dv-key-mlkem1024-p384-cg", "dv-call-half-mlkem1024-p384-v1", "dv-call-secret-sha384-gcm-v1",
               "dv-call-frame-sframe-gcm-v1", "dv-call-check-sha384-v1")


def test_what_a_call_is_encrypted_with_is_read_from_the_registry_and_allowed_by_default(env):
    assert cp.call_suites() == CALL_SUITES
    assert cp.calls_allowed() and cp.calls_problem(["default"]) is None
    env.crypto_allowed_suites = ALL_ALLOWED
    assert cp.calls_allowed() and reg.notices(env) == [] and cp.mismatches() == []


@pytest.mark.parametrize("name", CALL_SUITES)
def test_a_list_that_leaves_out_what_a_call_is_encrypted_with_turns_calls_off_and_says_so_at_the_start(env, name):
    """Whoever may use the chat is refused with a sentence, and the vault starts: calls are off, nothing else is."""
    from app.core import calls, chat
    from app.core import chat_settings as cs

    user = types.SimpleNamespace()
    env.crypto_allowed_suites = ALL_ALLOWED.replace(f"{name},", "", 1)
    assert not cp.calls_allowed() and _crypto_problems() == []
    said = (f"crypto_allowed_suites leaves out {name}, which calls are encrypted with: nobody can make or take a call "
            "on this vault. For calls, add it to CRYPTO_ALLOWED_SUITES in .env, or set it to default")
    assert reg.notices(env) == [said] and cp.report()["mismatches"] == [said]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(chat, "refusal", lambda u: None)
        patch.setattr(cs, "value", lambda key: True)
        assert calls.refusal(user) == calls.CALLS_NOT_ALLOWED
        with pytest.raises(chat.ChatError) as refused:
            calls.require(user)
        assert (refused.value.status, str(refused.value)) == (403, calls.CALLS_NOT_ALLOWED)
        patch.setattr(cp, "IN_EFFECT", True)       # once the policy decides more than calls, this still starts
        assert _crypto_problems() == [] and reg.notices(env) == [said]
        env.crypto_allowed_suites = ALL_ALLOWED
        assert calls.refusal(user) is None


def test_a_list_from_before_calls_were_encrypted_names_all_that_is_missing_at_once(env):
    env.crypto_allowed_suites = ",".join(n for n in ALL_ALLOWED.split(",") if not n.startswith("dv-call-"))
    assert reg.notices(env) == [
        f"crypto_allowed_suites leaves out {', '.join(CALL_SUITES[1:])}, which calls are encrypted with: nobody can "
        "make or take a call on this vault. For calls, add them to CRYPTO_ALLOWED_SUITES in .env, or set it to "
        "default"]


def test_the_env_example_names_what_a_call_needs():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    about = text[text.index("# The suites the vault may write: default"):text.index("# CRYPTO_ALLOWED_SUITES=default")]
    assert [name for name in CALL_SUITES if name not in about] == []


def test_the_env_example_names_what_notes_and_events_brought_and_when_to_take_it_out():
    """The names are those the start asks a list from before 0.43.0 for (above). Mutation: one of them is not named:
    caught."""
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    about = " ".join(text[text.index("# A list written before 0.43.0"):text.index("# CRYPTO_ALLOWED_SUITES=default")]
                     .replace("\n#", " ").split())
    assert re.findall(r"dv-[a-z0-9-]+", about) == list(NOTE_AND_EVENT_SUITES)
    assert "Add them after the update, and take them out again before going back to 0.42.1" in about


def test_a_later_registry_that_adds_a_preferred_suite_or_raises_the_floor_does_not_stop_the_start(env, monkeypatch):
    """Today's explicit values, read by a build whose registry moved on: each said, none refused."""
    env.crypto_allowed_suites = ALL_ALLOWED
    env.crypto_required_key_suites = "dv-key-p384"
    env.crypto_envelope_kdf_cost = 600000
    monkeypatch.setattr(cp, "REGISTRY", _dummy_registry())
    monkeypatch.setattr(cp, "default_key_suites", lambda: ("dv-key-p384", DUMMY_KEY["name"]))
    monkeypatch.setattr(cp, "kdf_writer_floor", lambda: 700000)
    assert _crypto_problems() == []
    said = " ".join(reg.notices(env))
    assert f"leaves out {DUMMY_KEY['name']}" in said and "must be at least 700000" in said
    assert [m for m in cp.report()["mismatches"] if "must be at least 700000" in m]
    monkeypatch.setattr(cp, "IN_EFFECT", True)
    refused = " ".join(_crypto_problems())
    assert f"leaves out {DUMMY_KEY['name']}" in refused and "must be at least 700000" in refused


def test_the_configured_work_factor_default_is_the_registrys_floor():
    """A registry that raises the floor is a change to config.py, .env.example and dockvault.py in the same build."""
    assert Settings.model_fields[cp.ENVELOPE_KDF_COST].default == cp.kdf_writer_floor() == reg.spec_for(
        cp.ENVELOPE_KDF_COST).default


def test_a_floor_above_the_preferred_level_is_refused_together(env):
    env.crypto_min_wrap_suite = "mlkem1024-p384-v3"
    assert _refused(cp.MIN_WRAP_SUITE, "mlkem1024-p384-v3") == ""          # each alone is a level...
    assert _crypto_problems() == ["CRYPTO_MIN_WRAP_SUITE (mlkem1024-p384-v3) is above CRYPTO_PREFERRED_WRAP_SUITE "
                                  "(p384-v2): a writer could write no new wrap"]
    env.crypto_min_wrap_suite = "p384-v2"                                   # ...and at the preferred one it starts
    assert _crypto_problems() == []


def test_with_the_registry_set_aside_the_contract_judges_nothing_and_raises_nothing(env, monkeypatch):
    """A test of another module sets the registry aside (its own specs only): the start's contract still runs."""
    env.crypto_min_wrap_suite = "mlkem1024-p384-v3"
    monkeypatch.setattr(reg, "spec_for", lambda key: None)
    assert cp._contract(env) == []


def test_what_the_web_app_only_reads_is_offered_to_no_writer_until_a_build_writes_it(env, monkeypatch):
    """The registry lists the hybrid wraps as allowed since the web app reads them. A switch that asked for them
    would be saved, shown as on, and change nothing: one constant beside the writer decides, for every rule."""
    level, name = "mlkem1024-p384-v3", "dv-wrap-direct-mlkem1024-p384-v3"
    rules = (cp.pq_level_usable, lambda: name in cp.default_allowed(),
             lambda: cp.preferred_level_mismatch(level) is None,
             lambda: cp.allowed_mismatch(list(dict.fromkeys([*cp.default_allowed(), name]))) is None,
             lambda: cp.require_pq_problem(True) is None, lambda: cp.require_pq_unavailable() is None)
    assert [rule() for rule in rules] == [False] * 6
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    assert [rule() for rule in rules] == [True] * 6


def test_the_wraps_of_notes_are_no_vaults_level_and_wait_for_a_writer_of_their_own(env, monkeypatch):
    """Turning on the vaults' hybrid writer says nothing of a note's, and a note's unwritten wraps never keep a vault
    from a post-quantum level. Mutations: the notes' suites in a vault's level, or one constant for both writers."""
    levels = ("note-p384-v4", "note-mlkem1024-p384-v4", "note-copy-p384-v4", "calendar-p384-v4")
    hybrid = set(crypto_suites.REGISTRY.wrap_level(levels[1]).suites)
    assert cp.wrap_levels() == ("p384-v1", "p384-v2", "mlkem1024-p384-v3")
    for name in levels:
        assert _refused(cp.PREFERRED_WRAP_SUITE, name) and _refused(cp.MIN_WRAP_SUITE, name)
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    assert cp.pq_level_usable() and cp.preferred_level_mismatch("mlkem1024-p384-v3") is None
    assert not hybrid & set(cp.default_allowed())
    monkeypatch.setattr(cp, "NOTE_HYBRID_WRITER", True)
    assert hybrid <= set(cp.default_allowed())
    copy = "dv-wrap-notecopy-p384-gcm-v4"
    assert copy in cp.default_allowed()                             # the notes page writes it
    monkeypatch.setattr(cp, "NOTE_COPY_WRITER", False)
    assert copy not in cp.default_allowed()
    calendar = set(crypto_suites.REGISTRY.wrap_level(levels[3]).suites)
    assert len(calendar) == 4 and calendar <= set(cp.default_allowed())            # the calendar's page writes them
    monkeypatch.setattr(cp, "CALENDAR_WRITER", False)
    assert not calendar & set(cp.default_allowed())
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", False)
    assert not cp.pq_level_usable()


def test_a_post_quantum_level_is_usable_only_with_every_suite_of_it(env, monkeypatch):
    """A vault would otherwise get direct wraps of the level and find no way to write a link's."""
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    data = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))
    [level] = [entry for entry in data["wrap_order"] if entry["name"] == "mlkem1024-p384-v3"]
    assert len(level["suites"]) > 1
    for name in level["suites"]:
        changed = copy.deepcopy(data)
        [suite] = [s for s in changed["suites"] if s["name"] == name]
        suite["status"] = "legacy-read-only"
        monkeypatch.setattr(cp, "REGISTRY", crypto_suites.parse_registry(changed))
        assert not cp.pq_level_usable(), name


def test_the_panel_says_of_the_allowed_suites_what_this_release_may_write():
    """Not more: a list that promised the post-quantum suites would be read as if they were in use."""
    said = reg.spec_for(cp.ALLOWED_SUITES).help
    assert said == ("default: every suite of the registry this release may write. A list that leaves out a suite calls "
                    "are encrypted with turns calls off. For everything else it is recorded and reported only in this "
                    "release: it takes effect with the post-quantum writer.")


def test_the_post_quantum_switch_waits_for_signed_key_bundles_and_the_wraps_writer(env, monkeypatch):
    """The envelope's writer being on lets nobody turn the experimental wraps on: the refusal names what is missing."""
    assert _refused(cp.PQ_EXPERIMENTAL, "allow") == (
        f"{cp.PQ_EXPERIMENTAL} cannot be allow in this release: signed key bundles are not on, and no experimental "
        "wrap is written")
    for writer, bundles, wraps in ((True, True, False), (True, False, True), (False, True, True)):
        monkeypatch.setattr(cp, "ENVELOPE_V2_WRITER", writer)
        monkeypatch.setattr(cp, "SIGNED_KEY_BUNDLES", bundles)
        monkeypatch.setattr(cp, "WRAP_V3_WRITER", wraps)
        assert "signed key bundles" in _refused(cp.PQ_EXPERIMENTAL, "allow")
    monkeypatch.setattr(cp, "ENVELOPE_V2_WRITER", True)
    monkeypatch.setattr(cp, "SIGNED_KEY_BUNDLES", True)
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    assert _refused(cp.PQ_EXPERIMENTAL, "allow") == ""


# --------------------------------------------------------------------------- a suite no build has

def test_a_suite_and_a_wrap_level_added_to_the_registry_are_taken_with_no_change_to_the_policy(env, monkeypatch):
    source = (ROOT / "app" / "core" / "crypto_policy.py").read_bytes()
    monkeypatch.setattr(cp, "REGISTRY", _dummy_registry())
    # A build that does not write them offers neither, whatever the registry lets it read.
    assert not {DUMMY_WRAP["name"], DUMMY_KEY["name"]} & set(cp.default_allowed())
    assert not cp.pq_level_usable()
    monkeypatch.setattr(cp, "WRAP_V3_WRITER", True)
    # One that writes the wraps allows the new one by default, and by name.
    assert DUMMY_WRAP["name"] in cp.default_allowed() and DUMMY_KEY["name"] not in cp.default_allowed()
    assert _refused(cp.ALLOWED_SUITES, ",".join(cp.default_allowed())) == ""
    # The new level ranks above the levels before it, and writers may choose it: every suite of it is allowed.
    assert cp.wrap_levels()[-1] == "dummy-v9"
    assert _refused(cp.PREFERRED_WRAP_SUITE, "dummy-v9") == ""
    env.crypto_preferred_wrap_suite = env.crypto_min_wrap_suite = "dummy-v9"
    assert _crypto_problems() == []
    # It is post-quantum and usable, so new vaults may require post-quantum wraps.
    assert cp.pq_level_usable() and _refused(cp.REQUIRE_PQ_FOR_NEW_VAULTS, True) == ""
    # An allowed list without its suite leaves the preferred level with a suite no writer may write.
    env.crypto_allowed_suites = ",".join(n for n in cp.default_allowed() if n != DUMMY_WRAP["name"])
    assert _crypto_problems() == []
    together = (f"CRYPTO_PREFERRED_WRAP_SUITE (dummy-v9) holds {DUMMY_WRAP['name']}, which CRYPTO_ALLOWED_SUITES "
                "does not allow")
    assert [n for n in reg.notices(env) if n.startswith(together)]
    monkeypatch.setattr(cp, "IN_EFFECT", True)
    assert together in _crypto_problems()
    monkeypatch.setattr(cp, "IN_EFFECT", False)
    # A new key type is not asked for while the release asks for no other key type, and is taken once it does; the
    # browser's code does not make it, so it is not offered.
    both = f"dv-key-p384,{DUMMY_KEY['name']}"
    assert "asks no key type but those every member holds" in _refused(cp.REQUIRED_KEY_SUITES, both)
    assert "leaves out dv-key-p384" in cp.key_suites_mismatch([DUMMY_KEY["name"]])
    monkeypatch.setattr(cp, "OTHER_KEY_TYPES_ASKED", True)
    assert _refused(cp.REQUIRED_KEY_SUITES, both) == "" and DUMMY_KEY["name"] not in cp.default_allowed()
    assert (ROOT / "app" / "core" / "crypto_policy.py").read_bytes() == source


# --------------------------------------------------------------------------- read and reported only

def _imports_of_the_policy(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name == "app.core.crypto_policy" for a in node.names):
            yield node.lineno
        elif isinstance(node, ast.ImportFrom) and (
                node.module == "app.core.crypto_policy"
                or (node.module == "app.core" and any(a.name == "crypto_policy" for a in node.names))):
            yield node.lineno


# The modules that read the policy to choose what to write, and what each reads: a person's first post-quantum key
# is refused unless CRYPTO_REWRAP sets first keys up (rewrap design, section 5); and nobody calls where the list of
# suites leaves out one a call is encrypted with.
READERS = {"app/services/hybrid_keys.py", "app/core/calls.py"}
# The one that only passes on what the policy says: to the host, before it goes back to an older release.
SAYS = {"app/core/host_compliance.py"}


def test_only_the_listed_modules_read_the_policy_to_choose_what_to_write():
    """The settings registry loads the module by name; only a writer listed in READERS imports it. A writer that
    reads it belongs to the release that makes its setting take effect."""
    found = {p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "app").rglob("*.py"))
             if "__pycache__" not in p.parts and list(_imports_of_the_policy(p))}
    assert found == READERS | SAYS, found
    said = (ROOT / "app/core/host_compliance.py").read_text(encoding="utf-8")
    assert said.count("crypto_policy.") == said.count("crypto_policy.stops_going_back(target)") == 1
    reads = (ROOT / "app/services/hybrid_keys.py").read_text(encoding="utf-8")
    assert "crypto_policy.REWRAP" in reads and reads.count("crypto_policy.") == 1
    calls = (ROOT / "app/core/calls.py").read_text(encoding="utf-8")
    assert "crypto_policy.calls_allowed()" in calls and calls.count("crypto_policy.") == 1
    probe = ROOT / "tests" / "test_crypto_policy.py"
    assert list(_imports_of_the_policy(probe)), "the scan sees an import of the policy"


def test_the_way_back_says_what_goes_with_the_names_taken_out(env):
    """Without a call's names there are no calls. A receipt's name alone takes no call with it."""
    def said(names):
        env.crypto_allowed_suites = names
        return cp.stops_going_back("0.41.0")["undo"]

    calls = [name for name in cp.new_suites("0.42.0") if name in cp.call_suites()]
    others = [name for name in cp.new_suites("0.42.0") if name not in cp.call_suites()]
    assert calls and others
    for name in calls:
        assert said(name).endswith("once. Until you go back, nobody can make a call without it.")
    assert said(",".join(others)).endswith("start once.")
    assert "nobody can make a call" in said(",".join(calls + others))


# --------------------------------------------------------------------------- config, .env.example, dockvault.py

def test_the_settings_are_configured_documented_and_written_and_kept_by_the_tool(monkeypatch):
    dv = _dockvault()
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert {f for f in Settings.model_fields if f.startswith("crypto_")} == set(cp.KEYS)
    assert [cfg for cfg, _name, _default in dv.CRYPTO_ENV_KEYS] == list(cp.KEYS)
    for cfg, name, default in dv.CRYPTO_ENV_KEYS:
        assert name == cfg.upper()
        field_default = Settings.model_fields[cfg].default
        assert default == ENV_DEFAULTS[cfg] == (str(field_default).lower() if isinstance(field_default, bool)
                                                else str(field_default)), cfg
        assert example.count(f"\n# {name}={default}\n") == 1, name
    given = {"CRYPTO_PROFILE": "cnsa2", "CRYPTO_MIN_WRAP_SUITE": "p384-v1", "CRYPTO_ENVELOPE_KDF_COST": "900000",
             "CRYPTO_PQ_VAULT_OPT_IN": "admins-only"}
    lines = dv.build_env_lines({**dv.new_set_config(given, "prefix-1", "dep-1"), "server_name": "localhost"})
    written = dv.parse_env("\n".join(lines))
    assert {k: written.get(k) for k in given} == given
    names = {name for _cfg, name, _default in dv.CRYPTO_ENV_KEYS}
    assert not [k for k in names if k in written and k not in given]
    for kept in ({}, {name: default for _cfg, name, default in dv.CRYPTO_ENV_KEYS}):
        plain = dv.build_env_lines({**dv.new_set_config(kept, "prefix-1", "dep-1"), "server_name": "localhost"})
        assert not [line for line in plain if line.split("=")[0] in names]


def test_the_env_example_says_they_take_effect_with_the_post_quantum_writer():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    section = example[example.index("# Crypto policy."):]
    assert "They take effect with the post-quantum writer" in section
    assert "none of them changes what the vault writes" in section


def test_the_way_to_keep_every_key_is_said_alike_where_an_operator_reads_it_and_is_what_the_code_does():
    """on-unlock is the default and is the value that sets first keys up, after a wait of 30 days; off is taken and
    sets none up; admin-run is refused. The notes and .env.example say so, with the same way to keep every key, and
    never that going back needs no restore. Mutation: the default back to off, off refused, admin-run taken, the
    sentence dropped from either text: caught."""
    from datetime import timedelta
    from app.services import hybrid_keys
    assert Settings.model_fields["crypto_rewrap"].default == reg.spec_for(cp.REWRAP).default == "on-unlock"
    assert hybrid_keys.FIRST_KEYS_SETTING == "on-unlock" and hybrid_keys.WAIT == timedelta(days=30)
    assert _refused(cp.REWRAP, "off") == "" and _refused(cp.REWRAP, "admin-run") != ""
    notes = " ".join((ROOT / "docs" / "release-notes" / "0.41.0.md").read_text(encoding="utf-8").split())
    before = notes[notes.index("### Before you upgrade"):notes.index("### The session cookie")]
    assert ("To keep every key as it is, put `CRYPTO_REWRAP=off` into `.env` before the update** (0.40.0 knows the "
            "setting). Then nobody gets a post-quantum key, and none stands in the way of going back to 0.40.0. Take "
            "the line out later to begin. A key somebody already has stays.") in before
    assert "once 30 days have passed since this release first saw them open their key" in before
    assert ("`on-unlock` is the default" in notes and "`off` makes none" in notes
            and "`admin-run` is refused in this release" in notes)
    assert "needs no restore" not in notes
    example = " ".join(line.lstrip("#").strip() for line in
                       (ROOT / ".env.example").read_text(encoding="utf-8").splitlines() if line.startswith("#"))
    assert ("To keep every key as it is, put CRYPTO_REWRAP=off here before the update (0.40.0 knows the setting): "
            "then none stands in the way of going back to 0.40.0. Take the line out later to begin.") in example
    assert "on-unlock, the default" in example and "off: nobody gets one" in example
    assert "admin-run is refused in this release" in example and "no re-wrap job" not in example


def test_a_value_below_the_floor_starts_with_a_warning_as_the_env_example_says(env, monkeypatch):
    """.env.example said a work factor below the floor, or a suite list leaving out a suite the vault writes, is
    refused; in this release each starts, with a warning, and is refused only once the policy takes effect."""
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    section = example[example.index("# Crypto policy."):example.index("# CRYPTO_PROFILE=")]
    said_there = " ".join(line.lstrip("#").strip() for line in section.splitlines())
    assert ("A lower value is warned about at the start in this release, and refused once the policy takes effect"
            in said_there)
    assert ("one that leaves one out is warned about at the start in this release, and refused once the policy "
            "takes effect" in said_there)
    for promise in ("A list must keep every suite", "never below the registry's floor"):
        assert promise not in said_there
    assert "warned about in this release" in reg.spec_for(cp.ENVELOPE_KDF_COST).help

    def no_database():
        raise RuntimeError("no database in this test")

    for key, value, why in ((cp.ENVELOPE_KDF_COST, 599999, "must be at least 600000"),
                            (cp.ALLOWED_SUITES, ALL_ALLOWED.replace("dv-jwt-hs256,", ""), "leaves out dv-jwt-hs256")):
        monkeypatch.setattr(cp, "IN_EFFECT", False)
        setattr(env, key, reg._from_env(reg.spec_for(key), value))
        said = []
        monkeypatch.setattr(reg, "_say", said.append)
        monkeypatch.setattr(reg, "_refresher", None)
        thread = reg.start(session_factory=no_database, load_now=False)        # it starts...
        reg.stop()
        thread.join(10)
        assert [s for s in said if s.startswith("Warning: ") and why in s], said     # ...and warns
        monkeypatch.setattr(cp, "IN_EFFECT", True)
        monkeypatch.setattr(reg, "_refresher", None)
        with pytest.raises(reg.SettingsContractError, match=key.upper()):
            reg.start(session_factory=no_database, load_now=False)
        setattr(env, key, reg.spec_for(key).default)


def _status(monkeypatch, tmp_path, dv, env):
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a)))
    tool = dv.DockVault.__new__(dv.DockVault)
    tool.pal = types.SimpleNamespace(paint=lambda text, colour=None: "%s|%s" % (colour, text))
    tool.root = str(tmp_path)
    (tmp_path / ".env").write_text("COMPOSE_PROFILES=combined\n", encoding="utf-8")
    monkeypatch.setattr(tool, "_load_env", lambda: dict(env, ALLOWED_HOSTS="vault.example.com"))
    monkeypatch.setattr(tool, "_run_dc", lambda *a, **k: None)
    monkeypatch.setattr(tool, "_passkey_addresses", lambda: None)
    monkeypatch.setattr(dv, "cert_self_issued", lambda path: False)
    monkeypatch.setattr(dv, "docker_available", lambda: (True, ""))
    tool._print_status("combined")
    return [line.split("|", 1) for line in printed if "|" in line and "Crypto policy" in line]


def test_status_says_nothing_of_the_policy_when_env_sets_none_of_it(monkeypatch, tmp_path):
    assert _status(monkeypatch, tmp_path, _dockvault(), {}) == []


def test_status_says_which_lines_env_sets_and_that_they_are_reported_only(monkeypatch, tmp_path):
    """CRYPTO_REWRAP is read in this release; the others are reported only."""
    dv = _dockvault()
    lines = _status(monkeypatch, tmp_path, dv, {"CRYPTO_PROFILE": "cnsa2", "CRYPTO_REWRAP": "off"})
    assert lines == [["grey", "  Crypto policy: set in .env: CRYPTO_REWRAP=off, CRYPTO_PROFILE=cnsa2. CRYPTO_REWRAP "
                              "takes effect in this release. Checked and reported only in this release, to take "
                              "effect with the post-quantum writer: CRYPTO_PROFILE."]]
    assert _status(monkeypatch, tmp_path, dv, {"CRYPTO_REWRAP": "on-unlock"}) == [
        ["grey", "  Crypto policy: set in .env: CRYPTO_REWRAP=on-unlock. CRYPTO_REWRAP takes effect in this release."]]
    assert _status(monkeypatch, tmp_path, dv, {"CRYPTO_PROFILE": "cnsa2"}) == [
        ["grey", "  Crypto policy: set in .env: CRYPTO_PROFILE=cnsa2. Checked and reported only in this release, to "
                 "take effect with the post-quantum writer: CRYPTO_PROFILE."]]


def test_status_says_what_a_list_of_suites_means_for_calls(monkeypatch, tmp_path):
    dv = _dockvault()
    [(colour, line)] = _status(monkeypatch, tmp_path, dv, {"CRYPTO_ALLOWED_SUITES": "dv-key-p384"})
    assert colour == "grey" and ("CRYPTO_ALLOWED_SUITES takes effect for calls: a list that leaves out what calls are "
                                 "encrypted with turns them off") in line
    assert "For everything else it is checked only." in line and "Checked and reported only" not in line
    [(_, line)] = _status(monkeypatch, tmp_path, dv, {"CRYPTO_ALLOWED_SUITES": "default"})
    assert "for calls" not in line


def test_status_says_in_red_a_switch_the_vault_refuses_to_start_with(monkeypatch, tmp_path):
    lines = _status(monkeypatch, tmp_path, _dockvault(), {"CRYPTO_REWRAP": "admin-run"})
    assert lines[0] == ["red", "  Crypto policy: CRYPTO_REWRAP=admin-run in .env is not a value this release takes "
                               "(on-unlock, off): the vault refuses to start with it."]
    assert lines[1][0] == "grey" and len(lines) == 2


@pytest.mark.parametrize("name", sorted(_dockvault().CRYPTO_STATUS_CHOICES))
def test_the_switch_values_status_takes_are_the_ones_the_vault_starts_with(name):
    dv = _dockvault()
    key = name.lower()
    spec = reg.spec_for(key)
    candidates = {"", "x", "Off", "off", "true", "false", "False", "0", "1", "yes", "no", *map(str, spec.choices)}
    for raw in sorted(candidates):
        said_red = any(colour == "red" for _text, colour in dv.crypto_policy_status_lines({name: raw}))
        if spec.kind == "bool":
            try:
                value = Settings(**{key: raw}).model_dump()[key]
            except Exception:
                value = None
            vault_takes = value is not None and _refused(key, value) == ""
        else:
            vault_takes = _refused(key, raw) == ""
        assert said_red == (not vault_takes), (name, raw)


def test_status_prints_each_crypto_value_from_env_cleaned_for_the_terminal():
    dv = _dockvault()
    hostile = "cnsa2\x1b]0;owned\x07\x1b[2J\x9b2J"
    lines = dv.crypto_policy_status_lines({"CRYPTO_PROFILE": hostile, "CRYPTO_ALLOWED_SUITES": "a\x1b[31mb"})
    said = "".join(text for text, _colour in lines)
    assert lines and not [c for c in ("\x1b", "\x07", "\x9b") if c in said] and "owned" not in said
    assert "CRYPTO_PROFILE=cnsa2" in said and "CRYPTO_ALLOWED_SUITES=ab" in said


def test_the_tool_writes_and_keeps_the_crypto_lines_after_the_ones_before_them():
    """Appended at the end: the crypto lines come after every line the tool wrote before them, and the kept values
    after every value a fresh volume set kept before them."""
    dv = _dockvault()
    given = {"CRYPTO_PROFILE": "cnsa2", "SSO_CA_BUNDLE": "/x.pem"}
    cfg = dv.new_set_config(given, "prefix-1", "dep-1")
    keys = list(cfg)
    assert keys.index("sso_ca_bundle") < min(keys.index(k) for k in cp.KEYS)
    assert keys[-len(cp.KEYS):] == list(cp.KEYS)
    lines = dv.build_env_lines({**cfg, "server_name": "localhost"})
    names = [line.split("=")[0] for line in lines if "=" in line and not line.startswith("#")]
    assert names.index("AUDIT_CHAIN_KEY") < names.index("CRYPTO_PROFILE")
