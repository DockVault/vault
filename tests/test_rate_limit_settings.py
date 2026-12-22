"""Pure contracts for the rate-limit override registry: fail-safe resolution, bounds, the
deployment-value-is-read-only convention, and the lockout `0 = permanent` edge case."""
import pytest

from app.core import rate_limit_settings as rls
from app.core.rate_limiter import (API_RATE_LIMIT_CLASSES, API_RATE_LIMIT_SAVED_MIN, RateLimitRule,
                                   resolve_api_rate_limit_policy)

pytestmark = pytest.mark.unit


def test_absent_or_bad_override_falls_back_to_deployment_default():
    # No blob -> deployment default; a bad/oob/bool override -> deployment default too.
    key = "rate_limit_vault_attempts"
    d = rls.deployment_default(key)
    assert rls.resolve(key, None) == d
    assert rls.resolve(key, {}) == d
    assert rls.resolve(key, {key: 0}) == d          # 0 = clear -> deployment
    assert rls.resolve(key, {key: -5}) == d         # negative -> deployment (never opens the gate)
    assert rls.resolve(key, {key: True}) == d       # bool -> deployment (must not coerce to 1)
    assert rls.resolve(key, {key: "9"}) == d        # string -> deployment
    assert rls.resolve(key, {key: 10**9}) == d      # above ceiling -> deployment
    # A valid, in-bounds override is honoured.
    assert rls.resolve(key, {key: 7}) == 7


def test_a_bad_override_can_never_disable_a_limit():
    # The crux: whatever garbage is stored, the effective value stays a real, positive limit.
    for bad in (0, -1, None, True, False, "x", 10**12, 2.5):
        blob = {"rate_limit_login_attempts": 999999999}  # unrelated key
        eff = rls.resolve("max_login_attempts", {"max_login_attempts": bad})
        assert eff >= 1


def test_validate_override_bounds_and_sentinel():
    # 0 is always accepted (clear the override).
    rls.validate_override("rate_limit_vault_attempts", 0)
    # A valid in-bounds value is accepted.
    rls.validate_override("rate_limit_vault_attempts", 5)
    # Bool / non-int / negative / over-ceiling are refused.
    for bad in (True, 2.0, "5", -1):
        with pytest.raises(ValueError):
            rls.validate_override("rate_limit_vault_attempts", bad)
    with pytest.raises(ValueError):
        rls.validate_override("rate_limit_vault_attempts", rls._BY_KEY["rate_limit_vault_attempts"].maximum + 1)
    # An unknown key is refused (never silently written).
    with pytest.raises(ValueError):
        rls.validate_override("rate_limit_api_enabled", 1)
    with pytest.raises(ValueError):
        rls.validate_override("not_a_limit", 1)


def test_lockout_zero_deployment_is_preserved_but_custom_zero_is_the_sentinel(monkeypatch):
    # A deployment account_lockout_minutes of 0 means "locks are permanent" — it must NOT be clamped
    # up to the custom minimum of 1.
    monkeypatch.setattr(rls.settings, "account_lockout_minutes", 0, raising=False)
    assert rls.deployment_default("lockout_duration") == 0
    assert rls.resolve("lockout_duration", None) == 0
    assert rls.resolve("lockout_duration", {"lockout_duration": 0}) == 0   # custom 0 -> deployment (0)
    # A positive custom sets a real TTL.
    assert rls.resolve("lockout_duration", {"lockout_duration": 30}) == 30


def test_describe_all_shape_and_readonly_deployment():
    rows = rls.describe_all({"rate_limit_vault_attempts": 9})
    by_key = {r["key"]: r for r in rows}
    # Every registry key is present with the full shape.
    assert set(by_key) == set(rls.OVERRIDE_KEYS)
    r = by_key["rate_limit_vault_attempts"]
    assert set(r) >= {"key", "group", "label", "description", "when", "unit",
                      "min", "max", "deployment", "custom", "effective"}
    assert r["custom"] == 9 and r["effective"] == 9
    assert r["deployment"] == rls.deployment_default("rate_limit_vault_attempts")
    # A key with no override reports custom None and effective == deployment.
    r2 = by_key["rate_limit_sftp_key_attempts"]
    assert r2["custom"] is None
    assert r2["effective"] == r2["deployment"]
    # Groups cover the extension surface the auditor asked for.
    assert {row["group"] for row in rows} >= {"login", "vault", "sftp", "api"}


CLASSES = sorted(API_RATE_LIMIT_CLASSES)
# What one minute of an administrator's work asked for in a browser, by class (the figures in rate_limiter.py): the
# page before signing in, the sign-in with a code, Settings opened and a limit saved.
ONE_REPAIR = {"default": 4 + 41 + 13 + 2, "auth": 1 + 4, "poll": 2}


@pytest.mark.parametrize("category", CLASSES)
def test_a_saved_request_limit_always_leaves_room_to_put_it_right(category):
    """Below its floor, or over a window longer than a minute, a limit of a class is refused with a sentence that says
    why and who may still set it; at them it is taken, by the save, by the Settings page and by the requests."""
    key, floor = f"rate_limit_api_{category}", API_RATE_LIMIT_SAVED_MIN[category]
    window = f"{key}_window"
    for name, bad, bounds in ((key, 1, f"{floor}..1000000"), (key, floor - 1, f"{floor}..1000000"),
                              (window, 61, "1..60"), (window, 86400, "1..60")):
        with pytest.raises(ValueError) as said:
            rls.validate_override(name, bad)
        assert f"{name} must be {bounds} (or 0 " in str(said.value)
        assert "nobody could open the page to put it right" in str(said.value) and name.upper() in str(said.value)
    for name, good in ((key, floor), (window, 60), (window, 1), (key, 0), (window, 0)):
        rls.validate_override(name, good)
    rows = {r["key"]: r for r in rls.describe_all({key: floor, window: 60})}
    assert (rows[key]["min"], rows[key]["custom"], rows[key]["effective"]) == (floor, floor, floor)
    assert (rows[window]["min"], rows[window]["max"], rows[window]["custom"]) == (1, 60, 60)
    assert floor >= ONE_REPAIR.get(category, 1)
    # What .env.example ships is taken too: ticking Override on the page starts from the deployment's value.
    shipped = type(rls.settings).model_fields
    rls.validate_override(key, shipped[key].default)
    rls.validate_override(window, shipped[window].default)


@pytest.mark.parametrize("category", CLASSES)
def test_a_limit_an_earlier_release_saved_that_shuts_everybody_out_is_not_used(category, monkeypatch):
    """One request a day, taken by a release before 0.41.0 and still stored: neither the requests nor the Settings page
    go by it, so a vault it had shut opens at the update. Each half falls back by itself, and one from .env is used as
    it is, whatever it says."""
    key, window = f"rate_limit_api_{category}", f"rate_limit_api_{category}_window"
    defaults = {name: RateLimitRule(1234, 45) for name in API_RATE_LIMIT_CLASSES}
    old = {key: 1, window: 86400}
    assert resolve_api_rate_limit_policy(defaults, old)[category] == RateLimitRule(1234, 45)
    assert resolve_api_rate_limit_policy(defaults, {key: 5000, window: 86400})[category] == RateLimitRule(5000, 45)
    assert resolve_api_rate_limit_policy(defaults, {key: 1, window: 30})[category] == RateLimitRule(1234, 30)
    monkeypatch.setattr(rls.settings, key, 1, raising=False)
    monkeypatch.setattr(rls.settings, window, 86400, raising=False)
    for blob in (old, {}):
        rows = {r["key"]: r for r in rls.describe_all(blob)}
        said = [tuple(rows[name][word] for word in ("custom", "effective", "deployment")) for name in (key, window)]
        assert said == [(None, 1, 1), (None, 86400, 86400)]
    own = {**defaults, category: RateLimitRule(1, 86400)}
    assert resolve_api_rate_limit_policy(own, old)[category] == RateLimitRule(1, 86400)


def test_the_limits_of_a_guess_keep_their_range():
    """They count wrong passwords and refused keys, never a page: one try and a day's window can still be saved."""
    others = [spec for spec in rls.REGISTRY if spec.group != "api"]
    assert {spec.group for spec in others} == {"login", "vault", "sftp"} and not [s for s in others if s.custom_min]
    for key, value in (("max_login_attempts", 1), ("rate_limit_login_window_seconds", 86400),
                       ("rate_limit_vault_attempts", 1), ("rate_limit_vault_window_seconds", 86400)):
        rls.validate_override(key, value)
        assert rls.resolve(key, {key: value}) == value


def test_deployment_default_clamps_a_bad_env_value(monkeypatch):
    # An out-of-range env value is clamped into bounds so the effective limit is never out of range.
    spec = rls._BY_KEY["rate_limit_api_default"]
    monkeypatch.setattr(rls.settings, "rate_limit_api_default", spec.maximum + 5000, raising=False)
    assert rls.deployment_default("rate_limit_api_default") == spec.maximum
    monkeypatch.setattr(rls.settings, "rate_limit_api_default", -3, raising=False)
    assert rls.deployment_default("rate_limit_api_default") == spec.minimum
