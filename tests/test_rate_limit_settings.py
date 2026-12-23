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


def _in_force(category, blob, *, env, monkeypatch):
    """The (limit, window) in force of ``category`` with ``blob`` stored over ``env`` (limit, window) in .env: as the
    requests are counted, which has to be what the Settings page says."""
    key, window = f"rate_limit_api_{category}", f"rate_limit_api_{category}_window"
    monkeypatch.setattr(rls.settings, key, env[0], raising=False)
    monkeypatch.setattr(rls.settings, window, env[1], raising=False)
    defaults = {name: RateLimitRule(*env) for name in API_RATE_LIMIT_CLASSES}
    counted = resolve_api_rate_limit_policy(defaults, rls.unlocked_overrides(blob))[category]
    rows = {r["key"]: r for r in rls.describe_all(blob)}
    assert (rows[key]["effective"], rows[window]["effective"]) == (counted.limit, counted.window)
    assert (rls.resolve(key, blob), rls.resolve(window, blob)) == (counted.limit, counted.window)
    for name, value in ((key, counted.limit), (window, counted.window)):
        assert rows[name]["custom"] in (None, value)
        if rows[name]["custom"] is not None:
            rls.validate_override(name, value)          # what the page shows as saved can be saved
    return counted.limit, counted.window


@pytest.mark.parametrize("category", CLASSES)
def test_a_limit_an_earlier_release_saved_that_shuts_everybody_out_no_longer_does(category, monkeypatch):
    """One request a day, taken by a release before 0.41.0 and still stored, counts as the least that may be saved, a
    minute: a vault it had shut opens at the update. One from .env is used as it is, whatever it says."""
    key, window = f"rate_limit_api_{category}", f"rate_limit_api_{category}_window"
    least = API_RATE_LIMIT_SAVED_MIN[category]
    for old in ({key: 1, window: 86400}, {key: 1, window: 60}, {key: 1}, {window: 86400}):
        assert _in_force(category, old, env=(1234, 45), monkeypatch=monkeypatch) == (least, 60), old
        assert _in_force(category, old, env=(1, 86400), monkeypatch=monkeypatch) == (least, 60), old
    for nothing in ({}, None, {key: 0, window: 0}, {key: "9", window: True}, {key: -3}, {window: 86401}):
        assert _in_force(category, nothing, env=(1, 86400), monkeypatch=monkeypatch) == (1, 86400), nothing


@pytest.mark.parametrize("saved, env, now", [
    ((30, 3600), (10, 60), (10, 60)),              # was 30 a minute: sixty times what was chosen
    ((600000, 3600), (10, 60), (10000, 60)),       # the same rate: a limit raised for many people is not lost
    ((5000, 86400), (1234, 45), (10, 60)),
    ((100, 0), (6000, 3600), (10, 60)),            # a limit alone, over an hour of .env: nobody waits an hour
    ((90000, 0), (6000, 3600), (1500, 60)),
    ((0, 3600), (6000, 60), (100, 60)),            # a window alone, over the limit of .env
    ((5, 30), (1234, 45), (10, 60)),               # too few: the least, a minute
    ((9, 1), (1234, 45), (540, 60)),
    ((1000000, 61), (10, 60), (983606, 60)),
    ((9, 60), (3, 60), (10, 60)),
    ((10, 60), (1234, 3600), (10, 60)),            # what may be saved is what it says
    ((10, 1), (1234, 3600), (10, 1)),
    ((10, 0), (1234, 45), (10, 45)),
    ((0, 7), (1234, 45), (1234, 7)),
    ((0, 7), (3, 45), (3, 7)),                     # too few from .env: whoever writes it can change it
])
def test_a_saved_limit_and_its_window_are_read_together(saved, env, now, monkeypatch):
    """Never one half with a window it was not meant for: a saved pair is used as it is, or read as the same number of
    requests a minute. So it lets no more through than it did, but for the least that keeps the page open, and nobody
    waits longer than a minute."""
    blob = {"rate_limit_api_auth": saved[0], "rate_limit_api_auth_window": saved[1]}
    limit, window = _in_force("auth", blob, env=env, monkeypatch=monkeypatch)
    assert (limit, window) == now
    before = (saved[0] or env[0]) / (saved[1] or env[1])
    assert limit / window <= max(before, API_RATE_LIMIT_SAVED_MIN["auth"] / 60)
    assert window <= 60


def _env(monkeypatch, limit, window):
    monkeypatch.setattr(rls.settings, "rate_limit_api_default", limit, raising=False)
    monkeypatch.setattr(rls.settings, "rate_limit_api_default_window", window, raising=False)


LIMIT, WINDOW = "rate_limit_api_default", "rate_limit_api_default_window"


def test_a_limit_counted_over_more_than_a_minute_is_refused(monkeypatch):
    """The window in force is the deployment's while none is saved: a limit is refused beside one of an hour, and so is
    taking the saved window away from under it. With a window of its own it is taken."""
    _env(monkeypatch, 6000, 3600)
    for payload, stored in (({LIMIT: 100}, {}), ({LIMIT: 100, WINDOW: 0}, {}), ({WINDOW: 0}, {LIMIT: 200, WINDOW: 60})):
        with pytest.raises(ValueError) as said:
            rls.pairs_to_save(payload, stored)
        assert f"{LIMIT} would be counted over 3600 seconds" in str(said.value) and WINDOW in str(said.value)
    for payload, stored in (({LIMIT: 100, WINDOW: 60}, {}), ({LIMIT: 0}, {LIMIT: 200, WINDOW: 60}), ({WINDOW: 9}, {}),
                            ({LIMIT: 300}, {LIMIT: 200, WINDOW: 60}), ({LIMIT: 0, WINDOW: 0}, {LIMIT: 200, WINDOW: 60}),
                            ({"rate_limit_vault_attempts": 7}, {LIMIT: 100})):
        assert rls.pairs_to_save(payload, stored) == {}, payload
    _env(monkeypatch, 6000, 60)
    assert rls.pairs_to_save({LIMIT: 100}, {}) == {}


def test_a_change_of_one_half_keeps_the_other_as_the_page_showed_it(monkeypatch):
    """5000 an hour, from an earlier release, shows as 100 a minute. A new limit is counted over that minute, not over
    the stored hour nobody saw, and a new window counts the limit that was shown."""
    _env(monkeypatch, 1234, 45)
    old = {LIMIT: 60000, WINDOW: 3600, "other": 1}
    assert rls.pairs_to_save({LIMIT: 500}, old) == {WINDOW: 60}
    assert rls.pairs_to_save({WINDOW: 30}, old) == {LIMIT: 1000}
    assert rls.pairs_to_save({LIMIT: 0}, old) == {WINDOW: 60}
    assert rls.pairs_to_save({LIMIT: 0, WINDOW: 0}, old) == {}
    assert rls.pairs_to_save({"rate_limit_api_poll": 100}, old) == {}, "another class is left as it is stored"
    assert rls.pairs_to_save({LIMIT: 500}, {LIMIT: 3}) == {WINDOW: 60}, "too few a minute shows as the least, a minute"


def test_the_window_the_deployment_locked_is_counted_with_the_limit(monkeypatch):
    """The other half of a locked one counts only as it stands beside it: a limit meant for a minute is not counted over
    the hour that is locked, and none can be saved to be."""
    from app.core import settings_registry as reg
    _env(monkeypatch, 6000, 3600)
    blob = {LIMIT: 100, WINDOW: 60}
    monkeypatch.setattr(reg._deployment_settings(), "settings_locked_keys", WINDOW, raising=False)
    assert _in_force("default", blob, env=(6000, 3600), monkeypatch=monkeypatch) == (6000, 3600)
    assert _in_force("default", blob, env=(6000, 60), monkeypatch=monkeypatch) == (100, 60)
    _env(monkeypatch, 6000, 3600)
    with pytest.raises(ValueError, match="would be counted over 3600 seconds"):
        rls.pairs_to_save({LIMIT: 200}, blob)
    monkeypatch.setattr(reg._deployment_settings(), "settings_locked_keys", LIMIT, raising=False)
    assert _in_force("default", {LIMIT: 1, WINDOW: 7}, env=(6000, 3600), monkeypatch=monkeypatch) == (6000, 7)
    assert _in_force("default", {LIMIT: 1, WINDOW: 3600}, env=(6000, 60), monkeypatch=monkeypatch) == (6000, 60)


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
