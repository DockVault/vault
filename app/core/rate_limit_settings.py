"""Canonical registry for the deployment-configured rate limits an admin may override at runtime.

Every rate limit has a DEPLOYMENT value (from the environment / `.env`, read through `settings`) that
is authoritative and READ-ONLY, and an optional CUSTOM override an admin stores in the global
`SystemSetting('global')` blob. The effective value used to enforce a limit is:

    a valid, in-bounds custom override  --  otherwise the deployment default.

This mirrors the model the general-API buckets already use (`resolve_api_rate_limit_policy` /
`ApiRateLimitPolicyCache`) and extends it to the dedicated login / vault-unlock / SFTP throttles, which
previously read `settings.*` directly with no override path.

Security properties (relied on by the auth throttles, so they are enforced HERE, not at the call site):
  * FAIL-SAFE: an absent / malformed / out-of-bounds custom value resolves to the DEPLOYMENT default,
    never to "unlimited" or "disabled". A bad override can only ever fall back to the shipped limit.
  * BOUNDED: a custom override is accepted only within the limit's bounds (custom_min, custom_max). A
    fat-finger cannot set a limit so high it is effectively off, nor so low, or over so long a window, that
    nobody can open a page and put it right. One stored by an earlier release outside them is not used, but for
    the general API's: a limit and its window are read together there (rate_limiter.saved_api_pair).
  * DEPLOYMENT IS READ-ONLY: the deployment value is never written from the API; only the custom
    override is persisted (validated by :func:`validate_override`). The API refuses writes to the
    deployment-managed keys elsewhere.
  * The stored sentinel 0 (or absent) means "use the deployment default", so clearing an override is a
    save of 0 — identical to the API-bucket and the legacy login-limit convention.
  * LOCKABLE: each limit is listed in the settings registry (group ``rate_limits``), so the deployment can
    lock it with SETTINGS_LOCKED_KEYS (its key, the group, or ``*``). A locked limit resolves to the
    deployment default whatever the blob holds (unlocked_overrides), and the settings API refuses a
    change to it.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Optional

from app.core.config import settings
from app.core.rate_limiter import (
    API_RATE_LIMIT_CLASSES,
    API_RATE_LIMIT_MAX_REQUESTS,
    API_RATE_LIMIT_MAX_WINDOW_SECONDS,
    API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    API_RATE_LIMIT_SAVED_MIN,
    RateLimitRule,
    saved_api_pair,
)

# Bounds for the dedicated (non general-API) throttles. The attempt-counter ceiling is deliberately a
# SANE maximum (10k), not "unlimited": an admin can raise a limit but a fat-finger cannot loosen a
# brute-force protection to effectively-off. Windows share the general-API window ceiling so every
# "seconds" field reads the same maximum.
_ATTEMPTS_MAX = 10_000
_WINDOW_MAX = API_RATE_LIMIT_MAX_WINDOW_SECONDS  # 86400 (24h)


@dataclass(frozen=True)
class RateLimitSpec:
    """One overridable rate limit.

    key            -- the blob override key AND the field name the settings API accepts.
    deployment_attr-- the `settings` attribute holding the environment default.
    minimum/maximum-- inclusive bounds the deployment value is clamped into as a final safety when
                      resolving, and a custom override must satisfy (custom_min and custom_max may narrow
                      them for the override).
    unit           -- "requests" | "seconds" | "attempts" | "minutes" (UI label only).
    group          -- coarse grouping for the UI ("login" | "vault" | "sftp" | "api").
    label          -- short human label.
    description     -- plain-language "what this is".
    when            -- plain-language "when it triggers".
    """
    key: str
    deployment_attr: str
    minimum: int
    maximum: int
    unit: str
    group: str
    label: str
    description: str
    when: str
    # Floor applied when clamping the DEPLOYMENT value (not a custom override). Defaults to `minimum`;
    # set 0 only where a deployment 0 is a meaningful setting (lockout_duration 0 = permanent lock).
    deployment_min: Optional[int] = None
    # Ceiling applied to an ADMIN CUSTOM override (the UI slider), independent of the deployment clamp.
    # Defaults to `maximum`. Set it lower to bound what an admin may set from the panel without also
    # clamping a deliberate deployment .env value (for example, cap the login-attempts override at 1000
    # so a fat-finger can't widen the brute-force window, while the operator's env value is untouched).
    custom_max: Optional[int] = None
    # Floor of an ADMIN CUSTOM override, where the deployment's own value may be lower. Defaults to `minimum`. The
    # general API's have one (rate_limiter.API_RATE_LIMIT_SAVED_MIN): they count every request of everybody, so one set
    # too low shuts out the administrators who would put it right. The throttles above them count wrong passwords and
    # failed keys only: they refuse a guess, never a page or a session already signed in, and an administrator locked
    # out by one is let in again on the host (unlock). So those keep the range they had.
    custom_min: Optional[int] = None


# NOTE: `max_login_attempts` and `lockout_duration` keep their LEGACY blob key names (the login
# throttle has read those since before this registry existed); their deployment source is the
# `rate_limit_login_attempts` / `account_lockout_minutes` env value. Every other key equals its
# `settings` attribute name, matching the general-API convention.
REGISTRY: tuple[RateLimitSpec, ...] = (
    # --- Login (password) -----------------------------------------------------------------------
    RateLimitSpec(
        "max_login_attempts", "rate_limit_login_attempts", 1, _ATTEMPTS_MAX, "attempts", "login",
        "Failed sign-ins before a lock (per address)",
        "The number of wrong passwords allowed for one account from one network address. It also "
        "bounds how many failed sign-ins one address may make to one account within the login window, "
        "and how many may be under way at once; a sign-in that succeeds is not counted.",
        "Triggers on repeated failed sign-ins to one account from one address: new sign-ins to it "
        "from that address are refused for the lockout duration. Other addresses, and sessions "
        "already signed in, keep working.",
        custom_max=1_000,  # an admin override may not widen the brute-force window past 1000 (INFO-2)
    ),
    RateLimitSpec(
        "rate_limit_login_window_seconds", "rate_limit_login_window_seconds", 10, _WINDOW_MAX,
        "seconds", "login",
        "Login window",
        "The rolling time window over which sign-in attempts are throttled.",
        "Applies to the sign-in throttle and the SFTP key-offer throttle. (The account-wide lock "
        "counts over 24 hours.)",
    ),
    RateLimitSpec(
        "lockout_duration", "account_lockout_minutes", 1, 1440, "minutes", "login",
        "Lockout duration",
        "How long new sign-ins stay refused after too many failed ones, from one address or, past the "
        "account-wide limit, from everywhere. The lock then ends by itself; sessions already signed in "
        "keep working throughout.",
        "Starts when failed sign-ins lock an account. (An admin-set lock is permanent and "
        "unaffected.)",
        # A deployment account_lockout_minutes of 0 (.env only) means "automatic locks have no end",
        # except an administrator's, which still ends: 15 minutes from one address
        # (sign_in_lockout._lock_end), the account-wide pause once its count has lost a failure
        # (sign_in_lockout._pause_until).
        deployment_min=0,
    ),
    RateLimitSpec(
        "lockout_backstop_multiplier", "account_lockout_backstop_multiplier", 2, 100, "times", "login",
        "Account-wide lock (times the per-address limit)",
        "How many times the per-address limit of failed sign-ins, counted across every address "
        "over 24 hours, refuses new sign-ins to the account from everywhere: the most failed "
        "sign-ins an account gets per day from all addresses together before they pause.",
        "Triggers when many addresses guess one account's password at once. The count loses one "
        "failure every 24 hours divided by this total, and the pause lasts the lockout duration or "
        "until the count has lost one; sessions already signed in keep working.",
    ),
    # --- Vault unlock ---------------------------------------------------------------------------
    RateLimitSpec(
        "rate_limit_vault_attempts", "rate_limit_vault_attempts", 1, _ATTEMPTS_MAX, "attempts",
        "vault",
        "Vault unlock attempts (users)",
        "Wrong vault-password (or passcode) tries a non-admin may make within the vault window "
        "before being throttled. The same wrong password again is not counted twice.",
        "Triggers when unlocking a password-protected vault with the wrong password/passcode.",
    ),
    RateLimitSpec(
        "rate_limit_vault_attempts_admin", "rate_limit_vault_attempts_admin", 1, _ATTEMPTS_MAX,
        "attempts", "vault",
        "Vault unlock attempts (admins)",
        "The same limit as above, applied to administrator accounts (usually higher).",
        "Triggers when an admin unlocks a password-protected vault with the wrong password/passcode.",
    ),
    RateLimitSpec(
        "rate_limit_vault_window_seconds", "rate_limit_vault_window_seconds", 10, _WINDOW_MAX,
        "seconds", "vault",
        "Vault unlock window",
        "The rolling time window over which failed vault-unlock attempts are counted.",
        "Applies to the vault-unlock counters above.",
    ),
    # --- SFTP ------------------------------------------------------------------------------------
    RateLimitSpec(
        "rate_limit_sftp_key_attempts", "rate_limit_sftp_key_attempts", 1, _ATTEMPTS_MAX,
        "attempts", "sftp",
        "SFTP key-offer attempts (per IP)",
        "Failed SSH public-key offers one IP address may make within the login window before being "
        "throttled. A denial-of-service / key-enumeration bound, not a password control.",
        "Triggers on a flood of rejected SSH key offers from a single IP over the login window.",
    ),
    RateLimitSpec(
        "rate_limit_device_sync_attempts", "rate_limit_device_sync_attempts", 1, _ATTEMPTS_MAX,
        "attempts", "sftp",
        "Device-sync auth attempts (per device)",
        "Sync authentications one registered device may make within the device-sync window before "
        "being throttled. Keyed by device, separate from the human login throttle, so a looping sync "
        "client bounds only itself and never the account's web login.",
        "Triggers when one device's sync credential authenticates too often over the window below.",
    ),
    RateLimitSpec(
        # Maximum capped at 1 hour, not the 24 h window ceiling: the durable fallback records are
        # pruned at 1 h, so a device window longer than that would let the fallback under-count
        # across the prune. 1 h is well above any legitimate sync cadence.
        "rate_limit_device_sync_window_seconds", "rate_limit_device_sync_window_seconds", 10, 3600,
        "seconds", "sftp",
        "Device-sync window",
        "The rolling time window over which one device's sync authentications are counted.",
        "Applies to the per-device sync-auth counter above.",
    ),
    # --- General API buckets (enforced by the middleware policy cache; listed here so the UI shows
    #     their deployment vs custom values through the same surface) ----------------------------
    RateLimitSpec(
        "rate_limit_api_default", "rate_limit_api_default", 1, API_RATE_LIMIT_MAX_REQUESTS,
        "requests", "api",
        "API default requests",
        "Requests per window allowed on general API endpoints not covered by a more specific bucket.",
        "Triggers on ordinary API traffic that exceeds the default bucket.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["default"],
    ),
    RateLimitSpec(
        "rate_limit_api_default_window", "rate_limit_api_default_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API default window",
        "The window over which the default-bucket requests are counted.",
        "Applies to the default request bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_auth", "rate_limit_api_auth", 1, API_RATE_LIMIT_MAX_REQUESTS, "requests",
        "api",
        "API auth requests",
        "Requests per window allowed on authentication endpoints (login, token, invite, reset).",
        "Triggers on bursts against /auth endpoints.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["auth"],
    ),
    RateLimitSpec(
        "rate_limit_api_auth_window", "rate_limit_api_auth_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API auth window",
        "The window over which auth-endpoint requests are counted.",
        "Applies to the auth request bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_upload", "rate_limit_api_upload", 1, API_RATE_LIMIT_MAX_REQUESTS, "requests",
        "api",
        "API upload operations",
        "Upload OPERATIONS (start + complete) per window — not per chunk.",
        "Triggers when many uploads are started/completed in quick succession.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["upload"],
    ),
    RateLimitSpec(
        "rate_limit_api_upload_window", "rate_limit_api_upload_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API upload window",
        "The window over which upload operations are counted.",
        "Applies to the upload-operations bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_upload_chunk", "rate_limit_api_upload_chunk", 1, API_RATE_LIMIT_MAX_REQUESTS,
        "requests", "api",
        "API upload chunks",
        "Per-CHUNK upload PUTs per window. One resumable upload is many chunks, so keep this high "
        "enough that a large file never trips it mid-transfer.",
        "Triggers only on an extreme chunk-PUT rate.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["upload_chunk"],
    ),
    RateLimitSpec(
        "rate_limit_api_upload_chunk_window", "rate_limit_api_upload_chunk_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API upload-chunk window",
        "The window over which chunk PUTs are counted.",
        "Applies to the upload-chunk bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_download", "rate_limit_api_download", 1, API_RATE_LIMIT_MAX_REQUESTS,
        "requests", "api",
        "API download requests",
        "File-content downloads per window (headroom for many files / byte-range requests).",
        "Triggers on a high download request rate.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["download"],
    ),
    RateLimitSpec(
        "rate_limit_api_download_window", "rate_limit_api_download_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API download window",
        "The window over which downloads are counted.",
        "Applies to the download bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_poll", "rate_limit_api_poll", 1, API_RATE_LIMIT_MAX_REQUESTS, "requests",
        "api",
        "API poll requests",
        "Timer-polled read endpoints (security events, notifications, audit, monitor). Kept lenient "
        "so normal polling never trips the shared default bucket. Also what a page asks as it opens, before "
        "anybody signed in: four requests each, counted for everybody behind one network address.",
        "Triggers if a client polls these read endpoints far above the normal rate, or if very many people "
        "open the vault from one network address within a minute (a quarter of this number).",
        custom_min=API_RATE_LIMIT_SAVED_MIN["poll"],
    ),
    RateLimitSpec(
        "rate_limit_api_poll_window", "rate_limit_api_poll_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API poll window",
        "The window over which polled reads are counted.",
        "Applies to the poll bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
    RateLimitSpec(
        "rate_limit_api_call", "rate_limit_api_call", 1, API_RATE_LIMIT_MAX_REQUESTS, "requests",
        "api",
        "API call signalling requests",
        "A call's signalling and keep-alive, for each signed-in account. A six-person group call connects "
        "each person with each other one and sends a few hundred signals a person in its first minute.",
        "Triggers if an account sends call signals far above what a six-person call needs; a request "
        "without a valid sign-in is counted in the default bucket instead.",
        custom_min=API_RATE_LIMIT_SAVED_MIN["call"],
    ),
    RateLimitSpec(
        "rate_limit_api_call_window", "rate_limit_api_call_window", 1,
        API_RATE_LIMIT_MAX_WINDOW_SECONDS, "seconds", "api",
        "API call signalling window",
        "The window over which call signalling is counted.",
        "Applies to the call signalling bucket above.",
        custom_max=API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS,
    ),
)

_BY_KEY: dict[str, RateLimitSpec] = {s.key: s for s in REGISTRY}

# The keys the settings API accepts as CUSTOM overrides. Anything else touching a rate limit (e.g.
# rate_limit_api_enabled, *_deployment_defaults) is deployment-managed and refused by the API.
OVERRIDE_KEYS: frozenset[str] = frozenset(_BY_KEY)

# The group SETTINGS_LOCKED_KEYS names to lock every rate limit at once.
LOCK_GROUP = "rate_limits"

# The release each limit first appeared on the Settings pages (Security, Rate limits). A limit added later
# needs its line here: the registry refuses a listed setting without one.
SINCE: dict[str, str] = {
    "max_login_attempts": "0.6.0", "lockout_duration": "0.6.0",
    "rate_limit_api_default": "0.9.0", "rate_limit_api_default_window": "0.9.0",
    "rate_limit_api_auth": "0.9.0", "rate_limit_api_auth_window": "0.9.0",
    "rate_limit_api_upload": "0.9.0", "rate_limit_api_upload_window": "0.9.0",
    "rate_limit_api_download": "0.9.0", "rate_limit_api_download_window": "0.9.0",
    "rate_limit_api_upload_chunk": "0.14.0", "rate_limit_api_upload_chunk_window": "0.14.0",
    "rate_limit_api_poll": "0.14.0", "rate_limit_api_poll_window": "0.14.0",
    "rate_limit_api_call": "0.40.0", "rate_limit_api_call_window": "0.40.0",
    "rate_limit_login_window_seconds": "0.23.0", "rate_limit_vault_attempts": "0.23.0",
    "rate_limit_vault_attempts_admin": "0.23.0", "rate_limit_vault_window_seconds": "0.23.0",
    "rate_limit_sftp_key_attempts": "0.23.0", "rate_limit_device_sync_attempts": "0.30.0",
    "rate_limit_device_sync_window_seconds": "0.30.0",
    "lockout_backstop_multiplier": "0.33.0",
}


def _list_in_registry() -> None:
    from app.core import settings_registry
    for spec in REGISTRY:
        if spec.key not in settings_registry._LISTED:
            # Few administrators change a throttle in their first month: every limit is advanced.
            settings_registry.register_listed(spec.key, group=LOCK_GROUP, label=spec.label,
                                              help=spec.description, level=settings_registry.ADVANCED,
                                              since=SINCE.get(spec.key, ""), page="security",
                                              env=spec.deployment_attr.upper(),
                                              shown=lambda key=spec.key: _in_words(key))


def _in_words(key: str) -> str:
    """The limit ``key`` in force while it is locked (its deployment value), with its unit."""
    return f"{deployment_default(key)} {_BY_KEY[key].unit}"


_list_in_registry()


def is_locked(key: str) -> bool:
    """Whether the deployment has locked the limit ``key`` (SETTINGS_LOCKED_KEYS)."""
    from app.core import settings_registry
    return settings_registry.listed_locked(key)


def unlocked_overrides(blob: Optional[Mapping]) -> Mapping:
    """``blob`` without the overrides of the limits the deployment has locked: what every reader of the
    custom limits resolves from, so a locked limit is its deployment default."""
    if not isinstance(blob, Mapping):
        return {}
    locked = {key for key in OVERRIDE_KEYS if key in blob and is_locked(key)}
    for category in API_RATE_LIMIT_CLASSES:
        limit, window = _pair_keys(category)
        if (limit in blob or window in blob) and is_locked(limit) != is_locked(window):
            # The deployment set one of the two: what is saved of the other counts only as it stands beside it.
            other = window if is_locked(limit) else limit
            left = {other: blob.get(other)}
            if _pair(category, left) != (left.get(limit) or 0, left.get(window) or 0):
                locked.add(other)
    if not locked:
        return blob
    return {k: v for k, v in blob.items() if k not in locked}


def _pair_keys(category: str) -> tuple:
    return f"rate_limit_api_{category}", f"rate_limit_api_{category}_window"


# {key: the class whose limit or window it is} of the general API's limits.
_CLASS_OF: dict[str, str] = {key: category for category in API_RATE_LIMIT_CLASSES for key in _pair_keys(category)}


def _pair(category: str, saved: Mapping) -> tuple:
    """What ``saved`` holds of the class ``category``, as it is read (rate_limiter.saved_api_pair)."""
    limit, window = _pair_keys(category)
    return saved_api_pair(category, saved.get(limit), saved.get(window),
                          RateLimitRule(deployment_default(limit), deployment_default(window)))


def pairs_to_save(payload: Mapping, stored: Optional[Mapping]) -> dict:
    """What a save of ``payload`` writes beside it: for each class of the general API it changes a limit or a window
    of, the other one as the Settings page shows it. A value that an earlier release took is stored otherwise than it
    is read, and beside a new one it would count as something nobody was shown. Raises ValueError when the limit
    would then be counted over more than a minute: over the deployment's window, where none is saved with it."""
    beside = {}
    for category in sorted({_CLASS_OF[key] for key in payload if key in _CLASS_OF}):
        keys = _pair_keys(category)
        saved = unlocked_overrides(stored)
        shown = dict(zip(keys, _pair(category, saved)))
        beside.update({key: value for key, value in shown.items()
                       if key not in payload and not is_locked(key) and value != (saved.get(key) or 0)})
        limit, window = ({**shown, **payload}[key] for key in keys)
        over = window or deployment_default(keys[1])
        if limit and over > API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS:
            raise ValueError(
                f"{keys[0]} would be counted over {over} seconds, the time {keys[1].upper()} in .env says: everybody's "
                f"requests count here, and whoever is over the limit would wait that long. Save {keys[1]} "
                f"(1..{API_RATE_LIMIT_SAVED_MAX_WINDOW_SECONDS}) with it, or 0 for both to use the deployment's")
    return beside


def deployment_default(key: str) -> int:
    """The environment-configured value for `key`, clamped into [deployment_floor, maximum] (a bad env
    value can never make the effective limit go out of range). The floor is the spec minimum unless a
    lower deployment value is meaningful (see `deployment_min`)."""
    spec = _BY_KEY[key]
    floor = spec.deployment_min if spec.deployment_min is not None else spec.minimum
    try:
        raw = int(getattr(settings, spec.deployment_attr))
    except Exception:  # noqa: BLE001 — an unreadable/absent env value falls back to the floor
        return floor
    return max(floor, min(spec.maximum, raw))


def _custom_ceiling(spec: RateLimitSpec) -> int:
    """The upper bound an admin CUSTOM override may take (custom_max, else maximum)."""
    return spec.custom_max if spec.custom_max is not None else spec.maximum


def _custom_floor(spec: RateLimitSpec) -> int:
    """The lower bound an admin CUSTOM override may take (custom_min, else minimum)."""
    return spec.custom_min if spec.custom_min is not None else spec.minimum


def _valid_custom(value: object, spec: RateLimitSpec) -> Optional[int]:
    """Return the custom override as an int iff it is a real, in-bounds integer; else None (meaning
    'no usable override' -> caller uses the deployment default). Booleans are rejected (bool is an int
    subclass, and a stored `true` must never coerce to 1). Bounded by the custom floor and ceiling, which may be
    tighter than the deployment clamp's."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if _custom_floor(spec) <= value <= _custom_ceiling(spec):
        return value
    return None


def resolve(key: str, blob: Optional[Mapping]) -> int:
    """The effective limit for `key`: a valid, in-bounds custom override, else the deployment default.
    FAIL-SAFE — any problem with the override yields the deployment default, never an open limit."""
    custom = custom_value(key, blob)
    return custom if custom is not None else deployment_default(key)


def custom_value(key: str, blob: Optional[Mapping]) -> Optional[int]:
    """The stored custom override for `key` if one is set, usable and not locked, else None (UI: no
    override). One of the general API's as it is read with its other half (rate_limiter.saved_api_pair)."""
    if isinstance(blob, Mapping) and not is_locked(key):
        if key in _CLASS_OF:
            category = _CLASS_OF[key]
            return _pair(category, unlocked_overrides(blob))[_pair_keys(category).index(key)] or None
        return _valid_custom(blob.get(key), _BY_KEY[key])
    return None


def validate_override(key: str, value: object) -> None:
    """Raise ValueError if `value` is not an acceptable custom override for `key`. The sentinel 0 (clear
    the override -> use the deployment default) is allowed; any other value must be an int in bounds."""
    spec = _BY_KEY.get(key)
    if spec is None:
        raise ValueError(f"{key} is not an overridable rate limit")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an integer")
    if value == 0:
        return
    floor, ceiling = _custom_floor(spec), _custom_ceiling(spec)
    if not (floor <= value <= ceiling):
        why = (f". Everybody's requests count here, the administrators' too: beyond this, nobody could open the page "
               f"to put it right. The server's operator can set another in .env ({spec.deployment_attr.upper()})."
               if spec.group == "api" and spec.minimum <= value <= spec.maximum else "")
        raise ValueError(f"{key} must be {floor}..{ceiling} (or 0 to use the deployment default){why}")


def describe_all(blob: Optional[Mapping]) -> list[dict]:
    """One row per overridable limit for the settings API: deployment (read-only), custom (or None),
    effective, bounds, unit, grouping and plain-language help. The UI renders exactly this."""
    rows = []
    for spec in REGISTRY:
        rows.append({
            "key": spec.key,
            "group": spec.group,
            "label": spec.label,
            "description": spec.description,
            "when": spec.when,
            "unit": spec.unit,
            "min": _custom_floor(spec),
            "max": _custom_ceiling(spec),
            "deployment": deployment_default(spec.key),
            "custom": custom_value(spec.key, blob),
            "effective": resolve(spec.key, blob),
            "locked": is_locked(spec.key),
        })
    return rows


# --- Effective-value cache for the enforcement call sites -------------------------------------------
# The login / vault / SFTP throttles resolve their limit through effective() rather than reading
# settings.* directly. A small process-local cache (bounded TTL) reads the override blob so the hot
# auth paths do not hit PostgreSQL on every attempt; a settings write invalidates it immediately.
# The one window on purpose (app/core/settings_store.py): a save in another process is in force here
# within five seconds (the TTL), not at the next attempt. A few seconds of the old limits is harmless,
# and asking the settings' stamp would add a statement to every throttled attempt.

class _EffectiveCache:
    def __init__(self, loader: Callable[[], Mapping], *, ttl_seconds: float = 5.0,
                 clock: Callable[[], float] = time.monotonic):
        self._loader = loader
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._blob: Mapping = {}
        self._expires_at = 0.0

    def _blob_now(self) -> Mapping:
        now = self._clock()
        with self._lock:
            if now >= self._expires_at:
                try:
                    self._blob = self._loader() or {}
                except Exception:  # noqa: BLE001 — keep the last blob; resolve() still fail-safes
                    pass
                self._expires_at = now + self._ttl
            return self._blob

    def effective(self, key: str) -> int:
        return resolve(key, self._blob_now())

    def invalidate(self) -> None:
        with self._lock:
            self._expires_at = 0.0


def _load_global_blob() -> Mapping:
    from app.core import settings_store
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        return settings_store.global_settings(db)
    finally:
        db.close()


_cache = _EffectiveCache(_load_global_blob)


def effective(key: str) -> int:
    """The effective (custom-or-deployment) limit for `key`, from a bounded-TTL cache. Used by the
    login / vault / SFTP throttle call sites."""
    return _cache.effective(key)


def vault_attempts_limit(account) -> int:
    """How many wrong vault or file passwords ``account`` may give in a window: the administrators' limit where
    administrator power applies to it (app/core/admin_power.py), the users' limit for anyone else. Where it does
    not apply, an administrator's account is a user, but keeps the stricter of the two."""
    from app.core.admin_power import acts_as_admin, holds_admin_role
    if acts_as_admin(account):
        return effective("rate_limit_vault_attempts_admin")
    if holds_admin_role(account):
        return min(effective("rate_limit_vault_attempts"), effective("rate_limit_vault_attempts_admin"))
    return effective("rate_limit_vault_attempts")


def invalidate_cache() -> None:
    """Drop the cached override blob so the next effective() read reflects a just-saved change."""
    _cache.invalidate()
