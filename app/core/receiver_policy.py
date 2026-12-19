"""Policy helpers for RECEIVERS ("Upload links" — anonymous INBOUND uploads).

A ReceiverTag is an admin-defined security FLOOR, the inbound twin of NoteLinkTag. This module
validates admin tag input, defines the seeded default tags, and enforces the "a user may only tighten,
never loosen" rule when a receiver is created. Create-allowlist evaluation reuses
sharing_policy.user_can_create_with_tag (a ReceiverTag carries the same allowlist fields as a ShareTag).

Settings (in the global settings blob, like public_note_links_enabled):
  * public_receivers_enabled   — bool, default False (anonymous inbound is OFF until an admin enables it)
  * public_receiver_user_cap   — int, a per-USER cap on active receivers (anti-abuse), default 50
  * receiver_max_open_days     — int or absent: the most days a link accepts uploads, from its making (with its
    extensions), whatever its type allows; absent, its type alone decides (as before this setting)
  * receiver_keep_days_after_close — int or absent: what a link received is kept this many days after the link
    ends (revoked, expired or used up), then deleted, whatever retention its type or its maker chose; absent, a
    link's retention counts from each upload, as its type and its maker set it (as before this setting)

Under the personal profile (app/core/deployment_profile.py, LINK_PRESET) the three numbers are its preset: 5 active
links, open 10 days at most, kept 10 days after they end, whatever is saved; PUT /settings takes each only at that
value, and only the profile (DEPLOYMENT_PROFILE, on the host) changes them.

The "owner pays" model (the receiver vault's size_limit is funded by a single owner grant) is the
primary anti-exhaustion control; this per-user count cap is a secondary bound.
"""
from __future__ import annotations

SECRET_KINDS = ("none", "pin", "password")
# Strength ordering for the link-secret "tighten only" rule: none < pin < password.
SECRET_STRENGTH = {"none": 0, "pin": 1, "password": 2}
# How a refusal names each secret kind to a person.
_SECRET_WORDS = {"none": "no code", "pin": "a PIN", "password": "a password"}

PIN_LENGTHS = (4, 6, 8)
# Receiver kind: 'confidential' forces the client-side password envelope and is STRONGER than
# 'standard', so a receiver may be confidential under a standard-floor tag but never the reverse.
KINDS = ("standard", "confidential")
KIND_STRENGTH = {"standard": 0, "confidential": 1}

MIN_TOKEN_LEN_FLOOR = 6
MAX_TOKEN_LEN = 64
PASSWORD_MAX_LEN = 256
DEFAULT_USER_CAP = 50
MAX_USER_CAP = 10_000
MAX_TTL_HOURS = 24 * 3650                 # 10 years — effectively "no expiry" when unset
MAX_RETENTION_DAYS = 3650                 # 10 years
MAX_BYTES = 1 << 50                       # 1 PiB ceiling on any admin/receiver byte cap (sanity bound)


def public_receivers_enabled(settings_blob: dict) -> bool:
    # Default OFF: anonymous inbound accepts uploads from anyone with the link, so it stays disabled
    # until an admin explicitly turns it on. Only an explicit stored True enables it. Under the personal profile, on
    # (app/core/deployment_profile.py), for the people given public links.
    from app.core import deployment_profile
    return (deployment_profile.overlay(settings_blob) or {}).get("public_receivers_enabled", False) is True


def public_receiver_user_cap(settings_blob: dict) -> int:
    from app.core import deployment_profile
    preset = deployment_profile.link_preset("public_receiver_user_cap")
    if preset is not None:
        return preset
    raw = (settings_blob or {}).get("public_receiver_user_cap", DEFAULT_USER_CAP)
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_USER_CAP
    return v if 1 <= v <= MAX_USER_CAP else DEFAULT_USER_CAP


def _days_setting(settings_blob: dict, key: str):
    from app.core import deployment_profile
    preset = deployment_profile.link_preset(key)
    if preset is not None:
        return preset
    raw = (settings_blob or {}).get(key)
    if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= MAX_RETENTION_DAYS):
        return None
    return raw


def max_open_days(settings_blob: dict):
    """receiver_max_open_days in force: the most days a link accepts uploads, or None (its type decides)."""
    return _days_setting(settings_blob, "receiver_max_open_days")


def keep_days_after_close(settings_blob: dict):
    """receiver_keep_days_after_close in force: the days what a link received is kept after the link ends, or None
    (its retention counts from each upload)."""
    return _days_setting(settings_blob, "receiver_keep_days_after_close")


DAYS_SETTINGS = ("receiver_max_open_days", "receiver_keep_days_after_close")


def validate_settings(payload: dict) -> None:
    """Raise ValueError if the receiver settings keys carry bad values. Called from the settings
    validator; only checks keys actually present in the payload. The two numbers of days take null too (none)."""
    for key in DAYS_SETTINGS:
        if key in payload and payload[key] is not None:
            _int_in(key, payload[key], 1, MAX_RETENTION_DAYS)
    if "public_receivers_enabled" in payload and not isinstance(
            payload["public_receivers_enabled"], bool):
        raise ValueError("public_receivers_enabled must be true or false")
    if "public_receiver_user_cap" in payload:
        v = payload["public_receiver_user_cap"]
        if isinstance(v, bool) or not isinstance(v, int) or not (1 <= v <= MAX_USER_CAP):
            raise ValueError(f"public_receiver_user_cap must be an integer 1..{MAX_USER_CAP}")


def _int_in(name, v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise ValueError(f"{name} must be an integer {lo}..{hi}")


def validate_tag_fields(data: dict, *, partial: bool = False) -> None:
    """Validate an admin ReceiverTag create/update payload. `partial` (PATCH) only checks present keys.

    Enforces the invariants the FLOOR relies on: token length >= 6, a valid link-secret kind, a PIN
    length in {4,6,8}, sane password length, a valid kind_floor, an ordered ttl (default <= max) and
    retention (default <= max), and positive caps.
    """
    def present(k):
        return (not partial) or (k in data)

    if present("name"):
        name = (data.get("name") or "").strip()
        if not name or len(name) > 120:
            raise ValueError("name is required (1..120 chars)")
    if present("min_token_len") or "min_token_len" in data:
        _int_in("min_token_len", data.get("min_token_len", 10), MIN_TOKEN_LEN_FLOOR, MAX_TOKEN_LEN)
    if "require_secret" in data or (not partial):
        rs = data.get("require_secret", "none")
        if rs not in SECRET_KINDS:
            raise ValueError(f"require_secret must be one of {SECRET_KINDS}")
    if "min_pin_len" in data or (not partial):
        if data.get("min_pin_len", 4) not in PIN_LENGTHS:
            raise ValueError(f"min_pin_len must be one of {PIN_LENGTHS}")
    if "password_min_len" in data or (not partial):
        _int_in("password_min_len", data.get("password_min_len", 8), 1, 256)
    if "password_require_alnum" in data and not isinstance(data["password_require_alnum"], bool):
        raise ValueError("password_require_alnum must be true or false")
    if "kind_floor" in data or (not partial):
        if data.get("kind_floor", "standard") not in KINDS:
            raise ValueError(f"kind_floor must be one of {KINDS}")
    # Nullable numeric axes: None (unset) or a positive int within bounds.
    for key, lo, hi in (("default_ttl_hours", 1, MAX_TTL_HOURS),
                        ("max_ttl_hours", 1, MAX_TTL_HOURS),
                        ("max_uploads_cap", 1, 1_000_000),
                        ("max_file_bytes_cap", 1, MAX_BYTES),
                        ("max_total_bytes_cap", 1, MAX_BYTES),
                        ("retention_max_days", 1, MAX_RETENTION_DAYS),
                        ("retention_default_days", 1, MAX_RETENTION_DAYS)):
        if key in data and data[key] is not None:
            _int_in(key, data[key], lo, hi)
    d_ttl, m_ttl = data.get("default_ttl_hours"), data.get("max_ttl_hours")
    if d_ttl is not None and m_ttl is not None and d_ttl > m_ttl:
        raise ValueError("default_ttl_hours cannot exceed max_ttl_hours")
    d_ret, m_ret = data.get("retention_default_days"), data.get("retention_max_days")
    if d_ret is not None and m_ret is not None and d_ret > m_ret:
        raise ValueError("retention_default_days cannot exceed retention_max_days")


# The seeded catalog: a fresh deployment gets these (inert until receivers are enabled). The
# Confidential inbox forces the browser envelope via kind_floor; it is NOT auto-enrolled, so an admin
# allowlists who may open one.
#
# Each lets an upload link live up to twice its default (Drop vault 7 days, at most 14; Confidential
# inbox 1 day, at most 2): a new link still gets the default unless its maker picks longer, and the
# link's maker or an administrator can extend it later up to that ceiling, counted from when the link
# was made. The inbox keeps its password and its kept-for days. Seed-time only: an existing deployment
# keeps the ceilings it saved, and an administrator raises one in the tag's form.
DEFAULT_RECEIVER_TAGS = (
    {"name": "Drop vault",
     "description": "Open upload link — expires in 7 days by default, at most 14, 100 MB per file, kept 30 days.",
     "border_color": "blue", "icon": "inbox", "min_token_len": 10,
     "default_ttl_hours": 168, "max_ttl_hours": 336, "require_secret": "none",
     "kind_floor": "standard", "max_file_bytes_cap": 100 * 1024 * 1024,
     "retention_max_days": 30, "retention_default_days": 30, "auto_enroll_new_users": True},
    {"name": "Confidential inbox",
     "description": "Password-protected upload link, expires in 1 day by default, at most 2, kept 7 days.",
     "border_color": "red", "icon": "lock", "min_token_len": 20,
     "default_ttl_hours": 24, "max_ttl_hours": 48, "require_secret": "password",
     "password_min_len": 8, "password_require_alnum": True, "kind_floor": "confidential",
     "max_file_bytes_cap": 100 * 1024 * 1024, "retention_max_days": 7, "retention_default_days": 7,
     "auto_enroll_new_users": False},
)


def should_seed_default_receiver_tags(has_existing_tags: bool, receivers_already_enabled: bool) -> bool:
    """Seed the starter tags ONLY on a fresh deployment (no tags AND receivers not already on) —
    mirrors should_seed_default_note_link_tags."""
    return not has_existing_tags and not receivers_already_enabled


# --- receiver creation: "tighten-only" policy resolution ------------------------------------------
class PolicyViolation(ValueError):
    """A requested receiver override would loosen the tag floor (or is otherwise invalid)."""


def _tag_attr(tag, name, default=None):
    """Read a field from either a ReceiverTag ORM row or a plain dict (keeps this module ORM-free)."""
    if isinstance(tag, dict):
        return tag.get(name, default)
    return getattr(tag, name, default)


def _mb(n):
    """A byte count as the form shows it: whole MB when exact, else one decimal."""
    mb = n / (1024 * 1024)
    return ("%d MB" % mb) if mb == int(mb) else ("%.1f MB" % mb)


def _tighten_cap(o, key, cap, label, in_mb=False):
    """Resolve a nullable 'ceiling' axis (max_uploads / max_file_bytes / max_total_bytes) where a
    SMALLER value is tighter. cap is the tag ceiling (None = unlimited within the tag). Returns the
    resolved value (default = cap). Raises PolicyViolation on a loosen or a malformed override.
    `label` is the form's own name for the field, and `in_mb` shows a byte cap in MB (the unit the
    form takes), so the refusal reads in the words a person just saw."""
    shown = _mb if in_mb else str
    val = cap
    if key in o:
        v = o[key]
        if v is None:
            # 'unlimited' is the loosest — only allowed when the tag sets no ceiling.
            if cap is not None:
                raise PolicyViolation(
                    "%s can be at most %s for this link type, so it cannot be unlimited." % (label, shown(cap)))
            val = None
        else:
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise PolicyViolation("%s must be a positive integer or null" % key)
            if cap is not None and v > cap:
                raise PolicyViolation("%s can be at most %s for this link type." % (label, shown(cap)))
            if v > MAX_BYTES:
                raise PolicyViolation("%s is too large" % key)
            val = v
    return val


def resolve_receiver_policy(tag, overrides: dict | None = None, *, max_open_days: int | None = None,
                            keep_days: int | None = None) -> dict:
    """Merge a ReceiverTag floor with a user's requested overrides into the concrete receiver policy,
    enforcing "tighten only". Returns a dict:

        {token_len, secret_kind, secret_value (plaintext PIN/password or None — caller hashes it),
         ttl_hours (None = no expiry), kind ('standard'|'confidential'), max_uploads (None = unlimited),
         max_file_bytes (None = vault/deployment cap), max_total_bytes (None = unlimited within tag),
         retention_days (None = no receiver-imposed expiry)}

    Raises PolicyViolation if an override tries to weaken the floor or is malformed. `overrides` keys
    (all optional): token_len:int, secret_kind:str, pin:str, password:str, ttl_hours:int|None,
    kind:str, max_uploads:int|None, max_file_bytes:int|None, max_total_bytes:int|None,
    retention_days:int|None.

    ``max_open_days`` (receiver_max_open_days) caps the lifetime below the tag's: a link expires within it, and one
    whose tag would give it more, or none, is given it. ``keep_days`` (receiver_keep_days_after_close) is the
    retention, whatever the tag allows: a maker's own retention_days is refused unless it is that.
    """
    o = overrides or {}

    # --- link token length: floor is the tag minimum; longer is tighter -------------------------
    floor_token = _tag_attr(tag, "min_token_len", 10) or MIN_TOKEN_LEN_FLOOR
    floor_token = max(int(floor_token), MIN_TOKEN_LEN_FLOOR)
    token_len = floor_token
    if "token_len" in o and o["token_len"] is not None:
        v = o["token_len"]
        if isinstance(v, bool) or not isinstance(v, int):
            raise PolicyViolation("token_len must be an integer")
        if v < floor_token:
            raise PolicyViolation("The link length must be at least %d characters for this link type." % floor_token)
        if v > MAX_TOKEN_LEN:
            raise PolicyViolation("token_len cannot exceed %d" % MAX_TOKEN_LEN)
        token_len = v

    # --- link secret: may only be the SAME or STRONGER than the floor ---------------------------
    floor_secret = (_tag_attr(tag, "require_secret", "none") or "none")
    if floor_secret not in SECRET_STRENGTH:
        floor_secret = "none"
    secret_kind = floor_secret
    if "secret_kind" in o and o["secret_kind"] is not None:
        req = o["secret_kind"]
        if req not in SECRET_STRENGTH:
            raise PolicyViolation("secret_kind must be one of %s" % (SECRET_KINDS,))
        if SECRET_STRENGTH[req] < SECRET_STRENGTH[floor_secret]:
            raise PolicyViolation(
                "This link type requires at least %s; %s is not enough." % (_SECRET_WORDS[floor_secret], _SECRET_WORDS[req]))
        secret_kind = req

    secret_value = None
    if secret_kind == "pin":
        pin = (o.get("pin") or "").strip()
        if not pin.isdigit():
            raise PolicyViolation("PIN must be digits only")
        if len(pin) not in PIN_LENGTHS:
            raise PolicyViolation("PIN length must be one of %s" % (PIN_LENGTHS,))
        min_pin = int(_tag_attr(tag, "min_pin_len", 4) or 4)
        if len(pin) < min_pin:
            raise PolicyViolation("The PIN must be at least %d digits for this link type." % min_pin)
        secret_value = pin
    elif secret_kind == "password":
        pw = o.get("password") or ""
        min_len = int(_tag_attr(tag, "password_min_len", 8) or 8)
        if len(pw) < min_len:
            raise PolicyViolation("The password must be at least %d characters for this link type." % min_len)
        if len(pw) > PASSWORD_MAX_LEN:
            raise PolicyViolation("password cannot exceed %d characters" % PASSWORD_MAX_LEN)
        if _tag_attr(tag, "password_require_alnum", False):
            if not (any(c.isalpha() for c in pw) and any(c.isdigit() for c in pw)):
                raise PolicyViolation("The password must contain both letters and numbers for this link type.")
        secret_value = pw

    # --- kind: confidential is stronger; floor sets the minimum ----------------------------------
    floor_kind = (_tag_attr(tag, "kind_floor", "standard") or "standard")
    if floor_kind not in KIND_STRENGTH:
        floor_kind = "standard"
    kind = floor_kind
    if "kind" in o and o["kind"] is not None:
        req = o["kind"]
        if req not in KIND_STRENGTH:
            raise PolicyViolation("kind must be one of %s" % (KINDS,))
        if KIND_STRENGTH[req] < KIND_STRENGTH[floor_kind]:
            raise PolicyViolation(
                "this tag requires at least a '%s' receiver; you cannot use '%s'" % (floor_kind, req))
        kind = req

    # --- ttl: max_ttl_hours is the ceiling; shorter is tighter; None = no expiry -----------------
    max_ttl = _tag_attr(tag, "max_ttl_hours", None)
    default_ttl = _tag_attr(tag, "default_ttl_hours", None)
    # The deployment's ceiling (receiver_max_open_days), when it is below the tag's.
    deployment_ttl = int(max_open_days) * 24 if max_open_days else None
    by_deployment = deployment_ttl is not None and (max_ttl is None or deployment_ttl < max_ttl)
    if by_deployment:
        max_ttl = deployment_ttl
        if default_ttl is not None and default_ttl > max_ttl:
            default_ttl = max_ttl
    ttl_hours = default_ttl
    if "ttl_hours" in o:
        v = o["ttl_hours"]
        if v is None:
            if by_deployment:
                raise PolicyViolation(
                    "Upload links here accept uploads for at most %d days, so a link cannot be set to never expire."
                    % max_open_days)
            if max_ttl is not None:
                raise PolicyViolation(
                    "This link type expires links within %d hours, so a link cannot be set to never expire." % max_ttl)
            ttl_hours = None
        else:
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise PolicyViolation("ttl_hours must be a positive integer or null")
            if by_deployment and v > max_ttl:
                raise PolicyViolation("Upload links here accept uploads for at most %d days (%d hours)."
                                      % (max_open_days, max_ttl))
            if max_ttl is not None and v > max_ttl:
                raise PolicyViolation("The expiry can be at most %d hours for this link type." % max_ttl)
            if v > MAX_TTL_HOURS:
                raise PolicyViolation("ttl_hours cannot exceed %d" % MAX_TTL_HOURS)
            ttl_hours = v
    if ttl_hours is None and max_ttl is not None:
        ttl_hours = max_ttl

    # --- upload / size ceilings: smaller is tighter ----------------------------------------------
    max_uploads = _tighten_cap(o, "max_uploads", _tag_attr(tag, "max_uploads_cap", None), "The number of files")
    max_file_bytes = _tighten_cap(o, "max_file_bytes", _tag_attr(tag, "max_file_bytes_cap", None),
                                  "The size per file", in_mb=True)
    max_total_bytes = _tighten_cap(o, "max_total_bytes", _tag_attr(tag, "max_total_bytes_cap", None),
                                   "The total upload budget", in_mb=True)

    # --- retention: retention_max_days is the ceiling; shorter is tighter ------------------------
    if keep_days:
        # What the link receives is kept keep_days after it ends, whatever the tag allows (the drop vault's expiry,
        # stamped from the link's end: app/core/upload_link_deadlines.py).
        asked = o.get("retention_days")
        if asked is not None and asked != keep_days:
            raise PolicyViolation("What an upload link receives is kept %d days after the link ends here; it cannot be "
                                  "set per link." % keep_days)
        retention_days = int(keep_days)
    else:
        max_ret = _tag_attr(tag, "retention_max_days", None)
        default_ret = _tag_attr(tag, "retention_default_days", None)
        retention_days = default_ret
        if "retention_days" in o:
            v = o["retention_days"]
            if v is None:
                if max_ret is not None:
                    raise PolicyViolation(
                        "This link type deletes uploads within %d days, so they cannot be kept forever." % max_ret)
                retention_days = None
            else:
                if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                    raise PolicyViolation("retention_days must be a positive integer or null")
                if max_ret is not None and v > max_ret:
                    raise PolicyViolation("The retention period can be at most %d days for this link type." % max_ret)
                if v > MAX_RETENTION_DAYS:
                    raise PolicyViolation("retention_days cannot exceed %d" % MAX_RETENTION_DAYS)
                retention_days = v
        if retention_days is None and max_ret is not None:
            retention_days = max_ret

    return {"token_len": token_len, "secret_kind": secret_kind, "secret_value": secret_value,
            "ttl_hours": ttl_hours, "kind": kind, "max_uploads": max_uploads,
            "max_file_bytes": max_file_bytes, "max_total_bytes": max_total_bytes,
            "retention_days": retention_days}


# --- changing an existing link's retention ---------------------------------------------------------
def _tag_in_force(tag) -> bool:
    """Whether a link's tag still exists and is active. A deleted tag reaches here as None."""
    return tag is not None and bool(_tag_attr(tag, "is_active", True))


def retention_limits(tag, current_days):
    """What the owner of an existing upload link may set its retention to now, as
    ``(most_days, may_keep)``: the longest retention in days, and whether uploads may be kept with no
    retention at all (until someone deletes them).

    The link's tag decides, as it stands now rather than as it stood when the link was made: at most
    the tag's retention_max_days (MAX_RETENTION_DAYS when the tag sets none), and no retention only
    when the tag sets no maximum. A link whose tag has been deactivated or deleted has no policy left
    to lengthen it under, so its retention can only be shortened: at most what it is now, and kept
    with no retention only if it already is."""
    current = (current_days if isinstance(current_days, int) and not isinstance(current_days, bool)
               and current_days > 0 else None)
    if not _tag_in_force(tag):
        if current is None:
            return MAX_RETENTION_DAYS, True
        return min(current, MAX_RETENTION_DAYS), False
    ceiling = _tag_attr(tag, "retention_max_days", None)
    if ceiling is None:
        return MAX_RETENTION_DAYS, True
    return min(int(ceiling), MAX_RETENTION_DAYS), False


def resolve_retention_change(tag, current_days, requested):
    """Check a new retention for an existing upload link against retention_limits, and return it: a
    number of days, or None for no retention. Raises PolicyViolation, with a message fit to show, when
    the value is not a whole number of days (1 or more) or is more than the link may have."""
    most, may_keep = retention_limits(tag, current_days)
    in_force = _tag_in_force(tag)
    has_ceiling = in_force and _tag_attr(tag, "retention_max_days", None) is not None
    if requested is None:
        if may_keep:
            return None
        if in_force:
            raise PolicyViolation(
                "This link type deletes uploads within %d days, so they cannot be kept forever." % most)
        raise PolicyViolation(
            "This link's type is no longer available, so its retention can only be shortened; "
            "uploads cannot be kept forever.")
    if isinstance(requested, bool) or not isinstance(requested, int) or requested < 1:
        raise PolicyViolation("Enter the number of days to keep uploads: a whole number, 1 or more.")
    if requested > most:
        if not in_force:
            raise PolicyViolation(
                "This link's type is no longer available, so its retention can only be shortened, "
                "to %d days or fewer." % most)
        if has_ceiling:
            raise PolicyViolation("The retention period can be at most %d days for this link type." % most)
        raise PolicyViolation("The retention period can be at most %d days." % most)
    return requested
