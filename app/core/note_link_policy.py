"""Policy helpers for PUBLIC note links ("Links" feature).

A NoteLinkTag is an admin-defined security FLOOR. This module validates admin tag input, defines the
seeded default tags, and (in later phases) enforces the "a user may only tighten, never loosen" rule
when a public link is created. Create-allowlist evaluation reuses sharing_policy.user_can_create_with_tag
(a NoteLinkTag carries the same allowlist fields as a ShareTag).

Settings (in the global settings blob, like sharing_enabled):
  * public_note_links_enabled  — bool, default True (available out of the box, like sharing_enabled;
                                 an admin can turn it off)
  * public_note_link_user_cap  — int, a per-USER cap on active public links (anti-abuse), default 50
  * link_terminal_enabled      — bool, default True: file links and upload links also answer curl and wget
                                 (app/core/link_terminal.py), while each kind of link is on
"""
from __future__ import annotations

SECRET_KINDS = ("none", "pin", "password")
# The target kinds a public-link tag may expose. A note link is always 'note'; a public FILE link is
# 'file' or 'folder'. A tag's allowed_targets is any non-empty subset of these; it defaults to ['note']
# so a tag never silently permits file/folder exposure until an admin opts in.
TARGET_KINDS = ("note", "file", "folder")
# Strength ordering for the "a user may only TIGHTEN" rule: a link may require a stronger secret
# than its tag floor, never a weaker one. none < pin < password.
SECRET_STRENGTH = {"none": 0, "pin": 1, "password": 2}
# How a refusal names each secret kind to a person.
_SECRET_WORDS = {"none": "no code", "pin": "a PIN", "password": "a password"}

PIN_LENGTHS = (4, 6, 8)
# The hard floor on a link token: 6 base62 chars is the smallest "easy" id we allow (~57e9 keyspace,
# only safe alongside the always-on redemption rate limit). Longer is the default for real tiers.
MIN_TOKEN_LEN_FLOOR = 6
MAX_TOKEN_LEN = 64
# Upper bound on a link password (defensive: it is verified with argon2 on an anonymous endpoint).
PASSWORD_MAX_LEN = 256
DEFAULT_USER_CAP = 50
MAX_USER_CAP = 10_000
MAX_TTL_HOURS = 24 * 3650  # 10 years — an admin ceiling, effectively "no expiry" when unset


def public_note_links_enabled(settings_blob: dict) -> bool:
    # Default ON (matches sharing_policy.sharing_enabled): available out of the box for self-hosters.
    # Only an explicit stored False disables it; a non-bool value falls back to the ON default. Under the personal
    # profile, on (app/core/deployment_profile.py), for the people given public links.
    from app.core import deployment_profile
    return (deployment_profile.overlay(settings_blob) or {}).get("public_note_links_enabled", True) is not False


def public_file_links_enabled(settings_blob: dict) -> bool:
    # Default OFF: public FILE/FOLDER links expose stored files anonymously, so they stay disabled
    # until an admin explicitly turns them on (unlike public NOTE links, which are text-only and default
    # ON). Only an explicit stored True enables it. Under the personal profile, on (app/core/deployment_profile.py).
    from app.core import deployment_profile
    return (deployment_profile.overlay(settings_blob) or {}).get("public_file_links_enabled", False) is True


def link_terminal_enabled(settings_blob: dict) -> bool:
    # Default ON: the checks are those of the links' pages. It only narrows: a kind of link that is off stays off.
    return (settings_blob or {}).get("link_terminal_enabled", True) is not False


def public_note_link_user_cap(settings_blob: dict) -> int:
    raw = (settings_blob or {}).get("public_note_link_user_cap", DEFAULT_USER_CAP)
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_USER_CAP
    return v if 1 <= v <= MAX_USER_CAP else DEFAULT_USER_CAP


def validate_settings(payload: dict) -> None:
    """Raise ValueError if the public-link settings keys carry bad values. Called from the
    settings validator; only checks keys actually present in the payload."""
    if "public_note_links_enabled" in payload and not isinstance(
            payload["public_note_links_enabled"], bool):
        raise ValueError("public_note_links_enabled must be true or false")
    if "public_file_links_enabled" in payload and not isinstance(
            payload["public_file_links_enabled"], bool):
        raise ValueError("public_file_links_enabled must be true or false")
    if "link_terminal_enabled" in payload and not isinstance(payload["link_terminal_enabled"], bool):
        raise ValueError("link_terminal_enabled must be true or false")
    if "public_note_link_user_cap" in payload:
        v = payload["public_note_link_user_cap"]
        if isinstance(v, bool) or not isinstance(v, int) or not (1 <= v <= MAX_USER_CAP):
            raise ValueError(f"public_note_link_user_cap must be an integer 1..{MAX_USER_CAP}")


def _int_in(name, v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise ValueError(f"{name} must be an integer {lo}..{hi}")


def validate_tag_fields(data: dict, *, partial: bool = False) -> None:
    """Validate an admin NoteLinkTag create/update payload. `partial` (PATCH) only checks present keys.

    Enforces the invariants the FLOOR relies on: token length >= 6, a valid secret kind, a PIN length
    in {4,6,8}, sane password length, an ordered ttl (default <= max), and positive caps.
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
    # Nullable numeric axes: None (unset) or a positive int.
    for key, lo, hi in (("default_ttl_hours", 1, MAX_TTL_HOURS),
                        ("max_ttl_hours", 1, MAX_TTL_HOURS),
                        ("max_uses_cap", 1, 1_000_000)):
        if key in data and data[key] is not None:
            _int_in(key, data[key], lo, hi)
    d_ttl, m_ttl = data.get("default_ttl_hours"), data.get("max_ttl_hours")
    if d_ttl is not None and m_ttl is not None and d_ttl > m_ttl:
        raise ValueError("default_ttl_hours cannot exceed max_ttl_hours")
    if "allowed_targets" in data or (not partial):
        at = data.get("allowed_targets", ["note"])
        if not isinstance(at, (list, tuple)) or not at:
            raise ValueError("allowed_targets must be a non-empty list of %s" % (TARGET_KINDS,))
        for k in at:
            if k not in TARGET_KINDS:
                raise ValueError("allowed_targets values must be one of %s" % (TARGET_KINDS,))


def tag_allows_target(tag, target_kind: str) -> bool:
    """True if a public link of `target_kind` ('note'|'file'|'folder') may be created under this tag.
    Reads a NoteLinkTag ORM row OR a plain dict; a missing/blank allowed_targets is treated as the
    safe default (['note']) so an un-backfilled tag never silently permits file exposure."""
    at = _tag_attr(tag, "allowed_targets", None)
    if not at:
        at = ["note"]
    return target_kind in at


# The seeded catalog: a fresh deployment gets these (inert until public links are enabled). Colours +
# icons drive the "Shared (by me)" tiles. Longer tokens for the secure tiers; the Confidential tag
# mandates a password + one-time use + a 1-day expiry by default.
#
# What a tag may publish follows from what its token can safely carry, not from its name. Without an
# explicit allowed_targets a tag falls back to ["note"], so a fresh deployment could once publish a
# note but not a file or a folder until an admin edited a tag by hand — the feature looked broken
# rather than switched off. Seeding every tag with every kind fixed that, and went one tag too far:
# "Open" is a 6-character, never-expiring, secretless, auto-enrolled link. That floor was calibrated
# for a short text note, and against the per-IP redemption budget a 6-character token is an
# enumeration target — so from day one any user could have published a whole folder to a permanent
# guessable URL, and the tag's description never said it could.
#
# So Open publishes NOTES only and stays the short convenience link it was meant to be, while
# Restricted and Confidential — 20-character tokens, an expiry — publish notes, files and folders.
# Each description says what its tag permits. Seed-time only: an existing deployment's tags are never
# revisited, and an admin who widens or narrows a tag keeps their choice.
#
# How long a link may live: each tag that expires its links lets one live up to twice its default
# (Restricted 7 days, at most 14; Client delivery 30, at most 60; Confidential 1, at most 2). A new link
# still gets the default unless its maker picks longer, and the link's maker or an administrator can
# extend it later up to that ceiling, counted from when the link was made. With the ceiling equal to the
# default, Extend had no room on any seeded tag. Confidential keeps its password and its single view, so
# a second day only helps a recipient who has not opened the link yet. Seed-time only, like the rest:
# an existing deployment keeps the ceilings it saved, and an administrator raises one in the tag's form.
# Each description gives both, the default and the ceiling, in days.
_NOTE_ONLY = ["note"]
_ALL_TARGETS = ["note", "file", "folder"]

DEFAULT_NOTE_LINK_TAGS = (
    {"name": "Open", "description": "Short, easy link to a note — no expiry, no password, unlimited views.",
     "border_color": "green", "icon": "globe", "min_token_len": 6,
     "default_ttl_hours": None, "max_ttl_hours": None, "require_secret": "none",
     "max_uses_cap": None, "auto_enroll_new_users": True, "allowed_targets": list(_NOTE_ONLY)},
    {"name": "Restricted",
     "description": "Long link to a note, file or folder — expires after 7 days by default, at most 14, no password.",
     "border_color": "amber", "icon": "clock", "min_token_len": 20,
     "default_ttl_hours": 168, "max_ttl_hours": 336, "require_secret": "none",
     "max_uses_cap": None, "auto_enroll_new_users": True, "allowed_targets": list(_ALL_TARGETS)},
    {"name": "Client delivery",
     "description": "Password-protected link to a file or folder for a client — expires after 30 days by default, "
                    "at most 60.",
     "border_color": "blue", "icon": "link", "min_token_len": 20,
     "default_ttl_hours": 720, "max_ttl_hours": 1440, "require_secret": "password",
     "password_min_len": 8, "password_require_alnum": True, "max_uses_cap": None,
     "auto_enroll_new_users": True, "allowed_targets": ["file", "folder"]},
    {"name": "Confidential",
     "description": "Long link to a note, file or folder — password-protected, one view, "
                    "expires in 1 day by default, at most 2.",
     "border_color": "red", "icon": "lock", "min_token_len": 20,
     "default_ttl_hours": 24, "max_ttl_hours": 48, "require_secret": "password",
     "password_min_len": 8, "password_require_alnum": True, "max_uses_cap": 1,
     "auto_enroll_new_users": True, "allowed_targets": list(_ALL_TARGETS)},
)


def should_seed_default_note_link_tags(has_existing_tags: bool, links_already_enabled: bool) -> bool:
    """Seed the starter tags ONLY on a fresh deployment (no tags AND public links not already on) —
    mirrors sharing_policy.should_seed_default_tags, so an admin who has curated tags or turned the
    feature on is never handed a fresh permissive set on upgrade."""
    return not has_existing_tags and not links_already_enabled


# --- link creation: "tighten-only" policy resolution ----------------------------------------------
# A NoteLinkTag is the admin FLOOR. When a user creates a public link they may make it MORE
# restrictive than the tag (longer token, stronger/added secret, shorter expiry, fewer uses) but
# never LESS. resolve_link_policy is the single chokepoint that merges the tag floor with the user's
# requested overrides and REJECTS any attempt to loosen. It is pure (no DB, no hashing) so it is
# fully unit-testable; the caller hashes the returned secret and persists the frozen policy on the
# link row (so a later tag edit/delete never changes an existing link).

class PolicyViolation(ValueError):
    """A requested link override would loosen the tag floor (or is otherwise invalid)."""


def _tag_attr(tag, name, default=None):
    """Read a field from either a NoteLinkTag ORM row or a plain dict (keeps this module ORM-free
    and lets tests pass a dict)."""
    if isinstance(tag, dict):
        return tag.get(name, default)
    return getattr(tag, name, default)


def _uses(n):
    """A use cap as a refusal names it: one view or download is singular (the seeded Confidential
    tag allows exactly one)."""
    return "1 view or download" if n == 1 else "%d views or downloads" % n


def resolve_link_policy(tag, overrides: dict | None = None) -> dict:
    """Merge a NoteLinkTag floor with a user's requested overrides into the concrete link policy,
    enforcing "tighten only". Returns a dict:

        {token_len, secret_kind, secret_value (plaintext PIN/password or None — caller hashes it),
         ttl_hours (None = no expiry), max_uses (None = unlimited)}

    Raises PolicyViolation if an override tries to weaken the floor or is malformed. `overrides`
    keys (all optional): token_len:int, secret_kind:str, pin:str, password:str,
    ttl_hours:int|None (absent = tag default; explicit None = no expiry), max_uses:int|None.
    """
    o = overrides or {}
    floor_secret = (_tag_attr(tag, "require_secret", "none") or "none")
    if floor_secret not in SECRET_STRENGTH:
        floor_secret = "none"

    # --- token length: floor is the tag minimum; longer is tighter -------------------------------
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

    # --- secret: may only be the SAME or STRONGER than the floor ---------------------------------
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

    # --- ttl: max_ttl_hours is the ceiling; shorter is tighter; None = no expiry -----------------
    max_ttl = _tag_attr(tag, "max_ttl_hours", None)
    default_ttl = _tag_attr(tag, "default_ttl_hours", None)
    ttl_hours = default_ttl
    if "ttl_hours" in o:
        v = o["ttl_hours"]
        if v is None:
            # "no expiry" is the loosest option — only allowed when the tag sets no ceiling.
            if max_ttl is not None:
                raise PolicyViolation(
                    "This link type expires links within %d hours, so a link cannot be set to never expire." % max_ttl)
            ttl_hours = None
        else:
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise PolicyViolation("ttl_hours must be a positive integer or null")
            if max_ttl is not None and v > max_ttl:
                raise PolicyViolation("The expiry can be at most %d hours for this link type." % max_ttl)
            if v > MAX_TTL_HOURS:
                raise PolicyViolation("ttl_hours cannot exceed %d" % MAX_TTL_HOURS)
            ttl_hours = v
    # A tag with a ceiling but no default: default to the ceiling rather than "no expiry".
    if ttl_hours is None and max_ttl is not None:
        ttl_hours = max_ttl

    # --- max_uses: max_uses_cap is the ceiling; fewer is tighter; None = unlimited ----------------
    cap = _tag_attr(tag, "max_uses_cap", None)
    max_uses = cap
    if "max_uses" in o:
        v = o["max_uses"]
        if v is None:
            if cap is not None:
                raise PolicyViolation(
                    "This link type allows at most %s per link, so it cannot be unlimited." % _uses(cap))
            max_uses = None
        else:
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise PolicyViolation("max_uses must be a positive integer or null")
            if cap is not None and v > cap:
                raise PolicyViolation("This link type allows at most %s per link." % _uses(cap))
            max_uses = v

    return {"token_len": token_len, "secret_kind": secret_kind, "secret_value": secret_value,
            "ttl_hours": ttl_hours, "max_uses": max_uses}
