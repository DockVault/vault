"""Pure account-password policy checks driven by the admin Security settings.

No app imports, so it unit-tests in isolation; the caller reads the SystemSetting('global') blob and
passes it in. The API model already enforces an absolute floor (min_length=8); this raises the
minimum and adds the optional complexity requirements the admin turns on.
"""

HARD_FLOOR = 8  # the API model's min_length; the stored policy can only tighten above this
# The most the stored policy can ask for. Past the 1024 characters a new password may have, nobody could choose one: no
# account made, no password changed or reset.
MOST = 128


def least_length(cfg) -> int:
    """The least length of a password under ``cfg``: what is saved, from HARD_FLOOR to MOST."""
    try:
        saved = int(cfg.get("password_min_length"))
    except (TypeError, ValueError, OverflowError):
        saved = HARD_FLOOR
    return min(MOST, max(HARD_FLOOR, saved))


def password_policy_errors(password, cfg):
    """Return a list of human-readable requirement phrases `password` FAILS under policy `cfg`
    (a dict from the settings blob). Empty list = the password is acceptable.

    cfg keys (all optional): password_min_length (int; kept from HARD_FLOOR to MOST), and the booleans
    require_uppercase / require_lowercase / require_numbers / require_special. A missing/false toggle
    is not enforced; an absent/invalid min falls back to HARD_FLOOR.
    """
    pw = password or ""
    min_len = least_length(cfg)

    errors = []
    if len(pw) < min_len:
        errors.append(f"be at least {min_len} characters long")
    if cfg.get("require_uppercase") and not any(c.isupper() for c in pw):
        errors.append("include an uppercase letter")
    if cfg.get("require_lowercase") and not any(c.islower() for c in pw):
        errors.append("include a lowercase letter")
    if cfg.get("require_numbers") and not any(c.isdigit() for c in pw):
        errors.append("include a number")
    if cfg.get("require_special") and not any((not c.isalnum()) and (not c.isspace()) for c in pw):
        errors.append("include a special character")
    return errors


def password_policy_view(cfg):
    """The enforced policy in a shape safe to show an UNAUTHENTICATED client (the invite-acceptance
    form), so the displayed requirements can never drift from what `password_policy_errors` enforces.

    Reads the SAME keys with the SAME clamps/coercions: min_length by least_length, and each
    complexity flag reported as a real bool (a missing/false/odd toggle is `False`, matching the
    `cfg.get(...)` truthiness the enforcer uses — see the settings-save `undefined !== false` lesson).
    """
    cfg = cfg if isinstance(cfg, dict) else {}
    return {
        "min_length": least_length(cfg),
        "require_uppercase": cfg.get("require_uppercase") is True,
        "require_lowercase": cfg.get("require_lowercase") is True,
        "require_numbers": cfg.get("require_numbers") is True,
        "require_special": cfg.get("require_special") is True,
    }
