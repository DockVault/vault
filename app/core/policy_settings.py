"""The policies of the general settings store that SETTINGS_LOCKED_KEYS may lock: invitations and sign-up, sharing and
the people search's department scope, the three kinds of public link, and zero-knowledge vaults.

They stay where they always were, in the general settings store (PUT /settings, ``system_settings`` 'global'), read by
the readers they always had, so no saved value moves and a deployment that locks nothing sees no change. The settings
registry lists them (register_listed) in the group ``access_policy``, so that SETTINGS_LOCKED_KEYS can name the group
or a key. ``*`` does not cover them (``by_star=False``): a deployment that locked ``*`` before they could be locked
keeps them as it had them. A locked key keeps the value in force (the one saved, else the shipped default; under
DEPLOYMENT_PROFILE=personal the profile's, app/core/deployment_profile.py, which locks them too): PUT /settings takes it
only at that value, which a whole-page save sends back, and leaves what is saved as it was; any other value is refused
(settle).
"""
from __future__ import annotations

GROUP = "access_policy"

INVITE_KEY = "invite_enabled"
SIGNUP_KEY = "signup_enabled"
SHARING_KEY = "sharing_enabled"
SCOPE_KEY = "directory_search_scope"
NOTE_LINKS_KEY = "public_note_links_enabled"
FILE_LINKS_KEY = "public_file_links_enabled"
UPLOAD_LINKS_KEY = "public_receivers_enabled"
ZERO_KNOWLEDGE_KEY = "zero_knowledge_enabled"
KEYS = (INVITE_KEY, SIGNUP_KEY, SHARING_KEY, SCOPE_KEY, NOTE_LINKS_KEY, FILE_LINKS_KEY, UPLOAD_LINKS_KEY,
        ZERO_KNOWLEDGE_KEY)

SCOPES = ("deployment", "same_department")
DEFAULT_SCOPE = "deployment"


def signup_allowed() -> bool:
    """The deployment's ceiling on self-signup: BRAND_ENABLE_SIGNUP, set by whoever runs the deployment (the admin
    brand editor cannot change it), and closed under the personal profile. False: no administrator can turn sign-up
    on here."""
    from app.config.branding import get_branding
    from app.core import deployment_profile
    return bool(getattr(get_branding(), "enable_signup", True)) and not deployment_profile.is_personal()


def search_scope(blob) -> str:
    """directory_search_scope in force, from the general settings ``blob``: ``deployment`` (the default, and for a
    value that is not one) or ``same_department``."""
    from app.core import deployment_profile
    blob = deployment_profile.overlay(blob)
    value = blob.get(SCOPE_KEY) if isinstance(blob, dict) else None
    return value if value in SCOPES else DEFAULT_SCOPE


def in_force(key: str, blob):
    """The value of ``key`` in force, from the general settings ``blob``, through the reader every check asks."""
    if key in (INVITE_KEY, SIGNUP_KEY):
        from app.core.account_policy import apply_signup_ceiling, effective_account_policy
        return apply_signup_ceiling(effective_account_policy(blob), signup_allowed())[key]
    if key == SHARING_KEY:
        from app.core.sharing_policy import sharing_enabled
        return sharing_enabled(blob)
    if key == SCOPE_KEY:
        return search_scope(blob)
    if key in (NOTE_LINKS_KEY, FILE_LINKS_KEY):
        from app.core import note_link_policy
        reader = (note_link_policy.public_note_links_enabled if key == NOTE_LINKS_KEY
                  else note_link_policy.public_file_links_enabled)
        return reader(blob)
    if key == UPLOAD_LINKS_KEY:
        from app.core.receiver_policy import public_receivers_enabled
        return public_receivers_enabled(blob)
    if key == ZERO_KNOWLEDGE_KEY:
        from app.core import deployment_profile
        from app.core.zero_knowledge_rules import switch_on
        return switch_on(deployment_profile.overlay(blob))
    raise KeyError(key)


def is_locked(key: str, settings=None) -> bool:
    """Whether SETTINGS_LOCKED_KEYS names ``key`` or the group, or the deployment's profile pins it."""
    from app.core import settings_registry
    return settings_registry.listed_locked(key, settings)


def locked_keys(settings=None) -> list:
    return [key for key in KEYS if is_locked(key, settings)]


def settle(payload: dict, read_blob) -> None:
    """Take every locked key out of the settings ``payload`` when it holds the value in force (from the stored
    settings, which ``read_blob()`` reads, only when a locked key is sent), so what is saved stays exactly as it was;
    raise ValueError, in words, for a locked key sent with any other value. A key that is not locked is left to the
    save's own checks."""
    blob = None
    for key in KEYS:
        if key not in payload or not is_locked(key):
            continue
        if blob is None:
            blob = read_blob()
        value, held = payload[key], in_force(key, blob)
        if type(value) is type(held) and value == held:
            payload.pop(key)
            continue
        raise ValueError(f"{key} is locked by the deployment")


def _register() -> None:
    from app.core import settings_registry as registry
    entries = (
        (INVITE_KEY, registry.ESSENTIAL, "0.13.0", "accounts", "Invitations",
         "Whether administrators may invite people by link. The host command's invitations stand either way."),
        (SIGNUP_KEY, registry.ADVANCED, "0.13.0", "accounts", "Self-signup",
         "Whether people may make their own account, within BRAND_ENABLE_SIGNUP."),
        (SHARING_KEY, registry.ESSENTIAL, "0.6.0", "sharing", "Sharing",
         "Whether people may share files, folders and vaults with each other."),
        (SCOPE_KEY, registry.ADVANCED, "0.6.0", "sftp", "Who the people search reaches",
         "deployment (the default): anyone the discovery settings let a person find; same_department: only people "
         "who share a department with them."),
        (NOTE_LINKS_KEY, registry.ESSENTIAL, "0.15.0", "notelinks", "Public note links",
         "Whether people may publish notes by public link."),
        (FILE_LINKS_KEY, registry.ESSENTIAL, "0.23.0", "notelinks", "Public file links",
         "Whether people may publish files and folders by public link."),
        (UPLOAD_LINKS_KEY, registry.ESSENTIAL, "0.23.0", "uploadlinks", "Upload links",
         "Whether people may make links that let anyone send them files."),
        (ZERO_KNOWLEDGE_KEY, registry.ESSENTIAL, "0.6.0", "sftp", "Zero-knowledge vaults",
         "Whether zero-knowledge vaults may be made, where the plan offers them."),
    )
    for key, level, since, page, label, help_ in entries:
        if key not in registry._LISTED:
            registry.register_listed(key, group=GROUP, level=level, since=since, page=page, label=label,
                                     help=help_ + " Locked only by naming access_policy or this key in "
                                     "SETTINGS_LOCKED_KEYS (not by *), and then kept as it is.", by_star=False)


_register()
