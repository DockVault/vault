"""What kind of deployment this is: DEPLOYMENT_PROFILE, ``standard`` or ``personal``.

``standard`` (the default, and an empty line) changes nothing anywhere: every policy is what the administrators and
the .env make it, as in every release before this setting.

``personal`` is for a managing operator's deployments, each serving its people their own vaults and run from the host
(python -m app.core.host_operator). It sets a preset and locks it, so that nothing inside the app changes it, through
any endpoint, on either surface:

- sign-up off, and invitations only from the host command (``invite``): the administrators' invitation switch reads
  off, so an invitation is never made in the app, and one the host made stands as it always does; a single sign-on
  provider makes no account at a first sign-in (it lets in only the accounts there are, and invitations);
- people find each other by exact username only (DIRECTORY_DISCOVERY=exact_username) and share only with their
  accepted contacts (SHARE_WITH_CONTACTS_ONLY, and DEFAULT_REACHABLE_BY=contacts); a person who chose nothing is
  findable as FINDABLE_DEFAULT says;
- sharing on, the people search's department scope the whole deployment's;
- public links (note, file and upload links) and zero-knowledge vaults offered, each only to a person given the extra
  (the per-person defaults off: the host command's ``set-entitlements`` gives them);
- each person's default limits: STORAGE_GB of storage, VAULTS vaults, FILE_SIZE_MB per file (never above
  MAX_FILE_SIZE_MB), with the storage limit counting what a person's vaults store (``storage_counts_stored_bytes``),
  so a lowered limit stops new uploads; the host command's ``set-limits ... default`` returns a person to them;
- no SFTP for anyone: the SFTP server does not start and refuses every sign-in, and the app makes neither a temporary
  credential nor an SSH key.

It requires ADMIN_SURFACE=on_demand (administration from the host, never at the web address): started otherwise, or
with an .env line that sets a pinned value to another one (DIRECTORY_DISCOVERY=prefix, SHARE_WITH_CONTACTS_ONLY=false,
RUN_SFTP=1, BRAND_ENABLE_SIGNUP=true, ...), the vault refuses to start and names the line (setting_problems, called
where the other start refusals are, app/core/config.py). A pinned value the .env leaves unset takes the preset's.

How it holds: the general settings store keeps whatever was saved (nothing is written, so a deployment that leaves
the profile finds its own values again); every reader of a pinned value asks overlay() of the stored settings
(STORED), or deployment_value() for the discovery settings (DISCOVERY), so the preset is in force wherever it is read.
The settings registry counts each pinned key as locked (settings_registry.listed_locked, beside whatever
SETTINGS_LOCKED_KEYS names: the union, never instead), so PUT /settings takes a pinned key only at its preset value
(which a whole-page save sends back) and refuses any other, and the Settings pages show them under "Set by your
provider" (app/core/settings_catalogue.py).
"""
from __future__ import annotations

import os
from typing import Optional

ENV = "DEPLOYMENT_PROFILE"
STANDARD = "standard"
PERSONAL = "personal"
PROFILES = (STANDARD, PERSONAL)

# Who may find a person who chose nothing, under the personal profile: "anyone" is anyone who types their exact
# username (the people search finds nobody by anything else). The one line to change for "only once they turn it
# on": "nobody" (each person then turns it on for themselves, PUT /account/privacy).
FINDABLE_DEFAULT = "anyone"

# Each person's default limits under the personal profile.
STORAGE_GB = 2
VAULTS = 3
FILE_SIZE_MB = 100

# The pinned values the general settings store holds (PUT /settings), by key.
STORED = {
    "signup_enabled": False,
    "invite_enabled": False,
    "sharing_enabled": True,
    "directory_search_scope": "deployment",
    "public_note_links_enabled": True,
    "public_file_links_enabled": True,
    "public_receivers_enabled": True,
    "zero_knowledge_enabled": True,
    "default_user_quota": STORAGE_GB,
    "max_vaults_per_user": VAULTS,
    "max_file_size": FILE_SIZE_MB,
    "storage_counts_stored_bytes": True,
    "default_zero_knowledge_entitled": False,
    "default_public_links_entitled": False,
}

# The pinned values of the discovery settings (app/core/contacts.py), each an .env setting of the same name upper case.
DISCOVERY = {
    "directory_discovery": "exact_username",
    "share_with_contacts_only": True,
    "default_findable_by": FINDABLE_DEFAULT,
    "default_reachable_by": "contacts",
}

PINNED = frozenset(STORED) | frozenset(DISCOVERY)

# The .env lines a personal deployment may not turn on: SFTP (run_combined.py starts its server under RUN_SFTP) and
# the deployment's ceiling on sign-up (BRAND_ENABLE_SIGNUP; unset, the ceiling is open, and the profile closes it).
SWITCHED_OFF = ("RUN_SFTP", "BRAND_ENABLE_SIGNUP")

REASON = ("Set by your provider for this deployment (DEPLOYMENT_PROFILE=personal), so it cannot be changed here. "
          "Whoever runs the vault sets it for everyone it serves.")

SFTP_OFF = "SFTP is not offered on this deployment."
NO_TEMPORARY_CREDENTIALS = "Temporary credentials are not offered on this deployment: it offers no SFTP."


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _settings():
    from app.core.config import settings
    return settings


def normalise(value) -> str:
    """DEPLOYMENT_PROFILE as the start reads it: in lower case, without the spaces around it; empty is standard."""
    return str(value or "").strip().lower() or STANDARD


def current(settings=None) -> str:
    """The profile in force: ``personal`` only when the setting says exactly that (the start refuses any value that
    is not a profile), else ``standard``."""
    settings = settings if settings is not None else _settings()
    return PERSONAL if normalise(getattr(settings, "deployment_profile", STANDARD)) == PERSONAL else STANDARD


def is_personal(settings=None) -> bool:
    return current(settings) == PERSONAL


def pins(key: str, settings=None) -> bool:
    """Whether the profile in force pins the setting ``key`` (and so locks it)."""
    return key in PINNED and is_personal(settings)


def overlay(blob, settings=None):
    """The general settings ``blob`` as its readers must read it: under the personal profile with every value of STORED
    in place of what was saved (a new dict; the stored row is never changed), else ``blob`` itself, untouched."""
    if not is_personal(settings):
        return blob
    return {**(blob if isinstance(blob, dict) else {}), **STORED}


def discovery_value(key: str, settings=None):
    """The preset's value of the discovery setting ``key`` under the personal profile, else None."""
    return DISCOVERY.get(key) if is_personal(settings) else None


def shown(key: str) -> str:
    """The preset's value of ``key`` in words, for the Settings pages."""
    value = STORED[key] if key in STORED else DISCOVERY[key]
    if isinstance(value, bool):
        return "on" if value else "off"
    if key == "default_user_quota":
        return f"{value} GB"
    if key == "max_file_size":
        return f"{value} MB"
    return str(value)


def sftp_closed(settings=None) -> bool:
    """Whether SFTP is shut for everyone: under the personal profile."""
    return is_personal(settings)


def _explicit(candidate, field: str) -> bool:
    """Whether the .env (or the environment) sets ``field``: pydantic counts what a source gave it, and the
    environment says so for a namespace that is no settings object. An empty line is no value."""
    given = field in (getattr(candidate, "model_fields_set", None) or set())
    raw = os.environ.get(field.upper())
    if raw is not None and raw.strip() == "":
        return False
    return given or raw is not None


def setting_problems(candidate) -> list:
    """What stops the start, one sentence each: a DEPLOYMENT_PROFILE that is not a profile; and with ``personal``, an
    ADMIN_SURFACE other than on_demand, an .env line that sets a pinned discovery setting to another value, RUN_SFTP
    on, BRAND_ENABLE_SIGNUP on. None of them is a secret, so each sentence names its value."""
    raw = normalise(getattr(candidate, "deployment_profile", STANDARD))
    if raw not in PROFILES:
        return [f"{ENV} must be one of {', '.join(PROFILES)} (it is {raw!r})"]
    if raw != PERSONAL:
        return []
    problems = []
    surface = str(getattr(candidate, "admin_surface", "combined") or "").strip().lower()
    if surface != "on_demand":
        problems.append(f"{ENV}=personal needs ADMIN_SURFACE=on_demand (it is {surface!r}): a personal deployment's "
                        "administration runs only on demand, from the host, never at the web address")
    for field, pinned in DISCOVERY.items():
        if not _explicit(candidate, field):
            continue
        value = getattr(candidate, field, None)
        said = value.strip().lower() if isinstance(value, str) else value
        if said != pinned:
            words = ("true" if pinned else "false") if isinstance(pinned, bool) else pinned
            given = ("true" if said else "false") if isinstance(said, bool) else said
            problems.append(f"{ENV}=personal sets {field.upper()} to {words}, and .env sets it to {given!r}: "
                            f"remove the line or set it to {words}")
    for name in SWITCHED_OFF:
        if _truthy(os.environ.get(name)):
            what = "SFTP" if name == "RUN_SFTP" else "sign-up"
            problems.append(f"{ENV}=personal turns {what} off, and .env sets {name}={os.environ.get(name).strip()}: "
                            f"remove the line")
    return problems


def refuse_component(component: str, settings=None) -> Optional[str]:
    """Why the process ``component`` (as bootstrap_entrypoint names it) may not start under the profile, or None: the
    SFTP server never starts on a personal deployment."""
    if component == "SFTP" and is_personal(settings):
        return f"{ENV}=personal offers no SFTP, so the SFTP server does not start here"
    return None
