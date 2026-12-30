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
  findable only by their accepted contacts (FINDABLE_DEFAULT), by strangers not at all until they turn it on
  themselves (PUT /account/privacy);
- sharing on, the people search's department scope the whole deployment's;
- public links (note, file and upload links) and zero-knowledge vaults offered, each only to a person given the extra
  (the per-person defaults off: the host command's ``set-entitlements`` gives them); a person holds at most LINKS
  active upload links, each accepts uploads for at most LINK_DAYS days, and what it received is kept KEEP_DAYS days
  after it ends, then deleted, with reminders 3 days and 1 day before (app/core/receiver_policy.py);
- each person's default limits: STORAGE_GB of storage, VAULTS vaults, FILE_SIZE_MB per file (0: no limit of its own,
  so the deployment's MAX_FILE_SIZE_MB), with the storage limit counting what a person's vaults store
  (``storage_counts_stored_bytes``), so a lowered limit stops new uploads; the host command's ``set-limits ... default``
  returns a person to them. The vault of an upload link does not count toward a person's vaults, live or ended
  (app/core/account_limits.py, drop_vaults_counted): once the link has ended and nothing is left in it, it is deleted
  with the link (app/core/emptied_link_vaults.py). Neither it nor the person's main vault sets
  anything aside from their storage (account_limits.unreserved): what they store counts toward the storage limit as
  it arrives, the main vault's size is the storage limit and a link's its total, never above it;
- no secure rooms and no calls (REGISTERED): both need a workspace of one's own, and the people of one of these
  deployments may be strangers to each other. Chats stay as the deployment has them, under the same discovery rules,
  and nothing widens whom they reach: ``chat_reach`` is held at ``directory`` (REGISTERED), and an administrator's
  power does not pass the reach rule there (app/core/chat.py, _acts_as_admin);
- nobody sees another's email address or phone number, and a full name only an accepted contact's (REGISTERED, and
  app/core/person_card.py);
- no SFTP for anyone: the SFTP server does not start and refuses every sign-in, and the app makes neither a temporary
  credential nor an SSH key; a temporary credential's web session opened before the switch is refused at its next
  request, as an ended one;
- a person's limits and extras, and accounts, come from the host command only: PATCH /users/{id} with a limit or an
  extra answers 403 (LIMITS_FROM_HOST), and so does POST /users (ACCOUNTS_FROM_HOST), before any account is read or
  written (the second factor either route asks is taken before that);
- a temporary administrator, made from the host for one run of the administration, is kept from the people's content:
  it changes nobody's sign-in details but its own, has no say over a vault that is somebody else's, adds nobody to a
  department that opens one, and is not shown the words people wrote (app/core/run_admins.py, kept_from_people).

It requires ADMIN_SURFACE=on_demand (administration from the host, never at the web address): started otherwise, or
with an .env line that sets a pinned value to another one (DIRECTORY_DISCOVERY=prefix, SHARE_WITH_CONTACTS_ONLY=false,
RUN_SFTP=1, BRAND_ENABLE_SIGNUP=true, ...), the vault refuses to start and names the line (setting_problems, called
where the other start refusals are, app/core/config.py). A pinned value the .env leaves unset takes the preset's.

How it holds: the general settings store keeps whatever was saved (nothing is written, so a deployment that leaves
the profile finds its own values again); every reader of a pinned value asks overlay() of the stored settings
(STORED), or deployment_value() for the discovery settings (DISCOVERY), and the settings registry asks
registered_value() for the settings it stores itself (REGISTERED), so the preset is in force wherever it is read.
The settings registry counts each pinned key as locked (settings_registry.listed_locked, beside whatever
SETTINGS_LOCKED_KEYS names: the union, never instead), so PUT /settings takes a pinned key only at its preset value
(which a whole-page save sends back) and refuses any other, and the Settings pages show them under "Set by your
provider" (app/core/settings_catalogue.py).

Each start records the profile it runs (record: a row of system_settings, written under the start's turn). The first
start that runs another profile says so in Activity, once; a database with no record ran ``standard`` (every release
before this setting), unless the start made it. One that leaves ``personal`` warns at the start what opens again
(reopened): what the profile held is the deployment's own again, as it was stored.
"""
from __future__ import annotations

import os
from typing import Optional

ENV = "DEPLOYMENT_PROFILE"
STANDARD = "standard"
PERSONAL = "personal"
PROFILES = (STANDARD, PERSONAL)

# Who may find a person who chose nothing, under the personal profile: their accepted contacts, so that a contact can
# pick them where they share; a stranger finds them not at all. Each person decides for themselves (PUT
# /account/privacy): "anyone" is anyone who types their exact username (the people search finds nobody by anything
# else); "nobody" hides them from their contacts too.
FINDABLE_DEFAULT = "contacts"

# Each person's default limits under the personal profile: one vault and 1 GB in total (the vault reads GB as GiB, so a
# file of exactly 1 GiB fits an empty vault of that size), and no file size of its own (0: the deployment's ceiling,
# MAX_FILE_SIZE_MB, as upload_policy.effective_max_file_bytes reads it).
STORAGE_GB = 1
VAULTS = 1
FILE_SIZE_MB = 0

# Upload links under the personal profile (app/core/receiver_policy.py): at most LINKS active links a person, each
# accepting uploads for at most LINK_DAYS days from its making, and what a link received kept KEEP_DAYS days after the
# link ends, then deleted (with reminders before: app/core/expiry_reminders.py).
LINKS = 5
LINK_DAYS = 10
KEEP_DAYS = 10
# Their settings, read in their place under the profile (link_preset), whatever is saved; a save takes each only at
# that value and leaves it out (PUT /settings). Not pinned as STORED is: the settings pages hold them as fields.
LINK_PRESET = {
    "public_receiver_user_cap": LINKS,
    "receiver_max_open_days": LINK_DAYS,
    "receiver_keep_days_after_close": KEEP_DAYS,
}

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
    "email_change_requires_verification": True,
}

# The pinned values of the discovery settings (app/core/contacts.py), each an .env setting of the same name upper case.
DISCOVERY = {
    "directory_discovery": "exact_username",
    "share_with_contacts_only": True,
    "default_findable_by": FINDABLE_DEFAULT,
    "default_reachable_by": "contacts",
}

PINNED = frozenset(STORED) | frozenset(DISCOVERY)

# The settings of REGISTERED that have an .env line of their own, which may not say otherwise (setting_problems).
PEOPLE = ("people_see_email", "people_see_phone", "people_outside_see_details", "calendar_readers")

# The pinned values of the settings the registry stores itself (app/core/settings_registry.py, managed_settings).
REGISTERED = {
    "rooms_enabled": False,
    "chat_calls_enabled": False,
    "chat_group_calls_enabled": False,
    "chat_reach": "directory",
    # The people of one of these deployments may be strangers to each other: nobody's address or number is shown to
    # another, and a full name only to an accepted contact (app/core/person_card.py).
    "people_see_email": False,
    "people_see_phone": False,
    "people_outside_see_details": False,
    # Whoever runs one of these deployments is no part of the people's own affairs: an event is closed to the server
    # unless its person says otherwise (app/core/readers.py).
    "calendar_readers": "choose_nobody",
}

# The .env lines a personal deployment may not turn on: SFTP (run_combined.py starts its server under RUN_SFTP) and
# the deployment's ceiling on sign-up (BRAND_ENABLE_SIGNUP; unset, the ceiling is open, and the profile closes it).
SWITCHED_OFF = ("RUN_SFTP", "BRAND_ENABLE_SIGNUP")

REASON = ("Set by your provider for this deployment (DEPLOYMENT_PROFILE=personal), so it cannot be changed here. "
          "Whoever runs the vault sets it for everyone it serves.")

SFTP_OFF = "SFTP is not offered on this deployment."
NO_TEMPORARY_CREDENTIALS = "Temporary credentials are not offered on this deployment: it offers no SFTP."

# What the app answers under the personal profile to an administrator who sets a person's limits or extras, or makes
# an account: both are the host command's (a limit, an extra given or taken, an account: each from the host).
PERSON_LIMIT_FIELDS = frozenset({"storage_quota_gb", "vault_limit", "file_size_limit_mb", "zero_knowledge_entitled",
                                 "public_links_entitled"})
LIMITS_FROM_HOST = ("On this deployment a person's limits and extras are set from the host, not here: python -m "
                    "app.core.host_operator set-limits (storage, vaults, file size) or set-entitlements "
                    "(zero-knowledge vaults, public links).")
ACCOUNTS_FROM_HOST = ("On this deployment accounts are made from the host, not here: an invitation from python -m "
                      "app.core.host_operator invite.")

# The row of system_settings that holds the profile the last start ran (record).
RECORD_KEY = "deployment_profile"


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _settings():
    """The settings in force. A process that has not started its runtime yet (a script, a one-off command) starts it
    here, as app/core/surfaces.py deployment_mode does: until the start the settings hold only their defaults, a
    standard deployment's, and every check of the profile would get the widest answer. A start that fails raises."""
    from app.core import config
    if not config.runtime_is_initialized():
        config.initialize_runtime(interactive=False)
    return config.settings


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


def whom_to_ask() -> str:
    """Whom a sentence names for help. The people of a personal deployment have no administrator that they know of."""
    return "whoever runs this vault" if is_personal() else "an administrator"


def pins(key: str, settings=None) -> bool:
    """Whether the profile in force pins the setting ``key`` (and so locks it)."""
    return key in PINNED and is_personal(settings)


def link_preset(key: str, settings=None):
    """The personal profile's value of the upload-link setting ``key`` (LINK_PRESET), or None on any other profile,
    where the saved value (or the shipped default) is in force."""
    return LINK_PRESET[key] if is_personal(settings) else None


def overlay(blob, settings=None):
    """The general settings ``blob`` as its readers must read it: under the personal profile with every value of STORED
    in place of what was saved (a new dict; the stored row is never changed), else ``blob`` itself, untouched."""
    if not is_personal(settings):
        return blob
    return {**(blob if isinstance(blob, dict) else {}), **STORED}


def discovery_value(key: str, settings=None):
    """The preset's value of the discovery setting ``key`` under the personal profile, else None."""
    return DISCOVERY.get(key) if is_personal(settings) else None


def registered_value(key: str, settings=None):
    """The preset's value of the registry's setting ``key`` under the personal profile, else None."""
    return REGISTERED.get(key) if key in REGISTERED and is_personal(settings) else None


def shown(key: str) -> str:
    """The preset's value of ``key`` in words, for the Settings pages."""
    value = STORED[key] if key in STORED else DISCOVERY[key]
    if isinstance(value, bool):
        return "on" if value else "off"
    if key == "default_user_quota":
        return f"up to {value} GB in total"
    if key == "max_file_size":
        if not value or value <= 0:
            return "no limit per file below the deployment's largest file (MAX_FILE_SIZE_MB)"
        return f"{value} MB"
    return str(value)


def sftp_closed(settings=None) -> bool:
    """Whether SFTP is shut for everyone: under the personal profile."""
    return is_personal(settings)


def temporary_credentials_offered(settings=None) -> bool:
    """Whether this deployment offers temporary credentials at all. Not under the personal profile, which offers no
    SFTP and lets no temporary credential sign in to the web app either. A standard deployment offers them whether
    or not it runs SFTP: a temporary credential also signs in to the web app. The one decision: the routes that make
    one refuse by it (NO_TEMPORARY_CREDENTIALS), and GET /features reports it (services.temp_credentials), so the
    web app offers what the server makes."""
    return not sftp_closed(settings)


def _explicit(candidate, field: str) -> bool:
    """Whether the .env (or the environment) sets ``field``: pydantic counts what a source gave it, and the
    environment says so for a namespace that is no settings object. An empty line is no value."""
    given = field in (getattr(candidate, "model_fields_set", None) or set())
    raw = os.environ.get(field.upper())
    if raw is not None and raw.strip() == "":
        return False
    return given or raw is not None


def _contradicted(field: str, value, pinned) -> list:
    """The problem of an .env line that sets ``field`` to ``value``, where the profile holds it at ``pinned``."""
    said = value.strip().lower() if isinstance(value, str) else value
    if said == pinned:
        return []
    words = ("true" if pinned else "false") if isinstance(pinned, bool) else pinned
    given = ("true" if said else "false") if isinstance(said, bool) else said
    return [f"{ENV}=personal sets {field.upper()} to {words}, and .env sets it to {given!r}: "
            f"remove the line or set it to {words}"]


def setting_problems(candidate) -> list:
    """What stops the start, one sentence each: a DEPLOYMENT_PROFILE that is not a profile; and with ``personal``, an
    ADMIN_SURFACE other than on_demand, an .env line that sets a pinned setting to another value, RUN_SFTP on,
    BRAND_ENABLE_SIGNUP on. None of them is a secret, so each sentence names its value."""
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
        if _explicit(candidate, field):
            problems += _contradicted(field, getattr(candidate, field, None), pinned)
    for field in PEOPLE:
        if _explicit(candidate, field):
            problems += _contradicted(field, getattr(candidate, field, None), REGISTERED[field])
    for name in SWITCHED_OFF:
        if _truthy(os.environ.get(name)):
            what = "SFTP" if name == "RUN_SFTP" else "sign-up"
            problems.append(f"{ENV}=personal turns {what} off, and .env sets {name}={os.environ.get(name).strip()}: "
                            f"remove the line")
    return problems


def recorded(db) -> Optional[str]:
    """The profile the last start ran, or None when no start recorded one."""
    from app.core.models import SystemSetting
    row = db.get(SystemSetting, RECORD_KEY)
    value = row.value if row is not None else None
    profile = value.get("profile") if isinstance(value, dict) else None
    return profile if profile in PROFILES else None


def record(db, *, new_database: bool, profile: Optional[str] = None) -> Optional[tuple]:
    """Record ``profile`` (the profile in force) as the one this start runs. When the last start ran another, say so
    in Activity (one row: from which to which) and return ``(before, profile)``; else return None, and only the record
    is written. A database with no record ran ``standard``, as every release before this setting did, unless it is
    ``new_database`` (this start made it): then its first record writes nothing else. Commits.

    A once-only step of the start: run it holding the start's turn (app/core/one_at_a_time.py), so that processes
    starting together write one Activity row. The record is what a check of a release going back will read."""
    from app.core import settings_store

    profile = profile or current()
    before = recorded(db)
    if before is None and not new_database:
        before = STANDARD
    settings_store.write(db, RECORD_KEY, {"profile": profile})
    if before is None or before == profile:
        db.commit()
        return None
    # In the same transaction as the record: both are written, or neither.
    from app.services.audit_logger import AuditLogger
    db.add(AuditLogger(db).build_row(
        action="deployment_profile_changed", status="success", user=None, resource_type="deployment",
        details={"old": before, "new": profile}))
    db.commit()
    return before, profile


def _on_off(value) -> str:
    return "on" if value else "off"


def _gigabytes(n_bytes) -> str:
    return "no limit on storage" if n_bytes is None else f"{n_bytes / (1024 ** 3):g} GB of storage"


def _given(value) -> str:
    return "is" if value else "is not"


def reopened(db, settings=None) -> str:
    """What a start that left the personal profile opens again, in words, with the values in force now (the
    deployment's own: what was stored, else its .env and the shipped defaults): sign-up and invitations; each person's
    default limits, and whether the storage limit counts what vaults store; each extra as the deployment offers it and
    as a person is given it by default; discovery, contacts-only sharing, and who finds and reaches a person who chose
    nothing; secure rooms and calls; temporary credentials and SFTP."""
    from app.core import account_limits, contacts, policy_settings, settings_registry
    settings = settings if settings is not None else _settings()
    blob = account_limits.stored_settings(db)

    def switch(key) -> str:
        return _on_off(policy_settings.in_force(key, blob))
    limits = account_limits.defaults(blob)
    storage = account_limits.in_force(account_limits.STORAGE_KEY, limits["storage"])
    vaults = account_limits.in_force(account_limits.VAULTS_KEY, limits["vaults"])
    rule = contacts.policy(blob=blob, settings=settings)
    return (f"{ENV} is no longer personal, so what it held is the deployment's own again, as stored or from .env. "
            f"Sign-up {switch(policy_settings.SIGNUP_KEY)} and invitations {switch(policy_settings.INVITE_KEY)}. "
            f"Each person's default limits: {_gigabytes(storage)}, "
            f"{vaults if vaults is not None else 'no limit on'} vaults, {limits['file_size_bytes'] // (1024 * 1024)} "
            f"MB per file, and the storage limit {'counts' if limits['stored_counted'] else 'does not count'} what "
            f"their vaults store. "
            f"Zero-knowledge vaults {switch(policy_settings.ZERO_KNOWLEDGE_KEY)}, and a person "
            f"{_given(limits['zero_knowledge_entitled'])} given them by default. Public note links "
            f"{switch(policy_settings.NOTE_LINKS_KEY)}, file links {switch(policy_settings.FILE_LINKS_KEY)} and upload "
            f"links {switch(policy_settings.UPLOAD_LINKS_KEY)}, and a person {_given(limits['public_links_entitled'])} "
            f"given public links by default. A person's own limits and extras stay as set. Discovery {rule.discovery}, "
            f"contacts-only sharing {_on_off(rule.contacts_only)}; a person who chose nothing is findable by "
            f"{rule.findable} and reachable by {rule.reachable}. Secure rooms "
            f"{_on_off(settings_registry.resolve('rooms_enabled'))} and calls "
            f"{_on_off(settings_registry.resolve('chat_calls_enabled'))}. Temporary credentials are offered again, and "
            f"SFTP wherever the deployment runs it (RUN_SFTP, or the split layout's SFTP container).")


def refuse_component(component: str, settings=None) -> Optional[str]:
    """Why the process ``component`` (as bootstrap_entrypoint names it) may not start under the profile, or None: the
    SFTP server never starts on a personal deployment."""
    if component == "SFTP" and is_personal(settings):
        return f"{ENV}=personal offers no SFTP, so the SFTP server does not start here"
    return None
