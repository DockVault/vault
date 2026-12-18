"""The secure rooms' settings (app/core/rooms.py), managed settings an administrator changes on Settings, Chats and
rooms, under their own heading (GET /settings/managed, PUT /settings/managed/{key}), each with its audit row and the
deployment's lock.

- ``rooms_enabled``: whether secure rooms exist at all. Off hides the Rooms page and refuses every room route;
  what the rooms hold is kept.
- ``rooms_retention_max_days``: the longest a closed room is kept before the pruner erases it (0: no limit). A
  room's admins choose less; a room that chose nothing is kept this long.
- ``rooms_storage_gb``: how much the files of one room may take, all its vaults together (0: no limit). Lowered, it
  deletes nothing: a room over it takes no more files until some are deleted.
- ``externals_only_through_rooms``: accounts from outside the vault are given nothing outside a secure room: no
  vault access, no group, no share claimed, no note. What they were given before stays until it is removed. Off in
  code, so an upgrade changes nothing; written on at a new deployment's first start.
- ``external_temp_credentials``: whether accounts from outside the vault may make temporary credentials. On in
  code; written off at a new deployment's first start.
- ``external_sftp``: whether accounts from outside the vault may sign in over SFTP. On in code; written off at a
  new deployment's first start.
- ``rooms_creators``: who may make a room. ``granted`` (the default): administrators and the accounts an
  administrator gives the permission to make rooms (ROOM_CREATE, on the Users page). ``people``: the deployment's own
  active accounts that may create vaults. ``admins``: administrators only. An external account never makes one.

The deployment's ceilings are PLAN_* settings a managing operator sets (app/core/config.py): PLAN_MAX_ROOMS,
PLAN_MAX_GUESTS_PER_ROOM, PLAN_MAX_GUESTS_TOTAL and PLAN_ROOM_STORAGE_GB, the most rooms_storage_gb may be (-1: no
limit).
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "rooms"
PAGE = "chat"
SINCE = "0.40.0"
# A change of any of them asks the administrator's password again, as the chat's own settings on the same page do.
STEP_UP = "admin.chat.write"

ENABLED = "rooms_enabled"
CREATORS = "rooms_creators"
RETENTION_MAX = "rooms_retention_max_days"
STORAGE = "rooms_storage_gb"
EXTERNALS_ONLY = "externals_only_through_rooms"
EXTERNAL_TEMP = "external_temp_credentials"
EXTERNAL_SFTP = "external_sftp"

CREATORS_GRANTED = "granted"
CREATORS_PEOPLE = "people"
CREATORS_ADMINS = "admins"
CREATORS_CHOICES = (CREATORS_GRANTED, CREATORS_PEOPLE, CREATORS_ADMINS)

KEYS = (ENABLED, CREATORS, RETENTION_MAX, STORAGE, EXTERNALS_ONLY, EXTERNAL_TEMP, EXTERNAL_SFTP)

# What a new deployment starts with: people from outside reach it only through rooms. Written at its first start
# (seed_fresh), never made the code's defaults, so an upgrade keeps what accounts from outside could do.
FRESH_INSTALL = {EXTERNALS_ONLY: True, EXTERNAL_TEMP: False, EXTERNAL_SFTP: False}


def _spec(key, kind, default, label, help_, *, level=registry.ESSENTIAL, **extra):
    registry.register(registry.SettingSpec(key=key, kind=kind, default=default, group=GROUP, page=PAGE,
                                           since=SINCE, level=level, label=label, help=help_, step_up=STEP_UP,
                                           **extra))


_spec(ENABLED, "bool", True, "Secure rooms",
      "Whether people may work with people from outside this vault in secure rooms: closed spaces with their own "
      "members, channels and files, which nobody from outside joins unless the room lets them in. Off hides the "
      "Rooms page and refuses every room request; what the rooms hold is kept.")
_spec(CREATORS, "enum", CREATORS_GRANTED, "Who may make a room",
      "Granted: administrators, and the people an administrator gives the permission to make secure rooms (Users, "
      "the person's permissions). People: every account of this vault that may create vaults. Administrators: "
      "administrators only. Whoever makes a room is its first admin and may invite people from outside. Accounts "
      "from outside never make one.", choices=CREATORS_CHOICES)
_spec(RETENTION_MAX, "int", 0, "Keep a closed room at most",
      "How long a closed room's messages and files are kept before they are erased. A room's admins may choose "
      "less. No limit keeps a room until its admins delete it or choose a time. A legal hold keeps a room whatever "
      "this says.", minimum=1, maximum=36500, unlimited=0, reduction=registry.LOWER, unit="days")


def _most_storage(settings):
    """PLAN_ROOM_STORAGE_GB as the setting's ceiling: at least 1 GB (0 would read as no limit), none when negative."""
    most = int(getattr(settings, "plan_room_storage_gb", -1))
    return None if most < 0 else max(1, most)


_spec(STORAGE, "int", 10, "Storage for each room",
      "How much the files of one room may take, its channels' files included. They count toward nobody's own storage, "
      "and toward the deployment's limit as every file does. Lowered below what a room holds, nothing is deleted: the "
      "room takes no more files until some are deleted.", minimum=1, maximum=1000000, unlimited=0, unit="GB",
      ceiling=_most_storage)

_spec(EXTERNALS_ONLY, "bool", False, "People from outside only in rooms",
      "Accounts from outside this vault are given nothing outside a secure room: no access to a vault, no group, "
      "no share and no note. What they were given before stays until someone removes it.")
_spec(EXTERNAL_TEMP, "bool", True, "Temporary credentials for people from outside",
      "Whether accounts from outside this vault may make temporary credentials for themselves.")
_spec(EXTERNAL_SFTP, "bool", True, "SFTP for people from outside",
      "Whether accounts from outside this vault may sign in over SFTP. Off also ends their SFTP sessions at the "
      "next request.")


def seed_fresh(db, *, by_name: str = "first start") -> list:
    """Write FRESH_INSTALL's values that nobody stored yet, in ``db``'s transaction (the caller commits): a new
    deployment's first start. A key the deployment locked is left alone. Returns the keys written."""
    from app.core.models import ManagedSetting
    written = []
    for key, value in FRESH_INSTALL.items():
        if db.get(ManagedSetting, key) is not None:
            continue
        try:
            registry.store(db, key, value, by_name=by_name)
        except registry.SettingRefused:
            continue
        written.append(key)
    return written


def value(key):
    return registry.resolve(key)
