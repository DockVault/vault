"""The secure rooms' settings (app/core/rooms.py), managed settings an administrator changes on Settings, Chat
(GET /settings/managed, PUT /settings/managed/{key}), each with its audit row and the deployment's lock.

- ``rooms_enabled``: whether secure rooms exist at all. Off hides the Rooms page and refuses every room route;
  what the rooms hold is kept.
- ``rooms_creators``: who may make a room. ``people`` (the default): the deployment's own active accounts that may
  create vaults. ``admins``: administrators only. An external account never makes one.

The deployment's ceilings are PLAN_* settings a managing operator sets (app/core/config.py): PLAN_MAX_ROOMS,
PLAN_MAX_GUESTS_PER_ROOM and PLAN_MAX_GUESTS_TOTAL (-1: no limit).
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "rooms"
PAGE = "chat"
SINCE = "0.38.0"

ENABLED = "rooms_enabled"
CREATORS = "rooms_creators"

CREATORS_PEOPLE = "people"
CREATORS_ADMINS = "admins"
CREATORS_CHOICES = (CREATORS_PEOPLE, CREATORS_ADMINS)

KEYS = (ENABLED, CREATORS)


def _spec(key, kind, default, label, help_, *, level=registry.ESSENTIAL, **extra):
    registry.register(registry.SettingSpec(key=key, kind=kind, default=default, group=GROUP, page=PAGE,
                                           since=SINCE, level=level, label=label, help=help_, **extra))


_spec(ENABLED, "bool", True, "Secure rooms",
      "Whether people may work with people from outside this vault in secure rooms: closed spaces with their own "
      "members, channels and files, which nobody from outside joins unless the room lets them in. Off hides the "
      "Rooms page and refuses every room request; what the rooms hold is kept.")
_spec(CREATORS, "enum", CREATORS_PEOPLE, "Who may make a room",
      "People: every account of this vault that may create vaults. Administrators: administrators only. Whoever "
      "makes a room is its first admin. Accounts from outside never make one.", choices=CREATORS_CHOICES,
      level=registry.ADVANCED)


def value(key):
    return registry.resolve(key)
