"""The administrator's switch for profile photos (app/core/profile_photos.py), a managed setting on Settings, Accounts
& Access, with its audit row, the deployment's lock and a step-up of its own.

- ``profile_photos_enabled`` (on by default, under every deployment profile): whether people may give themselves a
  photo and see each other's. Off: every photo is hidden within seconds, for everyone (a page already open keeps what
  it drew until it is loaded again), and none can be added; nothing is deleted, so turning it on again shows them
  again. A person can still remove their own, and an administrator anyone's, while it is off. The deployment's value is
  PROFILE_PHOTOS_ENABLED, as for every setting whose lock holds the .env value: a vault whose lock covers it
  (SETTINGS_LOCKED_KEYS naming it, the group people or *) says there whether people have photos.
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "people"
PAGE = "accounts"
SINCE = "0.41.0"
STEP_UP = "admin.people.write"

ENABLED = "profile_photos_enabled"
KEYS = (ENABLED,)

registry.register(registry.SettingSpec(
    key=ENABLED, kind="bool", default=True, env=ENABLED, group=GROUP, page=PAGE, since=SINCE,
    level=registry.ESSENTIAL,
    label="Profile photos",
    help=("Whether people may add a small photo of themselves, shown beside their name to whoever may see that name: "
          "in chats, calls, rooms and the people search. Each person adds their own; the vault never takes one from "
          "a sign-in provider. Off: every photo is hidden and none can be added; the photos are kept, and shown "
          "again when this is turned on. A page already open keeps what it shows until it is loaded again. To delete "
          "one person's photo, open the person in Users and choose Remove photo."),
    step_up=STEP_UP))


def enabled() -> bool:
    """Whether photos may be shown now. A value that cannot be read counts as off."""
    try:
        return registry.resolve(ENABLED) is True
    except Exception:  # noqa: BLE001 -- fail closed: no photo is shown on a value not known
        return False
