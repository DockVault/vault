"""The calendar's managed settings, on Settings, Chats and rooms, under Calendar, each with its audit row, the
deployment's lock (its key, the group ``calendar`` or ``*``) and the page's own step-up.

- ``calendar_enabled`` (CALENDAR_ENABLED, on): whether there is a calendar. Off hides the Calendar page and refuses
  every calendar route; what people wrote in it is kept.
- ``calendar_readers`` (CALENDAR_READERS): who can open what people write in their events (app/core/readers.py): always
  the server beside the people ("Vault"), always nobody but the people ("Nobody else"), or people choose for each event
  and one of the two is proposed. It is asked when an event is made or changed: one that is not touched stays as its
  person last saved it, and its page says who can open it.

- ``calendar_retention_days`` (CALENDAR_RETENTION_DAYS): past events are deleted this many days after they are over (0,
  the default: kept until whoever made them deletes them; app/core/calendar_retention.py). A shorter value deletes
  sooner, so it waits the deployment's reduction delay, and the job acts on the audit chain's honoured value.

PROPOSED is what a deployment has that nobody told otherwise. Under DEPLOYMENT_PROFILE=personal "Nobody else" is
proposed and the setting is held there (app/core/deployment_profile.py). When an event takes place, and who is invited,
the server knows with either.
"""
from __future__ import annotations

from typing import Optional

from app.core import readers
from app.core import settings_registry as registry

GROUP = "calendar"
PAGE = "chat"
SINCE = "0.43.0"
STEP_UP = "admin.chat.write"

ENABLED = "calendar_enabled"
READERS = "calendar_readers"
RETENTION_DAYS = "calendar_retention_days"
KEYS = (ENABLED, READERS, RETENTION_DAYS)

# The kinds of item, as app/core/readers.py knows them: an event, and the note somebody puts to their answer to one. The
# note is asked for with the event it answers, so both follow one rule.
EVENT = "event"
ANSWER = "answer"
PROPOSED = readers.CHOOSE_SERVER

registry.register(registry.SettingSpec(
    key=ENABLED, kind="bool", default=True, env=ENABLED, group=GROUP, page=PAGE, since=SINCE,
    level=registry.ESSENTIAL, label="Calendar",
    help=("Whether people have a calendar and may invite each other to events. Off hides the Calendar page and refuses "
          "every calendar request; events already made are kept."),
    step_up=STEP_UP))
registry.register(registry.SettingSpec(
    key=READERS, kind="enum", default=PROPOSED, env=READERS, choices=readers.CHOICES, group=GROUP, page=PAGE,
    since=SINCE, level=registry.ESSENTIAL, label="Who can open events",
    help=("Vault: an event's people and administrators can read it, and an approved investigation too. Nobody else: "
          "only its people can. Applies when an event is made or changed; the others stay as they are. The vault always "
          "knows when an event is and who is invited."),
    step_up=STEP_UP))
registry.register(registry.SettingSpec(
    key=RETENTION_DAYS, kind="int", default=0, env=RETENTION_DAYS, minimum=30, maximum=3650, unlimited=0,
    reduction=registry.LOWER, unit="days", group=GROUP, page=PAGE, since=SINCE, level=registry.ESSENTIAL,
    label="Delete past events after",
    help=("Events are deleted for everybody this long after they are over; a series, once its last time is. No limit "
          "keeps them until the person who made them deletes them."),
    step_up=STEP_UP))
readers.register(EVENT, READERS)
readers.register(ANSWER, READERS)


def enabled() -> bool:
    """Whether there is a calendar. A value that cannot be read counts as off."""
    try:
        return registry.resolve(ENABLED) is True
    except Exception:  # noqa: BLE001 -- fail closed
        return False


def retention_days() -> Optional[int]:
    """The days after which a past event is deleted: 0 keeps them, None waits. As for the chat's messages
    (chat_settings.retention_days): what the audit chain honours or what is saved, whichever keeps longer."""
    from app.core import chat_settings
    days = registry.resolve(RETENTION_DAYS)
    if not days:
        return 0
    chain = chat_settings._chain_days(RETENTION_DAYS)
    return chain and max(days, chain)
