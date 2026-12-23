"""The administrator's switch for notices through the browsers' push services (app/core/push_notices.py), a managed
setting on Settings, Chats and rooms, with its audit row, the deployment's lock and the chat page's step-up.

- ``push_notices_enabled`` (on by default): whether a person may turn on notices on a device, which the vault then
  sends through that browser's push service, outside the deployment's network. Off: no device can turn them on, the
  vault contacts no push service, and every device's permission is deleted (at the change, and by the pruner while
  it stays off). Turned on again, a browser that still holds its subscription gives it again at the same person's
  next sign-in or page load there (their consent and the browser's permission stand); every other device needs
  notices turned on again.

The personal profile leaves it as it is: rooms and calls are off there, so only the chat's notices are sent.
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "chat"
PAGE = "chat"
SINCE = "0.40.0"
STEP_UP = "admin.chat.write"

ENABLED = "push_notices_enabled"
KEYS = (ENABLED,)

registry.register(registry.SettingSpec(
    key=ENABLED, kind="bool", default=True, group=GROUP, page=PAGE, since=SINCE, level=registry.ESSENTIAL,
    label="Notices through browser push services",
    help=("Whether people may turn on notices of missed calls and new messages on their phones and computers. "
          "Each notice goes from this server to the push service of the person's browser (Google, Mozilla, Apple "
          "or Microsoft), encrypted so that the service cannot read it: it sees that this vault (its address) sent a "
          "notice to that browser, when, and how urgent it was (an incoming call is urgent and kept only while it "
          "rings; a missed call is urgent too). A notice names who wrote or called, never what was written; a secure "
          "room's names nothing. "
          "Off: no device can turn notices on, this server contacts no push service, and every device's "
          "permission is deleted."),
    step_up=STEP_UP))


def enabled() -> bool:
    """Whether notices may be sent now. A value that cannot be read counts as off."""
    try:
        return registry.resolve(ENABLED) is True
    except Exception:  # noqa: BLE001 -- fail closed: no outbound request on a value not known
        return False
