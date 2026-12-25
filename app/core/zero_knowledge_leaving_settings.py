"""Whether files may be copied and moved out of zero-knowledge vaults into ordinary ones: one managed setting on
Settings, Accounts & Access, with its audit row and the deployment's lock (its key, the group ``zero_knowledge_files``
or ``*``).

``zero_knowledge_files_may_leave`` (ZERO_KNOWLEDGE_FILES_MAY_LEAVE, on). In an ordinary vault the server can read a
file, so an administrator can. The web app says so before each such copy or move, and the vault the file came from has
it in its activity. Off: the web app does not offer it and the server refuses it (app/core/carried_files.py). That
closes this way alone: whoever may download a file and upload to another vault can still do both by hand.

Whatever it says, somebody who has to keep their files in zero-knowledge vaults (the plan's rule or the administrators')
may not take one out of them. A value that cannot be read counts as off.
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "zero_knowledge_files"
PAGE = "accounts"
SINCE = "0.42.0"
STEP_UP = "admin.people.write"

KEY = "zero_knowledge_files_may_leave"
KEYS = (KEY,)

registry.register(registry.SettingSpec(
    key=KEY, kind="bool", default=True, env=KEY, group=GROUP, page=PAGE, since=SINCE, level=registry.ESSENTIAL,
    label="Copy and move files into ordinary vaults",
    help=("In an ordinary vault the server can read a file, and so can an administrator. The web app says so before "
          "each copy or move. Off: refused. That closes this way only: a person who may download a file and upload to "
          "another vault can still do both by hand."),
    step_up=STEP_UP))


def may_leave() -> bool:
    """Whether a file may go from a zero-knowledge vault to an ordinary one here."""
    try:
        return registry.resolve(KEY) is True
    except Exception:  # noqa: BLE001 -- fail closed: nothing leaves on a value not known
        return False
