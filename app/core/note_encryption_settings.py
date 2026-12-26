"""Whether people are offered to have their notes encrypted in the browser (docs/design/vault-note-encryption-v1.md):
one managed setting on Settings, Accounts & Access, under Notes, with its audit row and the deployment's lock (its
key, the group ``notes`` or ``*``).

- ``notes_encryption`` (NOTES_ENCRYPTION): ``off`` or ``offer``. ``offer``: a person who has an encryption key may
  choose it for their own notes; nobody's notes change before they do. ``off`` starts nothing new: a note already
  encrypted stays readable for its owner, and saving it, deleting it and making it readable again go on working.

Off in code, so an update changes nothing. A new deployment's first start writes ``offer`` (seed_fresh), unless its .env
says NOTES_ENCRYPTION itself or locks the setting. A word that is neither stops the start (settings_registry.py).
"""
from __future__ import annotations

from app.core import settings_registry as registry

GROUP = "notes"
PAGE = "accounts"
SINCE = "0.43.0"
STEP_UP = "admin.people.write"

KEY = "notes_encryption"
OFF = "off"
OFFER = "offer"
CHOICES = (OFF, OFFER)
KEYS = (KEY,)

# What a person chose for their notes, among their preferences (users' own; PUT /notes/encryption-choice): "on" or
# "later".
CHOICE = "notes_encryption_choice"

# While True nothing is encrypted whatever the setting says, and a new deployment starts with "off". For a build that
# must not write encrypted notes; what is encrypted already stays readable and can be saved.
HELD = False

registry.register(registry.SettingSpec(
    key=KEY, kind="enum", default=OFF, env=KEY, choices=CHOICES, group=GROUP, page=PAGE, since=SINCE,
    level=registry.ESSENTIAL, label="Encrypted notes",
    help=("People with an encryption key can have their notes encrypted in the browser, so the server cannot read "
          "them. While an encrypted note exists, this deployment cannot go back to 0.42 or older."),
    step_up=STEP_UP))


def offered() -> bool:
    """Whether a note may be encrypted that is not yet. A value that cannot be read offers nothing."""
    if HELD:
        return False
    try:
        return registry.resolve(KEY) == OFFER
    except Exception:  # noqa: BLE001 -- nothing new is started on a value not known
        return False


def seed_fresh(db, *, by_name: str = "first start") -> bool:
    """A new deployment's first start: ``offer``, in ``db``'s transaction (the caller commits). Nothing where a value is
    stored, the deployment locked the setting or its .env names one. Returns whether it was written."""
    from app.core.models import ManagedSetting
    if HELD:
        return False
    if db.get(ManagedSetting, KEY) is not None:
        return False
    if registry.deployment_value(registry.spec_for(KEY))[1] == registry.SOURCE_ENV:
        return False
    try:
        registry.store(db, KEY, OFFER, by_name=by_name)
    except registry.SettingRefused:
        return False
    return True
