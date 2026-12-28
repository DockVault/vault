"""What people see about each other: four managed settings on Settings, Accounts & Access, beside the switch for
profile photos, each with its audit row, the deployment's lock (the group ``person_card``) and their step-up. The rule
that reads them is app/core/person_card.py.

- ``people_see_full_name`` (PEOPLE_SEE_FULL_NAME, on), ``people_see_email`` (PEOPLE_SEE_EMAIL, on) and
  ``people_see_phone`` (PEOPLE_SEE_PHONE, off): whether the card with a person's details shows that field to other
  people, and for the full name also a search that finds the person. Off: the field is in no answer to them.
  Administrators see every field, on the Users page and on the card; a temporary one on a personal deployment sees
  neither the full name nor the phone number.
  With the email address off, no list shows one to anybody else either (contacts.emails_shown: a vault's members, a
  secure room's people), but a guest's to the admins and managers of their room, who invited that address, and a search
  matches an address only when it is typed whole (contacts.address_matches). A temporary credential an administrator
  made counts as anybody else there. An auditor still reads the addresses the activity log holds.
- ``people_outside_see_details`` (PEOPLE_OUTSIDE_SEE_DETAILS, off): whether people from outside get the card at all,
  and then only of the people they share a secure room or a share with. Off: they see names and photos, as before.

A person's username and photo are always visible to whoever sees their name. A person's own choice (who may find them)
wins over every switch here. Under DEPLOYMENT_PROFILE=personal the email address, the phone number and people from
outside are pinned off (app/core/deployment_profile.py), and a full name is for accepted contacts only.
"""
from __future__ import annotations

from typing import NamedTuple

from app.core import settings_registry as registry

GROUP = "person_card"
PAGE = "accounts"
SINCE = "0.41.0"
STEP_UP = "admin.people.write"

FULL_NAME = "people_see_full_name"
EMAIL = "people_see_email"
PHONE = "people_see_phone"
OUTSIDE = "people_outside_see_details"
KEYS = (FULL_NAME, EMAIL, PHONE, OUTSIDE)


def _spec(key: str, default: bool, label: str, help_text: str) -> None:
    registry.register(registry.SettingSpec(
        key=key, kind="bool", default=default, env=key, group=GROUP, page=PAGE, since=SINCE,
        level=registry.ESSENTIAL, label=label, help=help_text, step_up=STEP_UP))


_spec(FULL_NAME, True, "Full name",
      "Shown on the card with a person's details, to people who see that person's name somewhere in the vault, and "
      "beside the name where a search finds them. Anyone may hide it from others under Who can find me.")
_spec(EMAIL, True, "Email address",
      "Shown on the card and in the member lists of vaults and rooms, to a person's contacts, and to others only where "
      "people are found by the start of a name or address and that person lets anyone find them. Off: administrators "
      "see addresses, auditors those in the activity log, and other people none, and a search needs the whole address. "
      "A room's admins and managers still see the addresses of its guests.")
_spec(PHONE, False, "Phone number",
      "Shown on the card to the same people as the email address. Tell people before you turn this on: they may have "
      "written their number down for administrators only.")
_spec(OUTSIDE, False, "Also show these to people from outside",
      "People from outside get the card of the people they share a secure room or a share with, with the fields turned "
      "on above. Off: they see names and photos only.")


class Switches(NamedTuple):
    full_name: bool
    email: bool
    phone: bool
    outside: bool


def is_on(key: str) -> bool:
    """The value of one of KEYS in force. One that cannot be read counts as off."""
    try:
        return registry.resolve(key) is True
    except Exception:  # noqa: BLE001 -- fail closed: nothing is shown on a value not known
        return False


def in_force() -> Switches:
    """The four values in force."""
    return Switches(*(is_on(key) for key in KEYS))


def others_see() -> list:
    """The fields the card shows to other people here, as GET /account/privacy tells the person whose they are."""
    return [field for field, on in in_force()._asdict().items() if on and field != "outside"]
