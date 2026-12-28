"""A person's full name and phone number: two optional fields of an account, kept in a table of their own
(person_details), so that nothing that reads accounts carries them by accident.

- Who writes them: the person ("Your account"), an administrator (Users, an invitation), and a sign-in provider whose
  switches say so (app/services/sso_sign_in.py). Each field keeps where its value came from (SOURCES), and a provider's
  value which provider that was: a provider fills a field that was never set and renews its own value at each sign-in.
  It never replaces or refills one a person or an administrator set or removed here, nor one another provider gave, so
  somebody with two providers does not change names from one sign-in to the next. The value of a provider that was
  deleted stays, and the next provider takes it over, with a value of its own or by giving the same one.
- Who reads them: the person and the administrators, and anyone else only through app/core/person_card.py, which decides
  what one person may see of another.
- A full name is shown as it was written, on one line: at most MAX_NAME characters, at least one letter, and none that
  is a control, a line break, a letter that draws nothing or a mark that changes the direction of the text around it.
- A phone number is digits and spaces, with a + allowed in front. The brackets, dots, hyphens and slashes people and
  providers write between the digits become spaces. The vault never calls it, sends nothing to
  it, and never takes it as proof of who somebody is: nothing signs in, links, recovers or confirms with it, and no
  search reads it. The logs and the audit log say that it changed, never what it is.
"""
from __future__ import annotations

import re
import unicodedata
import uuid
from datetime import datetime
from typing import Iterable, NamedTuple, Optional

FULL_NAME, PHONE = "full_name", "phone"
FIELDS = (FULL_NAME, PHONE)

PERSON, ADMINISTRATOR, PROVIDER = "person", "administrator", "provider"
SOURCES = (PERSON, ADMINISTRATOR, PROVIDER)

MAX_NAME = 100
MAX_PHONE = 32
MIN_DIGITS, MAX_DIGITS = 3, 15           # an extension of three digits, and the longest number of the telephone plan
MAX_MARKS = 4                            # marks one after another on one letter: more is a drawing, not a name

NAME_TOO_LONG = f"The full name is too long: {MAX_NAME} characters at most."
NAME_REFUSED = "The full name must be on one line and have at least one letter, with no hidden characters."
PHONE_REFUSED = f"A phone number has {MIN_DIGITS} to {MAX_DIGITS} digits, and can have spaces and a + in front."

# Two joiners that Persian, Hindi and other scripts write inside a word. Every other format character is refused.
_JOINERS = "\u200c\u200d"
# Korean letters, and a pattern of dots, that are drawn as nothing: a name of them alone looks like no name.
_DRAWN_AS_NOTHING = "\u115f\u1160\u3164\uffa0\u2800"
_PHONE = re.compile(r"\+?[0-9 ]+")
_PHONE_MARKS = re.compile(r"[().\-/\u00a0\u2010\u2011\u2012\u2013]")


class Refused(ValueError):
    """A value that is no full name, or no phone number, in plain words and without the value."""


class Details(NamedTuple):
    full_name: Optional[str] = None
    full_name_from: Optional[str] = None
    phone: Optional[str] = None
    phone_from: Optional[str] = None


NONE = Details()


def clean_name(value) -> Optional[str]:
    """``value`` as a full name, or None when it is empty; Refused when it is none."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise Refused(NAME_REFUSED)
    if len(value) > 4 * MAX_NAME:
        raise Refused(NAME_TOO_LONG)
    text = unicodedata.normalize("NFC", value).strip(" ")
    if not text:
        return None
    marks = 0
    for ch in text:
        kind = unicodedata.category(ch)
        if (kind[0] == "C" and ch not in _JOINERS) or (kind[0] == "Z" and ch != " ") or ch in _DRAWN_AS_NOTHING:
            raise Refused(NAME_REFUSED)
        marks = marks + 1 if kind[0] == "M" else 0
        if marks > MAX_MARKS:
            raise Refused(NAME_REFUSED)
    text = re.sub(" +", " ", text)
    if len(text) > MAX_NAME:
        raise Refused(NAME_TOO_LONG)
    if not any(unicodedata.category(ch)[0] == "L" for ch in text):
        raise Refused(NAME_REFUSED)
    return text


def clean_phone(value) -> Optional[str]:
    """``value`` as a phone number, or None when it is empty; Refused when it is none. The marks written between the
    digits (``210-555-0142``, ``(210) 555.0142``) become spaces, several spaces one, and those around it go."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise Refused(PHONE_REFUSED)
    if len(value) > 4 * MAX_PHONE:
        raise Refused(PHONE_REFUSED)
    text = re.sub(" +", " ", _PHONE_MARKS.sub(" ", value)).strip(" ")
    if not text:
        if value.strip(" "):
            raise Refused(PHONE_REFUSED)        # marks alone: not a field left empty, which would remove the number
        return None
    if len(text) > MAX_PHONE or not _PHONE.fullmatch(text) \
            or not MIN_DIGITS <= sum(ch.isdigit() for ch in text) <= MAX_DIGITS:
        raise Refused(PHONE_REFUSED)
    return text


_CLEAN = {FULL_NAME: clean_name, PHONE: clean_phone}


def clean(field: str, value) -> Optional[str]:
    return _CLEAN[field](value)


def _ids(user_ids: Iterable) -> list:
    return [i if isinstance(i, uuid.UUID) else uuid.UUID(str(i)) for i in {i for i in user_ids if i is not None}]


def of(db, user_ids: Iterable) -> dict:
    """The details of the people of ``user_ids`` who have any: {id: Details}. For the person themselves, the
    administrators and app/core/person_card.py only: a test holds the callers to a closed list."""
    from app.core.models import PersonDetails as Row
    wanted = _ids(user_ids)
    if not wanted:
        return {}
    return {str(uid): Details(*rest) for uid, *rest in
            db.query(Row.user_id, Row.full_name, Row.full_name_from, Row.phone, Row.phone_from)
            .filter(Row.user_id.in_(wanted)).all()}


def full_names(db, user_ids: Iterable, *allowed) -> dict:
    """{id: full name} of the people of ``user_ids`` who have one and meet ``allowed``, conditions on their accounts.
    One statement. For app/core/person_card.py only, as ``of``."""
    from app.core.models import PersonDetails as Row, User
    wanted = _ids(user_ids)
    if not wanted:
        return {}
    return {str(uid): name for uid, name in
            db.query(Row.user_id, Row.full_name).join(User, User.id == Row.user_id)
            .filter(Row.user_id.in_(wanted), Row.full_name.isnot(None), *allowed).all()}


def one(db, user_id) -> Details:
    return of(db, [user_id]).get(str(user_id), NONE)


def onto(db, answer, user_id):
    """``answer`` (an account as its owner or an administrator reads it) with the account's details."""
    for name, value in one(db, user_id)._asdict().items():
        setattr(answer, name, value)
    return answer


def _row(db, user_id, *, again: bool = False):
    """The account's row, or None; ``again``: as the database has it now, whatever this session read before."""
    from app.core.models import PersonDetails as Row
    asked = db.query(Row).filter(Row.user_id == user_id)
    return (asked.populate_existing() if again else asked).first()


def _change(db, user_id, values: dict, source: str, provider_id=None, *, wait: bool = True) -> list:
    """Write ``values`` (cleaned) as ``source``'s (the provider ``provider_id``'s), each field only where that source
    may (_news). The account's row is locked first and its details are read after it: one order, so a change and a
    deletion of the account under way never wait for each other in a ring, and of two first changes the second finds the
    first's row. ``wait`` False: nothing is written while another change holds the account."""
    from app.core.models import PersonDetails as Row
    from app.core.models import User
    account = db.query(User.id).filter(User.id == user_id)
    if account.with_for_update(key_share=True, skip_locked=not wait).first() is None:
        return []                                                # deleted a moment ago, or held by another change
    row = _row(db, user_id, again=True)
    values = _news(row, values, source, provider_id)
    if not values:
        return []
    changed = [field for field, value in values.items() if value != getattr(row, field, None)]
    if row is None:
        row = Row(user_id=user_id)
        db.add(row)
    for field, value in values.items():
        setattr(row, field, value)
        setattr(row, field + "_from", source)
        setattr(row, field + "_provider_id", provider_id)
    row.updated_at = datetime.utcnow()
    db.flush()
    return changed


def _news(row, values: dict, source: str, provider_id=None) -> dict:
    """The fields of ``values`` that change what ``row`` (the account's, or None) holds, of those ``source`` may write:
    the person and an administrator every one, the provider ``provider_id`` one that was never set, its own, and one of
    a provider that is gone. That last one is news also when the value is the same: it is this provider's from now on,
    or a third one could take it from under it."""
    def news(field: str, value) -> bool:
        held, given_by, whose = (getattr(row, field + part, None) for part in ("", "_from", "_provider_id"))
        if source == PROVIDER and given_by is not None and (given_by != PROVIDER or whose not in (None, provider_id)):
            return False
        return value != held or (source == PROVIDER and whose is None)
    return {field: value for field, value in values.items() if news(field, value)}


def put(db, user_id, given: dict, source: str) -> list:
    """Set the fields of ``given`` ({field: value}, None or empty removes one) as the person or an administrator
    (``source``) says them, and return the fields that changed. Refused before anything is written when a value is
    none. A removed field keeps who removed it, so a provider does not fill it again. The caller commits."""
    if source not in (PERSON, ADMINISTRATOR):
        raise ValueError(source)
    values = {field: clean(field, given[field]) for field in FIELDS if field in given}
    return _change(db, user_id, values, source) if values else []


def renew(db, user_id, given: dict, provider_id) -> list:
    """What a sign-in through the provider ``provider_id`` gives (``given``: {field: a cleaned value}): a
    field that was never set, that holds this provider's value, or one of a provider that is gone, takes it; one that a
    person or an administrator set or removed, or that another provider gave, stays. A provider that gives nothing
    removes nothing. Returns the fields that changed. The caller commits.

    Most sign-ins bring nothing new, and take no lock. One that does never waits for the account: while something else
    changes it, the value is left for the next sign-in."""
    values = {field: value for field, value in given.items() if field in FIELDS and value is not None}
    if not values or not _news(_row(db, user_id), values, PROVIDER, provider_id):
        return []
    return _change(db, user_id, values, PROVIDER, provider_id, wait=False)


def name_contains(db, account_id, text: str):
    """The condition that the full name of the account of the column ``account_id`` contains ``text`` in any case, for
    the administrators' Users list. The phone number is in no search."""
    from sqlalchemy import func

    from app.core.contacts import escape_like
    from app.core.models import PersonDetails as Row
    like = f"%{escape_like(text.lower())}%"
    return db.query(Row.user_id).filter(Row.user_id == account_id,
                                        func.lower(Row.full_name).like(like, escape="\\")).exists()
