"""A person's own groups of vaults on the Vaults page: one word of theirs for each vault ("Finance").

Personal, like a star: the word and the grouping are told to nobody else, change what nobody may do, and are not
recorded in the audit log. A group is the word alone (the table personal_vault_groups holds one row for each person and
vault), so it is there while a vault is in it. Two spellings that differ only in capitals are one group. The words are
kept as they are typed, not sealed, so whoever can read the database can read them; the page says so by the field.

The person's main vault is in no group: it stands first, above them. A temporary credential is refused, and is told no
group: it acts in the name of the person who made it, and the words are that person's own.
"""
from __future__ import annotations

import unicodedata
from typing import Dict, List, Optional

MAX_GROUPS = 50
MAX_NAME = 40

# One change at a time for each person: the limit counts what the change before it left.
TURN_LOCK = 0x7667


class Refused(Exception):
    """A change that is not made: an HTTP status and the sentence the person reads."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


NO_SUCH_VAULT = "Vault not found"
NO_SUCH_GROUP = "You have no group with that name."


def clean(name) -> str:
    """The word as it is kept: on one line, without characters nobody can see, and never empty."""
    from app.core import chat
    if not isinstance(name, str):
        raise Refused(400, "A group's name is text.")
    try:
        word = " ".join(chat.clean_text(unicodedata.normalize("NFC", name), limit=MAX_NAME * 8).split())
    except chat.ChatError:
        word = None
    if word is None or len(word) > MAX_NAME:
        raise Refused(400, f"A group's name holds at most {MAX_NAME} characters.")
    if not word:
        raise Refused(400, "Type a name for the group.")
    return word


def _same(one: str, other: str) -> bool:
    return one.casefold() == other.casefold()


def _refuse_temporary(user) -> None:
    if getattr(user, "_is_temp_session", False):
        raise Refused(403, "A temporary credential has no groups.")


def _take_turn(db, user_id) -> None:
    from app.core import contacts, settings_store
    if contacts._on_postgres(db):
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": TURN_LOCK, "k": str(user_id)})
        # What this transaction read of the settings before the wait is read again after it (as every turn does).
        settings_store.forget(db)


def of(db, user) -> Dict[object, str]:
    """{vault id: the person's word for it}, in one query; nothing for a temporary credential."""
    if getattr(user, "_is_temp_session", False):
        return {}
    from sqlalchemy import select
    from app.core.models import personal_vault_groups as kept
    return dict(db.execute(select(kept.c.vault_id, kept.c.name).where(kept.c.user_id == user.id)).fetchall())


def _names(db, user_id) -> List[str]:
    from sqlalchemy import select
    from app.core.models import personal_vault_groups as kept
    return [r[0] for r in db.execute(select(kept.c.name).where(kept.c.user_id == user_id).distinct()).fetchall()]


def _drop_unseen(db, user) -> None:
    """Forget the person's words for vaults they can no longer open, or that are not in use: their page shows no such
    group, so it may neither count against the limit nor hold its name. Asked for only where a change would be
    refused."""
    from sqlalchemy import delete, select
    from app.core.models import Vault, VaultPermissionEnum, personal_vault_groups as kept
    from app.core.authorization import PermissionService
    may = PermissionService(db)
    ids = [r[0] for r in db.execute(select(kept.c.vault_id).where(kept.c.user_id == user.id)).fetchall()]
    in_use = {r[0] for r in db.query(Vault.id).filter(Vault.id.in_(ids), Vault.is_active.is_(True)).all()}
    gone = [i for i in ids if i not in in_use or not may.can_access_vault(user, i, VaultPermissionEnum.READ)]
    if gone:
        db.execute(delete(kept).where(kept.c.user_id == user.id, kept.c.vault_id.in_(gone)))


def put(db, user, vault_id, name) -> Optional[str]:
    """Put a vault the person may open into the group ``name``, made when they have none by it, or take it out of its
    group (None). Returns the word kept: an existing group's own spelling. Commits."""
    from sqlalchemy import delete, insert
    from sqlalchemy.exc import IntegrityError
    from app.core import default_vault
    from app.core.models import Vault, VaultPermissionEnum, personal_vault_groups as kept
    from app.core.authorization import PermissionService
    _refuse_temporary(user)
    word = None if name is None else clean(name)
    # The same answer for a vault that is not there and one the person may not open.
    if (db.query(Vault.id).filter(Vault.id == vault_id).first() is None
            or not PermissionService(db).can_access_vault(user, vault_id, VaultPermissionEnum.READ)):
        raise Refused(404, NO_SUCH_VAULT)
    if word is not None:
        main = default_vault.find(db, user.id)
        if main is not None and main.vault_id == vault_id:
            raise Refused(409, "Your main vault stays first, above the groups.")
    _take_turn(db, user.id)
    mine = (kept.c.user_id == user.id) & (kept.c.vault_id == vault_id)
    db.execute(delete(kept).where(mine))
    if word is not None:
        names = _names(db, user.id)
        there = next((n for n in names if _same(n, word)), None)
        if there is None and len({n.casefold() for n in names}) >= MAX_GROUPS:
            _drop_unseen(db, user)
            names = _names(db, user.id)
        if there is None and len({n.casefold() for n in names}) >= MAX_GROUPS:
            db.rollback()
            raise Refused(409, f"You have {MAX_GROUPS} groups already, the most there can be. Delete one first.")
        word = there or word
        try:
            db.execute(insert(kept).values(user_id=user.id, vault_id=vault_id, name=word))
        except IntegrityError:
            # The vault was deleted since it was looked up.
            db.rollback()
            raise Refused(404, NO_SUCH_VAULT) from None
    db.commit()
    return word


def rename(db, user, name, to) -> str:
    """Give every vault of the person's group ``name`` the word ``to`` instead. Refused where they have a group by
    that word already (but for the spelling of its own). Commits."""
    from sqlalchemy import update
    from app.core.models import personal_vault_groups as kept
    _refuse_temporary(user)
    word = clean(to)
    _take_turn(db, user.id)
    names = _names(db, user.id)
    here = [n for n in names if isinstance(name, str) and _same(n, name)]
    if not here:
        db.rollback()
        raise Refused(404, NO_SUCH_GROUP)
    if any(_same(n, word) for n in names if n not in here):
        _drop_unseen(db, user)
        names = _names(db, user.id)
    if any(_same(n, word) for n in names if n not in here):
        db.rollback()
        raise Refused(409, "You have a group with that name already.")
    db.execute(update(kept).where(kept.c.user_id == user.id, kept.c.name.in_(here)).values(name=word))
    db.commit()
    return word


def remove(db, user, name) -> int:
    """Delete the person's group ``name``: its vaults are in no group then, and nothing else about them changes.
    Returns how many there were. Commits."""
    from sqlalchemy import delete
    from app.core.models import personal_vault_groups as kept
    _refuse_temporary(user)
    _take_turn(db, user.id)
    here = [n for n in _names(db, user.id) if isinstance(name, str) and _same(n, name)]
    if not here:
        db.rollback()
        raise Refused(404, NO_SUCH_GROUP)
    gone = db.execute(delete(kept).where(kept.c.user_id == user.id, kept.c.name.in_(here))).rowcount
    db.commit()
    return int(gone or 0)
