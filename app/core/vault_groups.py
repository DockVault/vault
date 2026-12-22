"""A person's own groups of vaults on the Vaults page: one word of theirs for each vault ("Finance").

Personal, like a star: the word and the grouping are told to nobody else, change what nobody may do, and are not
recorded in the audit log. A group is the word alone (the table personal_vault_groups holds one row for each person and
vault), so it is there while a vault is in it. Two spellings that differ only in capitals are one group. The words are
kept as they are typed, not sealed, so whoever can read the database can read them; the page says so by the field.

The person's main vault is in no group: it stands first, above them. A temporary credential is refused, and is told no
group: it acts in the name of the person who made it, and the words are that person's own.

A word may be left on a vault the person can no longer open, or on one that has become their main vault. Their page
shows no group for it, so it counts for nothing here, and the person's next change forgets it.

The deletion of a vault holds the vault's row while it waits for the rows here that go with it, and an account's holds
the account's. So nothing here waits for a vault or an account while it holds a row of the table: the database would
end one of the two.
"""
from __future__ import annotations

import unicodedata
from typing import Dict, List, Optional, Tuple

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


def _words(db, user) -> Tuple[Dict[object, str], List[object]]:
    """The person's words by vault, as their page groups them, and the vaults whose word stands for no group there:
    those that are not in use or that they can no longer open, and their main vault."""
    from app.core import default_vault
    from app.core.authorization import PermissionService
    from app.core.models import Vault
    words = of(db, user)
    may = PermissionService(db).get_vault_permissions_many(user, words)
    in_use = {r[0] for r in db.query(Vault.id).filter(Vault.id.in_(list(words)), Vault.is_active.is_(True)).all()}
    main = default_vault.find(db, user.id)
    shown = {i: word for i, word in words.items() if i in in_use and (may[i] or {}).get("read")
             and (main is None or i != main.vault_id)}
    return shown, [i for i in words if i not in shown]


def _free(db, user, vault_ids):
    """The condition for the person's rows of ``vault_ids``, locked here. A row somebody else holds is going with its
    vault or with the account: it is left to that and not waited for."""
    from sqlalchemy import and_, select
    from app.core.models import personal_vault_groups as kept
    asked = select(kept.c.vault_id).where(kept.c.user_id == user.id, kept.c.vault_id.in_(vault_ids))
    free = [r[0] for r in db.execute(asked.with_for_update(skip_locked=True)).fetchall()]
    return and_(kept.c.user_id == user.id, kept.c.vault_id.in_(free))


def _forget(db, user, vault_ids) -> int:
    """Delete the person's words for ``vault_ids``. Returns how many went."""
    from sqlalchemy import delete
    from app.core.models import personal_vault_groups as kept
    if not vault_ids:
        return 0
    return int(db.execute(delete(kept).where(_free(db, user, vault_ids))).rowcount or 0)


def _write(db, user, vault_id, word, has_row: bool) -> None:
    """Keep ``word`` for the vault. A row that is there changes in place, for which the database asks for neither the
    vault's row nor the account's. A new one asks for both, the vault's first, as whatever deletes them does."""
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.exc import IntegrityError
    from app.core import contacts
    from app.core.models import Vault, personal_vault_groups as kept
    if not has_row and (db.query(Vault.id).filter(Vault.id == vault_id)
                        .with_for_update(read=True, key_share=True).first() is None):
        db.rollback()
        raise Refused(404, NO_SUCH_VAULT)
    insert = (postgresql if contacts._on_postgres(db) else sqlite).insert      # SQLite: the offline tests
    row = insert(kept).values(user_id=user.id, vault_id=vault_id, name=word)
    try:
        db.execute(row.on_conflict_do_update(index_elements=[kept.c.user_id, kept.c.vault_id], set_={"name": word}))
    except IntegrityError:
        # The vault or the account was deleted since it was looked up.
        db.rollback()
        raise Refused(404, NO_SUCH_VAULT) from None


def put(db, user, vault_id, name) -> Optional[str]:
    """Put a vault the person may open into the group ``name``, made when they have none by it, or take it out of its
    group (None). Returns the word kept: an existing group's own spelling. Commits."""
    from app.core import default_vault
    from app.core.models import Vault, VaultPermissionEnum
    from app.core.authorization import PermissionService
    _refuse_temporary(user)
    word = None if name is None else clean(name)
    _take_turn(db, user.id)
    words, gone = _words(db, user)
    # Asked in the turn: the vault may have closed to the person, or become their main vault, while this waited for it.
    # The same answer for a vault that is not there or not in use and one the person may not open.
    if (db.query(Vault.id).filter(Vault.id == vault_id, Vault.is_active.is_(True)).first() is None
            or not PermissionService(db).can_access_vault(user, vault_id, VaultPermissionEnum.READ)):
        db.rollback()
        raise Refused(404, NO_SUCH_VAULT)
    if word is None:
        gone.append(vault_id)
    else:
        main = default_vault.find(db, user.id)
        if main is not None and main.vault_id == vault_id:
            db.rollback()
            raise Refused(409, "Your main vault stays first, above the groups.")
        names = {n for i, n in words.items() if i != vault_id}
        there = next((n for n in names if _same(n, word)), None)
        if there is None and len({n.casefold() for n in names}) >= MAX_GROUPS:
            db.rollback()
            raise Refused(409, f"You have {MAX_GROUPS} groups already, the most there can be. Delete one first.")
        word = there or word
        _write(db, user, vault_id, word, has_row=vault_id in words)
    # Last: _write waits for a deletion that is under way, and may hold no row meanwhile.
    _forget(db, user, gone)
    db.commit()
    return word


def _group(db, user, name) -> Tuple[Dict[object, str], List[object]]:
    """In the person's turn: their words by vault, and the vaults of their group ``name``. A group their page does not
    show is refused as one that never was, so nobody learns whether a vault they can no longer open is still there."""
    _take_turn(db, user.id)
    words, gone = _words(db, user)
    _forget(db, user, gone)
    here = [i for i, n in words.items() if isinstance(name, str) and _same(n, name)]
    if not here:
        db.commit()
        raise Refused(404, NO_SUCH_GROUP)
    return words, here


def rename(db, user, name, to) -> str:
    """Give every vault of the person's group ``name`` the word ``to`` instead. Refused where they have a group by
    that word already (but for the spelling of its own). Commits."""
    from sqlalchemy import update
    from app.core.models import personal_vault_groups as kept
    _refuse_temporary(user)
    word = clean(to)
    words, here = _group(db, user, name)
    if any(_same(n, word) and not _same(n, name) for n in words.values()):
        db.commit()
        raise Refused(409, "You have a group with that name already.")
    db.execute(update(kept).where(_free(db, user, here)).values(name=word))
    db.commit()
    return word


def remove(db, user, name) -> int:
    """Delete the person's group ``name``: its vaults are in no group then, and nothing else about them changes.
    Returns how many there were. Commits."""
    _refuse_temporary(user)
    _, here = _group(db, user, name)
    gone = _forget(db, user, here)
    db.commit()
    return gone
