"""The rows of a key given up or retired (docs/design/vault-zk-hybrid-wrap-v3.md, section 3.3).

When a person's post-quantum key (a component) is retired, each ``key_wraps`` row sealed to it is judged in the same
transaction, before the component's status changes, by its own kind whatever the vault's kind is now. A direct row is
kept, not deleted, when its epoch keeps no version-2 data key (no active direct key row of that epoch holds one); a
team private-key row when its generation keeps no version-2 team private key, or any epoch of that generation keeps
no version-2 team data-key wrap; whoever else holds a row of it: another holder may leave, or their row may turn out
not to open. Every other row sealed to it is deleted: one whose version-2 form still opens what it opens, a name-index
row and a link-token row. The component itself is retired by an UPDATE of its status and ``retired_at``,
never deleted: the kept rows are sealed to it, and the table refuses to retire a component while a row that is not kept
is sealed to it.

A kept row is served to nobody and counts toward nothing. In this release it goes only with its vault or its person's
account. The design has it go also when its person states that they opened their own row at the same epoch or
generation, when a write replaces its generation's components, with its epoch at a retirement of old epochs, and when
its person's key rows are switched off: none of these is built, and the version-3 wrap writer is not turned on before
they are (app/core/crypto_policy.py).

The locks (``lock_for_giving_up``) are taken in the house order: the rows of the vaults the write touches, in id order;
the account row, FOR NO KEY UPDATE; the person's components. The set of vaults is then read again; one that grew rolls
the transaction back (``VaultSetGrew``), for the caller to run it again with the larger set.
"""
from __future__ import annotations

import uuid
from datetime import datetime

# A list of vaults or generations is read or written in parts of this many, below every database's limit of bound
# values.
PART = 500


def _parts(values: list):
    for start in range(0, len(values), PART):
        yield values[start:start + PART]


def team_generations_without_version_2(db, pairs) -> list:
    """Of ``pairs`` (vault id, team generation), those whose generation no version-2 form opens for whoever holds it:
    no active key row of that generation holds its version-2 team private key, or an epoch of that generation has no
    version-2 team data-key wrap. Read as the loss read reads it (key_loss), so that the two never judge a generation
    differently."""
    from app.services import key_loss
    vaults = {}
    for vid, _generation in pairs:
        vaults.setdefault(vid, key_loss._Vault(vid, True, set(), set()))
    for part in _parts(sorted(vaults, key=str)):
        some = {vid: vaults[vid] for vid in part}
        key_loss._read_kept(db, some, True)
        key_loss._read_epochs(db, some)
    return sorted({(vid, g) for vid, g in pairs if not vaults[vid].keeps_version_2(g)}, key=lambda p: (str(p[0]), p[1]))


# ---------------------------------------------------------------------------------------------------- the locks

def vaults_touched(db, user_id, component_ids) -> list:
    """The vaults a retirement reads: those where the person holds a key row, and those of the rows sealed to the
    components it retires that are the person's own; in id order, the order their rows are locked in. Another
    person's key named in a write is refused under the locks (key-in-use), and until then it holds none of their
    vaults."""
    from app.core.models import KeyWrap, UserKeyComponent, VaultMemberKey
    ids = {v for (v,) in db.query(VaultMemberKey.vault_id).filter(VaultMemberKey.user_id == user_id).distinct()}
    if component_ids:
        ids |= {v for (v,) in db.query(KeyWrap.vault_id)
                .join(UserKeyComponent, UserKeyComponent.id == KeyWrap.recipient_user_component_id)
                .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.id.in_(list(component_ids)),
                        KeyWrap.vault_id.isnot(None))
                .distinct()}
    return sorted(ids, key=str)


def lock_vaults(db, vault_ids) -> None:
    from app.core.models import Vault
    if vault_ids:
        (db.query(Vault.id).filter(Vault.id.in_(list(vault_ids))).order_by(Vault.id)
         .populate_existing().with_for_update().all())


class VaultSetGrew(Exception):
    """A vault joined the set between the first read and the locks: the transaction runs again."""


def lock_for_giving_up(db, user_id, component_ids) -> list:
    """The locks of a retirement, in the house order: the vault rows read before the locks, in id order; the account
    row (FOR NO KEY UPDATE); the person's components (FOR UPDATE). The set of vaults is then read again; a set that
    grew rolls the transaction back (``VaultSetGrew``). Returns the vault ids locked."""
    from app.core.models import UserKeyComponent
    from app.services import hybrid_keys
    first = vaults_touched(db, user_id, component_ids)
    lock_vaults(db, first)
    hybrid_keys.lock_account(db, user_id)
    (db.query(UserKeyComponent).filter(UserKeyComponent.user_id == user_id).order_by(UserKeyComponent.id)
     .populate_existing().with_for_update().all())
    if set(vaults_touched(db, user_id, component_ids)) - set(first):
        db.rollback()
        raise VaultSetGrew()
    return first


# --------------------------------------------------------------------------------------------- giving a key up

def give_up(db, user_id, component_ids, at: datetime) -> dict:
    """Retire the person's ``component_ids``, under the locks of ``lock_for_giving_up``, in the caller's transaction
    (it commits): the rows sealed to them are locked; the direct and team private-key rows that the module says are
    kept get their ``kept_at``, each judged by its own kind; every other row sealed to them is deleted (a key not yet
    retired has no kept row: a row is kept only as its key is retired); then each component is retired by an UPDATE of
    its status and ``retired_at``. The rows are judged and written by statements over sets, never read into memory one
    by one. Returns how many rows were kept and deleted, and the ids retired."""
    from sqlalchemy import delete, exists, func, select, tuple_, update
    from sqlalchemy.orm import aliased
    from app.core.models import KeyWrap, UserKeyComponent, VaultMemberKey
    from app.services import key_loss
    ids = [uuid.UUID(str(c)) for c in component_ids]
    if not ids:
        return {"kept": 0, "deleted": 0, "retired": []}
    sealed = KeyWrap.recipient_user_component_id.in_(ids)
    db.execute(select(func.count()).select_from(select(KeyWrap.id).where(sealed).with_for_update().subquery()))
    kept = 0
    # A direct row whose epoch no active direct key row of the vault holds a version-2 data key of.
    row = aliased(VaultMemberKey)
    kept += db.execute(
        update(KeyWrap).where(sealed, KeyWrap.kind == "direct", KeyWrap.vault_id.isnot(None), ~exists().where(
            row.vault_id == KeyWrap.vault_id, row.key_version == KeyWrap.epoch, row.is_active.is_(True),
            row.encrypted_dek.isnot(None), key_loss._of_kind(row, False)))
        .values(kept_at=at).execution_options(synchronize_session=False)).rowcount
    # A team private-key row whose generation no version-2 form opens: the generations are few, the rows one each.
    generations = [tuple(p) for p in db.execute(
        select(KeyWrap.vault_id, KeyWrap.epoch).where(sealed, KeyWrap.kind == "teampriv", KeyWrap.vault_id.isnot(None))
        .distinct())]
    for part in _parts(team_generations_without_version_2(db, generations)):
        kept += db.execute(
            update(KeyWrap).where(sealed, KeyWrap.kind == "teampriv", tuple_(KeyWrap.vault_id, KeyWrap.epoch).in_(part))
            .values(kept_at=at).execution_options(synchronize_session=False)).rowcount
    deleted = db.execute(delete(KeyWrap).where(sealed, KeyWrap.kept_at.is_(None))
                         .execution_options(synchronize_session=False)).rowcount
    retired = []
    for component in (db.query(UserKeyComponent)
                      .filter(UserKeyComponent.id.in_(ids), UserKeyComponent.user_id == user_id,
                              UserKeyComponent.status != "retired")
                      .order_by(UserKeyComponent.id).all()):
        component.status, component.retired_at = "retired", at
        retired.append(str(component.id))
    db.flush()
    return {"kept": kept, "deleted": deleted, "retired": retired}
