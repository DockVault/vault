"""A member's copy of a zero-knowledge vault's name-index key (VaultMemberIndexKey): who is handed one, and the end of
it when they are removed.

The key opens nothing. Its holder can work out what a name's stored index would be and so confirm a guess, and it never
changes, so a removed member keeps what they had. That is no reason to go on handing it out."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import exists, or_

from app.core.models import Vault, VaultMemberIndexKey, VaultMemberKey, vault_members


def own(db, vault_id, user_id):
    """The person's copy that may be handed to them now, or None: one that is switched on, of an owner or a member who
    has a key of the vault that is switched on.

    All of it is asked in one statement, so a removal that commits beside this read is seen whole or not at all.
    Membership and the key are asked although a removal switches the copy off: releases up to 0.41 left it on, and the
    sweep of keys whose holder is no member (ecc_router._reconcile_orphan_member_keys) still does."""
    row = VaultMemberIndexKey
    return db.query(row).populate_existing().filter(
        row.vault_id == vault_id,
        row.user_id == user_id,
        row.is_active == True,  # noqa: E712
        or_(exists().where(Vault.id == vault_id, Vault.owner_id == user_id),
            exists().where(vault_members.c.vault_id == vault_id, vault_members.c.user_id == user_id)),
        exists().where(VaultMemberKey.vault_id == vault_id, VaultMemberKey.user_id == user_id,
                       VaultMemberKey.is_active == True),  # noqa: E712
    ).order_by(row.index_key_version.desc()).first()


def switch_off(db, vault_ids, user_id, by) -> int:
    """Switches the person's copies in these vaults off, in the caller's transaction, which holds the vaults' rows and
    switches the person's vault keys off beside this. How many it switched off. A copy switched off comes on again
    only with a newly sealed one (PUT /ecc/vaults/{id}/index-key)."""
    vault_ids = list(vault_ids)
    if not vault_ids:
        return 0
    return db.query(VaultMemberIndexKey).filter(
        VaultMemberIndexKey.vault_id.in_(vault_ids),
        VaultMemberIndexKey.user_id == user_id,
        VaultMemberIndexKey.is_active == True,  # noqa: E712
    ).update({"is_active": False, "revoked_at": datetime.now(timezone.utc), "revoked_by": by},
             synchronize_session="fetch")
