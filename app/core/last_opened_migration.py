"""One-time boot migration: forget when each vault was last opened.

``vaults.last_accessed`` held the time of a vault's last opening by anybody. Nothing used it, so the vault no longer
records it, and the times already stored are cleared here. The column stays, empty: a release that still has it in its
model reads and writes it as before.

In batches, each its own short transaction, and idempotent: after the first run nothing is left to clear, except what a
server of an older release still running beside this one wrote, which the next start clears.
"""

_BATCH = 500


def forget_last_openings(db) -> int:
    """Empty every ``vaults.last_accessed``. Returns the number of vaults cleared. Commits per batch. ``updated_at``
    stays as it is: nothing in the vault changed."""
    from sqlalchemy import select, update
    from app.core.models import Vault

    total = 0
    while True:
        ids = db.execute(select(Vault.id).where(Vault.last_accessed.isnot(None)).limit(_BATCH)).scalars().all()
        if not ids:
            break
        db.execute(update(Vault).where(Vault.id.in_(ids))
                   .values(last_accessed=None, updated_at=Vault.updated_at)
                   .execution_options(synchronize_session=False))
        db.commit()
        total += len(ids)
    return total
