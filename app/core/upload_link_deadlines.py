"""When what an upload link received is deleted, where the deployment keeps it a number of days after the link ends
(receiver_keep_days_after_close: app/core/receiver_policy.py, keep_days_after_close; under the personal profile 10).

The deletion is a file's deadline, as for any vault whose files expire (app/core/file_expiry.py): the sweep deletes a
file past its ``expires_at`` in a vault whose expiry is on, and every read treats it as gone. A link made with the
setting has its drop vault's expiry on, at the number of days (resolve_receiver_policy's retention), so each file is
stamped as it arrives; this module moves the stamps to the link's end:

* while the link is open, a file's deadline is the link's expiry and the days after it (when the link never expires:
  none), so nothing it received goes while it still receives (after_upload);
* when the link ends early, revoked or used up, every file it holds is given that moment and the days after it
  (ended); a file whose upload finished after the end gets the same from its own finish;
* an extension moves them with the expiry (extended).

Each moves the deadline of a file still before its deadline only: a file past it is gone to every read and waits for
the sweep, and a later deadline must not bring it back (with the deployment's enforcement off as well, whose files
past their deadline are deleted once it is on again).

The link's expiry passing needs nothing: the files have that deadline already. Links made before the setting keep
what they had until their next end, revocation or extension, which then gives their files the deadline above and
turns their vault's expiry on at the number of days. Files of links that ended before keep the deadline they have.

Each of these writes the link's row, its vault's row and its files' rows in one transaction. Their callers lock the
vault's row and then the link's first (lock_link), the order a finishing upload takes them as it counts itself
(VaultService._claim_room, then the link's row), and the files' rows after both. So an upload's stamp, the link's end
and its extension come one after the other, each reading what the one before it wrote, and no two of them, or of
them and a finishing upload, wait for each other.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional


def lock_link(db, receiver_id):
    """Lock the vault of the upload link ``receiver_id`` and then the link, each read again under its lock, in
    ``db``'s transaction, which keeps both until it ends. Returns the link, or None when it is gone (its vault deleted,
    and the link with it).

    Taken before anything of the link changes: a row read again replaces what the session holds of it, changes not
    yet written included. The vault's row is taken FOR NO KEY UPDATE, as a finish takes it."""
    from app.core.models import Receiver, Vault
    vault_id = db.query(Receiver.vault_id).filter(Receiver.id == receiver_id).scalar()
    if vault_id is None:
        return None
    db.query(Vault).filter(Vault.id == vault_id).populate_existing().with_for_update(key_share=True).first()
    return db.query(Receiver).filter(Receiver.id == receiver_id).populate_existing().with_for_update().first()


def _open_deadline(receiver, days: int) -> Optional[datetime]:
    return receiver.expires_at + timedelta(days=days) if receiver.expires_at else None


def _ended(receiver, now: datetime) -> bool:
    return bool(receiver.revoked) or (receiver.max_uploads is not None
                                      and int(receiver.upload_count or 0) >= int(receiver.max_uploads))


def _expiry_on(db, receiver, days: int) -> None:
    """The drop vault's expiry on at ``days`` days, as the link's retention says: the sweep deletes only from a vault
    whose expiry is on, and a start clears the deadlines of a vault whose expiry is off."""
    from app.core.models import Vault
    vault = db.get(Vault, receiver.vault_id)
    if vault is not None and (vault.expire_files_after_days != days or (vault.expire_files_unit or "days") != "days"):
        vault.expire_files_after_days, vault.expire_files_unit = days, "days"
    receiver.retention_days = days


def _stamp(db, receiver, deadline: Optional[datetime], now: datetime, file_id=None) -> int:
    """``deadline`` for the files of ``receiver``'s vault (or ``file_id`` alone) that are not past their own at
    ``now``: what has passed its deadline stays past it (file_expiry.expired_clause, the sweep's own test)."""
    from sqlalchemy import not_

    from app.core import file_expiry
    from app.core.models import File
    q = db.query(File).filter(File.vault_id == receiver.vault_id, not_(file_expiry.expired_clause(now)))
    if file_id is not None:
        q = q.filter(File.id == file_id)
    return q.update({File.expires_at: deadline}, synchronize_session=False)


def after_upload(db, receiver, file_id, days: Optional[int], now: Optional[datetime] = None) -> None:
    """The deadline of ``file_id``, just received through ``receiver``: the link's end and ``days`` after it. In the
    caller's transaction, which commits it."""
    if not days:
        return
    now = now or datetime.utcnow()
    _expiry_on(db, receiver, days)
    if _ended(receiver, now):
        # This upload used the link up (or it ended while the upload finished): its end is now.
        _stamp(db, receiver, now + timedelta(days=days), now)
        return
    _stamp(db, receiver, _open_deadline(receiver, days), now, file_id=file_id)


def ended(db, receiver, days: Optional[int], now: Optional[datetime] = None) -> int:
    """``receiver`` has just ended (revoked): every file it holds is deleted ``days`` after now. In the caller's
    transaction. Returns how many files were given the deadline."""
    if not days:
        return 0
    now = now or datetime.utcnow()
    _expiry_on(db, receiver, days)
    return _stamp(db, receiver, now + timedelta(days=days), now)


def extended(db, receiver, days: Optional[int], now: Optional[datetime] = None) -> int:
    """``receiver``'s expiry has just moved: every file it holds is deleted ``days`` after the new expiry. In the
    caller's transaction."""
    if not days:
        return 0
    _expiry_on(db, receiver, days)
    return _stamp(db, receiver, _open_deadline(receiver, days), now or datetime.utcnow())
