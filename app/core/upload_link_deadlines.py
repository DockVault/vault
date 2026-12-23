"""When what an upload link received is deleted, where the deployment keeps it a number of days after the link ends
(receiver_keep_days_after_close: app/core/receiver_policy.py, keep_days_after_close; under the personal profile 10).

The deletion is a file's deadline, as for any vault whose files expire (app/core/file_expiry.py): the sweep deletes a
file past its ``expires_at`` in a vault whose expiry is on, and every read treats it as gone. A link made with the
setting has its drop vault's expiry on, at the number of days (resolve_receiver_policy's retention), so each file is
stamped as it arrives; this module moves the stamps to the link's end:

* while the link is open, a file's deadline is the link's expiry and the days after it (when the link never expires:
  none), so nothing it received goes while it still receives (for_upload, as the file's row is written);
* when the link ends early, revoked or used up, every file it holds is given that moment and the days after it
  (ended); a file whose upload finished after the end gets the same from its own finish, and the upload that uses
  the link up gives it to every file (for_upload). A link revoked once it had ended, expired or used up, ended then:
  its revocation asks none of these (api_server._revoke_locked);
* an extension moves them with the expiry (extended).

Each moves the deadline of a file still before its deadline only: a file past it is gone to every read and waits for
the sweep, and a later deadline must not bring it back (with the deployment's enforcement off as well, whose files
past their deadline are deleted once it is on again).

The link's expiry passing needs nothing: the files have that deadline already. Links made before the setting keep
what they had until their next upload, end, revocation or extension, which then gives their files the deadline above
and turns their vault's expiry on at the number of days. Files of links that ended before keep the deadline they have,
also when such a link is revoked afterwards.
Each of these also marks the link as given the days (receivers.keep_days_applied, as a link made while they are set
is marked at its making): only such a link's vault goes once it has ended and holds nothing
(app/core/emptied_link_vaults.py).

Each of these writes the link's row, its vault's row and its files' rows in one transaction. Their callers lock the
vault's row and then the link's first (lock_link), and the files' rows after both. A finishing upload takes them in
that order too, in the transaction that writes its file's row: the vault's row as it takes its turn to store the file
(VaultService._claim_room), then lock_link as it counts itself on the link and its file's deadline is decided
(for_upload). So an upload's deadline, the link's end and its extension come one after the other, each reading what
the one before it wrote, and no two of them, or of them and a finishing upload, wait for each other. And the file is
never stored with any deadline but the link's: there is no later step whose failure would leave it on the one its
vault gave it as the upload started (that many days from the upload), which comes before the link's end.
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
    whose expiry is on, and a start clears the deadlines of a vault whose expiry is off. And the link marked as given
    the days (receivers.keep_days_applied): once it has ended and its vault holds nothing, the vault goes with it
    (app/core/emptied_link_vaults.py), which a link never given them never does."""
    from app.core import file_expiry
    from app.core.models import Vault
    vault = db.get(Vault, receiver.vault_id)
    if vault is not None and (vault.expire_files_after_days != days or (vault.expire_files_unit or "days") != "days"):
        if file_expiry.expiry_is_off(vault.expire_files_after_days):
            # As where a person turns it on (VaultService.set_file_expiry): a deadline left there was given to nothing.
            file_expiry.clear_vault_deadlines(db, vault.id)
        vault.expire_files_after_days, vault.expire_files_unit = days, "days"
    receiver.retention_days = days
    receiver.keep_days_applied = True


def _stamp(db, receiver, deadline: Optional[datetime], now: datetime) -> int:
    """``deadline`` for the files of ``receiver``'s vault that are not past their own at ``now``: what has passed its
    deadline stays past it (file_expiry.expired_clause, the sweep's own test)."""
    from sqlalchemy import not_

    from app.core import file_expiry
    from app.core.models import File
    q = db.query(File).filter(File.vault_id == receiver.vault_id, not_(file_expiry.expired_clause(now)))
    return q.update({File.expires_at: deadline}, synchronize_session=False)


def for_upload(db, receiver, deadline: Optional[datetime], days: Optional[int],
               now: Optional[datetime] = None) -> Optional[datetime]:
    """The deadline of a file being received through ``receiver``, whose row is about to be written with ``deadline``
    (its vault's own, worked out as the upload started): the link's end and ``days`` after it. ``deadline`` as it is
    when ``days`` is not set.

    Called in the transaction that writes the file's row, with the link's vault's row and then the link's locked
    (lock_link) and the upload counted on the link, so the upload that uses the link up sees it ended: every file the
    link holds already is given that moment and the days after it, and so is this one. The vault's expiry is turned
    on at the days (_expiry_on). The caller writes these before the file's row, whose deadline the vault's expiry
    decides."""
    if not days:
        return deadline
    now = now or datetime.utcnow()
    _expiry_on(db, receiver, days)
    if _ended(receiver, now):
        # This upload used the link up (or it ended while the upload finished): its end is now.
        _stamp(db, receiver, now + timedelta(days=days), now)
        return now + timedelta(days=days)
    return _open_deadline(receiver, days)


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
