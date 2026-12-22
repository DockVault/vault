"""The vault of an upload link that has ended goes, with the link, as soon as nothing is left in it.

Where the deployment keeps what a link received a number of days after the link ends (receiver_keep_days_after_close,
app/core/receiver_policy.py: the personal profile's preset, which an administrator may set elsewhere), the vault of a
link that has ended (revoked, expired or used up: account_limits.live_link) only holds what the link received until it
is moved out (Move to my vault, app/core/upload_link_move.py), deleted by its owner, or deleted by the expiry sweep
past its deadline. Once it holds no file, it is deleted at once, with its folders and with the link, unless something
below keeps it: a link's row names its vault for the link's whole life (receivers.vault_id), and the database deletes
the row with the vault, as when the owner deletes the vault. It is deleted as every vault is
(VaultService.delete_vaults_rows_at_once, then its directory), recorded as a ``vault_deleted`` audit row with the
link's id, the reason and how many rows of each kind went with it (``removed_with_vault``: its folders, members and
departments, people's favourites, last-viewed times and own groups of it, its ended shares and public links, its
devices' grants and the temporary credentials' scopes naming it, which by then are ended or another person's; counts,
never names), in the same transaction.

Asked:

  * by the routes that end a link or take what is left out of its vault, once their own work has committed: revoking
    a link (its owner's and the administration's), Move to my vault, deleting a file or a folder in the link's vault,
    moving a file out of it. Their answers say whether the vault went (``vault_deleted``), so the page can say so.
    The routes that take files out ask first without a lock, on the event loop (link_whose_vault_goes), and hand
    only a link whose vault goes to the deletion, off the loop (app/core/off_loop.py), so a delete in a live link's
    vault, or in any other, takes no lock;
  * by the expiry sweep, after each run (app/core/file_expiry.py, sweep_once), for every ended link whose vault holds
    nothing and nothing keeps: the run that deleted the last of its files deletes it, and a vault emptied another way
    (over SFTP, a link that expired with nothing in it, an upload that failed as its link ended) goes at the sweep's
    next run. With file expiry switched off (ENFORCE_FILE_EXPIRY=false) the sweep deletes nothing, and so none of
    these either.

Never deleted here: the vault of a live link (a paused link is live), empty or not; any link's vault where nothing is
kept after a link ends (the standard profile's default: an ended link's vault stays until its owner deletes it); a
vault with an upload in progress (an upload session still open: the sweep asks again once it has ended); a vault a
share or a public link still reaches (one active and not expired, one neither revoked nor expired, as
default_vault.adoptable reads them); a vault something of its owner's in use still reaches: a live grant of one of
the owner's devices to sync it (the grant not revoked, its device neither revoked nor expired; a suspended one
counts) or a live temporary credential of the owner's named for it (not revoked, not expired, its connection not
finished), while the owner's account is active (a deactivated account's device or credential signs in nowhere); a
vault a legal hold keeps anything of (kept_tables.vault_keeps, and the database refuses its deletion
too). These hold on every profile. Once that share, link, grant or credential has ended, the vault goes at the
sweep's next run, and the row with it. Another person's grant or credential keeps nothing: a former member's, left
when their membership ended, would otherwise keep the vault for good (a device has no expiry unless one is set); it
goes with the vault.

Nor, on every profile, the vault of a link never given the days: only a link marked as given them goes
(receivers.keep_days_applied). A link made while they are set is marked at its making (the create route), and one
made before they were set when it next receives a file, is revoked (while it is live), used up or extended while
they are set (upload_link_deadlines._expiry_on). The mark records that this happened; it is never inferred from the
link's retention, which a link type's own default (7 or 30 days, say) can make equal to the days set later. So
setting the days deletes no vault of a link that had ended while none were set, revoked afterwards or not, nor of
one made before that then expires on its own without receiving a file: those vaults stay as their owners left them
(a link revoked once it had ended is only marked revoked: api_server._revoke_locked). A link once marked stays
marked, whatever number of days is set later. A link that ended under 0.39 or earlier, which knew no such days, has
no mark, and its vault never goes here.

On the standard profile, where an administrator sets the days (none are set there before 0.40), also never a vault
its owner gave more than its link made: a folder, a member or a department. Under the personal profile the days are
its preset, and a link's own folders go with its vault; there only a share, a public link, or a grant of the
owner's device or a temporary credential of the owner's above keeps an emptied vault. Both the sweep's select and the
check under the vault's lock ask the same conditions, as SQL (_goes).

What the vault holds is counted under the vault's row lock (FOR UPDATE, read fresh), taken first: a file stored into
the vault meanwhile (an upload, a copy or a move into it, which take that row's lock as their row is written:
VaultService._claim_room) either commits before the count, and is counted, or waits for the deletion and is
refused, its vault gone (DestinationGoneError). Without the lock a file committed between the count and the deletion
went with the vault (tests/test_emptied_upload_link_vaults_pg.py). The link's row is locked next, after the vault's
(the order an upload's finish takes them in), and its end is checked under that lock: an extension of the link
committed before it is seen, and keeps the link; one made after it waits for the deletion and finds no link. Read
unlocked, an extension committed between the check and the deletion was answered as made, and the link went with its
vault all the same. A device's grant to the vault (the grant route, POST /devices/{device_id}/grants) takes the
vault's row FOR KEY SHARE, read fresh, before it reads the grant it reuses or makes: a grant made first is seen under
the lock and keeps the vault; one asked for after waits for the deletion and finds no vault, rather than reactivating
a grant the check here has passed (tests/test_device_grant_as_an_emptied_link_vault_goes_pg.py). Before either lock
the same conditions are asked without one, so a link that is live, or whose vault holds something, takes no lock:
the routes ask after every delete, in any vault."""
import threading
from datetime import datetime
from typing import Optional

from app.core.safe_log import safe_event

# The ``reason`` of the vault_deleted audit row.
REASON = "upload_link_emptied"
# The most links one run of the sweep asks about; the rest wait for the next run.
SWEEP_LIMIT = 500

# The id of the last link the sweep asked about in this process: its next run goes on after it (sweep).
_last_asked = None
_last_asked_lock = threading.Lock()


def applies(db) -> bool:
    """Whether what upload links receive is kept a number of days after they end (receiver_keep_days_after_close in
    force): only then is an ended link's emptied vault deleted."""
    from app.core.account_limits import stored_settings
    from app.core.receiver_policy import keep_days_after_close
    return bool(keep_days_after_close(stored_settings(db)))


def _ended(now: datetime):
    """The condition on ``receivers`` of a link that has ended: not live (account_limits.live_link)."""
    from sqlalchemy import and_, not_
    from app.core.account_limits import live_link
    return not_(and_(*live_link(now)))


def _holds_nothing(vault_column, now: datetime) -> tuple:
    """The conditions of a vault (``vault_column``: its id) that holds no file, expired or not, and no upload in
    progress (an upload session still open, as the upload routes count them)."""
    from sqlalchemy import exists
    from app.core.models import ChunkedUploadSession, File
    return (~exists().where(File.vault_id == vault_column),
            ~exists().where(ChunkedUploadSession.vault_id == vault_column, ChunkedUploadSession.status == "active",
                            ChunkedUploadSession.expires_at > now))


def _reached_by_no_link(vault_column, now: datetime) -> tuple:
    """The conditions of a vault no share and no public link reaches: no share that is active and not expired, no
    public link neither revoked nor expired (as default_vault.adoptable reads them)."""
    from sqlalchemy import exists, or_
    from app.core.models import PublicLink, Share
    return (~exists().where(Share.vault_id == vault_column, Share.status == "active", Share.expires_at > now),
            ~exists().where(PublicLink.vault_id == vault_column, PublicLink.revoked.is_(False),
                            or_(PublicLink.expires_at.is_(None), PublicLink.expires_at > now)))


def _used_by_no_device_or_credential(vault_column, now: datetime) -> tuple:
    """The conditions of a vault nothing of its owner's in use reaches: no grant of a device of the vault's owner to
    sync it that is live (the grant not revoked, its device neither revoked nor past its expiry; a suspended device,
    which its owner may restore, still counts), and no temporary credential of the owner's named for it that is live
    (not revoked and not expired, as default_vault.adoptable reads them, and its connection not finished:
    slot_released_at, app/core/temp_cred_slot.py), while the owner's account is active: neither a device nor a
    temporary credential of a deactivated account signs in (app/services/auth_service.py). Another person's grant or
    credential keeps nothing: a former member's, left when their membership ended, would keep the vault for good, a
    device having no expiry unless one is set. The owner is read from the vault's row, and their account from theirs,
    each under an alias of its own, so a query that names ``vaults`` or ``users`` itself is not correlated with
    them."""
    from sqlalchemy import exists, or_
    from sqlalchemy.orm import aliased
    from app.core.models import Device, DeviceGrant, TemporaryCredential, TempCredentialVaultAccess, User, Vault
    kept = aliased(Vault)
    holder = aliased(User)
    owner_active = (kept.id == vault_column, holder.id == kept.owner_id, holder.is_active.is_(True))
    return (~exists().where(DeviceGrant.vault_id == vault_column, DeviceGrant.is_active.is_(True),
                            Device.id == DeviceGrant.device_id, *owner_active,
                            Device.user_id == kept.owner_id, Device.is_active.is_(True),
                            or_(Device.expires_at.is_(None), Device.expires_at > now)),
            ~exists().where(TempCredentialVaultAccess.vault_id == vault_column,
                            TemporaryCredential.id == TempCredentialVaultAccess.temp_credential_id,
                            *owner_active, TemporaryCredential.user_id == kept.owner_id,
                            TemporaryCredential.is_active.is_(True), TemporaryCredential.expires_at > now,
                            TemporaryCredential.slot_released_at.is_(None)))


def _as_its_link_made_it(vault_column) -> tuple:
    """The conditions of a vault given nothing its link did not make: no folder, no member, no department."""
    from sqlalchemy import exists
    from app.core.models import Folder, vault_group_access, vault_members
    return (~exists().where(Folder.vault_id == vault_column),
            ~exists().where(vault_members.c.vault_id == vault_column),
            ~exists().where(vault_group_access.c.vault_id == vault_column))


def _goes(db, now: datetime) -> Optional[tuple]:
    """The conditions on ``receivers`` of a link whose vault goes now (module docstring), or None where none goes
    (applies). Read from the settings in ``db``'s transaction."""
    from app.core import deployment_profile
    from app.core.account_limits import stored_settings
    from app.core.models import Receiver
    from app.core.receiver_policy import keep_days_after_close
    days = keep_days_after_close(stored_settings(db))
    if not days:
        return None
    vault = Receiver.vault_id
    goes = (_ended(now), Receiver.keep_days_applied.is_(True), *_holds_nothing(vault, now),
            *_reached_by_no_link(vault, now), *_used_by_no_device_or_credential(vault, now))
    if deployment_profile.is_personal():
        return goes
    return goes + _as_its_link_made_it(vault)


def _what_goes_with_it(db, vault_id) -> dict:
    """How many rows of each kind the vault's deletion takes with it, the database deleting them with the vault: its
    folders, members and departments (none on the standard profile, where they keep it), the favourites and the
    last-viewed times people kept of it, the groups of their own they put it in, its shares (all ended: a live one
    keeps it), its public links (all revoked or expired), its devices' grants (all revoked, of a device revoked or
    expired, or another person's) and the temporary credentials' scopes naming it (all of a credential revoked,
    expired or finished, or another person's). Counts only, never a name. Read in one statement, under the vault's
    lock, before the deletion."""
    from sqlalchemy import func, select
    from app.core.models import (DeviceGrant, Folder, PublicLink, Share, TempCredentialVaultAccess, vault_favorites,
                                 personal_vault_groups, vault_group_access, vault_members, vault_views)
    tables = {"folders": Folder.__table__, "members": vault_members, "departments": vault_group_access,
              "favourites": vault_favorites, "views": vault_views, "own_groups": personal_vault_groups,
              "shares": Share.__table__,
              "public_links": PublicLink.__table__, "device_grants": DeviceGrant.__table__,
              "temporary_credential_scopes": TempCredentialVaultAccess.__table__}
    counted = db.execute(select(*(select(func.count()).select_from(t).where(t.c.vault_id == vault_id)
                                  .scalar_subquery().label(kind) for kind, t in tables.items()))).one()
    return {kind: int(n or 0) for kind, n in counted._mapping.items()}


def remove_if_emptied(db, receiver_id, *, actor=None, ip_address: Optional[str] = None,
                      now: Optional[datetime] = None) -> bool:
    """Delete the vault of the upload link ``receiver_id``, and with it the link, when the link has ended, its vault
    holds nothing and nothing keeps it (_goes), where what links receive is kept after they end (applies). ``actor``:
    the account whose action emptied it or ended the link (what the audit row and a kept row record), None for the
    server's own (the sweep). Ends ``db``'s transaction: committed when the vault went, rolled back when it did not.
    Returns whether it went. Never raises: the work that emptied the vault or ended the link has committed already,
    and a vault left here is the sweep's at its next run."""
    try:
        return _remove(db, receiver_id, actor, ip_address, now or datetime.utcnow())
    except Exception as e:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        from app.core import hold_refusals
        if not hold_refusals.is_trigger_refusal(e):
            safe_event("upload-link.emptied-vault.failed", e)
        return False


def _remove(db, receiver_id, actor, ip_address, now: datetime) -> bool:
    from app.core import kept_tables
    from app.core.authorization import PermissionService
    from app.core.models import Receiver, Vault
    from app.services.audit_logger import AuditLogger
    from app.services.vault_service import VaultService

    goes = _goes(db, now)
    if goes is None:
        db.rollback()
        return False
    # Asked first without a lock: a link that is live, or whose vault holds something, takes none (a delete in a live
    # link's vault asks this after every file). Asked again below under the locks, which decide.
    vault_id = db.query(Receiver.vault_id).filter(Receiver.id == receiver_id, *goes).scalar()
    if vault_id is None:
        db.rollback()
        return False
    # The vault's row first, read fresh under its lock: a file stored into the vault takes the same row's lock as its
    # row is written, so it is counted below or refused once the vault has gone (module docstring).
    vault = (db.query(Vault).populate_existing().with_for_update()
             .filter(Vault.id == vault_id).first())
    if vault is None:
        db.rollback()
        return False
    # Then the link's row, under its lock, taken after the vault's (the order a finish takes them in), so the check
    # and the deletion see the same row: an extension committed meanwhile is seen here and keeps the link, and one
    # that comes after waits for the deletion and finds no link.
    still = (db.query(Receiver.id).populate_existing().with_for_update()
             .filter(Receiver.id == receiver_id, Receiver.vault_id == vault_id, *goes)
             .first())
    if still is None or kept_tables.vault_keeps(db, vault_id):
        db.rollback()
        return False
    name = vault.name
    went = _what_goes_with_it(db, vault_id)
    VaultService(db, PermissionService(db)).delete_vaults_rows_at_once([vault_id], actor)
    # Built, not logged: log_action commits on its own, and the deletion and its record commit together.
    db.add(AuditLogger(db).build_row(
        action="vault_deleted", status="success", user=actor, resource_type="vault", resource_id=str(vault_id),
        ip_address=ip_address, details={"vault_name": name, "receiver_id": str(receiver_id), "reason": REASON,
                                        "removed_with_vault": went}))
    db.commit()
    try:
        VaultService(db, PermissionService(db)).remove_vault_dir(vault_id)
    except Exception as e:  # noqa: BLE001 -- the rows are gone; a directory left holds no file of theirs
        safe_event("upload-link.emptied-vault-dir.failed", e)
    finally:
        try:
            db.rollback()                 # what the directory's gate read, so the session ends with no transaction
        except Exception:  # noqa: BLE001
            pass
    return True


def link_whose_vault_goes(db, vault_id, now: Optional[datetime] = None):
    """The id of the upload link whose vault is ``vault_id`` when that vault goes now (_goes), asked without a lock;
    None when the vault is no link's, or when it stays. Ends ``db``'s transaction, so the request holds no
    connection after it. Never raises. For the routes that take files out of a vault, after their commit: only a
    link it names is handed to remove_if_emptied, off the event loop, which asks again under the vault's lock and
    the link's. A delete in a live link's vault, or in any other vault, takes no lock here."""
    from app.core.models import Receiver
    try:
        receiver_id = db.query(Receiver.id).filter(Receiver.vault_id == vault_id).scalar()
        if receiver_id is not None:
            goes = _goes(db, now or datetime.utcnow())
            if goes is None or db.query(Receiver.id).filter(Receiver.id == receiver_id, *goes).scalar() is None:
                receiver_id = None
        db.rollback()
        return receiver_id
    except Exception as e:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        safe_event("upload-link.emptied-vault.failed", e)
        return None


def sweep(db, now: Optional[datetime] = None, limit: int = SWEEP_LIMIT) -> int:
    """Delete the vault of every link whose vault goes (_goes: the link has ended and its vault holds nothing), asking
    about at most ``limit`` links a run, each in a transaction of its own (remove_if_emptied, which asks again under
    the vault's lock). Returns how many went. Nothing where what links receive is not kept after they end
    (applies).

    The links are taken in the order of their ids, from after the last one the previous run of this process asked
    about, and round again from the first once the last is passed. A vault that stays when asked (a legal hold keeps
    it, or its deletion fails) is asked about again only once every other has had its turn: taken from the start each
    time, as many such vaults as the limit stopped every run there, and the vaults after them never went."""
    global _last_asked
    from app.core.models import Receiver
    now = now or datetime.utcnow()
    limit = max(1, int(limit))
    try:
        goes = _goes(db, now)
        if goes is None:
            return 0
        with _last_asked_lock:
            after = _last_asked
        due = db.query(Receiver.id).filter(*goes).order_by(Receiver.id)
        ids = [row[0] for row in (due if after is None else due.filter(Receiver.id > after)).limit(limit).all()]
        if after is not None and len(ids) < limit:
            ids += [row[0] for row in due.filter(Receiver.id <= after).limit(limit - len(ids)).all()]
    finally:
        db.rollback()
    with _last_asked_lock:
        _last_asked = ids[-1] if ids else None
    return sum(1 for receiver_id in ids if remove_if_emptied(db, receiver_id, now=now))
