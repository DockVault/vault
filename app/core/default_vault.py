"""Each person's main vault, and its fixed Shared folder.

Every person has one default vault, a Standard vault named "<first name>'s Vault", made the first time it is needed
(GET /vaults/default, or a file sent to them in a chat). It holds one fixed folder, ``Shared``, where the copies of
files people send them land (with who sent each, ``shared_items``). The folder cannot be renamed, moved or deleted,
from the web or over SFTP (refusal_for_folder), and the default vault cannot be deleted (it can be renamed). The default vault is not counted against the person's vault limit: it is the one
vault the system gives everybody.

Under the personal profile (account_limits.main_vault_counted) the main vault is the person's one vault, and counts:
a person who already owns exactly one vault (an upload link's aside) has it taken as their main vault, when it is
theirs alone to take (adoptable: Standard, without a password of its own, shared with nobody, not an upload link's),
its Shared folder and its record written in the transaction and under the turns a new one is made in (adopt). A
folder named Shared already at its root stays the person's own: the fixed one gets the first free name, "Shared
(2)" and on. One that cannot be taken leaves the person without a main vault (NOT_ADOPTABLE), unless their vault
count has room for another, which is then made; so does a person past their vault count (VAULT_LIMIT).

Where the storage limit counts what is stored (storage_counts_stored_bytes; the personal profile pins it on) the
main vault sets nothing aside from the person's storage (account_limits.unreserved): its size is their storage
limit (main_vault_size), and follows a change of it (follow_storage_limit, and where it is read). Elsewhere it is
set aside from the person's storage as any vault is, and is made at half of what they have left, at most
DEFAULT_VAULT_SIZE_GB and at least 256 MB (reserved_size), so a vault or an upload link still fits beside it.

No default vault is made where the person may not have a Standard vault (the deployment's types, or a
zero-knowledge requirement that applies to them), nor when their storage budget, or the deployment's largest vault,
has no room for one of 256 MB: the answer says why (Unavailable.reason), and nothing is sent to them.

The functions take the request's session and import what they need when called.
"""
from __future__ import annotations

import re
import uuid
from typing import NamedTuple, Optional

SHARED = "shared"
ROLES = (SHARED,)
FOLDER_NAMES = {SHARED: "Shared"}

# Why a person has no default vault, as the answers name it.
ZK_REQUIRED = "zero_knowledge_required"
NO_STORAGE = "no_storage"
NOT_ALLOWED = "not_allowed"
GONE = "recipient_gone"      # as a file that could not be delivered names it (app/core/chat.py)
NOT_ADOPTABLE = "one_vault_not_adoptable"
VAULT_LIMIT = "vault_limit"
# The smallest main vault that sets its size aside (reserved_size): with less left, none is made.
FLOOR_BYTES = 256 * 1024 ** 2
REASONS = {
    ZK_REQUIRED: "This account may only have zero-knowledge vaults, so it has no main vault to receive files in.",
    NO_STORAGE: "This account's storage has no room for a main vault.",
    NOT_ALLOWED: "This account cannot have a main vault.",
    GONE: "This account no longer exists.",
    NOT_ADOPTABLE: ("This account's one vault cannot be its main vault (it is shared, has a password of its own or "
                    "is zero-knowledge), so it has no main vault to receive files in."),
    VAULT_LIMIT: "This account is at its limit of vaults, so it has no main vault to receive files in.",
}

FOLDER_REFUSAL = "The {name} folder of a main vault cannot be renamed, moved or deleted."
VAULT_REFUSAL = ("This is a person's main vault, which cannot be deleted. It can be renamed, and what is inside can "
                 "be moved or deleted. It goes when its owner's account is deleted.")


class Unavailable(Exception):
    def __init__(self, reason: str):
        super().__init__(REASONS.get(reason, REASONS[NOT_ALLOWED]))
        self.reason = reason


class Default(NamedTuple):
    vault_id: uuid.UUID
    shared_folder_id: Optional[uuid.UUID]


_SPLIT = re.compile(r"[\s._@\-+]+")


def first_name(db, user) -> str:
    """The person's first name, for their vault's name: the first word of their name at an identity provider they
    sign in through, else the part of their username before a separator, capitalised."""
    try:
        from app.core.models import ExternalIdentity
        row = (db.query(ExternalIdentity.display_name).filter(ExternalIdentity.user_id == user.id)
               .filter(ExternalIdentity.display_name.isnot(None)).first())
        if row and row[0] and row[0].strip():
            word = row[0].strip().split()[0]
            if word:
                return word[:60]
    except Exception:  # noqa: BLE001 -- a name is a nicety; the username always gives one
        pass
    username = (getattr(user, "username", "") or "").strip()
    parts = [p for p in _SPLIT.split(username) if p]
    word = parts[0] if parts else (username or "My")
    return (word[:1].upper() + word[1:])[:60]


def vault_name(db, user) -> str:
    return f"{first_name(db, user)}'s Vault"


def find(db, user_id) -> Optional[Default]:
    """The person's default vault and its fixed folders, or None. A row whose vault is no longer active counts as
    none."""
    from app.core.models import DefaultVault, SystemFolder, Vault
    row = (db.query(DefaultVault.vault_id).join(Vault, Vault.id == DefaultVault.vault_id)
           .filter(DefaultVault.user_id == user_id, Vault.is_active == True).first())  # noqa: E712
    if row is None:
        return None
    folders = {r.role: r.folder_id for r in db.query(SystemFolder).filter(SystemFolder.vault_id == row[0]).all()}
    return Default(row[0], folders.get(SHARED))


def has_one(db, user) -> bool:
    """Whether ``user`` has a default vault now (never raises for an account deleted meanwhile)."""
    from sqlalchemy import inspect
    return find(db, inspect(user).identity[0]) is not None


def default_vault_ids(db, vault_ids=None) -> set:
    """The ids (as strings) of the vaults that are someone's default vault, among ``vault_ids`` when given."""
    from app.core.models import DefaultVault
    q = db.query(DefaultVault.vault_id)
    if vault_ids is not None:
        ids = [v for v in vault_ids if v is not None]
        if not ids:
            return set()
        q = q.filter(DefaultVault.vault_id.in_(ids))
    return {str(r[0]) for r in q.all()}


def is_default_vault(db, vault_id) -> bool:
    from app.core.models import DefaultVault
    return db.query(DefaultVault.user_id).filter(DefaultVault.vault_id == vault_id).first() is not None


def system_roles(db, folder_ids) -> dict:
    """{folder id (str): role} for the fixed folders among ``folder_ids``."""
    from app.core.models import SystemFolder
    ids = [f for f in folder_ids if f is not None]
    if not ids:
        return {}
    return {str(r.folder_id): r.role for r in db.query(SystemFolder).filter(SystemFolder.folder_id.in_(ids)).all()}


def system_role(db, folder_id) -> Optional[str]:
    if folder_id is None:
        return None
    return system_roles(db, [folder_id]).get(str(folder_id))


def refusal_for_folder(db, folder_id) -> Optional[str]:
    """The refusal of a rename, a move or a delete of ``folder_id`` when it is a fixed folder, else None."""
    role = system_role(db, folder_id)
    return FOLDER_REFUSAL.format(name=FOLDER_NAMES[role]) if role else None


def refusal_for_vault_delete(db, vault_id) -> Optional[str]:
    return VAULT_REFUSAL if is_default_vault(db, vault_id) else None


# The class of the advisory lock that is a person's turn at making their default vault (app/core/one_at_a_time.py).
TURN_LOCK = 0x6476


def _turn(db, user_id) -> None:
    """The person's turn at making their default vault, held until the transaction ends (PostgreSQL), so two first
    needs at once make one vault. Whoever takes it writes all of it in that transaction: a commit between the vault
    and its Shared folder, or between the folder and its record, would let the next one in on half of it."""
    from sqlalchemy import text
    if db.get_bind().dialect.name == "postgresql":
        from app.core import settings_store
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": TURN_LOCK, "k": str(user_id)})
        # What this transaction read of the settings before the wait is read again after it (as every turn does).
        settings_store.forget(db)


def may_have_one(db, user) -> bool:
    """Whether the account gets a main vault: an internal, active account that may create vaults (an external
    account, or one whose administrator took vault creation away, has none, and files sent to it in a chat fail
    with that reason). Never a temporary administrator (app/core/run_admins.py), which is deleted when its run
    ends."""
    from app.core import run_admins
    from app.core.endpoint_permissions import endpoint_permission_denial
    from app.core.models import RoleEnum
    if not getattr(user, "is_active", False) or getattr(user, "role", None) == RoleEnum.EXTERNAL \
            or run_admins.is_one(user):
        return False
    return endpoint_permission_denial(db, user, "VAULT_CREATE") is None


def _account_gone(db, user_id) -> bool:
    from app.core.models import User
    return db.query(User.id).filter(User.id == user_id).first() is None


def refusal_to_receive(db, user) -> Optional[str]:
    """Why a copy cannot go into ``user``'s main vault now (NOT_ALLOWED, ZK_REQUIRED), or None. Asked of a main vault
    that is already there too: one made before the administrator took vault creation away from the person, or before
    only zero-knowledge vaults were allowed them, takes no more copies, as no main vault would be made for them now
    (ensure). The vault itself stays, with what is in it."""
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import account_limits
    if account_limits.temporary(user) or getattr(user, "_is_temp_session", False) or not may_have_one(db, user):
        return NOT_ALLOWED
    try:
        vault_type = api._resolve_vault_type_for_create(user, "standard", db)
    except HTTPException:
        return ZK_REQUIRED
    return None if vault_type == "standard" else ZK_REQUIRED


def ensure(db, user, *, ip_address=None, via=None) -> Default:
    """The person's default vault, made now when they have none. Raises Unavailable (with the reason) when they may
    not have one; GONE when their account was deleted meanwhile (a deletion takes the person's turn at their vaults,
    so it comes wholly before the vault is added, or wholly after and takes the vault with it), whatever the step
    after it met. A vault made here is recorded in the commit that makes it (``default_vault_created``, the person's
    own row), whoever's step made it: their own page (GET /vaults/default, with ``ip_address``) or a copy sent to
    them in a chat (``via="chat"``); so is a vault of their own taken as it (adopt, ``default_vault_taken``)."""
    from sqlalchemy import inspect
    user_id = inspect(user).identity[0]     # not user.id: reading an expired account that is gone raises
    try:
        return _ensured(db, user, ip_address=ip_address, via=via)
    except Unavailable:
        raise
    except Exception:
        db.rollback()
        if _account_gone(db, user_id):
            raise Unavailable(GONE) from None
        raise


def _ensured(db, user, *, ip_address=None, via=None) -> Default:
    found = find(db, user.id)
    if found is not None and found.shared_folder_id:
        _follow_if_moved(db, user, found)
        return found
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import account_limits
    from app.core.models import DefaultVault
    from app.services.audit_logger import AuditLogger
    from app.services.vault_service import VaultService
    from app.core.authorization import PermissionService

    if account_limits.temporary(user) or getattr(user, "_is_temp_session", False):
        raise Unavailable(NOT_ALLOWED)
    if found is None and not may_have_one(db, user):
        raise Unavailable(NOT_ALLOWED)
    service = VaultService(db, PermissionService(db))
    if found is None:
        try:
            vault_type = api._resolve_vault_type_for_create(user, "standard", db)
        except HTTPException:
            raise Unavailable(ZK_REQUIRED)
        if vault_type != "standard":
            raise Unavailable(ZK_REQUIRED)
        if account_limits.main_vault_counted():
            # The person's one vault: taken when they have it, else made, as their vault count allows.
            found = adopt(db, service, user, ip_address=ip_address, via=via)
    if found is None:
        # Where stored bytes count (the personal profile among them) the main vault sets nothing aside from the
        # person's storage (account_limits.unreserved): its size is their storage limit, and no budget is asked.
        # Elsewhere it is set aside, at half of what is left (reserved_size).
        reserves = not account_limits.unreserved(db)
        size = None if reserves else main_vault_size(db, user)
        if size is None:
            size = reserved_size(db, user)

        user_id = user.id

        def recheck():
            account_limits.take_vault_turn(db, user_id)
            if _account_gone(db, user_id):
                raise Unavailable(GONE)
            _turn(db, user_id)
            if find(db, user.id) is not None:
                raise _AlreadyMade()
            if account_limits.main_vault_counted():
                try:
                    if _choose(db, user) is not None:
                        # A vault of the person's own came meanwhile: it is taken, not a second one made.
                        raise _AlreadyMade()
                except Unavailable:
                    db.rollback()
                    raise
            if not reserves:
                return
            try:
                api._enforce_vault_size(db, user, size)
            except HTTPException:
                db.rollback()
                raise Unavailable(NO_STORAGE)

        def with_vault(vault):
            api._write_vault_grant(db, vault, user.id, size)
            db.add(DefaultVault(user_id=user.id, vault_id=vault.id))
            _add_fixed_folders(db, service, vault, user)
            db.add(AuditLogger(db).build_row(action="default_vault_created", status="success", user=user,
                                             ip_address=ip_address, resource_type="vault", resource_id=str(vault.id),
                                             details={"via": via} if via else {}))

        try:
            service.create_vault(name=vault_name(db, user), owner=user, vault_type="standard", size_limit=size,
                                 recheck=recheck, with_vault=with_vault)
        except _AlreadyMade:
            db.rollback()
        found = find(db, user.id)
        if found is None and account_limits.main_vault_counted():
            found = adopt(db, service, user, ip_address=ip_address, via=via)
    if found is not None and not found.shared_folder_id:
        # A main vault without its fixed folder, as one made before the two were written together can be.
        _complete(db, service, user)
        found = find(db, user.id)
    if found is None:
        raise Unavailable(NOT_ALLOWED)
    service.make_folder_directory(found.vault_id, found.shared_folder_id)
    return found


def main_vault_size(db, user) -> Optional[int]:
    """The size of a main vault that sets nothing aside (account_limits.unreserved): the person's storage limit,
    which what their vaults store is held to anyway, so a single vault is never above it, nor above the deployment's
    largest vault (max_vault_size) when it sets one; one byte for a limit of 0 (a size of 0 is read as no size
    limit). None with no storage limit (-1, or an administrator's exemption): the vault then gets the size a main
    vault that sets its size aside would get (reserved_size)."""
    from app.api import api_server as api
    from app.core import storage_quota
    limit = api._account_quota_bytes(db, user)
    if limit is None:
        return None
    ceiling = storage_quota.quota_setting_bytes(api._settings_blob(db).get("max_vault_size"))
    return max(1, int(limit if ceiling is None else min(limit, ceiling)))


def reserved_size(db, user) -> int:
    """The size of a new main vault that sets its size aside from the person's storage (not
    account_limits.unreserved): half of what the person has left to allocate, at most DEFAULT_VAULT_SIZE_GB (as a
    vault made with no size) and at least FLOOR_BYTES, and never above the deployment's largest vault. Half, so the
    vault the system makes for them leaves room for one they make, or an upload link: made at all of what was left
    (10 GB of a 10 GB budget, or the last 5 GB of 50), it left them nothing, and nothing said where it went. Raises
    Unavailable(NO_STORAGE) when less than FLOOR_BYTES is left (the budget then refuses even the floor), or the
    largest vault is below it, as no main vault is made where there is no room for one."""
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import storage_quota
    ceiling = storage_quota.quota_setting_bytes(api._settings_blob(db).get("max_vault_size"))
    headroom = storage_quota.account_headroom_bytes(api._account_quota_bytes(db, user),
                                                    api._account_allocated_bytes(db, user.id))
    if ceiling is not None and ceiling < FLOOR_BYTES:
        raise Unavailable(NO_STORAGE)
    size = _half_of_what_is_left(headroom, ceiling)
    try:
        api._enforce_vault_size(db, user, size)
    except HTTPException:
        raise Unavailable(NO_STORAGE)
    return size


def _half_of_what_is_left(headroom, ceiling) -> int:
    """The standard size of a main vault that sets its size aside (reserved_size): half of ``headroom`` (what the
    person has left to allocate, None: no limit), at most DEFAULT_VAULT_SIZE_GB and at least FLOOR_BYTES, and never
    above ``ceiling`` (the deployment's largest vault, None: none)."""
    from app.api import api_server as api
    size = api.DEFAULT_VAULT_SIZE_BYTES
    if headroom is not None:
        size = min(size, max(FLOOR_BYTES, headroom // 2))
    if ceiling is not None:
        size = min(size, ceiling)
    return size


def _follow_if_moved(db, user, found) -> None:
    """A main vault that sets nothing aside (account_limits.unreserved), read when its size is no longer the person's
    storage limit: set to it again (follow_storage_limit) and committed. Its size moves with the limit when the host
    changes it, but not when the limit moves otherwise (the profile's own storage limit changed, a person's limit set
    back to the same value), nor after its owner resized it on an earlier release, which has no main vault: its owner
    cannot set it here (api_server._refuse_main_vault_resize), so it is set where it is read. Nothing is written
    while it already follows the limit."""
    from sqlalchemy import func
    from app.core import account_limits
    from app.core.models import Vault, VaultStorageGrant
    if not account_limits.unreserved(db):
        return
    size = main_vault_size(db, user)
    if size is None:
        return
    own = (db.query(VaultStorageGrant.granted_bytes)
           .filter(VaultStorageGrant.vault_id == found.vault_id, VaultStorageGrant.user_id == user.id).scalar())
    total = (db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
             .filter(VaultStorageGrant.vault_id == found.vault_id).scalar())
    limit = db.query(Vault.size_limit).filter(Vault.id == found.vault_id).scalar()
    if own is not None and int(own) == size and int(limit or 0) == int(total or 0):
        return
    follow_storage_limit(db, user)
    db.commit()


def follow_storage_limit(db, user) -> None:
    """Set the person's main vault, when it sets nothing aside (account_limits.unreserved), to their storage limit as
    it now stands, in the caller's transaction: their own grant on it is the limit, and its size the sum of its
    grants, as every vault's. For a change of the limit (host_accounts.set_limits), so the main vault grows and
    shrinks with it. Nothing to do for a person without a main vault. What the vault stores stays readable when the
    limit falls below it; what is new is refused."""
    from sqlalchemy import func
    from app.core import account_limits
    from app.core.models import DefaultVault, Vault, VaultStorageGrant
    if not account_limits.unreserved(db):
        return
    vault_id = db.query(DefaultVault.vault_id).filter(DefaultVault.user_id == user.id).scalar()
    if vault_id is None:
        return
    vault = db.query(Vault).filter(Vault.id == vault_id).populate_existing().with_for_update(key_share=True).first()
    if vault is None or vault.owner_id != user.id:
        return
    size = main_vault_size(db, user)
    if size is None:
        return
    row = (db.query(VaultStorageGrant)
           .filter(VaultStorageGrant.vault_id == vault.id, VaultStorageGrant.user_id == user.id).first())
    if row is None:
        row = VaultStorageGrant(vault_id=vault.id, user_id=user.id, granted_bytes=0)
        db.add(row)
    row.granted_bytes = size
    db.flush()
    vault.size_limit = int(db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
                           .filter(VaultStorageGrant.vault_id == vault.id).scalar() or 0)


def _fit_if_over(db, user) -> None:
    """Where every grant counts (not account_limits.unreserved), a person whose grants are above their storage limit:
    fit_storage, committed, when their main vault is read (answer). An unlocked look first, so a person within their
    limit takes no turn and writes nothing. Never raises: what it could not do waits for the next read, and the main
    vault is answered either way."""
    from app.api import api_server as api
    from app.core import account_limits
    from app.core.safe_log import safe_event
    if account_limits.temporary(user) or getattr(user, "_is_temp_session", False):
        return
    try:
        if account_limits.unreserved(db):
            return
        limit = api._account_quota_bytes(db, user)
        if limit is None or account_limits.allocated(db, user.id) <= limit:
            return
        if fit_storage(db, user):
            db.commit()
        else:
            db.rollback()
    except Exception as e:  # noqa: BLE001 -- the main vault is answered either way
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        safe_event("default-vault.fit.failed", e)


def fit_storage(db, user) -> bool:
    """Give back the room a person's vaults set aside beyond their storage limit, where every grant counts (not
    account_limits.unreserved), in the caller's transaction and under their turn at their vaults
    (account_limits.take_vault_turn). Returns whether it changed anything.

    Grants written while their main vault and their upload links' vaults set nothing aside (storage_counts_stored_bytes
    on, or the personal profile) count again once it is off: a main vault at the whole storage limit and a link's
    total, which the budget never asked, can then add up past the limit, and every new vault and link was refused. A
    person never gets past their limit by their own choice where every grant counts (each grant asks the budget), so
    only such grants, or a limit lowered by an administrator, bring them here. While they are past it:

      * the vault of each of their upload links that has ended (account_limits.live_link) is set to what it holds and
        what the resumable uploads still open into it will add (_open_upload_bytes; at least one byte: a size of 0 is
        read as no size limit). No upload reaches it any more. A live link keeps its whole total, which it was made
        with and may still receive;
      * then, if they are still past it and their main vault is still at the size of their storage limit
        (main_vault_size, the size it had while it set nothing aside), it is set to the size a main vault made now
        would have, half of what is left beside the rest (_half_of_what_is_left, never above what is left), and never
        below what it holds and what its resumable uploads will add. A main vault of another size is the owner's
        own, and stays.

    Each vault's row is locked (FOR NO KEY UPDATE, read fresh) before its size is read and written: a file stored into
    it takes the same lock as it claims its room (VaultService._claim_room), so it is either counted here or checked
    against the new size. Only the owner's own grant is lowered; what other people gave a vault stays theirs."""
    from datetime import datetime
    from sqlalchemy import and_, not_
    from app.api import api_server as api
    from app.core import account_limits
    from app.core.models import DefaultVault, Receiver, Vault
    if account_limits.unreserved(db):
        return False
    account_limits.take_vault_turn(db, user.id)
    # Asked again in the turn, from the settings as they are now: a switch turned on while this waited sets nothing
    # aside, and nothing is fitted under it.
    if account_limits.unreserved(db):
        return False
    limit = api._account_quota_bytes(db, user)
    if limit is None:
        return False
    allocated = account_limits.allocated(db, user.id)
    if allocated <= limit:
        return False
    now = datetime.utcnow()
    changed = False
    ended = [row[0] for row in (db.query(Receiver.vault_id).join(Vault, Vault.id == Receiver.vault_id)
                                .filter(Vault.owner_id == user.id, Vault.is_active == True,  # noqa: E712
                                        not_(and_(*account_limits.live_link(now))))
                                .order_by(Receiver.vault_id).all())]
    for vault_id in ended:
        freed = _lower_own_grant(db, vault_id, user, now)
        allocated -= freed
        changed = changed or freed > 0
    if allocated <= limit:
        return changed
    main_id = db.query(DefaultVault.vault_id).filter(DefaultVault.user_id == user.id).scalar()
    if main_id is None:
        return changed
    size = main_vault_size(db, user)
    own = _own_grant(db, main_id, user.id)
    if size is None or own is None or int(own) != int(size):
        return changed
    from app.core import storage_quota
    left = max(0, limit - (allocated - int(own)))
    ceiling = storage_quota.quota_setting_bytes(api._settings_blob(db).get("max_vault_size"))
    standard = min(_half_of_what_is_left(left, ceiling), left)
    freed = _lower_own_grant(db, main_id, user, now, at_least=standard)
    return changed or freed > 0


# The audit row of a vault the fit made smaller (_lower_own_grant) and its reason, which says it was made
# automatically: written with the change, under the person whose read of their main vault set it off.
FITTED_ACTION = "vault_size_fitted"
FITTED_REASON = "storage_counts_stored_bytes_off"


def _own_grant(db, vault_id, user_id):
    from app.core.models import VaultStorageGrant
    return (db.query(VaultStorageGrant.granted_bytes)
            .filter(VaultStorageGrant.vault_id == vault_id, VaultStorageGrant.user_id == user_id).scalar())


def _open_upload_bytes(db, vault_id, now) -> int:
    """What the resumable uploads still open into the vault ``vault_id`` will add: their sessions' sizes, as the upload
    routes count an open session (active, not past its expiry), an upload link's among them.

    Only resumable uploads leave a row while they are in flight. A single-request upload, an SFTP put, a copy or move
    into the vault and a file sent in a chat leave none, so they are not counted. That is safe: each claims its room
    only once its bytes are written, under the vault's row lock (VaultService._claim_room), so it is either counted
    before the fit reads the vault or checked against the new size, and one that no longer fits is refused whole,
    nothing of it kept. No file already stored is touched. The fit runs only for a person past their storage limit; a
    main vault keeps at least half of what is left (fit_storage), and an ended link's vault receives nothing through
    its link any more."""
    from sqlalchemy import func
    from app.core.models import ChunkedUploadSession
    return int(db.query(func.coalesce(func.sum(ChunkedUploadSession.total_size), 0))
               .filter(ChunkedUploadSession.vault_id == vault_id, ChunkedUploadSession.status == "active",
                       ChunkedUploadSession.expires_at > now).scalar() or 0)


def _lower_own_grant(db, vault_id, owner, now, at_least: int = 0) -> int:
    """Lower ``owner``'s own grant on the vault ``vault_id`` they own, in the caller's transaction, so the vault's
    size is what it holds plus what its open resumable uploads will add (_open_upload_bytes), or ``at_least`` when that
    is more, and never above what it was. Its row is locked first (fit_storage). Each vault changed is recorded, in the
    same transaction (FITTED_ACTION), naming the vault, its owner, and its size and the owner's grant before and after,
    with the reason that it was made automatically. The row is the owner's: their read of their main vault set the fit
    off, and the address and browser it carries are theirs, so it names them (an erase of their name finds it)."""
    from sqlalchemy import func
    from app.core.models import Vault, VaultStorageGrant
    owner_id = owner.id
    vault = (db.query(Vault).filter(Vault.id == vault_id)
             .populate_existing().with_for_update(key_share=True).first())
    if vault is None or not vault.is_active or vault.owner_id != owner_id:
        return 0
    own = (db.query(VaultStorageGrant)
           .filter(VaultStorageGrant.vault_id == vault_id, VaultStorageGrant.user_id == owner_id).first())
    if own is None:
        return 0
    others = int(db.query(func.coalesce(func.sum(VaultStorageGrant.granted_bytes), 0))
                 .filter(VaultStorageGrant.vault_id == vault_id, VaultStorageGrant.user_id != owner_id).scalar() or 0)
    keep = max(1, int(vault.total_size_bytes or 0) + _open_upload_bytes(db, vault_id, now), int(at_least))
    target = max(1, keep - others)
    current = int(own.granted_bytes or 0)
    if target >= current:
        return 0
    before = int(vault.size_limit or 0)
    own.granted_bytes = target
    db.flush()
    vault.size_limit = others + target
    from app.services.audit_logger import AuditLogger
    db.add(AuditLogger(db).build_row(
        action=FITTED_ACTION, status="success", user=owner, resource_type="vault", resource_id=str(vault_id),
        details={"vault_name": vault.name, "owner_id": str(owner_id), "reason": FITTED_REASON,
                 "old": before, "new": others + target, "previous_bytes": current, "granted_bytes": target}))
    return current - target


def _add_fixed_folders(db, service, vault, user, reuse: bool = True) -> None:
    """The fixed folders ``vault`` does not have yet, each with the record that marks it, in the caller's transaction
    and under the turns it holds. With ``reuse`` (a vault the system made), a folder at the root with the name already
    is the one marked. Without (a vault of the person's own, taken as their main vault), a folder of that name is the
    person's, with what they put in it, and stays theirs to rename and delete: the fixed one gets the first free name,
    "Shared (2)" and on."""
    from app.core.models import SystemFolder
    marked = {role for (role,) in db.query(SystemFolder.role).filter(SystemFolder.vault_id == vault.id).all()}
    for role in ROLES:
        if role in marked:
            continue
        folder = _root_folder_named(db, vault.id, FOLDER_NAMES[role]) if reuse else None
        if folder is None:
            folder = service.add_root_folder(vault, free_root_name(db, vault.id, FOLDER_NAMES[role]), user)
        db.add(SystemFolder(folder_id=folder.id, vault_id=vault.id, role=role))


def free_root_name(db, vault_id, name: str) -> str:
    """``name``, else "``name`` (2)", "(3)" and on: the first no folder at the root of ``vault_id`` has."""
    candidate, n = name, 1
    while _root_folder_named(db, vault_id, candidate) is not None:
        n += 1
        candidate = f"{name} ({n})"
    return candidate


def _complete(db, service, user) -> None:
    """The fixed folders of a main vault that lacks one, in one transaction under the turns a new one is made in."""
    from app.core import account_limits
    from app.core.models import DefaultVault, Vault
    user_id = user.id
    account_limits.take_vault_turn(db, user_id)
    if _account_gone(db, user_id):
        raise Unavailable(GONE)
    _turn(db, user_id)
    vault = (db.query(Vault).join(DefaultVault, DefaultVault.vault_id == Vault.id)
             .filter(DefaultVault.user_id == user_id).first())
    if vault is not None:
        _add_fixed_folders(db, service, vault, user)
    db.commit()


def _own_vaults(db, user_id) -> list:
    """The active vaults ``user_id`` owns that could be their one vault: every one but an upload link's (a
    ``receivers`` row wraps it) and a secure room's."""
    from sqlalchemy import exists
    from app.core.models import Receiver, Vault
    return (db.query(Vault).filter(Vault.owner_id == user_id, Vault.is_active == True,  # noqa: E712
                                   Vault.room_id.is_(None), ~exists().where(Receiver.vault_id == Vault.id))
            .order_by(Vault.created_at).all())


def adoptable(db, vault, user_id) -> bool:
    """Whether ``vault`` may be taken as ``user_id``'s main vault: theirs, active, Standard, without a password of its
    own, not an upload link's or a secure room's, and shared with nobody (no member, no group, no share that is
    active, no public link that is not revoked, no temporary credential that reaches it and has neither ended nor been
    revoked: one that names it, or one of its owner's that reaches every vault of theirs). Under the personal profile
    no temporary credential is made, and one made before is refused at its next request; the vault is still not taken
    while one reaches it, should this be asked elsewhere."""
    from datetime import datetime
    from sqlalchemy import or_, select
    from app.core.models import (PublicLink, Receiver, Share, TemporaryCredential, TempCredentialVaultAccess,
                                 vault_group_access, vault_members)
    if (vault is None or vault.owner_id != user_id or not vault.is_active or (vault.type or "standard") != "standard"
            or vault.password_hash or vault.room_id is not None):
        return False
    if db.query(Receiver.id).filter(Receiver.vault_id == vault.id).first() is not None:
        return False
    if db.execute(select(vault_members.c.user_id).where(vault_members.c.vault_id == vault.id).limit(1)).first():
        return False
    if db.execute(select(vault_group_access.c.group_id).where(vault_group_access.c.vault_id == vault.id)
                  .limit(1)).first():
        return False
    now = datetime.utcnow()
    if (db.query(Share.id).filter(Share.vault_id == vault.id, Share.status == "active", Share.expires_at > now)
            .first() is not None):
        return False
    live = (TemporaryCredential.is_active == True, TemporaryCredential.expires_at > now)  # noqa: E712
    if (db.query(TempCredentialVaultAccess.id)
            .join(TemporaryCredential, TemporaryCredential.id == TempCredentialVaultAccess.temp_credential_id)
            .filter(TempCredentialVaultAccess.vault_id == vault.id, *live).first() is not None):
        return False
    # The owner's own that reach every vault of theirs: one with no scope (made before scopes, unrestricted) or one
    # made for all their vaults. Read in Python: a scope of none is kept as SQL NULL or as JSON null.
    for scope, mode in (db.query(TemporaryCredential.scope, TemporaryCredential.vault_access_mode)
                        .filter(TemporaryCredential.user_id == user_id, *live)):
        if scope is None or mode == "all":
            return False
    return (db.query(PublicLink.id).filter(PublicLink.vault_id == vault.id, PublicLink.revoked == False,  # noqa: E712
                                           or_(PublicLink.expires_at.is_(None), PublicLink.expires_at > now))
            .first() is None)


def _choose(db, user):
    """Under the personal profile, with no main vault: the person's one vault to take (adoptable), or None to make a
    new one; raises Unavailable when neither. A person with no vault of their own gets a new one, as everybody did
    before it counted (the vault of an upload link that has ended may then put them past their count, which stops
    new links, not the main vault). One whose one vault cannot be taken, or who owns several, gets a new one only
    when their vault count has room for it (NOT_ADOPTABLE, VAULT_LIMIT). Read under the turns adopt takes."""
    from app.api import api_server as api
    from app.core import account_limits
    own = _own_vaults(db, user.id)
    if not own:
        return None
    if len(own) == 1 and adoptable(db, own[0], user.id):
        return own[0]
    if account_limits.recheck_vault_count(db, user, lambda: api._vault_count_limits(db, user)) is None:
        return None
    raise Unavailable(NOT_ADOPTABLE if len(own) == 1 else VAULT_LIMIT)


def adopt(db, service, user, *, ip_address=None, via=None) -> Optional[Default]:
    """Under the personal profile: the person's one vault taken as their main vault, when they have one to take
    (_choose). In one transaction, under the turns and in the order a new one is made in: the person's turn at their
    vaults (account_limits.take_vault_turn), their account read again, their turn at their main vault (_turn), the
    main vault looked for again, the vault chosen, then its record, its Shared folder and that folder's record, and
    the owner's grant set to their storage limit (main_vault_size: it sets nothing aside), and one commit, which
    records it (``default_vault_taken``, the person's own row, ``ip_address`` and ``via`` as ensure's). Returns the
    main vault, None when a new one is to be made (the turns let go), or raises Unavailable."""
    from app.core import account_limits
    from app.core.models import DefaultVault, Vault
    from app.services.audit_logger import AuditLogger
    user_id = user.id
    try:
        account_limits.take_vault_turn(db, user_id)
        if _account_gone(db, user_id):
            raise Unavailable(GONE)
        _turn(db, user_id)
        found = find(db, user_id)
        if found is None:
            chosen = _choose(db, user)
            if chosen is None:
                db.rollback()
                return None
            vault = db.query(Vault).filter(Vault.id == chosen.id).populate_existing().with_for_update().first()
            if vault is None or not adoptable(db, vault, user_id):
                db.rollback()
                raise Unavailable(NOT_ADOPTABLE)
            db.add(DefaultVault(user_id=user_id, vault_id=vault.id))
            _add_fixed_folders(db, service, vault, user, reuse=False)
            size = main_vault_size(db, user)
            if size is not None:
                from app.api import api_server as api
                api._write_vault_grant(db, vault, user_id, size)
            db.add(AuditLogger(db).build_row(action="default_vault_taken", status="success", user=user,
                                             ip_address=ip_address, resource_type="vault", resource_id=str(vault.id),
                                             details={"via": via} if via else {}))
        db.commit()
    except Unavailable:
        db.rollback()
        raise
    return find(db, user_id)


class _AlreadyMade(Exception):
    """Another request made the default vault while this one waited for the turn."""


def _root_folder_named(db, vault_id, name):
    """A folder at the root of ``vault_id`` named ``name`` (by the vault's blind index), or None."""
    from app.core.models import Folder
    from app.core.security import name_blind_index
    bi = name_blind_index(vault_id, name)
    return (db.query(Folder).filter(Folder.vault_id == vault_id, Folder.parent_folder_id.is_(None),
                                    Folder.name_bi == bi).first())


def answer(db, user, *, ip_address=None) -> dict:
    """GET /vaults/default: the default vault and its folders, made when missing; or why there is none. Where every
    grant counts, a person past their storage limit gets back what their vaults set aside beyond it first
    (_fit_if_over), so their main vault, and a new vault or link, have the room it frees."""
    _fit_if_over(db, user)
    try:
        found = ensure(db, user, ip_address=ip_address)
    except Unavailable as why:
        return {"available": False, "reason": why.reason, "detail": str(why)}
    return {"available": True, "vault_id": str(found.vault_id),
            "shared_folder_id": str(found.shared_folder_id) if found.shared_folder_id else None}
