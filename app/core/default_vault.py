"""Each person's main vault, and its fixed Shared folder.

Every person has one default vault, a Standard vault named "<first name>'s Vault", made the first time it is needed
(GET /vaults/default, or a file sent to them in a chat). It holds one fixed folder, ``Shared``, where the copies of
files people send them land (with who sent each, ``shared_items``). The folder cannot be renamed, moved or deleted,
from the web or over SFTP (refusal_for_folder), and the default vault cannot be deleted (it can be renamed). The default vault is not counted against the person's vault limit: it is the one
vault the system gives everybody.

No default vault is made where the person may not have a Standard vault (the deployment's types, or a
zero-knowledge requirement that applies to them), nor when their storage budget has no room for one: the answer
says why (Unavailable.reason), and nothing is sent to them.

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
REASONS = {
    ZK_REQUIRED: "This account may only have zero-knowledge vaults, so it has no main vault to receive files in.",
    NO_STORAGE: "This account's storage has no room for a main vault.",
    NOT_ALLOWED: "This account cannot have a main vault.",
    GONE: "This account no longer exists.",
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
    them in a chat (``via="chat"``)."""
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
        # Under the personal profile the main vault sets nothing aside from the person's storage
        # (account_limits.unreserved): its size is their storage limit, and no budget is asked.
        reserves = not account_limits.unreserved()
        try:
            size = (None if reserves else main_vault_size(db, user)) or api._size_for_create(db, user, None)
        except HTTPException:
            raise Unavailable(NO_STORAGE)

        user_id = user.id

        def recheck():
            account_limits.take_vault_turn(db, user_id)
            if _account_gone(db, user_id):
                raise Unavailable(GONE)
            _turn(db, user_id)
            if find(db, user.id) is not None:
                raise _AlreadyMade()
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
    if found is not None and not found.shared_folder_id:
        # A main vault without its fixed folder, as one made before the two were written together can be.
        _complete(db, service, user)
        found = find(db, user.id)
    if found is None:
        raise Unavailable(NOT_ALLOWED)
    service.make_folder_directory(found.vault_id, found.shared_folder_id)
    return found


def main_vault_size(db, user) -> Optional[int]:
    """The size of a main vault that sets nothing aside (account_limits.unreserved, the personal profile): the
    person's storage limit, which what their vaults store is held to anyway, so a single vault is never above it;
    one byte for a limit of 0 (a size of 0 is read as no size limit). None with no storage limit (-1, or an
    administrator's exemption): the vault then gets the size a vault gets when none is named."""
    from app.api import api_server as api
    limit = api._account_quota_bytes(db, user)
    return None if limit is None else max(1, int(limit))


def follow_storage_limit(db, user) -> None:
    """Set the person's main vault, when it sets nothing aside (account_limits.unreserved), to their storage limit as
    it now stands, in the caller's transaction: their own grant on it is the limit, and its size the sum of its
    grants, as every vault's. For a change of the limit (host_accounts.set_limits), so the main vault grows and
    shrinks with it. Nothing to do for a person without a main vault. What the vault stores stays readable when the
    limit falls below it; what is new is refused."""
    from sqlalchemy import func
    from app.core import account_limits
    from app.core.models import DefaultVault, Vault, VaultStorageGrant
    if not account_limits.unreserved():
        return
    vault_id = db.query(DefaultVault.vault_id).filter(DefaultVault.user_id == user.id).scalar()
    if vault_id is None:
        return
    vault = db.query(Vault).filter(Vault.id == vault_id).with_for_update(key_share=True).first()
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


def _add_fixed_folders(db, service, vault, user) -> None:
    """The fixed folders ``vault`` does not have yet, each with the record that marks it, in the caller's transaction
    and under the turns it holds. A folder at the root with the name already is the one marked."""
    from app.core.models import SystemFolder
    marked = {role for (role,) in db.query(SystemFolder.role).filter(SystemFolder.vault_id == vault.id).all()}
    for role in ROLES:
        if role in marked:
            continue
        folder = _root_folder_named(db, vault.id, FOLDER_NAMES[role]) \
            or service.add_root_folder(vault, FOLDER_NAMES[role], user)
        db.add(SystemFolder(folder_id=folder.id, vault_id=vault.id, role=role))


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
    """GET /vaults/default: the default vault and its folders, made when missing; or why there is none."""
    try:
        found = ensure(db, user, ip_address=ip_address)
    except Unavailable as why:
        return {"available": False, "reason": why.reason, "detail": str(why)}
    return {"available": True, "vault_id": str(found.vault_id),
            "shared_folder_id": str(found.shared_folder_id) if found.shared_folder_id else None}
