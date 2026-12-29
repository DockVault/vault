"""
Enhanced User Management API Endpoints
Provides comprehensive user management with temp credentials, roles, and activity logging
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import uuid
import os
import hashlib
import json

from fastapi import Depends, HTTPException, status, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, and_, or_
from pydantic import BaseModel, EmailStr, Field

from app.api.answers import HeldChanges
from app.api.route import api_router
from app.core.admin_power import acts_as_admin, holds_admin_role, is_admin_role
from app.core.database import get_db
from app.core.auth_offload import auth_offload_slot, run_offloaded
from app.core import addresses, hash_slots, one_at_a_time, person_card, profile_photos
from app.core.email_identity import email_in_use, normalize_email
from app.core.last_admin import removes_last_admin, why_kept
from app.core.models import User, TemporaryCredential, RoleEnum, AuditLog, ActiveSession
from app.services.auth_service import AuthService
from app.services.audit_logger import AuditLogger
from app.core.endpoint_permissions import require_endpoint_permission

# A session: an Authorization header, or the web app's session cookie (app/core/session_cookie.py).
from app.core.session_cookie import SessionBearer  # noqa: E402
security_scheme = SessionBearer()

# =============================================================================
# Hash Utilities for Conditional Updates
# =============================================================================

def compute_response_hash(data: any) -> str:
    """
    Compute SHA-256 hash of response data for conditional updates.
    This allows client to skip DOM updates if data hasn't changed.
    """
    # Convert Pydantic models or lists to JSON string, converting UUIDs and dates to strings
    if hasattr(data, 'model_dump'):
        json_str = json.dumps(data.model_dump(mode='json'), default=str, sort_keys=True)
    elif isinstance(data, list):
        json_str = json.dumps([item.model_dump(mode='json') if hasattr(item, 'model_dump') else item for item in data], default=str, sort_keys=True)
    else:
        json_str = json.dumps(data, default=str, sort_keys=True)
    
    return hashlib.sha256(json_str.encode()).hexdigest()

def check_if_none_match(request: Request, current_hash: str) -> bool:
    """
    Check if client's If-None-Match header matches current hash.
    Returns True if content hasn't changed (should return 304).
    """
    if_none_match = request.headers.get('If-None-Match')
    if not if_none_match:
        return False
    # RFC 7232 §3.2: "*" matches any; otherwise a comma list of (weak-prefixed) quoted ETags.
    if if_none_match.strip() == '*':
        return True
    for tag in if_none_match.split(','):
        tag = tag.strip()
        if tag.startswith('W/'):
            tag = tag[2:].strip()
        if tag.strip('"') == current_hash:
            return True
    return False

# =============================================================================
# Dependencies
# =============================================================================

async def a_token_of_this_vault(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> None:
    """api_server's: no one this vault gave no token waits for a sign-in place or a hash turn. Lazy as below."""
    from app.api.api_server import a_token_of_this_vault as _asked
    await _asked(credentials)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db)
) -> User:
    """Dependency to get the current authenticated user for the user-management router.

    Delegates to the ONE hardened dependency (api_server.get_current_user) so there is a single
    source of truth for authentication: the token denylist + durable ActiveSession.revoked check,
    temp-session is_active/grace/lifetime validation, account_locked, and attach_scope (temp-cred
    least privilege / the _is_temp_session flag require_interactive_admin relies on). This replaces
    a hand-synced copy that had to be kept in lock-step by hand.

    The import is LAZY (inside the body): api_server imports this module at load time to mount the
    router, so a module-level import would be circular. By request time api_server is fully loaded.
    """
    from app.api.api_server import get_current_user as _hardened_get_current_user
    return await _hardened_get_current_user(credentials, db)


async def require_admin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Dependency to require admin role: the one check in api_server (a lazy import, as this module's
    get_current_user delegation above), which audits a denial, so the /api/user-management/* admin
    routes are not audit-blind."""
    from app.api.api_server import _admin_or_403
    return _admin_or_403(db, current_user)


async def require_interactive_admin(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> User:
    """Admin dependency that ALSO rejects temporary-credential sessions.

    An admin-minted temp credential keeps the admin ROLE (get_current_user returns the real
    admin User; attach_scope never downgrades role), so require_admin alone would let a
    tightly-scoped temp credential perform privilege-escalating admin-plane writes such as a
    role change. Those must come from a real interactive admin session."""
    from app.api.api_server import _admin_or_403
    return _admin_or_403(db, current_user, interactive=True)


def require_step_up(action: str):
    """Enforce the second-factor step-up policy for `action` on this router's routes, reusing the
    single enforcement + registry that lives in api_server (imported lazily to avoid a circular
    import — api_server includes this router at load). The FastAPI ``Request`` is located by TYPE,
    not by parameter name, so a route whose ``request`` parameter is a request BODY (e.g.
    change_user_role) still works as long as it also declares a ``Request`` parameter. A route that
    declares none stops the import (app/core/step_up_route.py): it would run with no step-up."""
    from functools import wraps
    from app.core.step_up_route import request_parameter

    def decorator(func):
        request_parameter(func, action)

        @wraps(func)
        async def wrapper(*args, **kwargs):
            from app.api.api_server import _enforce_step_up, GUARDED_STEP_UP_ACTIONS
            GUARDED_STEP_UP_ACTIONS.add(action)
            user = kwargs.get("current_user")
            db = kwargs.get("db")
            req = next((v for v in kwargs.values() if isinstance(v, Request)), None)
            if user is not None and db is not None and req is not None:
                _enforce_step_up(db, user, req, action)
            return await func(*args, **kwargs)
        return wrapper
    return decorator


# =============================================================================
# Pydantic Models
# =============================================================================

class UserMetrics(BaseModel):
    """User metrics for dashboard"""
    total_users: int
    active_users: int
    inactive_users: int
    locked_users: int
    new_this_month: int
    active_temp_credentials: int
    total_sessions: int

class UserListItem(BaseModel):
    """User list item with summary info"""
    id: uuid.UUID
    username: str
    email: Optional[str] = None
    role: RoleEnum
    is_active: bool
    is_locked: bool
    temp_credentials_count: int
    active_sessions_count: int
    last_login: Optional[datetime]
    created_at: datetime
    # The version of the person's photo, or None (app/core/profile_photos.py), and the full name their card shows the
    # caller, or None (app/core/person_card.py).
    photo: Optional[str] = None
    full_name: Optional[str] = None

    class Config:
        from_attributes = True

class UserDetailResponse(BaseModel):
    """Detailed user information"""
    id: uuid.UUID
    username: str
    email: Optional[str] = None
    role: RoleEnum
    is_active: bool
    is_locked: bool
    failed_login_attempts: int
    last_login: Optional[datetime]
    created_at: datetime
    updated_at: datetime
    created_by: Optional[uuid.UUID]
    
    # Counts
    temp_credentials_count: int
    active_sessions_count: int
    vaults_owned_count: int
    vaults_accessible_count: int
    
    class Config:
        from_attributes = True

class UserUpdateResponse(UserDetailResponse):
    """The account after an update. ``promotion_password_reset`` where the update made it an administrator and the
    person has to choose a new password: {emailed, reset_link, expires_in_minutes, why, says}."""
    promotion_password_reset: Dict[str, Any] = {}

class UserUpdateHeldResponse(UserUpdateResponse, HeldChanges):
    """The account as it now stands, and the changes that wait for another administrator."""

class UserUpdateRequest(BaseModel):
    """User update request"""
    email: Optional[EmailStr] = None
    role: Optional[RoleEnum] = None
    is_active: Optional[bool] = None
    # Both as at PATCH /users/{user_id}, at a promotion: a new password, and what was added while somebody else may have
    # known the present one.
    choose_new_password: bool = True
    remove_added: bool = True

class TempCredentialListItem(BaseModel):
    """Temp credential list item"""
    id: uuid.UUID
    temp_username: str
    created_at: datetime
    expires_at: datetime
    deactivate_at: datetime
    is_active: bool
    is_used: bool
    used_at: Optional[datetime]
    
    class Config:
        from_attributes = True

class TempCredentialCreateRequest(BaseModel):
    """Admin creates temp credential for user"""
    user_id: uuid.UUID
    validity_minutes: Optional[int] = Field(default=65, ge=1, le=1440)  # Max 24 hours

class TempCredentialCreateResponse(BaseModel):
    """Response when admin creates temp credential"""
    id: uuid.UUID
    temp_username: str
    created_at: datetime
    expires_at: datetime
    deactivate_at: datetime
    message: str

# ❌ REMOVED: TempCredentialPasswordResponse (Security Enhancement)
# Passwords are no longer retrievable after creation

class UserActivityItem(BaseModel):
    """User activity log item"""
    id: uuid.UUID
    action: str
    details: Optional[str]
    ip_address: Optional[str]
    timestamp: datetime
    performed_by_username: Optional[str]
    
    class Config:
        from_attributes = True

# =============================================================================
# Router Setup
# =============================================================================

router = api_router(prefix="/api/user-management", tags=["user-management"])

# =============================================================================
# User Management Endpoints
# =============================================================================

@router.get("/metrics", response_model=UserMetrics)
@require_endpoint_permission("USER_VIEW")
async def get_user_metrics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """How many accounts, temporary credentials and sessions the whole vault has. For an administrator, as the list
    of the accounts is (list_users): the numbers are the whole vault's, whoever was given the permission to view
    users."""
    if not acts_as_admin(current_user):
        raise HTTPException(status_code=403, detail="The numbers of all users require an administrator")

    # Total users
    total_users = db.query(func.count(User.id)).scalar()
    
    # Active/inactive users
    active_users = db.query(func.count(User.id)).filter(User.is_active == True).scalar()
    inactive_users = db.query(func.count(User.id)).filter(User.is_active == False).scalar()
    
    # Locked users
    locked_users = db.query(func.count(User.id)).filter(User.is_locked == True).scalar()
    
    # New users this month
    month_start = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    new_this_month = db.query(func.count(User.id)).filter(User.created_at >= month_start).scalar()
    
    # Active temp credentials
    active_temp_creds = db.query(func.count(TemporaryCredential.id)).filter(
        and_(
            TemporaryCredential.is_active == True,
            TemporaryCredential.expires_at > datetime.now(timezone.utc)
        )
    ).scalar()
    
    # Total active sessions
    total_sessions = db.query(func.count(ActiveSession.id)).filter(
        ActiveSession.is_active == True
    ).scalar()
    
    return UserMetrics(
        total_users=total_users or 0,
        active_users=active_users or 0,
        inactive_users=inactive_users or 0,
        locked_users=locked_users or 0,
        new_this_month=new_this_month or 0,
        active_temp_credentials=active_temp_creds or 0,
        total_sessions=total_sessions or 0
    )

def _like_escape(value: str) -> str:
    r"""Escape LIKE/ILIKE wildcards so a user-supplied filter matches its characters
    literally (use with ``.ilike(pattern, escape="\")``). Without it, ``%`` and ``_`` in
    the input silently become pattern metacharacters -- e.g. the ``_`` in a filter like
    "file_download" matches ANY character, returning actions the caller never asked for."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("/users", response_model=List[UserListItem])
@require_endpoint_permission("USER_VIEW")
async def list_users(
    request: Request,
    search: Optional[str] = Query(None, description="Search by username or email", max_length=128),
    role: Optional[RoleEnum] = Query(None, description="Filter by role"),
    is_active: Optional[bool] = Query(None, description="Filter by active status"),
    is_locked: Optional[bool] = Query(None, description="Filter by locked status"),
    internal_only: bool = Query(False, description="Leave out external accounts"),
    ids: Optional[List[uuid.UUID]] = Query(None, description="Only these accounts (at most 1000): a picker that "
                                                              "names the people it already holds"),
    username: Optional[str] = Query(None, max_length=255, description="Only the account of this username, "
                                                                      "whatever its case"),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List all users with filtering and search (supports ETag for conditional updates). ``internal_only`` leaves
    external accounts out before the page is cut, so a picker of the administration's that asks for ten people gets
    ten it can offer (the people /users/search finds: active and not external). ``ids`` keeps the named accounts
    only, so a picker shows the names of the people it holds without loading everyone; ``username`` the account of
    that name, whatever its case, so a form that is given a name finds its account the same way."""

    # USER_VIEW is admin-only by default; a fleet-wide user listing has no "own" subset, so if an
    # operator grants USER_VIEW to a non-admin, restrict the listing to admins (mirrors the
    # own-or-admin guard on the per-user detail route).
    if not acts_as_admin(current_user):
        raise HTTPException(status_code=403, detail="Listing all users requires an administrator")
    
    query = db.query(User)
    
    # Apply filters
    if isinstance(ids, (list, tuple, set, frozenset)):
        if len(ids) > 1000:
            raise HTTPException(status_code=422, detail="At most 1000 ids at a time.")
        query = query.filter(User.id.in_(ids))
    if isinstance(username, str):
        query = query.filter(func.lower(User.username) == func.lower(username))
    if search:
        search_pattern = f"%{_like_escape(search)}%"
        query = query.filter(
            or_(
                User.username.ilike(search_pattern, escape="\\"),
                User.email.ilike(search_pattern, escape="\\")
            )
        )
    
    if role:
        query = query.filter(User.role == role)
    
    if is_active is not None:
        query = query.filter(User.is_active == is_active)
    
    if is_locked is not None:
        query = query.filter(User.is_locked == is_locked)

    if internal_only:
        query = query.filter(User.role != RoleEnum.EXTERNAL)
    
    # Order by creation date (newest first), the id breaking a tie, so a page never repeats or skips an account
    query = query.order_by(User.created_at.desc(), User.id)

    # Pagination
    users = query.offset(skip).limit(limit).all()

    # The page's counts, each in one grouped query over the page's accounts
    page_ids = [user.id for user in users]
    temp_creds_counts, sessions_counts = {}, {}
    if page_ids:
        temp_creds_counts = dict(db.query(TemporaryCredential.user_id, func.count(TemporaryCredential.id)).filter(
            TemporaryCredential.user_id.in_(page_ids)).group_by(TemporaryCredential.user_id).all())
        sessions_counts = dict(db.query(ActiveSession.user_id, func.count(ActiveSession.id)).filter(
            and_(ActiveSession.user_id.in_(page_ids), ActiveSession.is_active == True)  # noqa: E712
        ).group_by(ActiveSession.user_id).all())
    photos = profile_photos.versions_given(db, current_user, page_ids)
    names = {p["id"]: p.get("full_name") for p in person_card.full_names(
        db, current_user, [{"id": str(uid)} for uid in page_ids])}

    # Build response with counts
    result = []
    for user in users:
        temp_creds_count = temp_creds_counts.get(user.id, 0)
        sessions_count = sessions_counts.get(user.id, 0)
        result.append(UserListItem(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            is_active=user.is_active,
            is_locked=user.is_locked,
            temp_credentials_count=temp_creds_count or 0,
            active_sessions_count=sessions_count or 0,
            last_login=user.last_login,
            created_at=user.created_at,
            photo=photos.get(str(user.id)),
            full_name=names[str(user.id)]
        ))
    
    # Compute hash of response data
    response_hash = compute_response_hash(result)
    
    # Check if client already has this data
    if check_if_none_match(request, response_hash):
        return Response(status_code=304)  # Not Modified
    
    # Convert to JSON-serializable format and return with ETag
    content = json.dumps([item.model_dump(mode='json') for item in result], default=str)
    return Response(
        content=content,
        media_type="application/json",
        headers={"ETag": f'"{response_hash}"'}
    )

@router.get("/users/{user_id}", response_model=UserDetailResponse)
@require_endpoint_permission("USER_VIEW")
async def get_user_detail(
    user_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get detailed user information (supports ETag for conditional updates)"""

    # Own-or-admin (checked BEFORE the existence lookup to avoid an enumeration oracle): USER_VIEW is
    # admin-only by default, but the catalog's requires_ownership flag is display-only and NOT enforced
    # by require_endpoint_permission — so if an operator grants USER_VIEW to a non-admin, enforce
    # ownership here, mirroring the temp-cred / activity siblings.
    if not acts_as_admin(current_user) and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="You can only view your own user record")
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Get counts
    temp_creds_count = db.query(func.count(TemporaryCredential.id)).filter(
        TemporaryCredential.user_id == user.id
    ).scalar()
    
    sessions_count = db.query(func.count(ActiveSession.id)).filter(
        and_(
            ActiveSession.user_id == user.id,
            ActiveSession.is_active == True
        )
    ).scalar()
    
    vaults_owned_count = len(user.vaults_owned)
    vaults_accessible_count = len(user.vaults_accessible)
    
    result = UserDetailResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        is_locked=user.is_locked,
        failed_login_attempts=user.failed_login_attempts,
        last_login=user.last_login,
        created_at=user.created_at,
        updated_at=user.updated_at,
        created_by=user.created_by,
        temp_credentials_count=temp_creds_count or 0,
        active_sessions_count=sessions_count or 0,
        vaults_owned_count=vaults_owned_count,
        vaults_accessible_count=vaults_accessible_count
    )
    
    # Compute hash of response data
    response_hash = compute_response_hash(result)
    
    # Check if client already has this data
    if check_if_none_match(request, response_hash):
        return Response(status_code=304)  # Not Modified
    
    # Convert to JSON-serializable format and return with ETag
    content = json.dumps(result.model_dump(mode='json'), default=str)
    return Response(
        content=content,
        media_type="application/json",
        headers={"ETag": f'"{response_hash}"'}
    )

def _blacklist_user_vault_keys(db: Session, user_id, revoked_by) -> int:
    """Offboarding: deactivate a user's active wrapped-DEK rows so the server can no longer hand
    them a zero-knowledge vault key. Called when a user is DEACTIVATED. Forward secrecy for NEW
    content still needs a manual manager rotation (the server holds no DEK) — the affected vaults
    surface as 'rekey owed' on the /ecc keys endpoint. Standard-vault access (the vault_members
    authz rows) is left untouched; this only removes ZK key access.

    OWNER CARVE-OUT: a user's key for a vault they OWN is never blacklisted — the same
    owner-protection every other ZK path enforces (revoke / rekey refuse the owner, the orphan
    reconciler skips owner rows). Blacklisting the owner's row would drop the vault's guaranteed
    key-holder — and for a sole-owner vault that is irreversible (no client left holds the DEK to
    re-wrap it), bricking the vault. A departing OWNER is an ownership-transfer problem, not a
    key-blacklist one, so their owned vaults are left intact. Their copies of the affected vaults'
    name-index keys are switched off too. Returns the count of wrapped DEKs blacklisted.

    LOCKING: each affected vault's row is locked (SELECT ... FOR UPDATE, in ascending id order)
    before that vault's keys are read and switched off. It is the lock a key rotation holds from its
    key-holder check to its commit, and that removing a member takes. Without it, a rotation in
    flight could commit an active key for this user at the new epoch just after the old ones were
    switched off here, and the vault would report no rotation owed. With it, a rotation in flight
    commits first and the key it wrote is switched off here with the rest; one that starts later
    finds this user's keys already off.

    Call this BEFORE anything in the same transaction locks a user row (the last-administrator
    check locks every administrator's). A path that holds a vault row lock may go on to wait for a
    user row -- writing a key row checks the users it names -- so vault rows are always locked
    first. Nothing is committed here; the caller commits."""
    from app.core.models import VaultMemberKey, Vault
    now = datetime.now(timezone.utc)
    owned_vault_ids = {vid for (vid,) in db.query(Vault.id).filter(Vault.owner_id == user_id).all()}

    def active_keys():
        # populate_existing: a row read before a lock is re-read as it stands after it.
        return db.query(VaultMemberKey).populate_existing().filter(
            VaultMemberKey.user_id == user_id,
            VaultMemberKey.is_active == True,  # noqa: E712
        ).all()

    locked = set()
    rows = active_keys()
    while True:
        # Every vault on the first pass. A later pass finds one only if the user was given a key
        # in another vault while this waited for a lock; it is locked then, after the others.
        waiting = {mk.vault_id for mk in rows} - owned_vault_ids - locked
        if not waiting:
            break
        db.query(Vault.id).filter(Vault.id.in_(waiting)).order_by(Vault.id).with_for_update().all()
        locked |= waiting
        rows = active_keys()   # read again under the locks: a rotation that held one has committed
    blacklisted = 0
    for mk in rows:
        if mk.vault_id in owned_vault_ids:
            continue  # never blacklist the owner's own key (would brick the vault)
        mk.is_active = False
        mk.revoked_at = now
        mk.revoked_by = revoked_by
        blacklisted += 1
    from app.services import name_index_keys
    name_index_keys.switch_off(db, {mk.vault_id for mk in rows} - owned_vault_ids, user_id, revoked_by)
    return blacklisted


def set_account_active(db: Session, user: User, active: bool, *, actor, request: Request = None,
                       short_wait: bool = True, in_turn=None) -> None:
    """Turn ``user``'s account off (``active`` False) or on, and commit: everything deactivating or reactivating an
    account does, for whoever asks. What does not come back with a reactivation is the account's keys to other people's
    zero-knowledge vaults (_blacklist_user_vault_keys): their owners give it access again. An administrator's toggle
    below calls it, and so does the server's operator on
    the host (app/core/host_accounts.py), with ``actor`` standing for them (an ``id`` of None and the username
    ``operator@host``), so the two can never do different things. Asking for what the account already is changes
    nothing. Raises HTTPException 400 for the last administrator who can act (turning off) and for the plan's
    account limit (turning on), and 503 when the places' turn was held longer than it waits (turning on), with
    nothing changed (what the caller wrote before in the same transaction neither). A web route waits for that turn
    for a short time (app/services/sign_in.py WRITE_WAIT_MS); the host, off the server's loop, passes ``short_wait``
    False and waits the connection's own lock timeout. ``in_turn``, when given, is called once the account's turn at its
    sessions is held and before the account is changed: a caller's last condition, which raises to refuse, with the
    transaction rolled back (the host's --not-a-manager). What losing its standing did is told after the commit, here
    (_announce_lost_standing); the caller records the change and tells the person
    (_notify_account_status_changes)."""
    turning_off = bool(user.is_active) and not active
    turning_on = not user.is_active and bool(active)
    if turning_on:
        # A temporary administrator is never turned back on, by anyone: a new one is made for the run.
        from app.core import run_admins
        run_admins.refuse_turning_back_on(user)
        run_admins.refuse_restoring(db, actor, user)      # a manager, by a temporary administrator
    # Offboarding: deactivating a user switches off their zero-knowledge vault keys, locking the
    # vaults they belong to before the check below locks the administrator rows (see
    # _blacklist_user_vault_keys). Nothing is committed unless the check passes.
    if turning_off:
        _blacklist_user_vault_keys(db, user.id, actor.id)

    # The account's turn at its sessions, once, before anything below locks a row that names the account (the
    # order of the locks, app/services/sign_in.py). Where the account loses its standing its auditor right and
    # its open requests are locked, and its sessions are ended after that: taken only there, the turn was asked
    # for by a request that already held those rows, while PATCH /users/{id}, which takes the turn first, waited
    # for them, and the database ended one of the two.
    # After the vault rows above, which are always locked first.
    from app.api.api_server import _sessions_turn
    _sessions_turn(db, user.id)
    if in_turn is not None:
        in_turn()

    # Never deactivate the last administrator who can act (see app/core/last_admin.py).
    if turning_off and holds_admin_role(user) and removes_last_admin(db, user):
        raise HTTPException(status_code=400, detail=why_kept(db, user))

    # An account deactivated here loses its standing (_account_lost_standing), before it is set.
    from app.api.api_server import _account_lost_standing
    lost = _account_lost_standing(db, user, actor=actor, because="deactivated") if turning_off else []
    user.is_active = bool(active)
    if turning_off:
        # Offboarding also revokes the user's sessions, durably, as PATCH /users/{id} does (their
        # zero-knowledge vault keys were switched off above). The per-request check refuses them
        # only while the account is off: a token that is not revoked works again the moment the
        # account is reactivated.
        from app.api.api_server import _revoke_sessions
        from app.services import sign_in
        _revoke_sessions(db, user_id=user.id, actor_username=actor.username)
        sign_in.spend_sign_ins_under_way(db, user.id)            # and what was on its way to a session
    if turning_off or turning_on:
        user.updated_at = datetime.now(timezone.utc)
    if turning_on:
        # Reactivating a user takes a place, so the plan's user cap holds on the inactive->active transition too
        # (as for PATCH /users/{id}): otherwise an admin at the cap could sidestep it by deactivating a user,
        # creating a replacement (allowed — a place freed up), then reactivating the original to land above the
        # cap. Taken last, with the account set active, under the places' turn held to the commit below, after the
        # account's sessions turn above: the one order of the two (app/services/sign_in.py). Full, nothing is
        # changed.
        from app.api.api_server import _enforce_user_cap
        _enforce_user_cap(db, written=True, short_wait=short_wait)
    db.commit()
    from app.api.api_server import _announce_lost_standing
    _announce_lost_standing(db, lost, request)


@router.put("/users/{user_id}", response_model=UserDetailResponse,
            responses={200: {"model": UserUpdateResponse}, 202: {"model": UserUpdateHeldResponse}})
@require_endpoint_permission("USER_MANAGE")
@require_step_up("admin.user.manage")
async def update_user(
    user_id: uuid.UUID,
    update_data: UserUpdateRequest,
    request: Request,
    current_user: User = Depends(require_interactive_admin),
    db: Session = Depends(get_db)
):
    """Update user information (interactive admin only — sets role/is_active; a temp
    credential must not escalate roles)."""
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # The same refusals as the dedicated role and activate endpoints, and PATCH /users/{id}: an
    # administrator cannot change their own role or deactivate themselves, and no change may leave
    # the deployment without an administrator who can act. Both are checked before any field is set,
    # because the second reloads the row under a lock. Resaving an unchanged role is not a change.
    changes_role = update_data.role is not None and update_data.role != user.role
    if current_user.id == user_id:
        if changes_role:
            raise HTTPException(status_code=400, detail="Cannot change your own role")
        if update_data.is_active is False:
            raise HTTPException(status_code=400, detail="Cannot deactivate your own account")
    # Offboarding: deactivating a user switches off their zero-knowledge vault keys. That locks the
    # vaults the keys belong to, so it comes before the check below locks the administrator rows:
    # vault rows are always locked before user rows (see _blacklist_user_vault_keys). Nothing is
    # committed unless every check passes.
    if update_data.is_active is False:
        _blacklist_user_vault_keys(db, user.id, current_user.id)
    # The account's turn at its sessions, once, before anything below locks a row that names the account (the
    # order of the locks, app/services/sign_in.py). Where the account loses its standing its auditor right and
    # its open requests are locked, and its sessions are ended after that: taken only there, the turn was asked
    # for by a request that already held those rows, while PATCH /users/{id}, which takes the turn first, waited
    # for them, and the database ended one of the two.
    # After the vault rows above, which are always locked first; none for the caller's own account, which
    # this route neither demotes nor turns off. The account is read again in it, and everything below goes by that.
    if current_user.id != user_id:
        from app.api.api_server import _in_the_accounts_turn
        _in_the_accounts_turn(db, user)
        changes_role = update_data.role is not None and update_data.role != user.role
    if holds_admin_role(user) and (changes_role or update_data.is_active is False):
        if removes_last_admin(db, user):
            raise HTTPException(status_code=400, detail=why_kept(db, user))

    # Update fields
    held = []   # credential changes waiting for another administrator's approval
    made = []   # credential changes made, for the user's notice
    old_role, old_active = user.role.value if user.role is not None else None, user.is_active
    # Omitting "email" leaves the address alone; sending it as an explicit null clears it. The
    # previous `is not None` test collapsed those two into one, so an address could be replaced but
    # never removed.
    if "email" in update_data.model_fields_set:
        new_email = normalize_email(update_data.email)
        # Compared folded, as PATCH /users/{id} does: one an earlier release stored with capitals is not a change.
        changes_address = new_email != normalize_email(user.email)
        # Changing your OWN email is a self-service act that must re-prove the current password (and,
        # when the org requires it, an emailed code) — even for an admin. This management route only
        # sets another user's email; an admin editing their own address is redirected to account
        # settings, matching PATCH /users/{id}. A no-op resave of one's own address is not a change.
        if current_user.id == user_id and changes_address:
            raise HTTPException(
                status_code=400,
                detail="Change your own email from account settings, which requires your "
                       "current password.")
        # Case-insensitive: the previous `==` let an admin store BOB@x.com beside bob@x.com.
        if new_email is not None and email_in_use(db, new_email, exclude_user_id=user_id):
            raise HTTPException(status_code=400, detail="Email already in use")
        # Someone else's address is a credential change: the second one within 14 days waits for
        # another administrator. The same rule and code as PATCH /users/{id}
        # (app/core/credential_changes.py). Resaving the same address is not a change.
        if changes_address:
            from app.api.api_server import _credential_change
            outcome = _credential_change(
                db, current_user, user, "email",
                summary=f"Change the email address to {new_email}" if new_email else "Remove the email address",
                payload={"email": new_email}, request=request)
            if outcome.held:
                held.append(outcome)
            else:
                made.append(outcome)

    admin_granted = False
    taken_back = None
    permissions_removed = []
    # An account demoted or deactivated here loses its standing (_account_lost_standing), before either is
    # set: who was asked to approve its requests is read as it stands.
    lost = []
    from app.api.api_server import _account_lost_standing, _announce_lost_standing
    if holds_admin_role(user) and update_data.role is not None and not is_admin_role(update_data.role):
        lost = _account_lost_standing(db, user, actor=current_user, because="demoted")
    elif update_data.is_active is False and user.is_active:
        lost = _account_lost_standing(db, user, actor=current_user, because="deactivated")
    if update_data.role is not None:
        # Who made an administrator one is recorded with the change, for the two-administrator rule;
        # a demotion drops the record (app/core/admin_grants.py).
        if is_admin_role(update_data.role) and not holds_admin_role(user):
            from app.api.api_server import _record_admin_grant, _take_back_password_at_promotion
            _record_admin_grant(db, user, by=current_user)
            # The person chooses a new password (after the commit), unless it may be left out and is.
            taken_back = _take_back_password_at_promotion(
                db, user, by=current_user, remove_added=update_data.remove_added,
                choose_new_password=update_data.choose_new_password)
            admin_granted = True
        elif not is_admin_role(update_data.role) and holds_admin_role(user):
            from app.core import admin_grants
            admin_grants.forget(db, user.id)
        # Its permissions are reset to the new role's defaults with it (_set_role).
        from app.api.api_server import _set_role
        permissions_removed = _set_role(db, user, update_data.role, actor=current_user)
    
    # Reactivating takes a place: through the one reactivation (set_account_active), last, which takes the place
    # after the account's sessions turn and commits the rest of this change with it, or, full, none of it.
    turning_on = update_data.is_active is True and not user.is_active
    if update_data.is_active is False and user.is_active:
        user.is_active = False
        # Offboarding also revokes the user's sessions durably (see toggle_user_active); their
        # zero-knowledge vault keys were switched off above.
        from app.api.api_server import _revoke_sessions
        from app.services import sign_in
        _revoke_sessions(db, user_id=user.id, actor_username=current_user.username)
        sign_in.spend_sign_ins_under_way(db, user.id)        # and what was on its way to a session

    user.updated_at = datetime.now(timezone.utc)
    if turning_on:
        set_account_active(db, user, True, actor=current_user, request=request)
    else:
        if getattr(user, "_takes_a_place", False):
            # A room's guest made one of the vault's own takes a user place (_set_role): checked last.
            from app.api.api_server import _enforce_user_cap
            _enforce_user_cap(db, written=True)
        db.commit()
    db.refresh(user)
    
    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="USER_UPDATED",
        details=f"Updated user {user.username}",
        ip_address=None
    )

    # The user hears of every change an administrator made to their address or standing.
    if current_user.id != user_id:
        from app.api.api_server import _notify_account_status_changes, _notify_credential_change
        for outcome in made:
            _notify_credential_change(db, "email", user, outcome.result, by_name=current_user.username)
        _notify_account_status_changes(
            db, user, by_name=current_user.username, active=(old_active, user.is_active),
            role=(old_role, user.role.value if user.role is not None else None),
            permissions_removed=permissions_removed)
    if admin_granted:
        from app.api.api_server import _announce_admin_granted
        _announce_admin_granted(db, user, by_name=current_user.username, how="promoted")
    _announce_lost_standing(db, lost, request)
    from app.api.api_server import _hand_over_promotion_reset
    handed_over = _hand_over_promotion_reset(db, taken_back, by=current_user, request=request)
    
    # Return updated details
    # Keyword args, not positional: get_user_detail is wrapped by require_endpoint_permission,
    # whose wrapper reads current_user and db out of **kwargs. Called positionally they arrive as
    # *args, the wrapper sees None for both, and every call returned 401 -- AFTER this function had
    # already committed the change. The caller saw a failure that had in fact succeeded.
    detail = await get_user_detail(
        user_id=user_id, request=request, current_user=current_user, db=db
    )
    if handed_over is not None and not held:
        # The promotion ended the password: say what became of it (a link to hand over, when none could be emailed).
        raw = getattr(detail, "body", b"") or b""
        body = json.loads(raw) if raw else {"id": str(user_id)}
        body["promotion_password_reset"] = handed_over
        return JSONResponse(content=body)
    if held:
        # The rest of the update was saved; the address change waits. 202 with the account as it now
        # stands, plus what is waiting and why.
        from app.api.api_server import _announce_held_change, _held_body
        for outcome in held:
            _announce_held_change(db, outcome.change, user)
        # get_user_detail answers with the JSON bytes (and an ETag), or 304 when they match.
        raw = getattr(detail, "body", b"") or b""
        body = json.loads(raw) if raw else {"id": str(user_id)}
        body["held_changes"] = [_held_body(o, user, current_user.id) for o in held]
        body["message"] = " ".join(h["message"] for h in body["held_changes"])
        if handed_over is not None:
            body["promotion_password_reset"] = handed_over
        return JSONResponse(status_code=202, content=body)
    return detail

@router.post("/users/{user_id}/toggle-active")
@require_endpoint_permission("USER_MANAGE")
@require_step_up("admin.user.manage")
async def toggle_user_active(
    user_id: uuid.UUID,
    current_user: User = Depends(require_interactive_admin),
    db: Session = Depends(get_db),
    request: Request = None,
):
    """Toggle user active status (interactive admin only)"""
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Prevent self-deactivation
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own account")

    set_account_active(db, user, not user.is_active, actor=current_user, request=request)

    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="USER_STATUS_CHANGED",
        details=f"Set user {user.username} active status to {user.is_active}",
        ip_address=None
    )
    from app.api.api_server import _notify_account_status_changes
    _notify_account_status_changes(db, user, by_name=current_user.username,
                                   active=(not user.is_active, user.is_active))

    return {
        "message": f"User {'activated' if user.is_active else 'deactivated'} successfully",
        "user_id": str(user.id),
        "is_active": user.is_active
    }

@router.post("/users/{user_id}/toggle-locked")
@require_endpoint_permission("USER_MANAGE")
@require_step_up("admin.user.manage")
async def toggle_user_locked(
    user_id: uuid.UUID,
    current_user: User = Depends(require_interactive_admin),
    db: Session = Depends(get_db),
    request: Request = None,
):
    """Toggle user locked status (interactive admin only)"""
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Prevent self-locking
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot lock your own account")
    if user.is_locked:
        # Unlocking a manager gives its standing back: not by a temporary administrator.
        from app.core import run_admins
        run_admins.refuse_restoring(db, current_user, user)

    # The account's turn at its sessions, once, before anything below locks a row that names the account (the
    # order of the locks, app/services/sign_in.py). Where the account loses its standing its auditor right and
    # its open requests are locked, and its sessions are ended after that: taken only there, the turn was asked
    # for by a request that already held those rows, while PATCH /users/{id}, which takes the turn first, waited
    # for them, and the database ended one of the two.
    from app.api.api_server import _sessions_turn
    _sessions_turn(db, user.id)

    # Never lock the last administrator who can act (see app/core/last_admin.py).
    if not user.is_locked and holds_admin_role(user) and removes_last_admin(db, user):
        raise HTTPException(status_code=400, detail=why_kept(db, user))

    new_locked = not user.is_locked
    # An account locked here loses its standing (_account_lost_standing), before the lock is set.
    from app.api.api_server import _account_lost_standing, _announce_lost_standing
    lost = _account_lost_standing(db, user, actor=current_user, because="locked") if new_locked else []
    user.is_locked = new_locked
    user.updated_at = datetime.now(timezone.utc)

    # Mirror the PATCH /users/{id} lock path exactly so the two admin-lock controls can't
    # diverge: an admin lock/unlock always clears locked_until (an ADMIN lock is PERMANENT —
    # locked_until NULL — never an auto-unlocking TTL; a stale past TTL must not silently
    # defeat the lock). Unlock also resets the failed-attempt counter.
    user.locked_until = None
    cleared = 0
    if not new_locked:
        user.failed_login_attempts = 0
        # Unlocking also clears every automatic lock failed sign-ins put on the account.
        from app.core import sign_in_lockout
        cleared = sign_in_lockout.clear_for_user(db, user.id)
    elif new_locked:
        # Locking revokes the user's live sessions immediately + durably (durable web-token
        # revocation + force-close of any live SFTP transport), matching the PATCH path.
        try:
            from app.api.api_server import _revoke_sessions
            from app.services import sign_in
            _revoke_sessions(db, user_id=user.id, actor_username=current_user.username)
            sign_in.spend_sign_ins_under_way(db, user.id)        # and what was on its way to a session
        except Exception as e:  # noqa: BLE001 — never let revoke break the lock
            print(f"⚠ toggle-lock session revoke failed: {e}")

    db.commit()
    
    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="USER_LOCK_CHANGED",
        details=f"Set user {user.username} locked status to {user.is_locked}",
        ip_address=None
    )
    from app.api.api_server import _notify_account_status_changes
    _notify_account_status_changes(db, user, by_name=current_user.username,
                                   locked=(not user.is_locked, user.is_locked),
                                   sign_in_locks_cleared=cleared)
    _announce_lost_standing(db, lost, request)
    
    return {
        "message": f"User {'locked' if user.is_locked else 'unlocked'} successfully",
        "user_id": str(user.id),
        "is_locked": user.is_locked
    }

# =============================================================================
# Temporary Credentials Management
# =============================================================================

@router.get("/users/{user_id}/temp-credentials", response_model=List[TempCredentialListItem])
@require_endpoint_permission("TEMP_CREDS_VIEW")
async def list_user_temp_credentials(
    user_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List all temp credentials for a user (supports ETag for conditional updates)"""
    
    # Users can only view their own, admins can view any
    if not acts_as_admin(current_user) and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Access denied")

    # A temp session (scoped OR legacy NULL-scope) sees ONLY the credentials IT created — never
    # the target user's full listing (whose id UUIDs are exactly what the by-id deactivate/delete
    # endpoints consume). Mirrors app/api/api_server.py's /temp-creds/list; without it a legacy admin-minted
    # temp credential (role==ADMIN, _temp_scope==None) could enumerate any user's credential ids via
    # this parallel router. A degraded temp session with no cred id fails closed (empty).
    if getattr(current_user, '_is_temp_session', False):
        _my_cred_id = getattr(current_user, '_temp_cred_id', None)
        temp_creds = (
            db.query(TemporaryCredential).filter(
                TemporaryCredential.user_id == user_id,
                TemporaryCredential.created_by_temp_credential_id == _my_cred_id,
            ).order_by(TemporaryCredential.created_at.desc()).all()
            if _my_cred_id is not None else []
        )
    else:
        temp_creds = db.query(TemporaryCredential).filter(
            TemporaryCredential.user_id == user_id
        ).order_by(TemporaryCredential.created_at.desc()).all()
    
    result = []
    for cred in temp_creds:
        result.append(TempCredentialListItem(
            id=cred.id,
            temp_username=cred.temp_username,
            created_at=cred.created_at,
            expires_at=cred.expires_at,
            deactivate_at=cred.deactivate_at,
            is_active=cred.is_active,
            is_used=cred.is_used,
            used_at=cred.used_at
        ))
    
    # Compute hash of response data
    response_hash = compute_response_hash(result)
    
    # Check if client already has this data
    if check_if_none_match(request, response_hash):
        return Response(status_code=304)  # Not Modified
    
    # Convert to JSON-serializable format and return with ETag
    content = json.dumps([item.model_dump(mode='json') for item in result], default=str)
    return Response(
        content=content,
        media_type="application/json",
        headers={"ETag": f'"{response_hash}"'}
    )

@router.post("/users/{user_id}/temp-credentials", response_model=TempCredentialCreateResponse)
@require_endpoint_permission("TEMP_CREDS_MANAGE")
async def create_temp_credential_for_user(
    user_id: uuid.UUID,
    request_data: TempCredentialCreateRequest,
    # Declared BEFORE the admin resolver and get_db so the concurrency slot is held before any
    # database connection is checked out — this mint runs the same blocking credential generation as
    # its three sibling routes, so it takes a slot and runs off the loop too.
    _a_token: None = Depends(a_token_of_this_vault),
    _offload_slot: None = Depends(auth_offload_slot),
    # The credential's hash takes 64 MiB: its turn is taken here, before any connection (app/core/hash_slots.py).
    _hash_turn: None = Depends(hash_slots.take_for_request),
    current_user: User = Depends(require_interactive_admin),
    db: Session = Depends(get_db)
):
    """Interactive admin creates a temp credential for a user (a temp session must not mint
    further unrestricted credentials). Password NOT shown to admin."""
    # A temporary administrator leaves behind nothing that signs in, for anyone (app/core/run_admins.py).
    from app.core import run_admins
    if run_admins.is_one(current_user):
        raise HTTPException(status_code=403, detail=run_admins.NO_TEMPORARY_CREDENTIAL)

    # Verify user exists
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    from app.core import rooms as rooms_core
    # An account from outside: refused while it is given nothing outside its rooms, else as when it asks itself.
    refused = (rooms_core.OUTSIDE_ONLY_IN_ROOMS if rooms_core.refused_outside_rooms(user)
               else rooms_core.temp_credentials_refusal(user))
    if refused:
        raise HTTPException(status_code=403, detail=refused)

    # ZK-in-scope policy: this endpoint mints an UNRESTRICTED (whole-account) credential, which would
    # reach the target's zero-knowledge vaults. Under a deny policy that bypasses the ZK-in-scope
    # restriction, so refuse (fail-closed) when the target owns OR is a keyed member of any active ZK
    # vault — the target can mint a scoped credential for themselves instead. (Scoped/self-service +
    # delegated + all-vaults/unrestricted mints enforce this inside create_temporary_credential, using
    # the same user_reaches_active_zk_vault check.)
    from app.core import settings_store, temp_passcode_policy
    from app.services.auth_service import user_reaches_active_zk_vault
    # A malformed settings blob is read as an empty one rather than crashing the mint, matching
    # the other two "global" policy reads on this path. The documented default still applies.
    _pol_raw = settings_store.global_settings(db)
    if (not temp_passcode_policy.allow_zk_vaults(_pol_raw)
            and user_reaches_active_zk_vault(db, user_id)):
        raise HTTPException(
            status_code=400,
            detail=("This user owns or is a member of zero-knowledge vaults, which organization policy "
                    "forbids in a temporary credential. Ask them to mint a scoped credential for themselves."))

    # Create the temp credential OFF the loop (bounded by the slot held above), like the sibling mints.
    auth_service = AuthService(db)
    result = await run_offloaded(auth_service.create_temporary_credential, user_id)
    
    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="TEMP_CREDENTIAL_CREATED",
        details=f"Created temp credential {result['temp_username']} for user {user.username}",
        ip_address=None
    )
    
    # Return response WITHOUT password (admin doesn't see it)
    return TempCredentialCreateResponse(
        id=result['id'],
        temp_username=result['temp_username'],
        created_at=datetime.fromisoformat(result['created_at']),
        expires_at=datetime.fromisoformat(result['expires_at']),
        deactivate_at=datetime.fromisoformat(result['deactivate_at']),
        message="Temp credential created. User can view password after logging in."
    )

# ❌ REMOVED: reveal_temp_credential_password endpoint (Security Enhancement)
# Passwords are no longer retrievable after creation (one-way bcrypt hashing only)
# Users must copy password at creation time

@router.post("/temp-credentials/{temp_cred_id}/deactivate")
@require_endpoint_permission("TEMP_CREDS_MANAGE")
async def deactivate_temp_credential_by_id(
    temp_cred_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deactivate a temp credential"""
    
    temp_cred = db.query(TemporaryCredential).filter(
        TemporaryCredential.id == temp_cred_id
    ).first()
    
    if not temp_cred:
        raise HTTPException(status_code=404, detail="Temp credential not found")
    
    # Users can only deactivate their own, admins can deactivate any
    if not acts_as_admin(current_user) and temp_cred.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    # Confine a scoped temp session to creds it created, matching the app/api/api_server.py
    # sibling (POST /temp-creds/{u}/deactivate). Without this, a scoped admin delegate
    # could deactivate the main account's or a sibling's credential via this parallel
    # router — the confinement is enforced on one router and absent on the other.
    from app.api.api_server import (_guard_temp_session_cred_mutation, _refuse_ending_a_managers_credential,
                                    _revoke_sessions)
    _refuse_ending_a_managers_credential(db, current_user, temp_cred)
    _guard_temp_session_cred_mutation(current_user, temp_cred, 'invalidate')

    temp_cred.is_active = False
    # Force-close any live session for this credential (parity with the api_server twin).
    _revoke_sessions(db, temp_credential_id=temp_cred.id, actor_username=current_user.username)
    db.commit()
    
    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="TEMP_CREDENTIAL_DEACTIVATED",
        details=f"Deactivated temp credential {temp_cred.temp_username}",
        ip_address=None
    )
    
    return {
        "message": "Temp credential deactivated successfully",
        "temp_username": temp_cred.temp_username
    }

@router.delete("/temp-credentials/{temp_cred_id}")
@require_endpoint_permission("TEMP_CREDS_MANAGE")
async def delete_temp_credential_by_id(
    temp_cred_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a temp credential"""
    
    temp_cred = db.query(TemporaryCredential).filter(
        TemporaryCredential.id == temp_cred_id
    ).first()
    
    if not temp_cred:
        raise HTTPException(status_code=404, detail="Temp credential not found")
    
    # Users can only delete their own, admins can delete any
    if not acts_as_admin(current_user) and temp_cred.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    # Confine a scoped temp session to creds it created, matching the app/api/api_server.py
    # sibling (POST /temp-creds/{u}/delete). Absent here, a scoped admin delegate could
    # destroy the main account's or a sibling's credential via this parallel router.
    from app.api.api_server import (_guard_temp_session_cred_mutation, _refuse_ending_a_managers_credential,
                                    _revoke_sessions)
    _refuse_ending_a_managers_credential(db, current_user, temp_cred)
    _guard_temp_session_cred_mutation(current_user, temp_cred, 'clear')

    temp_username = temp_cred.temp_username
    # Force-close any live session before the row (and its cascaded sessions) go.
    _revoke_sessions(db, temp_credential_id=temp_cred.id, actor_username=current_user.username)
    if one_at_a_time.as_it_stands(db, temp_cred, to_delete=True) is None:        # deleted while this waited
        db.rollback()
        raise HTTPException(status_code=404, detail="Temp credential not found")
    db.delete(temp_cred)
    db.commit()
    
    # Log the action
    audit_logger = AuditLogger(db)
    audit_logger.log_custom_action(
        user=current_user,
        action="TEMP_CREDENTIAL_DELETED",
        details=f"Deleted temp credential {temp_username}",
        ip_address=None
    )
    
    return {
        "message": "Temp credential deleted successfully",
        "temp_username": temp_username
    }

# =============================================================================
# User Activity Logging
# =============================================================================

@router.get("/users/{user_id}/activity", response_model=List[UserActivityItem])
@require_endpoint_permission("AUDIT_VIEW")
async def get_user_activity(
    user_id: uuid.UUID,
    request: Request,
    action_filter: Optional[str] = Query(None, description="Filter by action type", max_length=128),
    days: int = Query(30, ge=1, le=365, description="Number of days to look back"),
    limit: int = Query(100, ge=1, le=1000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get activity log for a specific user (supports ETag for conditional updates)"""
    
    # Users can view their own activity, admins can view any
    if not acts_as_admin(current_user) and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Calculate date threshold
    date_threshold = datetime.now(timezone.utc) - timedelta(days=days)
    
    # Build query
    query = db.query(AuditLog).filter(
        and_(
            AuditLog.user_id == user_id,
            AuditLog.timestamp >= date_threshold
        )
    )
    
    if not acts_as_admin(current_user):
        # Their own activity: none of the rows tied to a compliance case or a hold
        # (app/core/hold_refusals.py: hidden_from_their_own).
        from app.core.hold_refusals import hidden_from_their_own
        query = hidden_from_their_own(query)
    else:
        # The rows are asked for by person, which a row about a case this administrator may not see does not say
        # (app/services/activity_events.py: hidden_view), so none of those is among them.
        from app.core.cases import hidden_from
        from app.services.activity_events import shown_rows
        hidden = hidden_from(db, current_user)
        if hidden:
            query = query.filter(shown_rows(AuditLog, hidden))

    # Apply action filter if provided
    if action_filter:
        query = query.filter(AuditLog.action.ilike(f"%{_like_escape(action_filter)}%", escape="\\"))
    
    # Order by timestamp (newest first)
    query = query.order_by(AuditLog.timestamp.desc())
    
    # Limit results
    logs = query.limit(limit).all()
    details = [addresses.details_to_show(log.details) for log in logs]
    if not acts_as_admin(current_user):
        # Their own rows name nobody whom a vault's member list would not name to them.
        from app.core import contacts
        details = contacts.details_of_own_rows(db, current_user, details)

    # Build response
    from app.core import run_admins
    result = []
    for log, told in zip(logs, details):
        told = run_admins.details_shown(current_user, log.action, told)
        # Use the username from the log (already stored)
        result.append(UserActivityItem(
            id=log.id,
            action=log.action,
            details=told if isinstance(told, str) else str(told) if told else None,
            ip_address=addresses.address_to_show(log.ip_address),
            timestamp=log.timestamp,
            performed_by_username=log.username  # Use the username field from AuditLog
        ))
    
    # Compute hash of response data
    response_hash = compute_response_hash(result)
    
    # Check if client already has this data
    if check_if_none_match(request, response_hash):
        return Response(status_code=304)  # Not Modified
    
    # Convert to JSON-serializable format and return with ETag. Rows only: when the days asked for reach archived
    # days, their span is in the archive headers (app/services/activity_archive.py).
    from app.services import activity_archive
    content = json.dumps([item.model_dump(mode='json') for item in result], default=str)
    return Response(
        content=content,
        media_type="application/json",
        headers={"ETag": f'"{response_hash}"',
                 **activity_archive.headers_for(date_threshold.replace(tzinfo=None), None, db=db)}
    )


# =============================================================================
# Role Management Endpoints
# =============================================================================

class RoleDefinition(BaseModel):
    """Role definition with permissions"""
    role: str
    display_name: str
    description: str
    permissions: List[str]
    icon: str
    color: str


class ChangeRoleRequest(BaseModel):
    """Request to change user role"""
    new_role: RoleEnum
    # Both as at PATCH /users/{user_id}.
    choose_new_password: bool = True
    remove_added: bool = True


class ChangeRoleResponse(BaseModel):
    """Response after changing user role"""
    message: str
    user_id: str
    username: str
    old_role: str
    new_role: str
    # The person has to choose a new password after a promotion: {emailed, reset_link, expires_in_minutes, why, says}.
    promotion_password_reset: Optional[Dict[str, Any]] = None


@router.get("/roles", response_model=List[RoleDefinition])
async def get_role_definitions(
    current_user: User = Depends(get_current_user)
):
    """
    Get predefined role definitions with permissions matrix.
    Available to all authenticated users to understand the system.
    """
    roles = [
        RoleDefinition(
            role="admin",
            display_name="Administrator",
            description="Full system access with user and role management capabilities",
            permissions=[
                "Manage all users",
                "Change user roles",
                "View all vaults",
                "Create/delete any vault",
                "Access all files",
                "View audit logs",
                "Manage temporary credentials",
                "Full dashboard access"
            ],
            icon="👑",
            color="#dc2626"  # Red
        ),
        RoleDefinition(
            role="user",
            display_name="User",
            description="Standard user with vault creation and file management capabilities",
            permissions=[
                "Create own vaults",
                "Manage owned vaults",
                "Access member vaults (read/write/delete based on vault permissions)",
                "Upload/download files in accessible vaults",
                "Generate temporary credentials",
                "View own activity logs",
                "Access personal dashboard"
            ],
            icon="👤",
            color="#2563eb"  # Blue
        ),
        RoleDefinition(
            role="external",
            display_name="External User",
            description="Limited access user for collaboration without vault ownership",
            permissions=[
                "Access member vaults only (read/write/delete based on vault permissions)",
                "Upload/download files in accessible vaults",
                "Generate temporary credentials",
                "View own activity logs",
                "Access personal dashboard",
                "❌ Cannot create vaults"
            ],
            icon="🌐",
            color="#16a34a"  # Green
        )
    ]
    
    return roles


@router.patch("/users/{user_id}/role", response_model=ChangeRoleResponse)
@require_step_up("admin.user.manage")
async def change_user_role(
    user_id: uuid.UUID,
    request: ChangeRoleRequest,
    current_user: User = Depends(require_interactive_admin),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """
    Change a user's role. Only an interactive admin can perform this action (a temp
    credential must not escalate roles). Prevents admins changing their own role.
    """
    # Get target user
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Prevent self-role change
    if target_user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot change your own role"
        )

    # What the account is now, in its turn: everything below goes by that.
    from app.api.api_server import _in_the_accounts_turn
    _in_the_accounts_turn(db, target_user)

    # Never demote the last administrator who can act (see app/core/last_admin.py). Checked before
    # old_role is read, because the check reloads the row under a lock.
    if (holds_admin_role(target_user) and not is_admin_role(request.new_role)
            and removes_last_admin(db, target_user)):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=why_kept(db, target_user))

    old_role = target_user.role.value
    new_role = request.new_role.value
    
    # Check if role is actually changing
    if old_role == new_role:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"User already has role '{new_role}'"
        )
    
    # Update role. Who made an administrator one is recorded in the same commit, for the
    # two-administrator rule; a demotion drops the record (app/core/admin_grants.py).
    admin_granted = is_admin_role(request.new_role)
    # An administrator demoted here loses their standing (_account_lost_standing), before the role is set.
    from app.api.api_server import _account_lost_standing, _announce_lost_standing
    lost = (_account_lost_standing(db, target_user, actor=current_user, because="demoted")
            if is_admin_role(old_role) and not admin_granted else [])
    taken_back = None
    if admin_granted:
        from app.api.api_server import _record_admin_grant, _take_back_password_at_promotion
        _record_admin_grant(db, target_user, by=current_user)
        # The person chooses a new password (after the commit), unless it may be left out and is.
        taken_back = _take_back_password_at_promotion(
            db, target_user, by=current_user, remove_added=request.remove_added,
            choose_new_password=request.choose_new_password)
    elif is_admin_role(old_role):
        from app.core import admin_grants
        admin_grants.forget(db, target_user.id)
    # Its permissions are reset to the new role's defaults with it (_set_role), in the same commit.
    from app.api.api_server import _set_role
    permissions_removed = _set_role(db, target_user, request.new_role, actor=current_user)
    target_user.updated_at = datetime.now(timezone.utc)
    if getattr(target_user, "_takes_a_place", False):
        # A room's guest made one of the vault's own takes a user place (_set_role): checked last, before the commit
        # the audit row below makes.
        from app.api.api_server import _enforce_user_cap
        _enforce_user_cap(db, written=True)
    
    # Recorded as the admin who made the change, with the account changed as the resource, like the
    # other account events. log_action's commit is the one commit for both, so a role change is never
    # saved without its record. (This row used to be built directly, under the changed account and
    # with "admin-action" where the address belongs.)
    AuditLogger(db).log_action(
        action="role_changed",
        status="success",
        user=current_user,
        resource_type="user",
        resource_id=str(target_user.id),
        details={"username": target_user.username, "old_role": old_role, "new_role": new_role},
    )
    from app.api.api_server import _notify_account_status_changes
    _notify_account_status_changes(db, target_user, by_name=current_user.username, role=(old_role, new_role),
                                   permissions_removed=permissions_removed)
    if admin_granted:
        from app.api.api_server import _announce_admin_granted
        _announce_admin_granted(db, target_user, by_name=current_user.username, how="promoted")
    _announce_lost_standing(db, lost, http_request)
    from app.api.api_server import _hand_over_promotion_reset
    handed_over = _hand_over_promotion_reset(db, taken_back, by=current_user, request=http_request)

    return ChangeRoleResponse(
        message=f"Role changed successfully from '{old_role}' to '{new_role}'",
        user_id=str(target_user.id),
        username=target_user.username,
        old_role=old_role,
        new_role=new_role,
        promotion_password_reset=handed_over,
    )

