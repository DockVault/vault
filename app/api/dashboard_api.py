"""
Dashboard API endpoints for role-based dashboard views.
Provides real-time statistics, recent events, and system status.

Performance: All endpoints support ETag-based conditional responses
to reduce network traffic and latency for frequently-polled data.
"""
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional
from fastapi import Depends, HTTPException, status, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from sqlalchemy import and_, case, desc, false, func, or_, select, true

from app.api.route import api_router
from app.core import (
    account_policy, credential_changes, deployment_profile, file_expiry, receiver_policy, settings_store,
    upload_link_names,
)
from app.core.addresses import address_to_show, details_to_show
from app.core.admin_power import acts_as_interactive_admin, holds_admin_role
from app.core.database import get_db
from app.core.models import (
    AccountInvitation, ActiveSession, AuditLog, File, NoteLink, NoteLinkTag, PublicLink, Receiver, RoleEnum, Share,
    ShareClaim, TemporaryCredential, User, Vault, vault_favorites, vault_members, vault_views,
)
from app.core.endpoint_permissions import endpoint_permission_denial, require_endpoint_permission
from app.core.response_hash_utils import handle_conditional_response
from app.core.temp_scope import scope_ids

router = api_router(prefix="/api/dashboard", tags=["dashboard"])
logger = logging.getLogger(__name__)
# A session: an Authorization header, or the web app's session cookie (app/core/session_cookie.py).
from app.core.session_cookie import SessionBearer  # noqa: E402
security_scheme = SessionBearer()


# =============================================================================
# Dependencies
# =============================================================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db)
) -> User:
    """Dependency to get the current authenticated user for the /api/dashboard plane.

    Delegates to the ONE hardened dependency (api_server.get_current_user) so there is a single
    source of truth for authentication: the token denylist + durable ActiveSession.revoked check,
    temp-session is_active/grace/lifetime validation, account_locked, and attach_scope (which sets
    _is_temp_session — read by acts_as_interactive_admin, app/core/admin_power.py). The previous bespoke copy OMITTED the
    temp-session lifetime + account_locked checks, so a deactivated/locked temp credential kept
    reading the dashboard aggregates until its token expired.

    The import is LAZY (inside the body): api_server imports this module at load time to mount the
    router, so a module-level import would be circular. By request time api_server is fully loaded.
    """
    from app.api.api_server import get_current_user as _hardened_get_current_user
    return await _hardened_get_current_user(credentials, db)


@router.get("/stats")
@require_endpoint_permission("DASHBOARD_VIEW")
async def get_dashboard_stats(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Response:
    """
    Get dashboard statistics based on user role.
    - Admin: System-wide statistics
    - User: Personal statistics
    - External: Limited statistics (accessible vaults only)
    
    Performance: Supports ETag caching (polled every 30s).
    Returns 304 Not Modified if data unchanged, reducing traffic by ~70%.
    """
    stats = {}
    
    if acts_as_interactive_admin(current_user):
        # Admin sees everything
        stats["vaults"] = db.query(Vault).count()
        stats["users"] = db.query(User).filter(User.is_active == True).count()
        stats["temp_creds"] = db.query(TemporaryCredential).filter(
            TemporaryCredential.is_active == True,
            TemporaryCredential.expires_at > datetime.now(timezone.utc)
        ).count()
        stats["active_sessions"] = db.query(ActiveSession).count()
        
        # Calculate total storage (sum of all vault total_size_bytes)
        total_storage = db.query(func.sum(Vault.total_size_bytes)).scalar() or 0
        stats["storage_mb"] = round(total_storage / (1024 * 1024), 2)
        
    elif ((current_user.role == RoleEnum.USER or holds_admin_role(current_user))
          and not getattr(current_user, "_is_temp_session", False)):
        # A regular USER sees only their OWN statistics — never deployment-wide.
        # A temporary credential is EXCLUDED here even though it carries the minting admin's ADMIN
        # role + user_id: the owner-aggregate storage/file-count below is keyed on that shared
        # user_id, so a scoped credential would learn the admin's whole-deployment file count and
        # storage (an out-of-scope aggregate leak). It falls through to the minimal branch instead.
        # Vaults they own
        owned_vaults = db.query(Vault).filter(Vault.owner_id == current_user.id).count()
        
        # Vaults they have access to (as member) - query the association table
        member_vaults = db.execute(
            select(func.count()).select_from(vault_members).where(
                vault_members.c.user_id == current_user.id
            )
        ).scalar() or 0
        
        stats["vaults"] = owned_vaults
        stats["accessible_vaults"] = owned_vaults + member_vaults
        
        # Their temp credentials
        stats["temp_creds"] = db.query(TemporaryCredential).filter(
            TemporaryCredential.user_id == current_user.id,
            TemporaryCredential.is_active == True,
            TemporaryCredential.expires_at > datetime.now(timezone.utc)
        ).count()
        
        # Their storage usage (only owned vaults)
        user_storage = db.query(func.sum(Vault.total_size_bytes)).filter(
            Vault.owner_id == current_user.id
        ).scalar() or 0
        stats["storage_mb"] = round(user_storage / (1024 * 1024), 2)
        
        # Their files count (across owned vaults)
        stats["files"] = db.query(func.sum(Vault.file_count)).filter(
            Vault.owner_id == current_user.id
        ).scalar() or 0
        
    else:  # EXTERNAL
        # External users see minimal stats
        # Vaults they have access to (as member only, cannot own) - query the association table
        member_vaults = db.execute(
            select(func.count()).select_from(vault_members).where(
                vault_members.c.user_id == current_user.id
            )
        ).scalar() or 0
        
        stats["accessible_vaults"] = member_vaults
        
        # Their temp credentials
        stats["temp_creds"] = db.query(TemporaryCredential).filter(
            TemporaryCredential.user_id == current_user.id,
            TemporaryCredential.is_active == True,
            TemporaryCredential.expires_at > datetime.now(timezone.utc)
        ).count()
    
    stats["role"] = current_user.role.value
    
    # Use conditional response with ETag to reduce traffic
    return handle_conditional_response(request, stats)


@router.get("/recent-events")
@require_endpoint_permission("DASHBOARD_VIEW")
async def get_recent_events(
    request: Request,
    limit: int = 10,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Response:
    """
    Get recent events from audit logs based on user role.
    - Admin: All system events
    - User/External: Only their own events
    
    Performance: Supports ETag caching to reduce redundant event data transfer.
    """
    # Clamp the client-supplied limit: an unbounded value over-fetches + serializes an arbitrarily
    # large result set (memory/CPU/response-size DoS), and a negative value errors. Mirror the
    # bounded audit-search sibling.
    limit = max(1, min(limit, 100))

    # A temporary credential is a scoped share, not an operator, and it carries the minting admin's
    # shared user_id — so "its own events" would resolve to the admin's deployment-wide audit trail
    # (resource ids, actions, and — for renames — cleartext names, across every vault/folder). It
    # must see no audit feed, consistent with the interactive-admin-only /audit/events sibling.
    if getattr(current_user, "_is_temp_session", False):
        return handle_conditional_response(request, [])

    query = db.query(AuditLog).order_by(desc(AuditLog.timestamp))

    if not acts_as_interactive_admin(current_user):
        # Non-admin interactive users only see their own events, never the deployment-wide trail, and none tied to
        # a compliance case or a hold (app/core/hold_refusals.py: hidden_from_their_own).
        from app.core.hold_refusals import hidden_from_their_own
        query = hidden_from_their_own(query.filter(AuditLog.user_id == current_user.id))

    events = query.limit(limit).all()
    details = [details_to_show(event.details) for event in events]
    if not acts_as_interactive_admin(current_user):
        # Their own rows name nobody whom a vault's member list would not name to them.
        from app.core import contacts
        details = contacts.details_of_own_rows(db, current_user, details)

    # A case this administrator may not see: its rows say that there was a compliance event, and when
    # (activity_events.hidden_view). What people named their devices: not for a temporary administrator of a personal
    # deployment (run_admins.details_shown).
    from app.core import run_admins
    from app.services.activity_events import HIDDEN_LABEL, hidden_among
    hidden = hidden_among(db, current_user, events)

    events_data = [
        {
            "id": str(event.id), "action": HIDDEN_LABEL, "username": None,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "status": None, "details": None, "ip_address": None,
        } if hidden.holds(event) else {
            "id": str(event.id),
            "action": event.action,
            "username": event.username,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "status": event.status,
            "details": run_admins.details_shown(current_user, event.action, told),
            "ip_address": address_to_show(event.ip_address)
        }
        for event, told in zip(events, details)
    ]
    
    # Use conditional response with ETag to reduce traffic. Rows only: the archived days' span, when there are
    # any, is in the archive headers (app/services/activity_archive.py).
    from app.services import activity_archive
    response = handle_conditional_response(request, events_data)
    response.headers.update(activity_archive.headers_for(db=db))
    return response


@router.get("/active-connections")
@require_endpoint_permission("DASHBOARD_VIEW")
async def get_active_connections(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Response:
    """
    Get active SFTP connections.
    Only available to admins.
    
    Performance: Supports ETag caching for connection list.
    """
    if not acts_as_interactive_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins can view active connections"
        )
    
    # Get only ACTIVE sessions (is_active == True), each with its account's username in the same query
    # Sessions are marked inactive by the cleanup task if last_activity is too old
    rows = db.query(ActiveSession, User.username).outerjoin(User, User.id == ActiveSession.user_id).filter(
        ActiveSession.is_active == True  # noqa: E712
    ).order_by(desc(ActiveSession.last_activity)).limit(10).all()

    connections = []
    for session, username in rows:
        # Calculate session duration, handling both timezone-aware and naive datetimes
        session_duration = 0
        if session.started_at:
            now = datetime.now(timezone.utc)
            # Make started_at timezone-aware if it isn't already
            started_at = session.started_at if session.started_at.tzinfo else session.started_at.replace(tzinfo=timezone.utc)
            session_duration = round((now - started_at).total_seconds() / 60)
        
        connections.append({
            "id": str(session.id),
            "username": username if username is not None else "Unknown",
            "is_temporary": session.temp_credential_id is not None,
            "ip_address": address_to_show(session.ip_address),
            "surface": session.surface,
            "created_at": session.started_at.isoformat() if session.started_at else None,
            "last_activity": session.last_activity.isoformat() if session.last_activity else None,
            "session_duration_minutes": session_duration
        })
    
    # Use conditional response with ETag to reduce traffic
    return handle_conditional_response(request, connections)


# =============================================================================
# What the dashboard shows of a person's own things, in one answer
# =============================================================================

ROWS_OF_ONE = 6             # as many as one of the page's lanes shows (LANE_LIMIT, static/js/dashboard-actions.js)
SOON = timedelta(days=7)    # what ends within it needs attention
OFFERED_AT_ONCE = 20


@router.get("/mine")
async def get_my_dashboard(
    part: Optional[Literal["shared_with_me"]] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """The numbers and the few rows the dashboard shows, instead of the whole lists behind them: a list is read when
    its own page is opened.

    Each part says what the same person's list would show at that moment, by the list's own rule for whom it is shown.
    A part that is not theirs to see is left out. One that could not be read is null, never 0 or empty: the page says
    that it is not known. With ``part``, that one alone: what the page reads again after a notice about it.

    ``vaults``: how many GET /vaults lists, the bytes they hold (nothing of a vault this session sees a part of), the
    favourites and the others opened last. ``shared_with_me``: the first of GET /shares/shared-with-me to be claimed
    and the first that are open. ``temporary_credentials_active``: the active ones of GET /temp-creds/list.
    ``expiring_...``: the person's shares, public links, note links and upload links that end within seven days, and
    ``files_waiting`` the upload links whose vault holds files. For an administrator: ``users``, ``invitations_on``,
    ``invitations_pending``, ``credential_changes`` (those that wait for an approval)."""
    parts = {}
    for name, may, read in _PARTS:
        if part is not None and name != part:
            continue
        try:
            if may(db, current_user):
                parts[name] = read(db, current_user)
        except Exception as error:  # noqa: BLE001 -- one part that cannot be read takes no other with it
            db.rollback()
            logger.warning("A part of the dashboard (%s) could not be read: %s", name, type(error).__name__)
            parts[name] = None
    return parts


def _its_own(_db, user) -> bool:
    """What a temporary credential has none of: it owns nothing of the account it was made for."""
    return not getattr(user, "_is_temp_session", False)


def _allowed(*groups, administrator=False):
    def may(db, user) -> bool:
        return ((not administrator or acts_as_interactive_admin(user))
                and all(endpoint_permission_denial(db, user, group) is None for group in groups))
    return may


def _temporary_credentials_shown(db, user) -> bool:
    return deployment_profile.temporary_credentials_offered() and _allowed("TEMP_CREDS_VIEW")(db, user)


def _my_vaults(db, user) -> dict:
    from app.api.api_server import _vaults_listed
    listed = _vaults_listed(db, user).order_by(None)
    seen_in_part = [uuid.UUID(str(one)) for one in (getattr(user, "_temp_vault_scope", None) or {})
                    if scope_ids(user, one) is not None]
    size = Vault.total_size_bytes
    if seen_in_part:
        size = case((Vault.id.in_(seen_in_part), 0), else_=size)
    count, held = listed.with_entities(func.count(Vault.id), func.coalesce(func.sum(size), 0)).one()
    # When the person opened each: never told to a temporary credential of theirs (api_server, _vault_view_times).
    known = true() if _its_own(db, user) else false()
    rows = listed.outerjoin(vault_views, and_(
        vault_views.c.vault_id == Vault.id, vault_views.c.user_id == user.id, known))
    favourite = Vault.id.in_(select(vault_favorites.c.vault_id).where(vault_favorites.c.user_id == user.id))

    def last_opened(which):
        found = rows.filter(which).add_columns(vault_views.c.viewed_at).order_by(
            vault_views.c.viewed_at.desc().nullslast(), Vault.created_at, Vault.id).limit(ROWS_OF_ONE).all()
        links = upload_link_names.shown(db, user, [vault for vault, _viewed in found])
        return [_vault_row(vault, viewed, links.get(vault.id)) for vault, viewed in found]
    return {"count": int(count), "bytes": int(held), "favourites": last_opened(favourite),
            "recent": last_opened(~favourite)}


def _vault_row(vault, viewed, link_name=None) -> dict:
    row = {"id": vault.id, "name": vault.name, "type": vault.type, "last_viewed_at": viewed}
    if link_name:                               # the vault behind the person's own upload link
        row["upload_link_name"] = link_name
    if vault.type == "zero_knowledge":          # the name as the person's own browser sealed it
        row.update(enc_name=vault.enc_name, name_key_version=vault.name_key_version)
    return row


_SHARED_ROW = ("status", "share_id", "target_type", "target_name", "target_folder_id", "vault_id", "vault_name")


def _shared_with_me(db, user) -> list:
    from app.api.api_server import _shares_received, _shares_to
    departments, claimed, offered = _shares_to(db, user.id)
    now = datetime.utcnow()
    open_ones = claimed.filter(ShareClaim.revoked.is_(False), Share.status == "active",
                               or_(Share.expires_at.is_(None), Share.expires_at > now)).limit(ROWS_OF_ONE).all()
    # Those in a vault that offers none any more are passed over here; the rest is decided one by one, as for the list.
    offered = offered.join(Vault, Vault.id == Share.vault_id).filter(
        Vault.is_active.is_(True), Vault.type != "zero_knowledge", Vault.password_hash.is_(None),
        Share.id.notin_(select(ShareClaim.share_id).where(ShareClaim.user_id == user.id))).order_by(Share.id)
    waiting, looked_at = [], 0
    while len(waiting) < ROWS_OF_ONE:
        some = offered.offset(looked_at).limit(OFFERED_AT_ONCE).all()
        waiting += _shares_received(db, user.id, departments, [], some)
        looked_at += len(some)
        if len(some) < OFFERED_AT_ONCE:
            break
    cards = waiting[:ROWS_OF_ONE] + _shares_received(db, user.id, departments, open_ones, [])
    return [{name: card[name] for name in _SHARED_ROW} for card in cards]


def _ends_soon(expires_at):
    now = datetime.utcnow()
    return and_(expires_at > now, expires_at <= now + SOON)


def _expiring_shares(db, user) -> list:
    from app.api.api_server import _share_names_of, _share_target_names
    shares = db.query(Share).filter(Share.creator_id == user.id, Share.status == "active", _ends_soon(Share.expires_at)
                                    ).order_by(Share.created_at.desc()).limit(ROWS_OF_ONE).all()
    names = _share_target_names(db, shares)
    rows = []
    for share in shares:
        vault_name, target_name = _share_names_of(db, share, names)
        rows.append({"id": share.id, "vault_name": vault_name, "target_name": target_name,
                     "expires_at": share.expires_at})
    return rows


def _expiring_public_links(db, user) -> list:
    return [{"id": one, "vault_id": vault, "tag_name": tag, "expires_at": until} for one, vault, tag, until in db.query(
        PublicLink.id, PublicLink.vault_id, NoteLinkTag.name, PublicLink.expires_at).outerjoin(
        NoteLinkTag, NoteLinkTag.id == PublicLink.tag_id).filter(
        PublicLink.owner_id == user.id, PublicLink.revoked.is_(False), _ends_soon(PublicLink.expires_at)).order_by(
        PublicLink.created_at.desc(), PublicLink.id).limit(ROWS_OF_ONE)]


def _expiring_note_links(db, user) -> list:
    # Whole rows: a title is opened as its row is loaded (app/core/models.py), and as a column it is sealed.
    # The title of an encrypted one is only in its owner's browser.
    return [{"id": one.id, "title": one.title_snapshot or "", "encrypted": bool(one.encrypted),
             "expires_at": one.expires_at} for one in db.query(NoteLink).filter(
        NoteLink.owner_id == user.id, NoteLink.revoked.is_(False), _ends_soon(NoteLink.expires_at)).order_by(
        NoteLink.created_at.desc(), NoteLink.id).limit(ROWS_OF_ONE)]


def _upload_links_on(db, user) -> bool:
    return _its_own(db, user) and receiver_policy.public_receivers_enabled(settings_store.global_settings(db))


def _expiring_upload_links(db, user) -> list:
    return [{"id": one, "label": label or "", "expires_at": until} for one, label, until in db.query(
        Receiver.id, Receiver.label, Receiver.expires_at).filter(
        Receiver.owner_id == user.id, Receiver.revoked.is_(False), _ends_soon(Receiver.expires_at)).order_by(
        Receiver.created_at.desc(), Receiver.id).limit(ROWS_OF_ONE)]


def _files_waiting(db, user) -> list:
    """The files a link's vault holds now, not those it ever took: once the owner has moved them out, none waits."""
    held = func.count(File.id)
    return [{"id": one, "label": label or "", "vault_id": vault, "files": int(files)} for one, label, vault, files in
            db.query(Receiver.id, Receiver.label, Receiver.vault_id, held).join(
                File, and_(File.vault_id == Receiver.vault_id, file_expiry.live_clause())).filter(
                Receiver.owner_id == user.id).group_by(
                Receiver.id, Receiver.label, Receiver.vault_id, Receiver.created_at).order_by(
                Receiver.created_at.desc(), Receiver.id).limit(ROWS_OF_ONE)]


def _credentials_active(db, user) -> int:
    from app.api.api_server import _listed_temp_credentials
    return _listed_temp_credentials(db, user).order_by(None).filter(TemporaryCredential.is_active.is_(True)).count()


def accounts(db, _user=None) -> int:
    return int(db.query(func.count(User.id)).scalar() or 0)


def invitations_pending(db, _user=None) -> int:
    """Those of GET /invites that are neither taken back, accepted nor over."""
    return int(db.query(func.count(AccountInvitation.id)).filter(
        AccountInvitation.revoked_at.is_(None), AccountInvitation.accepted_at.is_(None),
        AccountInvitation.expires_at > datetime.utcnow()).scalar() or 0)


def _invitations_on(db, _user) -> bool:
    return bool(account_policy.effective_account_policy(settings_store.global_settings(db)).get("invite_enabled"))


_PARTS = (
    ("vaults", _allowed("VAULT_VIEW"), _my_vaults),
    ("shared_with_me", _its_own, _shared_with_me),
    ("temporary_credentials_active", _temporary_credentials_shown, _credentials_active),
    ("expiring_shares", _its_own, _expiring_shares),
    ("expiring_public_links", _its_own, _expiring_public_links),
    ("expiring_note_links", _its_own, _expiring_note_links),
    ("expiring_upload_links", _upload_links_on, _expiring_upload_links),
    ("files_waiting", _upload_links_on, _files_waiting),
    ("users", _allowed("DASHBOARD_VIEW", administrator=True), accounts),
    ("invitations_on", _allowed("USER_MANAGE", administrator=True), _invitations_on),
    ("invitations_pending", _allowed("USER_VIEW", administrator=True), invitations_pending),
    ("credential_changes", _allowed("USER_VIEW", "USER_MANAGE", administrator=True),
     lambda db, _user: credential_changes.open_count(db)),
)
