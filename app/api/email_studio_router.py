"""Email Studio router — admin-authored SMTP profiles, HTML templates, and image resources.

All routes are gated by ``require_interactive_admin`` (the same surface as Settings): an admin-minted
temporary credential must not manage sending identities, templates, or the private resource folder.
A sending profile's create, save, delete and test send also ask for the administrator's password every time
(the fixed step-up admin.mail_relay.write), and its stored SMTP password goes only to the server it was
entered for (app/core/mail_relay.py). Kept in its own module so the bulk of this feature stays out of
api_server.py.

This module currently registers the router with the shared dynamic-action catalog; the profile,
template, resource, and sending endpoints fill in the rest of the CRUD.
"""

from __future__ import annotations

import base64
import hashlib
import re
import uuid
from typing import Optional

from fastapi import Depends, File, HTTPException, Request, Response, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer, joinedload

from app.api.route import api_router
from app.core.database import get_db
from app.core.models import EmailAction, EmailProfile, EmailResource, EmailTemplate, User
from app.core import email_sanitize, email_send, fixed_step_up, mail_relay, one_at_a_time, run_admins
from app.core.mail_relay import REFUSED_ACTION as RELAY_CHANGE_REFUSED
from app.core.email_actions import LOCKED, SPEC_BY_KEY, load_resource as _load_resource
from app.core.security import encrypt_secret
from app.core.rate_limiter import rate_limiter as _rate_limiter, RateLimiterUnavailable, retry_after_seconds
from app.services.audit_logger import AuditLogger

# A session: an Authorization header, or the web app's session cookie (app/core/session_cookie.py).
from app.core.session_cookie import SessionBearer  # noqa: E402
security_scheme = SessionBearer()


# --------------------------------------------------------------------------------------------------
# Auth dependencies (mirrors user_management_api: lazy-import the hardened chain to avoid a cycle —
# api_server imports THIS module at load time to mount the router). Defined BEFORE the router so it
# can carry a router-level dependency: every route on this router is then admin-gated by default,
# and no future CRUD/send route can accidentally ship unguarded.
# --------------------------------------------------------------------------------------------------

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    from app.api.api_server import get_current_user as _hardened_get_current_user
    return await _hardened_get_current_user(credentials, db)


async def require_admin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    from app.api.api_server import _admin_or_403
    return _admin_or_403(db, current_user)


async def require_interactive_admin(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> User:
    """Admin, and NOT a temporary-credential session — the Email Studio is an org-policy surface."""
    from app.api.api_server import _admin_or_403
    return _admin_or_403(db, current_user, interactive=True)


# What a temporary administrator on a personal deployment may do here besides reading: see how a message looks, and send
# itself a test (each of the three sends asks refuse_mail_to_others). The endpoints' names.
_OPEN_TO_A_TEMPORARY_ADMINISTRATOR = frozenset(("preview_template", "test_profile", "test_action", "send_template"))
# The setting an endpoint of the others belongs to, by the first part of its path below /email, for the record of a try.
_SETTING_OF = {"profiles": "email_profiles", "templates": "email_templates", "resources": "email_templates",
               "actions": "email_actions"}


async def _settings_open_to(request: Request, admin: User = Depends(require_interactive_admin),
                            db: Session = Depends(get_db)) -> None:
    """The mail server, the wording of the messages and which message uses what decide where reset links and sign-in
    codes go, so a temporary administrator on a personal deployment changes none of them (app/core/run_admins.py). On
    the router, and by what stays open, so that a route added later is refused to it until somebody opens it."""
    endpoint = getattr(request.scope.get("endpoint"), "__name__", "")
    if request.method in ("GET", "HEAD") or endpoint in _OPEN_TO_A_TEMPORARY_ADMINISTRATOR:
        return
    path = request.url.path.split("/email/", 1)[-1].split("/", 1)[0]
    run_admins.refuse_settings(db, admin, (_SETTING_OF.get(path, "email"),))


# Router-level gate: EVERY route below requires an interactive admin session. Individual routes that
# need the admin User object still add `Depends(require_interactive_admin)` as a parameter.
router = api_router(tags=["Email Studio"],
                   dependencies=[Depends(require_interactive_admin), Depends(_settings_open_to)])

# Creating, saving, deleting or testing a sending profile is under a step-up the matrix cannot switch off: the
# administrator's password every time, and their second factor when they have one (app/core/mail_relay.py).
# Called in each route's body, after its own refusals and before it changes or sends anything.
_step_up = fixed_step_up.guard(mail_relay.STEP_UP_ACTION)


# --------------------------------------------------------------------------------------------------
# Shared catalog
# --------------------------------------------------------------------------------------------------

@router.get("/dynamic-actions")
async def list_dynamic_actions(
    _admin: User = Depends(require_interactive_admin),
):
    """The personalization tokens the template editor's 'Add Dynamic Action' dropdown offers.

    Server-owned so the accepted set and the UI list can never drift. Values are substituted per
    recipient at send time (see app.core.email_sanitize). Returns both a flat ``actions`` list (kept
    for compatibility) and a ``groups`` list for the two-level menu."""
    return {
        "actions": [
            {"token": a.token, "label": a.label, "sample": a.sample}
            for a in email_sanitize.DYNAMIC_ACTIONS
        ],
        "groups": email_sanitize.dynamic_action_groups(),
    }


@router.get("/default-templates")
async def list_default_templates(
    _admin: User = Depends(require_interactive_admin),
):
    """The built-in default templates the editor's "Load From → Default templates" section offers.

    Server-owned and always available (kept in code), so an admin can reset a template to its original
    content — or copy a default as a starting point — even after the seeded row was edited. Bodies are
    already sanitized (byte-identical to the seeded row's stored body)."""
    from app.core.email_actions import default_template_payloads
    return {"templates": default_template_payloads()}


# --------------------------------------------------------------------------------------------------
# Sending profiles
# --------------------------------------------------------------------------------------------------

# A control character in a header field is a header-injection vector; reject at save time (the
# message builder would also reject it, but a clean 400 on save is friendlier than a failed send).
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")


class _MailFields(BaseModel):
    """A field of the wrong kind is refused as the general settings' save refuses it (400), naming it, before the
    model would take it for something else: true as port 1, or "yes" as a switch turned on."""

    @model_validator(mode="before")
    @classmethod
    def _of_their_kinds(cls, given):
        wrong = mail_relay.wrong_kind(given, mail_relay.PROFILE_KINDS)
        if wrong:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=wrong)
        return given


class ProfileIn(_MailFields):
    name: str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=255)
    smtp_server: str = Field(min_length=1, max_length=255)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: Optional[str] = Field(default=None, max_length=255)
    # Write-only: on update, an omitted or empty value keeps the stored password.
    smtp_password: Optional[str] = None
    from_email: str = Field(min_length=3, max_length=255)
    from_name: Optional[str] = Field(default=None, max_length=120)
    is_default: Optional[bool] = None
    # Opt out of SMTP TLS certificate verification (e.g. an internal relay with a self-signed cert).
    smtp_allow_insecure_tls: bool = False


class ProfileTestIn(_MailFields):
    """Send a test WITHOUT saving. With profile_id, tests that saved profile (its stored password is
    used when the password field is left blank); the other fields overlay it, so an edited-but-unsaved
    profile can be tested. Without profile_id, tests a brand-new unsaved profile from these fields."""
    profile_id: Optional[uuid.UUID] = None
    smtp_server: Optional[str] = None
    smtp_port: Optional[int] = Field(default=None, ge=1, le=65535)
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    from_email: Optional[str] = None
    from_name: Optional[str] = None
    to_addr: Optional[str] = None
    smtp_allow_insecure_tls: Optional[bool] = None


def _refuse_no_address(sender) -> None:
    """A From address is one a message can be sent from (mail_relay.is_a_sender)."""
    if not mail_relay.is_a_sender(sender):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="From address must be a valid email address.")


def _validate_profile_fields(p: ProfileIn) -> None:
    for label, value in (("name", p.name), ("From name", p.from_name),
                         ("From address", p.from_email), ("SMTP server", p.smtp_server),
                         ("SMTP username", p.smtp_username)):
        if value and _CTRL_RE.search(value):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"{label} contains invalid control characters.")
    _refuse_no_address(p.from_email)


def _profile_out(p: EmailProfile) -> dict:
    """Serialize a profile — NEVER including the password (only a boolean 'has_password' hint)."""
    return {
        "id": str(p.id),
        "name": p.name,
        "description": p.description,
        "smtp_server": p.smtp_server,
        "smtp_port": p.smtp_port,
        "smtp_username": p.smtp_username,
        "from_email": p.from_email,
        "from_name": p.from_name,
        "is_default": p.is_default,
        "has_password": bool(p.smtp_password),
        "smtp_allow_insecure_tls": bool(p.smtp_allow_insecure_tls),
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


def _client_ip(request: Request) -> Optional[str]:
    from app.api.api_server import get_client_ip
    return get_client_ip(request)


def _audit(db: Session, request: Request, user: User, action: str, status: str = "success", **details) -> None:
    try:
        AuditLogger(db).log_action(action=action, status=status, user=user,
                                   ip_address=_client_ip(request), details=details or None)
    except Exception:
        pass  # never fail the operation because the audit write did


def _refuse_relay_change(db: Session, request: Request, admin: User, surface: str, moved: dict,
                         profile_id=None) -> None:
    """Record a request that would send a profile's stored password elsewhere without carrying it, and refuse
    it (app/core/mail_relay.py): nothing is saved or sent."""
    _audit(db, request, admin, RELAY_CHANGE_REFUSED, "failure", surface=surface,
           profile_id=str(profile_id) if profile_id else None, changes=moved)
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                        detail={"reason": mail_relay.REASON, "message": mail_relay.REENTER_PASSWORD})


def _relay_save_refusal(p: EmailProfile, after: mail_relay.Relay, payload: ProfileIn) -> tuple:
    """(the relay the stored profile ``p`` describes, what a save pointing it at ``after`` would move of where
    its stored password goes without carrying the password): the save is refused when the second is not empty."""
    before = mail_relay.of_profile(p)
    return before, mail_relay.refused(before, after, password_stored=bool(p.smtp_password),
                                      password_kept=mail_relay.keeps_profile_password(payload.smtp_password))


def _rate_limit(admin_id, *, limit: int, window: int, prefix: str, detail: str) -> None:
    """Fail-closed rate limit for the outbound/side-effecting Email Studio routes. Raises 429 when
    the limit is hit, and a CLEAN 503 (not a 500) when the limiter itself is unavailable — matching
    the auth routes, so a Redis outage never proceeds AND never surfaces a stack."""
    try:
        allowed, _, reset = _rate_limiter.check_rate_limit(
            identifier=str(admin_id), limit=limit, window=window, prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="The rate limiter is temporarily unavailable; please try again shortly.")
    if not allowed:
        import time as _t
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=detail,
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


@router.get("/profiles")
async def list_profiles(db: Session = Depends(get_db)):
    """All sending profiles, default first then newest, passwords stripped."""
    rows = (db.query(EmailProfile)
            .order_by(EmailProfile.is_default.desc(), EmailProfile.created_at.desc())
            .all())
    return {"profiles": [_profile_out(p) for p in rows]}


@router.post("/profiles", status_code=status.HTTP_201_CREATED)
async def create_profile(payload: ProfileIn, request: Request,
                         admin: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db)):
    _validate_profile_fields(payload)
    _step_up(db, admin, request)
    # The first profile is always the default; otherwise honor the flag. Clearing any existing
    # default first keeps the partial-unique index satisfied within one transaction.
    make_default = bool(payload.is_default) or db.query(EmailProfile.id).first() is None
    if make_default:
        db.query(EmailProfile).filter(EmailProfile.is_default.is_(True)).update(
            {"is_default": False}, synchronize_session=False)
    p = EmailProfile(
        name=payload.name.strip(),
        description=(payload.description or "").strip() or None,
        smtp_server=payload.smtp_server.strip(),
        smtp_port=payload.smtp_port,
        smtp_username=(payload.smtp_username or "").strip() or None,
        smtp_password=(encrypt_secret(payload.smtp_password) or None),  # encrypted at rest
        from_email=payload.from_email.strip(),
        from_name=(payload.from_name or "").strip() or None,
        is_default=make_default,
        smtp_allow_insecure_tls=bool(payload.smtp_allow_insecure_tls),
    )
    db.add(p)
    name = p.name
    try:
        db.flush()              # gives the row its id
        profile_id = p.id
        db.commit()
    except IntegrityError:
        # Two admins set a default concurrently; the partial-unique index rejected the second.
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="Another default profile was set at the same time; please retry.")
    # Recorded before the row is read again: deleted by then (on the host, say), the profile was made all the same.
    _audit(db, request, admin, "email_profile_created", profile_id=str(profile_id), name=name)
    mail_relay.tell_administrators(admin)
    p = db.get(EmailProfile, profile_id, populate_existing=True)
    if p is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    return _profile_out(p)


def _sends_as(profile) -> tuple:
    """What a sending profile's emails go through and come from, and whether the vault's own go with it: what the
    administrators are told of when it changes. Its name and description are for them alone."""
    return (profile.smtp_server, profile.smtp_port, profile.smtp_username, bool(profile.smtp_allow_insecure_tls),
            profile.from_email, profile.from_name, bool(profile.is_default))


@router.put("/profiles/{profile_id}")
async def update_profile(profile_id: uuid.UUID, payload: ProfileIn, request: Request,
                         admin: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db)):
    p = db.get(EmailProfile, profile_id)
    if p is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    _validate_profile_fields(payload)
    # Where the stored password would go after this save: a new target, or the certificate check turned off,
    # needs the password in this request (an empty one keeps the stored password). Refused here, the request
    # spends no step-up.
    after = mail_relay.relay(payload.smtp_server, payload.smtp_port, payload.smtp_username,
                             payload.smtp_allow_insecure_tls)
    before, moved = _relay_save_refusal(p, after, payload)
    if moved:
        _refuse_relay_change(db, request, admin, "profile_update", moved, profile_id=p.id)
    _step_up(db, admin, request)       # may commit (a receipt is used once): nothing is changed before it
    # The rule again, on the row this save writes, locked until the save commits: a password entered for this
    # profile while the step-up was being answered is never paired with this save's server. A save that makes
    # this profile the default locks the current default first, in the order deleting the default takes them.
    if payload.is_default is True:
        db.query(EmailProfile.id).filter(EmailProfile.is_default.is_(True)).with_for_update().all()
    p = (db.query(EmailProfile).filter(EmailProfile.id == profile_id)
         .populate_existing().with_for_update().first())
    if p is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    before, moved = _relay_save_refusal(p, after, payload)
    if moved:
        _refuse_relay_change(db, request, admin, "profile_update", moved, profile_id=p.id)
    relay_changes = mail_relay.changes(before, after)
    replaces_password = not mail_relay.keeps_profile_password(payload.smtp_password)
    if replaces_password:
        relay_changes[mail_relay.PASSWORD] = {"old": "(set)" if p.smtp_password else None, "new": "(set)"}
    was = _sends_as(p)
    p.name = payload.name.strip()
    p.description = (payload.description or "").strip() or None
    p.smtp_server = payload.smtp_server.strip()
    p.smtp_port = payload.smtp_port
    p.smtp_username = (payload.smtp_username or "").strip() or None
    p.from_email = payload.from_email.strip()
    p.from_name = (payload.from_name or "").strip() or None
    p.smtp_allow_insecure_tls = bool(payload.smtp_allow_insecure_tls)
    # Write-only password: overwrite (encrypted at rest) ONLY when a non-empty value is supplied.
    if replaces_password:
        p.smtp_password = encrypt_secret(payload.smtp_password)
    if payload.is_default is True and not p.is_default:
        db.query(EmailProfile).filter(EmailProfile.is_default.is_(True),
                                      EmailProfile.id != p.id).update(
            {"is_default": False}, synchronize_session=False)
        p.is_default = True
    elif payload.is_default is False and p.is_default:
        p.is_default = False
    name = p.name
    sends_otherwise = replaces_password or _sends_as(p) != was
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="Another default profile was set at the same time; please retry.")
    _audit(db, request, admin, "email_profile_updated", profile_id=str(profile_id), name=name,
           changes=relay_changes or None)
    if sends_otherwise:
        mail_relay.tell_administrators(admin)
    p = db.get(EmailProfile, profile_id, populate_existing=True)
    if p is None:                           # deleted right after this save, or cleared on the host while it waited
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    return _profile_out(p)


@router.delete("/profiles/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_profile(profile_id: uuid.UUID, request: Request,
                         admin: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db)):
    p = db.get(EmailProfile, profile_id)
    if p is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    _step_up(db, admin, request)
    # The step-up may commit: read the row again, under a lock, as update_profile does. Another administrator may
    # have deleted it meanwhile.
    p = (db.query(EmailProfile).filter(EmailProfile.id == profile_id)
         .populate_existing().with_for_update().first())
    if p is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    name = p.name
    was_default = p.is_default
    db.delete(p)  # templates referencing it have profile_id set to NULL (FK ondelete=SET NULL)
    db.flush()    # apply the delete before choosing a replacement default (partial-index safe)
    promoted = None
    if was_default:
        # Don't strand system mail: promote the oldest remaining profile to default so a good
        # profile keeps driving system mail instead of silently falling back to the legacy config.
        promoted = (db.query(EmailProfile)
                    .order_by(EmailProfile.created_at, EmailProfile.id).first())
        if promoted is not None:
            promoted.is_default = True
    try:
        db.commit()
    except IntegrityError:
        # Two concurrent deletes of the default could each promote a different profile and collide on
        # the single-default partial index — same race the create/update paths guard.
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="The default profile changed at the same time; please retry.")
    _audit(db, request, admin, "email_profile_deleted", profile_id=str(profile_id), name=name,
           promoted_default=str(promoted.id) if promoted else None)
    mail_relay.tell_administrators(admin)


@router.post("/profiles/test")
async def test_profile(payload: ProfileTestIn, request: Request,
                       admin: User = Depends(require_interactive_admin),
                       db: Session = Depends(get_db)):
    """Send a one-off test email through a profile's config WITHOUT saving anything."""
    # A temporary administrator on a personal deployment tests a stored profile as it is, with a message to itself.
    if payload.profile_id is None or payload.model_fields_set - {"profile_id", "to_addr"}:
        run_admins.refuse_settings(db, admin, ("email_profiles",))
    run_admins.refuse_mail_to_others(db, admin, [payload.to_addr or admin.email])
    # Courtesy throttle only (this is admin-gated, not a security boundary): an admin iterating on a
    # profile legitimately clicks "Send test" several times in a row. 30/min matches the bulk-send cap.
    _rate_limit(admin.id, limit=30, window=60, prefix="email_profile_test",
                detail="Too many test emails; please wait a moment.")

    if payload.profile_id is not None:
        p = db.get(EmailProfile, payload.profile_id)
        if p is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
        cfg = {"smtp_server": p.smtp_server, "smtp_port": p.smtp_port,
               "smtp_username": p.smtp_username or "",
               **email_send.opened_relay_password(p.smtp_password, str(p.id)),
               "from_email": p.from_email, "from_name": p.from_name or "",
               "smtp_allow_insecure_tls": bool(p.smtp_allow_insecure_tls)}
        stored = mail_relay.of_profile(p)
        stored_has_password = bool(p.smtp_password)
    else:
        cfg = {"smtp_server": "", "smtp_port": 587, "smtp_username": "",
               "smtp_password": "", "from_email": "", "from_name": "", "smtp_allow_insecure_tls": False}
        stored = None
        stored_has_password = False
    # Overlay any fields the caller provided (edited-but-unsaved values); password only when non-empty.
    for field in ("smtp_server", "smtp_port", "smtp_username", "from_email", "from_name"):
        val = getattr(payload, field)
        if val is not None:
            cfg[field] = val
    if payload.smtp_allow_insecure_tls is not None:
        cfg["smtp_allow_insecure_tls"] = bool(payload.smtp_allow_insecure_tls)
    password_kept = mail_relay.keeps_profile_password(payload.smtp_password)
    if not password_kept:
        cfg["smtp_password"] = payload.smtp_password
        cfg.pop(email_send.PASSWORD_REFUSED, None)   # the password given here replaces one that did not open

    # Never pair the STORED (write-only) SMTP password with a target the caller changed, or with the certificate
    # check the caller turned off: the stored password, which no route returns, would go to a server of the
    # caller's choosing. The tester re-enters the password for that (app/core/mail_relay.py).
    used = mail_relay.of(cfg)
    relay_changes = mail_relay.changes(stored, used) if stored is not None else {}
    if stored is not None:
        moved = mail_relay.refused(stored, used, password_stored=stored_has_password, password_kept=password_kept)
        if moved:
            _refuse_relay_change(db, request, admin, "profile_test", moved, profile_id=payload.profile_id)

    to_addr = (payload.to_addr or "").strip() or (admin.email or "").strip() or (cfg.get("from_email") or "").strip()
    if not to_addr:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="No recipient address — set a From address or a recipient.")
    # The recipient and any overlaid header fields skip the create/update validation, so guard them
    # here too — a clean 400 rather than relying solely on the message builder (belt-and-suspenders).
    for label, value in (("Recipient", to_addr), ("From address", cfg.get("from_email")),
                         ("From name", cfg.get("from_name")), ("SMTP server", cfg.get("smtp_server"))):
        if value and _CTRL_RE.search(str(value)):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"{label} contains invalid control characters.")
    if payload.from_email is not None:
        _refuse_no_address((cfg.get("from_email") or "").strip())      # as the save would
    _step_up(db, admin, request)
    try:
        msg = email_send.build_message(
            cfg, to_addr=to_addr, subject="DockVault test email",
            text_body=("This is a test email from your vault's email configuration.\n"
                       "If you received it, outbound email delivery is working."))
        email_send.smtp_send(cfg, msg)
    except email_send.EmailSendError as e:
        code = status.HTTP_400_BAD_REQUEST if e.category == "config" else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=code, detail=e.message)
    _audit(db, request, admin, "email_profile_test_sent", to=to_addr,
           profile_id=str(payload.profile_id) if payload.profile_id else None, changes=relay_changes or None)
    return {"message": f"Test email sent to {to_addr}"}


# --------------------------------------------------------------------------------------------------
# Templates
# --------------------------------------------------------------------------------------------------

# Cap the stored body so a single template cannot be used to exhaust memory/storage.
_MAX_BODY = 1_000_000


class TemplateIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=255)
    profile_id: Optional[uuid.UUID] = None
    subject: str = Field(default="", max_length=255)
    body_html: str = Field(default="", max_length=_MAX_BODY)


class PreviewIn(BaseModel):
    subject: Optional[str] = Field(default="", max_length=255)
    body_html: str = Field(default="", max_length=_MAX_BODY)
    sample_username: Optional[str] = Field(default=None, max_length=255)
    sample_email: Optional[str] = Field(default=None, max_length=255)


def _resource_exists(db: Session, rid: str) -> bool:
    try:
        return db.query(EmailResource.id).filter(EmailResource.id == uuid.UUID(str(rid))).first() is not None
    except (ValueError, TypeError, AttributeError):
        return False


def _resource_data_uri(db: Session, rid: str) -> Optional[str]:
    """A self-contained data: URI for an image, so the editor's SANDBOXED preview iframe can render
    it (the iframe has an opaque origin and can't authenticate to the byte-serving route). The sent
    email uses cid: parts instead; only the live preview inlines the bytes."""
    picture = _load_resource(db, rid)
    if picture is None:
        return None
    content_type, data = picture
    return f"data:{content_type};base64,{base64.b64encode(data).decode('ascii')}"


def _brand_name(db: Session) -> str:
    try:
        from app.config.effective import get_effective_branding
        return get_effective_branding(db).app_name or ""
    except Exception:
        return ""


def _vault_url() -> str:
    """The public base URL for the ``{{vault.url}}`` token: the same address every emailed link is built on
    (email_actions.vault_url). Empty when none is configured; the token then renders empty rather than guessing."""
    from app.core.email_actions import vault_url
    return vault_url()


def _template_action_map(db: Session) -> dict:
    """{template_id(str): {key, name, category}} for templates bound to an automated email — so a card
    can badge a protected/system template and hide its Delete."""
    out: dict = {}
    for a in db.query(EmailAction).filter(EmailAction.template_id.isnot(None)).all():
        # a system binding wins over an optional one for the badge
        cur = out.get(str(a.template_id))
        if cur is None or (a.category == "system" and cur.get("category") != "system"):
            out[str(a.template_id)] = {"key": a.key, "name": a.name, "category": a.category}
    return out


def _known_values(db: Session) -> dict:
    """What placeholders are filled with in every message, whoever reads it (email_sanitize.secret_misplaced)."""
    return {"vault.name": _brand_name(db), "vault.url": _vault_url()}


def _template_out(t: EmailTemplate, *, include_body: bool = False, action_map: Optional[dict] = None,
                  values: Optional[dict] = None) -> dict:
    d = {
        "id": str(t.id),
        "name": t.name,
        "description": t.description,
        "profile_id": str(t.profile_id) if t.profile_id else None,
        "subject": t.subject,
        # Built-in default templates are seeded + pre-bound and can't be deleted (they're recoverable
        # via "Load From"); the grid badges them and the editor treats them accordingly.
        "default_key": t.default_key,
        "is_default": bool(t.default_key),
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
    }
    # Card preview of the linked sending profile (server / from), or None when unassigned.
    d["profile"] = ({"id": str(t.profile.id), "name": t.profile.name,
                     "smtp_server": t.profile.smtp_server, "from_email": t.profile.from_email,
                     "from_name": t.profile.from_name} if t.profile else None)
    # Which automated email this template is bound to (protected / non-removable when 'system').
    d["bound_action"] = (action_map or {}).get(str(t.id))
    # Why its text does not go out, for one stored before a save refused it. None for one that does.
    d["not_sent"] = email_sanitize.not_sent(t.subject, t.body_html, values)
    if include_body:
        d["body_html"] = t.body_html
        d["referenced_resource_ids"] = email_sanitize.extract_resource_ids(t.body_html or "")
        d["unknown_tokens"] = email_sanitize.unknown_tokens(t.body_html or "")
    return d


def _guard_template_input(db: Session, request: Request, admin: User, payload: TemplateIn) -> None:
    """Reject a bad subject / missing profile, and — the security gate — raise a security event and
    reject when the RAW body contains clearly-malicious content (script/handler/js-uri/iframe)."""
    if payload.subject and _CTRL_RE.search(payload.subject):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Subject contains invalid control characters.")
    if payload.profile_id is not None and db.get(EmailProfile, payload.profile_id) is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="The selected sending profile does not exist.")
    _refuse_too_much_markup(payload.body_html)
    # Only ACTUAL injection attempts (script/handler/js-uri/iframe/…) reject + raise a security
    # event; benign-but-unsupported markup (a <style> block, <meta>, <form>) is left for the
    # sanitizer to strip silently, so pasting ordinary marketing HTML isn't treated as an attack.
    reasons = email_sanitize.hostile_reasons(payload.body_html or "")
    if reasons:
        from app.services.security_monitor import get_security_monitor
        get_security_monitor(db).record_malicious_email_content(
            user_id=admin.id, username=admin.username, ip_address=_client_ip(request),
            surface="email_template", reasons=sorted(set(reasons)))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The template contains content that is not allowed (for example scripts or event handlers) and was blocked.")
    _refuse_misplaced_secret(db, payload.subject, payload.body_html)


def _refuse_too_much_markup(body: Optional[str]) -> None:
    """400 for a message that would take the server long to clean (email_sanitize.too_much_markup)."""
    refusal = email_sanitize.too_much_markup(body)
    if refusal:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=refusal)


def _refuse_misplaced_secret(db: Session, subject: Optional[str], body: Optional[str]) -> None:
    """400 when a message puts the one-time link or the code into another address (email_sanitize)."""
    if email_sanitize.secret_misplaced(subject, body, _known_values(db)):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=email_sanitize.SECRET_MISPLACED)


# What an audit row says changed in a template or a message's binding: the fields, by their names in the request.
_TEMPLATE_FIELDS = ("name", "description", "profile_id", "subject", "body_html")
_ACTION_FIELDS = ("template_id", "enabled")


def _values(row, names) -> dict:
    return {name: getattr(row, name) for name in names}


def _changed(before: dict, row) -> list:
    """The names whose value on ``row`` is another than in ``before``. Names only: a message's wording stays out of the
    audit log."""
    return [name for name, value in before.items() if (getattr(row, name) or None) != (value or None)]


@router.get("/templates")
async def list_templates(db: Session = Depends(get_db)):
    rows = (db.query(EmailTemplate)
            .options(joinedload(EmailTemplate.profile))   # avoid an N+1 for each card's profile
            .order_by(EmailTemplate.updated_at.desc()).all())
    amap, values = _template_action_map(db), _known_values(db)
    return {"templates": [_template_out(t, action_map=amap, values=values) for t in rows]}


@router.get("/templates/{template_id}")
async def get_template(template_id: uuid.UUID, db: Session = Depends(get_db)):
    t = db.get(EmailTemplate, template_id)
    if t is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found.")
    return _template_out(t, include_body=True, action_map=_template_action_map(db), values=_known_values(db))


@router.post("/templates", status_code=status.HTTP_201_CREATED)
async def create_template(payload: TemplateIn, request: Request,
                          admin: User = Depends(require_interactive_admin),
                          db: Session = Depends(get_db)):
    _guard_template_input(db, request, admin, payload)
    t = EmailTemplate(
        name=payload.name.strip(),
        description=(payload.description or "").strip() or None,
        profile_id=payload.profile_id,
        subject=payload.subject.strip(),
        body_html=email_sanitize.sanitize_email_html(payload.body_html),   # store only sanitized
        created_by=admin.id,
        updated_by=admin.id,
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    _audit(db, request, admin, "email_template_created", template_id=str(t.id), name=t.name)
    return _template_out(t, include_body=True, values=_known_values(db))


@router.put("/templates/{template_id}")
async def update_template(template_id: uuid.UUID, payload: TemplateIn, request: Request,
                          admin: User = Depends(require_interactive_admin),
                          db: Session = Depends(get_db)):
    t = db.get(EmailTemplate, template_id)
    if t is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found.")
    _guard_template_input(db, request, admin, payload)
    before = _values(t, _TEMPLATE_FIELDS)
    t.name = payload.name.strip()
    t.description = (payload.description or "").strip() or None
    t.profile_id = payload.profile_id
    t.subject = payload.subject.strip()
    t.body_html = email_sanitize.sanitize_email_html(payload.body_html)
    t.updated_by = admin.id
    fields = _changed(before, t)
    db.commit()
    db.refresh(t)
    _audit(db, request, admin, "email_template_updated", template_id=str(t.id), name=t.name, fields=fields)
    if "profile_id" in fields:                          # its emails go through another mail server
        mail_relay.tell_administrators(admin)
    return _template_out(t, include_body=True, values=_known_values(db))


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_template(template_id: uuid.UUID, request: Request,
                          admin: User = Depends(require_interactive_admin),
                          db: Session = Depends(get_db)):
    t = db.get(EmailTemplate, template_id)
    if t is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found.")
    # A built-in default template is permanent: deleting it would let a re-seed silently rebind an
    # action an admin had set to a different template (or "none"). Customize it in place instead, or
    # use "Load From" to reset it to the original.
    if t.default_key:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="This is a built-in default template and can't be deleted. Edit it, "
                                   "or use “Load From” to reset it to the original.")
    # A template bound to an automated email is protected: a SYSTEM action's template is non-removable
    # (the vault must be able to send it); an OPTIONAL action's must be re-pointed first. This is what
    # makes the seeded system templates "non-removable" without adding a column to email_templates.
    # Under the template's lock: no email comes to use it any more, and it may have been deleted while this waited.
    if one_at_a_time.as_it_stands(db, t, to_delete=True) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found.")
    refs = db.query(EmailAction).filter(EmailAction.template_id == template_id).all()
    sys_ref = next((a for a in refs if a.category == "system"), None)
    if sys_ref is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"This template is the system template for “{sys_ref.name}” and can't be "
                                   "deleted while it's in use; change or reset that action's template first.")
    if refs:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"This template is used by the “{refs[0].name}” automated email; "
                                   "change that action's template first.")
    name = t.name
    db.delete(t)
    db.commit()
    _audit(db, request, admin, "email_template_deleted", template_id=str(template_id), name=name)


@router.post("/templates/preview")
async def preview_template(payload: PreviewIn, request: Request,
                           admin: User = Depends(require_interactive_admin),
                           db: Session = Depends(get_db)):
    """Stateless: sanitize + personalize + resolve images to admin-only URLs, for the editor's
    render pane. Deliberately does NOT raise a security event (it runs live as the admin types) —
    it just shows the sanitized result, which visibly strips anything unsafe."""
    # Courtesy throttle: the render pane fires this on a debounce, so a real editing burst stays well
    # under the cap; the limit only bounds a scripted loop against the (now byte-inlining) preview.
    _rate_limit(admin.id, limit=120, window=60, prefix="email_preview",
                detail="Too many preview requests; please slow down.")
    _refuse_too_much_markup(payload.body_html)
    # Preview uses SAMPLE values so the admin sees every token resolve, including the sender/branding
    # and the automated-action tokens (which are empty in a manual send but populated for invite/reset).
    ctx = email_sanitize.token_context(
        recipient={"username": payload.sample_username or "jsmith",
                   "email": payload.sample_email or "jsmith@example.com"},
        brand_name=_brand_name(db),
        vault_url=_vault_url() or "https://vault.example.com",
        sender={"from_name": _brand_name(db) or "Secure Vault", "from_email": "noreply@example.com"},
        action={"link": (_vault_url() or "https://vault.example.com") + "/invite/sample-token",
                "code": "482913", "expires": "in 24 hours"})
    # Bound the total bytes inlined into ONE preview: a template can reference many/large images and
    # base64 inflates ~33%, so without a budget a single request could build a multi-GB response and
    # OOM the worker. Each distinct image's bytes are loaded/encoded AT MOST ONCE (memoized), and once
    # the budget can't fit the next image we stop resolving entirely, so a body that references images
    # thousands of times can't force thousands of DB reads + base64 encodes either.
    state = {"bytes": 0, "stopped": False}
    uri_cache: dict[str, str] = {}

    def preview_src(rid: str) -> str:
        if state["stopped"]:
            return ""
        if rid not in uri_cache:
            uri_cache[rid] = _resource_data_uri(db, rid) or ""
        uri = uri_cache[rid]
        if not uri:
            return ""
        if state["bytes"] + len(uri) > _PREVIEW_INLINE_BUDGET:
            state["stopped"] = True      # budget exhausted — drop this and every later image
            return ""
        state["bytes"] += len(uri)       # count EVERY emission so repeats respect the budget too
        return uri

    html = email_sanitize.render_for_preview(
        payload.body_html, context=ctx,
        resource_exists=lambda rid: _resource_exists(db, rid),
        resource_url=preview_src)
    subject = email_sanitize.render_subject(payload.subject or "", ctx)   # header-safe (strips CR/LF)
    return {
        "html": html,
        "subject": subject,
        "unknown_tokens": email_sanitize.unknown_tokens(payload.body_html or ""),
        "referenced_resource_ids": email_sanitize.extract_resource_ids(
            email_sanitize.sanitize_email_html(payload.body_html)),
    }


# --------------------------------------------------------------------------------------------------
# Automated emails (the action catalog: bind a template to each send-case; toggle optional ones)
# --------------------------------------------------------------------------------------------------

class ActionUpdateIn(BaseModel):
    template_id: Optional[uuid.UUID] = None
    enabled: Optional[bool] = None


def _action_out(a: EmailAction) -> dict:
    tpl = a.template
    return {
        "key": a.key,
        "name": a.name,
        "description": a.description,
        "category": a.category,
        "enabled": bool(a.enabled),
        # Always its built-in wording through the default sending profile, and nothing here changes it
        # (a locked action, app/core/email_actions.py): the catalog decides, whatever the row says.
        "locked": a.category == LOCKED or SPEC_BY_KEY.get(a.key, {}).get("category") == LOCKED,
        "template_id": str(a.template_id) if a.template_id else None,
        "template": ({"id": str(tpl.id), "name": tpl.name, "subject": tpl.subject} if tpl else None),
    }


@router.get("/actions")
async def list_actions(_admin: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """The catalog of automated-email cases and their bound templates. Seeded + permanent (no create/
    delete): a ``system`` action always sends and keeps a non-removable template; an ``optional`` one
    is opt-in via ``enabled``."""
    rows = (db.query(EmailAction)
            .options(joinedload(EmailAction.template))   # avoid a lazy load per action for the card
            .order_by(EmailAction.category, EmailAction.name).all())
    return {"actions": [_action_out(a) for a in rows]}


@router.put("/actions/{key}")
async def update_action(key: str, payload: ActionUpdateIn, request: Request,
                        admin: User = Depends(require_interactive_admin),
                        db: Session = Depends(get_db)):
    """Bind a template to an action and (for optional actions) toggle it on/off. A system action can
    change its template or reset it to the built-in default (explicit null), and stays enabled either
    way. Delivery for the action then flows through the central send helper."""
    action = db.get(EmailAction, key)
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown email action.")
    if SPEC_BY_KEY.get(key, {}).get("category") == LOCKED or action.category == LOCKED:
        # Its wording is fixed and it is always on: nothing here may change it (app/core/email_actions.py).
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="This email's wording is fixed and it is always sent: it cannot be changed or "
                                   "turned off.")

    before = _values(action, _ACTION_FIELDS)
    went_through = action.template.profile_id if action.template else None
    if payload.template_id is not None:
        tpl = db.get(EmailTemplate, payload.template_id)
        if tpl is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Template not found.")
        _refuse_misplaced_secret(db, tpl.subject, tpl.body_html)     # one saved before a save refused it
        action.template_id = tpl.id
    elif "template_id" in payload.model_fields_set:      # explicit null = revert to the built-in default
        action.template_id = None                        # (a system action then sends its built-in body)

    if action.category == "system":
        action.enabled = True                            # system actions are always on
    else:
        # An optional email can be enabled only with a bound template — one with no template has nothing
        # to send. Refuse an explicit enable-without-template, and force it off if it ends up unbound
        # (e.g. the template was set to "none" in this same request).
        if payload.enabled is not None:
            if payload.enabled and action.template_id is None:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                    detail="Choose a template for this email before turning it on.")
            action.enabled = bool(payload.enabled)
        if action.template_id is None:
            action.enabled = False

    fields = _changed(before, action)
    db.commit()
    _audit(db, request, admin, "email_action_updated", action_key=key, fields=fields,
           template_id=str(action.template_id) if action.template_id else None, enabled=bool(action.enabled))
    if (action.template.profile_id if action.template else None) != went_through:
        mail_relay.tell_administrators(admin)
    return _action_out(action)


class ActionTestIn(BaseModel):
    to_addr: Optional[str] = None
    to_user_id: Optional[uuid.UUID] = None    # send to this user's email (resolved server-side)


# A test send is clearly marked so it can't be mistaken for a real notification: a subject prefix + a
# footer banner. The footer uses only allowlisted tags (it is re-sanitized on the way out anyway).
_TEST_SUBJECT_PREFIX = "[Test] "
_TEST_FOOTER_HTML = (
    "<hr><p><small><strong>This is a test email.</strong> It was sent from Settings &rarr; Email to "
    "preview this template and is not a real notification. Any codes, links, and dates above are sample "
    "values.</small></p>")


@router.post("/actions/{key}/test")
async def test_action(key: str, payload: ActionTestIn, request: Request,
                      admin: User = Depends(require_interactive_admin),
                      db: Session = Depends(get_db)):
    """Send the action's email with SAMPLE token values to a chosen recipient, so an admin can preview an
    automated email through real delivery. Force-sends even a disabled optional action (it's a test), and
    marks the message as a test (subject prefix + footer). The recipient is a picked user (its email is
    resolved server-side — never trusting a client-supplied address for that user), else a typed address,
    else the admin's own email."""
    from app.core.email_actions import send_action_email
    action = db.get(EmailAction, key)
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown email action.")
    _rate_limit(admin.id, limit=30, window=60, prefix="email_action_test",
                detail="Too many test emails; please wait a moment.")
    # Recipient: a picked user (resolve its own email), else a typed address, else the admin's own.
    if payload.to_user_id is not None:
        target = db.get(User, payload.to_user_id)
        if target is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="That user was not found.")
        to_addr = (target.email or "").strip()
        to_username = target.username or "user"
        if not to_addr:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="That user has no email address on file. Pick someone else or type an address.")
    else:
        to_addr = (payload.to_addr or "").strip() or (admin.email or "").strip()
        to_username = admin.username or "admin"
    run_admins.refuse_mail_to_others(db, admin, [to_addr])
    if not _valid_address(to_addr):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Enter a valid recipient address (or set one on your admin account).")
    sample = {"link": (_vault_url() or "https://vault.example.com") + "/sample-token",
              "code": "482913", "expires": "in 24 hours"}
    try:
        send_action_email(db, key, recipient={"email": to_addr, "username": to_username},
                          action_context=sample, force=True, raise_errors=True,
                          subject_prefix=_TEST_SUBJECT_PREFIX, footer_html=_TEST_FOOTER_HTML)
    except email_send.EmailSendError as e:
        code = status.HTTP_400_BAD_REQUEST if e.category == "config" else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=code, detail=e.message)
    _audit(db, request, admin, "email_action_test_sent", action_key=key, to=to_addr)
    return {"message": f"Test email for “{action.name}” sent to {to_addr}"}


# --------------------------------------------------------------------------------------------------
# Resource folder (private admin-only images embedded in templates by UUID)
# --------------------------------------------------------------------------------------------------

_MAX_RESOURCE_BYTES = 5 * 1024 * 1024   # 5 MB per image
_MAX_RESOURCE_COUNT = 1000              # ceiling on stored images, so the folder can't grow unbounded
# Cap on the image bytes, as base64 text, that one preview shows and one message carries: bounds the memory of each.
_PREVIEW_INLINE_BUDGET = 16 * 1024 * 1024

# Content type is decided by SNIFFING the bytes, never by trusting the client's Content-Type. Only
# raster formats — deliberately NO SVG (it can carry script and would execute if a browser rendered
# the served bytes).
_IMAGE_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
)


def _sniff_image(data: bytes) -> Optional[str]:
    """Return the image content-type inferred from the magic bytes, or None if not a supported
    raster image. WebP is RIFF-container: 'RIFF'<size>'WEBP'."""
    for magic, ct in _IMAGE_MAGIC:
        if data.startswith(magic):
            return ct
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _safe_filename(name: Optional[str]) -> str:
    """Display-only filename: strip any path, drop control chars, cap length."""
    base = (name or "image").replace("\\", "/").rsplit("/", 1)[-1]
    base = _CTRL_RE.sub("", base).strip() or "image"
    return base[:255]


def _resource_out(r: EmailResource) -> dict:
    """Metadata only — never the bytes (those come from the byte-serving route)."""
    return {
        "id": str(r.id),
        "filename": r.filename,
        "content_type": r.content_type,
        "byte_size": r.byte_size,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


@router.get("/resources")
async def list_resources(db: Session = Depends(get_db)):
    # DEFER the LargeBinary `data` column: the list is metadata-only, so loading every image's bytes
    # (up to 5 MB each) into memory just to drop them would be a needless memory/DoS cost.
    rows = (db.query(EmailResource).options(defer(EmailResource.data))
            .order_by(EmailResource.created_at.desc()).all())
    return {"resources": [_resource_out(r) for r in rows]}


def _refuse_more_resources(db) -> None:
    if db.query(EmailResource.id).count() >= _MAX_RESOURCE_COUNT:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail=f"Resource limit reached ({_MAX_RESOURCE_COUNT}); delete some images first.")


@router.post("/resources", status_code=status.HTTP_201_CREATED)
async def upload_resource(request: Request, file: UploadFile = File(...),
                          admin: User = Depends(require_interactive_admin),
                          db: Session = Depends(get_db)):
    # Throttle uploads (fail-closed, per admin) so the folder can't be filled rapidly, and cap the
    # total count so it can't grow without bound. (The multipart body is buffered by Starlette
    # before this handler runs — a pre-auth over-cap body is a known app-wide characteristic shared
    # with the brand-asset uploader; bounding it before parsing is deferred to a middleware change.)
    _rate_limit(admin.id, limit=60, window=60, prefix="email_resource_upload",
                detail="Too many uploads; please wait a moment.")
    _refuse_more_resources(db)
    # read() bounds only the handler's in-memory copy; +1 lets an over-cap upload 413 cleanly.
    data = await file.read(_MAX_RESOURCE_BYTES + 1)
    if len(data) > _MAX_RESOURCE_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"Image too large (max {_MAX_RESOURCE_BYTES // (1024 * 1024)} MB).")
    if not data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The uploaded file is empty.")
    content_type = _sniff_image(data)
    if content_type is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Only PNG, JPEG, GIF, or WebP images are allowed.")
    r = EmailResource(
        filename=_safe_filename(file.filename),
        content_type=content_type,
        byte_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
        uploaded_by=admin.id,
    )
    one_at_a_time.take_until_the_end(db, one_at_a_time.SHORT_LISTS)
    _refuse_more_resources(db)                      # counted again: another may have come while this one was read
    db.add(r)
    db.commit()
    db.refresh(r, ["filename", "content_type", "byte_size", "created_at"])         # its bytes stay where they are
    _audit(db, request, admin, "email_resource_uploaded", resource_id=str(r.id),
           filename=r.filename, content_type=r.content_type, byte_size=r.byte_size)
    return _resource_out(r)


@router.get("/resources/{resource_id}")
async def get_resource_bytes(resource_id: uuid.UUID, db: Session = Depends(get_db)):
    """Serve the raw image bytes (admin-gated by the router dependency) for the editor preview.
    Content-Type is the SNIFFED type stored at upload; nosniff stops the browser guessing another."""
    picture = _load_resource(db, resource_id)
    if picture is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    content_type, data = picture
    return Response(
        content=bytes(data),
        media_type=content_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "inline",          # no filename -> no header-injection surface
            # NB: Cache-Control is set globally by the security-header middleware
            # (no-store, no-cache, must-revalidate, private), which is the right default for an
            # admin-only image, so we don't set our own here (it would be overridden anyway).
        },
    )


@router.delete("/resources/{resource_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_resource(resource_id: uuid.UUID, request: Request,
                          admin: User = Depends(require_interactive_admin),
                          db: Session = Depends(get_db)):
    r = db.get(EmailResource, resource_id, options=[defer(EmailResource.data)])
    # Under its lock too: it may have been deleted while this waited.
    if r is None or not db.query(EmailResource.id).filter(EmailResource.id == r.id).with_for_update().first():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    fn = r.filename
    db.delete(r)   # templates keep the data-resource-id; it simply stops resolving (dangling -> dropped)
    db.commit()
    _audit(db, request, admin, "email_resource_deleted", resource_id=str(resource_id), filename=fn)


# --------------------------------------------------------------------------------------------------
# Sending a template
# --------------------------------------------------------------------------------------------------

_MAX_RECIPIENTS = 100


def _valid_address(a: str) -> bool:
    """A LINEAR (no-backtracking) syntactic address check — deliberately not a regex, to avoid a
    polynomial-ReDoS on adversarial free-form input. Requires exactly one '@', a non-empty local
    part, and a dotted domain; rejects whitespace, control chars, and commas (send_message derives
    envelope RCPTs from the To header via getaddresses, which splits on commas). Real deliverability
    is decided by the SMTP server, which turns a bad address into a per-recipient error row."""
    if not a or len(a) > 254 or a.count("@") != 1:
        return False
    if _CTRL_RE.search(a) or any(c in a for c in (" ", "\t", ",")):
        return False
    local, _, domain = a.partition("@")
    return bool(local) and "." in domain and not domain.startswith(".") and not domain.endswith(".")


class SendIn(BaseModel):
    user_ids: list[uuid.UUID] = Field(default_factory=list, max_length=_MAX_RECIPIENTS)
    addresses: list[str] = Field(default_factory=list, max_length=_MAX_RECIPIENTS)


def _profile_cfg(p: EmailProfile) -> dict:
    return {"smtp_server": p.smtp_server, "smtp_port": p.smtp_port,
            "smtp_username": p.smtp_username or "", **email_send.opened_relay_password(p.smtp_password, str(p.id)),
            "from_email": p.from_email, "from_name": p.from_name or "",
            "smtp_allow_insecure_tls": bool(p.smtp_allow_insecure_tls)}


def _pictures_of(db: Session, body_html: str) -> dict:
    """The pictures the template ``body_html`` shows, by id, each read once however many people it is sent to. Refused
    (400) when one message would carry more than _PREVIEW_INLINE_BUDGET of them; none is read after that."""
    found, size = {}, 0
    for rid in email_sanitize.extract_resource_ids(email_sanitize.sanitize_email_html(body_html)):
        picture = _load_resource(db, rid)
        if picture is None:
            continue
        size += 4 * -(-len(picture[1]) // 3)        # as text in the message, a third more than the file
        if size > _PREVIEW_INLINE_BUDGET:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="The pictures in this template are larger than about "
                       f"{_PREVIEW_INLINE_BUDGET * 3 // 4 // (1024 * 1024)} MB "
                       "together. Take some out or make them smaller, then send it.")
        found[rid] = picture
    return found


def _messages_for(cfg: dict, subject: str, body_html: str, pictures: dict, recipients: list, about: dict,
                  prepared: list, errors: list):
    """The message of each of ``recipients``, made when it is asked for and not kept here: with its pictures it can be
    tens of megabytes. Whoever gets one is put into ``prepared``, whoever's cannot be made into ``errors``."""
    for rec in recipients:
        try:
            ctx = email_sanitize.token_context(recipient=rec, **about)
            html, inline = email_sanitize.render_for_send(body_html, context=ctx, load_resource=pictures.get)
            msg = email_send.build_message(
                cfg, to_addr=rec["email"], subject=email_sanitize.render_subject(subject, ctx),
                text_body=email_sanitize.render_plaintext_fallback(html), html_body=html, inline_images=inline)
        except Exception as e:  # noqa: BLE001 -- one person's message, whatever it is: the others get theirs
            if not isinstance(e, email_send.EmailSendError):        # that one is logged where it is raised
                email_send.log_send_failure("message build failed", e)
            errors.append({"recipient": rec["email"], "ok": False, "error": "message build failed"})
            continue
        prepared.append(rec)
        yield msg
        msg = None


@router.post("/templates/{template_id}/send")
async def send_template(template_id: uuid.UUID, payload: SendIn, request: Request,
                        admin: User = Depends(require_interactive_admin),
                        db: Session = Depends(get_db)):
    """Render + send a template to vault users and/or free-form addresses, one personalized message
    per recipient, images inlined as cid: parts. Refuses (and raises a security event) if the STORED
    body is hostile — the before-send tamper check."""
    _rate_limit(admin.id, limit=30, window=60, prefix="email_template_send",
                detail="Too many sends; please wait a moment.")

    t = db.get(EmailTemplate, template_id)
    if t is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found.")

    # BEFORE-SEND tamper defense: the stored body is normally already sanitized, so hostile content
    # here means the row was tampered with directly. Refuse the whole send and raise a security event.
    reasons = email_sanitize.hostile_reasons(t.body_html or "")
    if reasons:
        from app.services.security_monitor import get_security_monitor
        get_security_monitor(db).record_malicious_email_content(
            user_id=admin.id, username=admin.username, ip_address=_client_ip(request),
            surface="email_template_send", reasons=sorted(set(reasons)))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This template contains content that is not allowed and cannot be sent; re-save it first.")

    # Resolve the sending config: the template's profile (only if it has a usable server+From), else
    # the default profile. A blank/dangling profile falls through rather than erroring at send time.
    cfg = None
    if t.profile_id:
        p = db.get(EmailProfile, t.profile_id)
        if p is not None:
            candidate = _profile_cfg(p)
            if (candidate.get("smtp_server") or "").strip() and (candidate.get("from_email") or "").strip():
                cfg = candidate
    if cfg is None:
        cfg = email_send.resolve_default_config(db)
    if cfg is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="No sending profile is configured. Assign one to the template or set a default.")

    # Build the recipient list; unresolvable recipients become error rows, not failures of the batch.
    recipients: list[dict] = []
    errors: list[dict] = []
    seen_emails: set = set()
    if payload.user_ids:
        found = {u.id: u for u in db.query(User).filter(User.id.in_(payload.user_ids)).all()}
        for uid in payload.user_ids:
            u = found.get(uid)
            if u is None:
                errors.append({"recipient": str(uid), "ok": False, "error": "user not found"})
            elif not (u.email or "").strip():
                errors.append({"recipient": u.username, "ok": False, "error": "user has no email"})
            elif u.email.strip().lower() not in seen_emails:      # dedupe: one message per address
                seen_emails.add(u.email.strip().lower())
                recipients.append({"email": u.email.strip(), "username": u.username})
    for addr in payload.addresses:
        a = (addr or "").strip()
        if not _valid_address(a):
            errors.append({"recipient": a[:120], "ok": False, "error": "invalid address"})
        elif a.lower() not in seen_emails:
            seen_emails.add(a.lower())
            recipients.append({"email": a, "username": ""})
    run_admins.refuse_mail_to_others(db, admin, [rec["email"] for rec in recipients])
    if not recipients:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="No valid recipients to send to.")
    if len(recipients) > _MAX_RECIPIENTS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"Too many recipients (max {_MAX_RECIPIENTS} per send).")

    pictures = _pictures_of(db, t.body_html or "")
    prepared: list = []
    messages = _messages_for(
        cfg, t.subject, t.body_html, pictures, recipients,
        {"brand_name": _brand_name(db), "vault_url": _vault_url(),
         "sender": {"from_name": cfg.get("from_name") or "", "from_email": cfg.get("from_email") or ""}},
        prepared, errors)
    try:
        # In a worker thread: the talk with the mail server blocks, and so does making the messages, which are made one
        # at a time while they are sent. A hundred of them with their pictures would be gigabytes.
        outcomes = await run_in_threadpool(email_send.smtp_send_batch, cfg, messages)
    except email_send.EmailSendError as e:
        code = status.HTTP_400_BAD_REQUEST if e.category == "config" else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=code, detail=e.message)

    results = list(errors)
    sent = 0
    for rec, out in zip(prepared, outcomes):
        results.append({"recipient": rec["email"], "ok": out["ok"], "error": out["error"]})
        sent += 1 if out["ok"] else 0
    _audit(db, request, admin, "email_template_sent", template_id=str(t.id),
           sent=sent, failed=len(prepared) - sent, errors=len(errors),
           attempted=len(prepared), recipients=len(recipients))
    return {"template_id": str(t.id), "sent": sent, "attempted": len(prepared),
            "recipients": len(recipients), "results": results}
