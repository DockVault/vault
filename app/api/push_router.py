"""The routes of notices through the browsers' push services (app/core/push_notices.py), for signed-in people.

- ``GET /push/config``: whether this account may turn notices on here, the vault's public key for the browser's
  subscription, whether names are hidden, and how long after a sign-in its devices get notices. Never an address.
- ``POST /push/subscriptions``: turn notices on for this browser, in this sign-in (the browser's push address and
  keys). Recorded in the audit log, without the address.
- ``POST /push/unsubscribe``: turn them off for this browser. Recorded.
- ``PUT /push/settings``: hide the names in this person's notices, on all their devices.
- ``POST /push/here``: a page in front of the person, or no longer (a hint kept in the cache, never shown).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import push_notices
from app.core import web_push
from app.core.push_notices import ADDED_ACTION, REMOVED_ACTION
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Notices"])


class Keys(BaseModel):
    p256dh: str = Field(..., max_length=128)
    auth: str = Field(..., max_length=64)


class SubscriptionIn(BaseModel):
    endpoint: str = Field(..., max_length=web_push.MAX_ENDPOINT_LENGTH)
    keys: Keys
    # The browser's worker closes notices when told to (push_notices.closes_quietly). A page of an earlier release
    # does not say, and is not told.
    closes: bool = False


class EndpointIn(BaseModel):
    endpoint: str = Field(..., max_length=web_push.MAX_ENDPOINT_LENGTH)


class SettingsIn(BaseModel):
    hide_names: bool


class HereIn(BaseModel):
    page: str = Field(..., min_length=8, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    here: bool


def _charge(user, limits) -> None:
    """Per account, failing closed while the limiter cannot be reached."""
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = limits
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail="Notices are temporarily unavailable.")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many requests; please slow down.",
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


def _refused(user) -> None:
    why = push_notices.refusal(user)
    if why:
        raise HTTPException(status_code=403, detail=why)


def _audit(db, request, user, action: str) -> None:
    try:
        from app.api.api_server import get_client_ip
        from app.services.audit_logger import AuditLogger
        AuditLogger(db).log_action(action=action, status="success", user=user, ip_address=get_client_ip(request),
                                   resource_type="push", details={})
    except Exception:  # noqa: BLE001 -- the change stands without its row
        pass


def _token_payload(request) -> dict:
    from app.core.security import verify_access_token
    from app.core.session_cookie import token_of
    # The token of the request as it was admitted: a script's Authorization header, or the web app's session cookie.
    token = token_of(request)[0] or ""
    return verify_access_token(token) or {}


def _session_row(db, user, payload):
    """The session row of this request's token (None when it has none)."""
    from app.core.models import ActiveSession
    from app.core.session_hash_utils import hash_session_token
    session_token = getattr(user, "_session_token", None) or payload.get("session_token")
    if not session_token:
        return None
    return db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(session_token)).first()


def _renewal_limit(db):
    from app.api.api_server import _session_renewal_limit
    return _session_renewal_limit(db)


def _session_and_until(db, request, user):
    """The session row of this request's token, the end of that token, the sign-in's renewal limit (when the
    person signed in, ``auth_time``, plus the limit the administrator set), and until when the device is reminded of
    events (push_notices.reminded_until). Until the token's end the device's notices
    may name people (a renewal moves it to the new token's end: push_notices.carry); after it the sign-in has ended,
    and they name nobody until the renewal limit; after that, nothing is sent."""
    payload = _token_payload(request)
    if not (getattr(user, "_session_token", None) or payload.get("session_token")):
        raise HTTPException(status_code=401, detail="This session has ended.")
    row = _session_row(db, user, payload)
    try:
        ends = int(payload.get("exp"))
        signed_in = int(payload.get("auth_time") or payload.get("iat"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="This session has ended.") from None
    began = datetime.fromtimestamp(signed_in, tz=timezone.utc)
    limit = began + _renewal_limit(db)
    return (row, datetime.fromtimestamp(ends, tz=timezone.utc).replace(tzinfo=None),
            limit.replace(tzinfo=None), push_notices.reminded_until(began, limit))


def _reminders_for(user) -> Optional[str]:
    from app.core import calendar, calendar_reminders
    if not calendar_reminders.on() or calendar.refusal(user) is not None:
        return None
    return push_notices.kept_words(timedelta(days=push_notices.REMINDER_DAYS))


@router.get("/push/config")
def push_config(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    why = push_notices.refusal(current_user)
    out = {"available": why is None, "reason": why, "here_every": push_notices.HERE_EVERY}
    if why is None:
        out["key"] = web_push.application_server_key()
        # How long after a sign-in its devices get notices, for the dialog to say (the renewal limit).
        out["kept_for"] = push_notices.kept_words(_renewal_limit(db))
        # Whether they are reminded of events there too, and how long after a sign-in.
        out["reminders_for"] = _reminders_for(current_user)
        # "This device": the browser of this sign-in, whose push address the page never has to send to be known.
        row = _session_row(db, current_user, _token_payload(request))
        session_id = row.id if row is not None else None
        out.update(push_notices.state(db, current_user, session_id=session_id))
        # The key of this browser's call tags, for its own page alone (push_notices.page_call_tag_key).
        device = push_notices.device_of_session(db, current_user, session_id)
        out["call_tag_key"] = push_notices.page_call_tag_key(device) if device is not None else None
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@router.post("/push/subscriptions")
def push_subscribe(body: SubscriptionIn, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    _refused(current_user)
    _charge(current_user, push_notices.CHANGE_LIMIT)
    row, until, kept_until, reminders_until = _session_and_until(db, request, current_user)
    from app.core.models import ActiveSession, PushSubscription
    if row is not None:
        # Read again under its lock, as a renewal reads it (app/services/sign_in.py): a renewal, or a revocation, that
        # committed since is seen, and the device is refused (the page subscribes again with its new token) rather
        # than kept on a session that no longer sends; one that starts meanwhile waits and then carries the device.
        row = (db.query(ActiveSession).filter(ActiveSession.id == row.id)
               .populate_existing().with_for_update().first())
    known = db.query(PushSubscription.id).filter(PushSubscription.user_id == current_user.id,
                                                 PushSubscription.endpoint == body.endpoint).first()
    try:
        device = push_notices.subscribe(db, current_user, row, endpoint=body.endpoint, p256dh=body.keys.p256dh,
                                        auth=body.keys.auth,
                                        second_factor=bool(getattr(current_user, "_mfa_at", None)), until=until,
                                        kept_until=kept_until, reminders_until=reminders_until)
    except push_notices.PushError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    device_id = device.id
    db.commit()
    push_notices.closes_quietly(device_id, body.closes, kept_until)
    if known is None:
        _audit(db, request, current_user, ADDED_ACTION)
    out = push_notices.state(db, current_user, body.endpoint)
    # The key of this browser's call tags, for its own page alone (push_notices.page_call_tag_key).
    out["call_tag_key"] = push_notices.page_call_tag_key(device_id)
    return out


@router.post("/push/unsubscribe")
def push_unsubscribe(body: EndpointIn, request: Request, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """Turn notices off for this browser. Allowed while the administrator's switch is off too."""
    _charge(current_user, push_notices.CHANGE_LIMIT)
    removed = push_notices.forget_endpoint(db, current_user, body.endpoint)
    db.commit()
    if removed:
        _audit(db, request, current_user, REMOVED_ACTION)
    return push_notices.state(db, current_user)


@router.put("/push/settings")
def push_settings_put(body: SettingsIn, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    _refused(current_user)
    _charge(current_user, push_notices.CHANGE_LIMIT)
    try:
        push_notices.set_hide_names(db, current_user, body.hide_names)
        db.commit()
    except IntegrityError:
        # Another request made the person's preferences row first: keep the choice on it.
        db.rollback()
        push_notices.set_hide_names(db, current_user, body.hide_names)
        db.commit()
    return push_notices.state(db, current_user)


@router.post("/push/here")
def push_here(body: HereIn, current_user: User = Depends(get_current_user)):
    """A page of this person is in front of them (``here``) or no longer. Nothing is stored but a mark in the cache
    that expires."""
    if getattr(current_user, "_is_temp_session", False):
        return {"ok": False}
    _charge(current_user, push_notices.HERE_LIMIT)
    push_notices.mark_here(current_user.id, body.page, body.here)
    return {"ok": True}
