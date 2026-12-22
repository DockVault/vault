"""The routes of profile photos (app/core/profile_photos.py).

- ``GET /account/photo``: whether photos are turned on, the version of the caller's own, and what one may be.
- ``PUT /account/photo``: the caller's new photo, the PNG itself as the body (256 by 256; app/core/photo_png.py checks
  it and writes the one that is kept). Recorded.
- ``DELETE /account/photo``: remove the caller's own, also while photos are turned off. Recorded.
- ``GET /people/{user_id}/photo/{version}``: the picture, to a signed-in person who was given that version beside the
  person's name. The browser keeps it for a day, then asks: 304 while the answer is still yes.
- ``DELETE /users/{user_id}/photo``: an administrator removes one person's photo. Recorded.

A temporary credential is refused all of them.
"""
from __future__ import annotations

import uuid

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from app.api.route import api_router
from app.api.user_management_api import get_current_user, require_interactive_admin, require_step_up
from app.core import photo_png
from app.core import profile_photo_settings
from app.core import profile_photos
from app.core.database import get_db
from app.core.endpoint_permissions import require_endpoint_permission
from app.core.models import User
from app.core.response_hash_utils import check_if_none_match

router = api_router(tags=["Profile photos"])

# Private: no cache between the vault and the person may keep a photo. The browser may, for a day without asking: a
# question for each person at each page load made a page of a hundred people a second slower. After the day it asks,
# and is told 304 without the picture, or refused. Its address changes with the photo, so a kept picture is never an
# old one, and it is had only by its address. The browser keeps it after a sign-out, after the photo is removed and
# after photos are turned off: the page then asks for that address no more.
PICTURE_HEADERS = {
    "Cache-Control": "private, max-age=86400",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _own_session(user) -> None:
    if profile_photos.temporary(user):
        raise HTTPException(status_code=403, detail=profile_photos.NOT_FOR_TEMPORARY)


def _charge(user) -> None:
    """Per account, failing closed while the limiter cannot be reached."""
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = profile_photos.CHANGE_LIMIT
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail="Photos cannot be changed just now. Try again in a minute.")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many changes; try again in a few minutes.",
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


def _audit(db, request, user, action: str, *, target=None) -> None:
    from app.api.api_server import get_client_ip
    from app.services.audit_logger import AuditLogger
    who = target if target is not None else user
    details = {"target_username": target.username} if target is not None else {}
    try:
        AuditLogger(db).log_action(action=action, status="success", user=user, ip_address=get_client_ip(request),
                                   resource_type="user", resource_id=str(who.id), details=details)
    except Exception:  # noqa: BLE001 -- the change stands without its row
        db.rollback()


def _state(db, user_id) -> dict:
    """``user_id``, never the account's row: after a change is recorded, that row is read again from the database, where
    an account deleted meanwhile is no more."""
    return {"enabled": profile_photo_settings.enabled(), "photo": profile_photos.own(db, user_id),
            "size": photo_png.SIZE, "max_bytes": photo_png.MAX_STORED_BYTES}


def _refuse_a_deleted_account(db, user_id) -> None:
    """The answer the next request of an account deleted meanwhile gets."""
    if db.query(User.id).filter(User.id == user_id).first() is None:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials") from None


async def _body(request: Request, current_user: User = Depends(get_current_user)) -> bytes:
    """The request's bytes, read once the caller is known, and never more than a photo may be (app/core/body_limit.py
    has counted them already; this is the route's own word)."""
    _own_session(current_user)
    raw = await request.body()
    if len(raw) > photo_png.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=photo_png.TOO_LARGE)
    return raw


@router.get("/account/photo")
def my_photo(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _own_session(current_user)
    return JSONResponse(_state(db, current_user.id), headers={"Cache-Control": "no-store"})


@router.put("/account/photo", openapi_extra={"requestBody": {"required": True, "content": {
    "image/png": {"schema": {"type": "string", "format": "binary"}}}}})
def set_my_photo(request: Request, raw: bytes = Depends(_body), current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    _own_session(current_user)
    if not profile_photo_settings.enabled():
        raise HTTPException(status_code=403, detail=profile_photos.TURNED_OFF)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "image/png":
        raise HTTPException(status_code=415, detail="Send the photo as a PNG picture.")
    _charge(current_user)
    user_id = current_user.id
    for _again in range(3):
        try:
            profile_photos.put(db, user_id, raw)
            db.commit()
            break
        except photo_png.PhotoRefused as exc:
            db.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except (IntegrityError, StaleDataError):
            # Another request made the row first, or took it away meanwhile: this photo is put in its place. Or the
            # account itself was deleted.
            db.rollback()
            _refuse_a_deleted_account(db, user_id)
    else:
        raise HTTPException(status_code=409, detail="Your photo was being changed elsewhere. Try again.")
    _audit(db, request, current_user, "profile_photo_set")
    state = _state(db, user_id)
    if state["photo"] is None:                  # deleted since it was saved, and the photo with it
        _refuse_a_deleted_account(db, user_id)
    return state


@router.delete("/account/photo")
def remove_my_photo(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Allowed while photos are turned off too: a person may always take their own away."""
    _own_session(current_user)
    _charge(current_user)
    user_id = current_user.id
    removed = profile_photos.remove(db, user_id)
    db.commit()
    if removed:
        _audit(db, request, current_user, "profile_photo_removed")
    return _state(db, user_id)


@router.get("/people/{user_id}/photo/{version}")
def person_photo(user_id: uuid.UUID, version: str, request: Request, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """Whether this caller is given the picture is settled first, and the same way for both answers: a 304 says no
    less than the picture itself. The version is new with every photo, so it is the ETag."""
    if not profile_photos.given(db, current_user, user_id, version):
        raise HTTPException(status_code=404, detail="Not found")
    headers = {**PICTURE_HEADERS, "ETag": f'"{version}"'}
    if check_if_none_match(request, version):
        return Response(status_code=304, headers=headers)
    png = profile_photos.picture(db, current_user, user_id, version)
    if png is None:                                             # changed or removed since the line above
        raise HTTPException(status_code=404, detail="Not found")
    return Response(content=png, media_type="image/png", headers=headers)


@router.delete("/users/{user_id}/photo")
@require_endpoint_permission("USER_MANAGE")
@require_step_up("admin.user.manage")
async def remove_photo_of(user_id: uuid.UUID, request: Request,
                          current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """Remove one person's photo, whatever the switch. They may add another; to stop that, turn photos off."""
    from app.api.api_server import _refuse_change_above_caller
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    _refuse_change_above_caller(db, current_user, target, what="profile_photo_removed")
    if not profile_photos.remove(db, target.id):
        db.rollback()
        raise HTTPException(status_code=404, detail="This person has no photo.")
    db.commit()
    _audit(db, request, current_user, "profile_photo_admin_removed", target=target)
    return {"status": "removed"}
