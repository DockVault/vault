"""The media server for group calls, on Settings, Chats and rooms: which one there is, one entered here
(app/core/media_elsewhere.py), and a test of it (app/core/media_check.py)."""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import chat_settings, media_elsewhere, media_server
from app.core.database import get_db
from app.core.models import User

router = api_router()

# Tests an administrator may ask for: (limit, seconds, prefix). Each opens a room at the media server.
TEST_LIMIT = (10, 60, "rate_limit:call_media_test")
SET_BY_DEPLOYMENT = "The media server is set by this deployment (.env) and cannot be changed here."


class MediaServerEntry(BaseModel):
    """One entry. Without ``secret`` the saved one stays, for the same address and key."""
    url: str = Field(max_length=media_elsewhere.MAX_URL)
    key: str = Field(max_length=media_elsewhere.MAX_KEY)
    secret: Optional[str] = Field(default=None, max_length=media_elsewhere.MAX_SECRET)


def _shown(db) -> dict:
    """What the page shows; never the secret."""
    if media_server.given():
        at = media_server.server()
        return {"from": "deployment", "ready": at is not None, "beside": at is not None and not at.tls,
                "address": media_elsewhere.address_of(at.host, at.port) if at is not None and at.tls else None,
                "key": None}
    entry = media_elsewhere.saved(db)
    if entry is None:
        return {"from": None, "ready": False, "beside": False, "address": None, "key": None}
    return {"from": "page", "ready": media_server.server() is not None, "beside": False,
            "address": media_elsewhere.address_of(entry["host"], entry["port"]), "key": entry["key"]}


def _may_change(db, user, request, body: Optional[MediaServerEntry] = None) -> None:
    """Refuse what cannot be done before anybody is asked for a password."""
    from app.api import api_server as api
    if media_server.given():
        raise HTTPException(status_code=409, detail=SET_BY_DEPLOYMENT)
    if body is not None:
        try:
            media_elsewhere.checked(db, body.url, body.key, body.secret)
        except media_elsewhere.Refused as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    api._enforce_step_up(db, user, request, chat_settings.STEP_UP)


def _record_change(db, user, request, details: dict) -> None:
    from app.api import api_server as api
    from app.services.audit_logger import AuditLogger
    AuditLogger(db).log_action(action="call_media_server_changed", status="success", user=user,
                               ip_address=api.get_client_ip(request), details=details)


def _record_test(db, user, request, passed: bool) -> None:
    from app.api import api_server as api
    from app.services.audit_logger import AuditLogger
    AuditLogger(db).log_action(action="call_media_server_tested", status="success" if passed else "failure", user=user,
                               ip_address=api.get_client_ip(request), details={"passed": passed})


def _follow() -> None:
    from app.api.media_passage_router import WATCH
    media_elsewhere.refresh()
    WATCH.server_changed()


@router.get("/admin/calls/media-server")
def media_server_shown(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """Which media server group calls go through."""
    return _shown(db)


@router.put("/admin/calls/media-server")
def media_server_entered(body: MediaServerEntry, request: Request,
                         current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """Enter a media server that runs elsewhere. Asks the step-up of the chat settings."""
    _may_change(db, current_user, request, body)
    try:
        changed = media_elsewhere.save(db, body.url, body.key, body.secret)
    except media_elsewhere.Refused as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from None
    db.commit()
    _record_change(db, current_user, request, changed)
    _follow()
    return _shown(db)


@router.delete("/admin/calls/media-server")
def media_server_removed(request: Request, current_user: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db)):
    """Forget the media server entered here. Calls that went through it go on between the browsers, as far as those
    hold them."""
    _may_change(db, current_user, request)
    before = media_elsewhere.forget(db)
    db.commit()
    if before is not None:
        _record_change(db, current_user, request, {"media_server": None, "media_server_before": before})
    _follow()
    return _shown(db)


@router.post("/admin/calls/media-server/test")
def media_server_tested(request: Request, current_user: User = Depends(require_interactive_admin),
                        db: Session = Depends(get_db)):
    """Test the media server in use. Asks no step-up: a test is how an administrator finds out."""
    from app.api.chat_router import _charge
    from app.core import media_check
    _charge(current_user, TEST_LIMIT)
    if not media_server.given():
        media_elsewhere.refresh()
    db.rollback()                                   # nothing is held while the media server is asked
    found = media_check.run(media_server.server())
    _record_test(db, current_user, request, found["ok"])
    return found
