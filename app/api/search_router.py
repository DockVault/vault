"""The search box at the top of the web app (app/core/search.py): GET /search.

Refused (403) for a temporary credential, a temporary administrator, and an account neither the chat nor secure rooms
serve. Charged as the chat's people search is, before anything is read: per account on the chat's search limit (the
same count, so the box and the chat's own search share it), and a name typed for people per account and per address
on the lookup's limits; refused past either (429) and while the limiter cannot be reached (503). Answered no sooner
than the lookup's least time, found or not. Nothing is written to the audit log.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.user_management_api import get_current_user
from app.core import search as search_core
from app.core.database import get_db
from app.core.models import User

router = APIRouter(tags=["Search"])


@router.get("/search")
async def search(request: Request, q: str = Query("", max_length=search_core.MAX_TEXT),
                 current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What the caller may find for ``q``: ``{"people": [{"id", "username", "contact"}], "channels": [{"id",
    "room_id", "title", "room", "internal_only", "closed"}]}``. People as the chat's people search finds them, for
    someone the chat serves; channels of the caller's own secure rooms, for someone the rooms serve. An empty ``q``
    finds nothing."""
    from app.api.chat_router import _charge
    from app.core import chat, contacts
    started = contacts.clock()
    try:
        why = search_core.refusal(current_user)
        if why:
            raise HTTPException(status_code=403, detail=why)
        _charge(current_user, chat.SEARCH_LIMIT)
        text = (q or "").strip()
        people = []
        if text and search_core.people_refusal(current_user) is None:
            # A name typed is a lookup of a person: charged to the caller's address too, as the chat's search is.
            from app.api.api_server import _charge_lookup
            _charge_lookup(current_user, request)
            people = chat.search_people(db, current_user, text)
        return {"people": people, "channels": search_core.channels(db, current_user, text)}
    finally:
        # Answered no sooner than the lookup's least time, found or not, refused or not.
        await contacts.answer_no_sooner(started)
