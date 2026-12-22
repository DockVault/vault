"""The search box at the top of the web app (app/core/search.py): GET /search.

Refused (403) for a temporary credential, a temporary administrator, and an account neither the chat nor secure rooms
serve. Charged as the chat's people search is, before anything is read: per account on the chat's search limit (the
same count, so the box and the chat's own search share it), refused past it (429) and while the limiter cannot be
reached (503). A name typed for people is charged on the lookup's limits too, per account and per address, when the
chat's search would look anyone up for it (search.people_would_look); past those, or while the limiter cannot answer
for them, the answer leaves people out and says so (``people_limited``) and still names the caller's channels, which
look nobody up. Every answer of the route itself comes no sooner than the lookup's least time, found or not (a
missing or refused session is answered before the route runs). The reading and the opening of titles run off the
event loop. Nothing is written to the audit log.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import search as search_core
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Search"])

UNAVAILABLE = "Search is temporarily unavailable."


@router.get("/search")
async def search(request: Request, q: str = Query(""),
                 current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What the caller may find for ``q``: ``{"people": [{"id", "username", "contact"}], "channels": [{"id",
    "room_id", "title", "room", "internal_only", "closed"}], "people_limited": bool, "channels_limited": bool}``.
    People as the chat's people search finds them, for someone the chat serves; channels of the caller's own secure
    rooms, for someone the rooms serve. ``people_limited``: the lookup's limits left people out of this answer;
    ``channels_limited``: the search opened as many channel titles as one search may (search_core.MOST_OPENED) with
    more left, so a longer text may find more. An empty ``q`` finds nothing."""
    from app.api.chat_router import _charge
    from app.core import chat, contacts
    started = contacts.clock()
    try:
        why = search_core.refusal(current_user)
        if why:
            raise HTTPException(status_code=403, detail=why)
        try:
            _charge(current_user, chat.SEARCH_LIMIT)
        except HTTPException as exc:
            if exc.status_code != 503:
                raise
            raise HTTPException(status_code=503, detail=UNAVAILABLE, headers=exc.headers) from None
        # The longest text searched is MAX_TEXT characters: the rest is ignored, not refused.
        text = (q or "").strip()[:search_core.MAX_TEXT]
        people = []
        limited = False
        if search_core.people_refusal(current_user) is None and search_core.people_would_look(db, text):
            # A name typed is a lookup of a person: where it may find a stranger, charged to the caller's address
            # too, as the chat's own search is (search_core.charges_lookup).
            if search_core.strangers_looked_up(db, current_user):
                from app.api.api_server import _charge_lookup
                try:
                    _charge_lookup(current_user, request)
                except HTTPException as exc:
                    if exc.status_code not in (429, 503):
                        raise
                    limited = True
            if not limited:
                people = await run_in_threadpool(chat.search_people, db, current_user, text)
        channels, cut = await run_in_threadpool(search_core.find_channels, db, current_user, text)
        return {"people": people, "channels": channels, "people_limited": limited, "channels_limited": cut}
    finally:
        # Answered no sooner than the lookup's least time, found or not, refused or not.
        await contacts.answer_no_sooner(started)
