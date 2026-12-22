"""The route of the card with a person's details (app/core/person_card.py holds the rule and says what is on it).

- ``GET /people/{user_id}/card``: ``{"id", "username"}``, with ``photo``, ``full_name``, ``email``, ``phone``,
  ``outside``, ``role`` and ``can`` where there is one to say. One refusal (404) whatever the reason: nobody by that
  id, an account that is gone, a person the caller is shown nowhere, a caller who may see no card. Every answer of the
  route comes no sooner than the lookup's least time (contacts.MIN_ANSWER_SECONDS), so that the time does not tell
  them apart either.
  Charged per account, before anything is read; refused (503) while the count cannot be kept. A temporary credential
  sees no card, and spends nothing of its owner's count. Nothing is written to the audit log. No answer is kept by a
  browser or a proxy: the app says so on every route but the pictures'.
"""
from __future__ import annotations

import uuid

from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import contacts, person_card, profile_photos
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["People"])


def _charge(user) -> None:
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = person_card.LIMIT
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        raise HTTPException(status_code=503, detail="Details cannot be shown just now. Try again in a minute.")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many at once. Try again in a minute.",
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})


@router.get("/people/{user_id}/card")
def person_card_of(user_id: uuid.UUID, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    """What the caller may see about the person: only the fields allowed, one refusal for everything else."""
    started = contacts.clock()
    nothing_for_them = profile_photos.temporary(current_user)
    if not nothing_for_them:
        _charge(current_user)
    try:
        answer = None if nothing_for_them else person_card.card(db, current_user, user_id)
        if answer is None:
            raise HTTPException(status_code=404, detail=person_card.NOT_FOUND)
        return answer
    finally:
        contacts.held_no_sooner(started)
