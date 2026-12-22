"""What a person has seen of What's new (app/core/whats_new.py).

    POST /users/me/whats-new   {"seen": "0.41.0"}: What's new was opened at this version, so the dot and the card go.
                               While administrator power applies, it was opened with the administrators' highlights in
                               it, which is kept beside it.
                               {"dismissed": "0.41.0"}: the dashboard's card was put away, and the dot stays.

What is new is told with GET /users/me/preferences (``whats_new``), and the versions are kept there with the account's
display preferences, so another browser of theirs knows them too. A version is kept only when this vault knows
it and it is not later than the vault's own, and a later one already kept stays: of two tabs, the later version wins.
A preference like the look of the page, not a change to the vault, so not audited.
"""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, StrictStr
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.managed_settings_router import limit_statements
from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import admin_power, whats_new
from app.core.database import get_db
from app.core.models import User, UserPreference

router = api_router(tags=["Account"])


class WhatsNewSeen(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seen: Optional[StrictStr] = None
    dismissed: Optional[StrictStr] = None


def _keep(db: Session, user_id, given: dict) -> dict:
    """Keep each version given unless a later one is kept already; answers what is kept. Locks the row it merges into
    (as PUT /users/me/preferences does) and leaves the other preferences as they are. Does not commit."""
    row = db.query(UserPreference).filter(UserPreference.user_id == user_id).with_for_update().first()
    stored = dict(row.preferences) if row is not None and isinstance(row.preferences, dict) else {}
    stored.update({key: whats_new.later(stored.get(key), version) for key, version in given.items()})
    if row is None:
        db.add(UserPreference(user_id=user_id, preferences=stored))
    else:
        row.preferences = stored          # a new dict, so the change is tracked
    return {"seen": stored.get(whats_new.SEEN), "dismissed": stored.get(whats_new.DISMISSED)}


@router.post("/users/me/whats-new")
def keep_whats_new(what: WhatsNewSeen, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Keep the version What's new was opened at (``seen``), or the one whose card was dismissed (``dismissed``)."""
    why = whats_new.refusal(current_user)
    if why:
        raise HTTPException(status_code=403, detail=why)
    given = {key: version for key, version in ((whats_new.SEEN, what.seen), (whats_new.DISMISSED, what.dismissed))
             if version is not None}
    if what.seen is not None and admin_power.acts_as_interactive_admin(current_user):
        given[whats_new.SEEN_AS_ADMINISTRATOR] = what.seen
    if not given:
        raise HTTPException(status_code=400, detail="Say which version was seen or dismissed.")
    if not all(whats_new.writable(version) for version in given.values()):
        raise HTTPException(status_code=400, detail="This vault does not know that version.")
    limit_statements(db)
    kept = _keep(db, current_user.id, given)
    try:
        db.commit()
    except IntegrityError:
        # Another request made the account's row first: keep them on it.
        db.rollback()
        limit_statements(db)
        kept = _keep(db, current_user.id, given)
        db.commit()
    return kept
