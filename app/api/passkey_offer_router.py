"""The offer of a passkey after a sign-in with a password (app/core/passkey_offer.py).

    POST /users/me/passkeys/offer   the page asks once, right after a sign-in: {"offer": false}, or {"offer": true,
                                    "ticket": "...", "origin": "https://..."}: the ticket stands in for the password
                                    at the registration, and a passkey can be made at that address alone.
    PUT /users/me/passkeys/offer    what became of the card. {"became": "shown", "ticket": "..."}: it is on the screen,
                                    which counts as "Not now" until something is pressed. {"became": "later"}: "Not
                                    now". {"became": "never"}: "Don't ask again".

The passkey itself is made at the routes every passkey is made at, with the audit row and the notice they write. An
answer is kept with the account's display preferences, so it holds on the person's other devices, and like them it is
not audited.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.managed_settings_router import limit_statements
from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import passkey_offer, public_url, webauthn_challenges
from app.core.database import get_db
from app.core.models import User, UserPreference
from app.core.security import verify_access_token

log = logging.getLogger(__name__)
router = api_router(tags=["Account"])
NOTHING = {"offer": False}


class WhatBecameOfTheOffer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    became: Literal["shown", "later", "never"]
    ticket: Optional[str] = Field(default=None, max_length=128)


def _today():
    return datetime.now(timezone.utc).date()


def _claims(request) -> dict:
    from app.core.session_cookie import token_of
    token = token_of(request)[0]
    return (verify_access_token(token) if token else None) or {}


def _answered(db: Session, user_id) -> Optional[str]:
    row = db.query(UserPreference).filter(UserPreference.user_id == user_id).first()
    stored = row.preferences if row is not None and isinstance(row.preferences, dict) else {}
    return stored.get(passkey_offer.PREFERENCE)


@router.post("/users/me/passkeys/offer")
def offer_a_passkey(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Whether to offer the caller a passkey, asked once by the page of a sign-in that just ended, and the ticket for
    it. The answer never says why there is none."""
    from app.api import api_server as api
    claims = _claims(request)
    if (not passkey_offer.fresh_from_the_password(claims, time.time())
            or not passkey_offer.for_account(db, current_user)
            or not passkey_offer.due(_answered(db, current_user.id), _today())
            or len(api._passkeys_of(db, current_user.id)) >= api.PASSKEY_LIMIT):
        return NOTHING
    session_hash = api._current_session_hash(request)
    if not session_hash:
        return NOTHING
    try:
        if not passkey_offer.first_ask(claims["sign_in_id"]):
            return NOTHING
        return {"offer": True, "origin": public_url.expected_origin(),
                "ticket": passkey_offer.give(current_user.id, session_hash)}
    except webauthn_challenges.Unavailable:
        return NOTHING


@router.put("/users/me/passkeys/offer")
def what_became_of_the_offer(what: WhatBecameOfTheOffer, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
    """The card is on the screen (its ticket ends sooner from here), or the person put it away. Left standing it counts
    as put off: nobody finds it there at every sign-in."""
    if getattr(current_user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="Temporary credentials cannot manage passkeys.")
    if what.became == "shown":
        try:
            passkey_offer.shown(what.ticket)
        except webauthn_challenges.Unavailable:
            log.info("passkey offer: the card's ticket keeps its first end, the store cannot be reached")
    limit_statements(db)
    kept = _keep(db, current_user.id, what.became)
    try:
        db.commit()
    except IntegrityError:
        # Another request made the account's row first: keep the answer on it.
        db.rollback()
        limit_statements(db)
        kept = _keep(db, current_user.id, what.became)
        db.commit()
    return {"kept": kept}


def taken(db: Session, user_id) -> None:
    """A passkey was made that signs its owner in alone: what they put off is over, and their other devices are offered
    one. "Don't ask again" stays. Best effort: the passkey is stored, whatever becomes of this."""
    try:
        limit_statements(db)
        row = db.query(UserPreference).filter(UserPreference.user_id == user_id).with_for_update().first()
        stored = dict(row.preferences) if row is not None and isinstance(row.preferences, dict) else {}
        if stored.pop(passkey_offer.PREFERENCE, passkey_offer.NEVER) != passkey_offer.NEVER:
            row.preferences = stored
        db.commit()
    except Exception:      # noqa: BLE001
        db.rollback()
        log.warning("passkey offer: what the person had put off could not be taken away")


def _keep(db: Session, user_id, answer: str) -> str:
    """Keep the person's answer. Locks the row it merges into (as PUT /users/me/preferences does) and leaves the other
    preferences as they are. Does not commit."""
    row = db.query(UserPreference).filter(UserPreference.user_id == user_id).with_for_update().first()
    stored = dict(row.preferences) if row is not None and isinstance(row.preferences, dict) else {}
    before = stored.get(passkey_offer.PREFERENCE)
    stored[passkey_offer.PREFERENCE] = (passkey_offer.NEVER if answer == passkey_offer.NEVER
                                        else passkey_offer.after_not_now(before, _today()))
    if row is None:
        db.add(UserPreference(user_id=user_id, preferences=stored))
    else:
        row.preferences = stored          # a new dict, so the change is tracked
    return stored[passkey_offer.PREFERENCE]
