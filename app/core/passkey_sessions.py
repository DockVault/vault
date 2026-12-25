"""Which passkey a sign-in was made with, so that removing the passkey ends it.

``active_sessions.passkey_id`` says it of each session, written with the session itself: the passkey's id, whether it
was the whole sign-in, came before the password or after it, or was set up to finish it; NO_PASSKEY for a sign-in
without one. A renewal ("Stay signed in") hands it to the session that takes the old one's place, and another tab of
the browser has the same session. NULL is a session of an earlier release, which wrote nothing: nobody can say what it
was made with, so it counts as made with the passkey that is removed. The password's own door over SFTP, an SSH key and
a temporary credential take no passkey, so their sessions are never among them, whatever the row says.

The id is the passkey's own on this vault (``webauthn_credentials.id``). It opens nothing and is no key.
"""
from __future__ import annotations

from typing import List, Optional

NO_PASSKEY = "none"


def write(db, session_token: Optional[str], passkey_id) -> None:
    """The session of ``session_token``, made by the password after a passkey was shown, was signed in with that passkey
    as well. In the caller's transaction, with the sign-in it completes; does not commit."""
    from app.core.models import ActiveSession
    from app.core.session_hash_utils import hash_session_token
    if session_token and passkey_id:
        db.query(ActiveSession).filter(ActiveSession.session_token == hash_session_token(session_token)).update(
            {ActiveSession.passkey_id: str(passkey_id)}, synchronize_session=False)


def still_there(db, user_id, passkey_id) -> bool:
    """Whether the passkey a sign-in under way was made with is still the account's: neither removed by its owner nor by
    an administrator. Asked in the account's turn, where a passkey is removed."""
    import uuid
    from app.core.models import WebAuthnCredential
    try:
        wanted = uuid.UUID(str(passkey_id))
    except ValueError:
        return False
    return db.query(WebAuthnCredential.id).filter(
        WebAuthnCredential.id == wanted, WebAuthnCredential.user_id == user_id,
        WebAuthnCredential.retired_at.is_(None)).first() is not None


def _web_sessions(db, user_id, kept: Optional[str]) -> list:
    """The account's own sessions on the web that were not ended, but for the one stored as ``kept``."""
    from app.core.models import ActiveSession
    from app.services.auth_service import AuthService
    rows = db.query(ActiveSession).filter(ActiveSession.user_id == user_id, ActiveSession.revoked.is_(False),
                                          ActiveSession.temp_credential_id.is_(None)).all()
    return [row for row in rows if row.session_token != kept and row.channel != AuthService.SFTP]


def made_with(db, user_id, passkey_id, *, kept: Optional[str]) -> List:
    """The sessions that end when the passkey ``passkey_id`` is removed: those made with it, and those that do not say
    what they were made with. ``kept``: the stored token of the session its owner removes it in, which stays."""
    return [row for row in _web_sessions(db, user_id, kept) if row.passkey_id in (str(passkey_id), None)]


def any_that_does_not_say(db, user_id, *, kept: Optional[str]) -> bool:
    """Whether the account is signed in elsewhere from before the vault wrote down with which passkey: told before a
    passkey is removed, since those sign-ins end with any of them."""
    from datetime import datetime
    now = datetime.utcnow()
    return any(row.passkey_id is None and (row.expires_at is None or row.expires_at > now)
               for row in _web_sessions(db, user_id, kept))
