"""Why an account's sessions were ended, for the sign-in page to say.

A page whose session was ended elsewhere is refused with 401 and one sentence, the same whatever ended it. The answer
also carries one word in a header (HEADER), and the page says on its sign-in screen what the word stands for
(static/js/app.js, _whySessionEnded). A page of an earlier release does not read the header and says that the session
has ended; so does this one after an answer without it.

- OFF, LOCKED: read from the account as it is now.
- PASSWORD, SIGN_IN (a second factor or a passkey changed), EVERYWHERE (an administrator ended every session): a mark
  in the cache for the account, written once the change is committed (note) and kept for KEPT_SECONDS. It says when,
  so a session signed in since is not told of it, and which session was kept, so neither is that one later. Where a
  change ends some of the account's sessions and not the others (a passkey removed), each of them has its own mark
  (note_some).

The word is told only to whoever holds the token of a session that this server opened and has ended; nobody else
learns that an account exists, or anything about it. Best effort: without the cache the page says that the session
has ended.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Optional

from app.core import after_commit
from app.core import redis_guard
from app.core.session_hash_utils import hash_session_token

HEADER = "X-DV-Session-Ended"
PASSWORD = "password"
SIGN_IN = "sign_in"
EVERYWHERE = "everywhere"
OFF = "off"
LOCKED = "locked"
MARKED = (PASSWORD, SIGN_IN, EVERYWHERE)
KEY = "session:ended:"
KEY_OF_ONE = "session:ended:one:"
KEPT_SECONDS = 24 * 3600
_WORK = "session_end_note"
_WORK_OF_SOME = "session_end_note_some"


def _redis():
    from app.core.database import redis_client
    return redis_client


def note(db, user_id, why: str, kept: Optional[str] = None) -> None:
    """The account's sessions are ended in ``db``'s transaction because of ``why``, all but the one whose stored token
    is ``kept``. Marked once the transaction commits, and not when it rolls back."""
    if why not in MARKED:
        raise ValueError("not a reason for the end of an account's sessions")
    after_commit.later(db, _WORK, (str(user_id), json.dumps(
        {"why": why, "at": datetime.utcnow().isoformat(), "kept": kept})))


def _write(items) -> None:
    r = _redis()
    for user_id, mark in items:
        redis_guard.best_effort("session_end.note", lambda u=user_id, m=mark: r.set(KEY + u, m, ex=KEPT_SECONDS))


after_commit.handler(_WORK, _write)


def note_some(db, stored_tokens, why: str) -> None:
    """These sessions of an account, by their stored tokens, are ended in ``db``'s transaction because of ``why``, and
    its others stay: marked one by one, since a mark for the account would later speak for the others too."""
    if why not in MARKED:
        raise ValueError("not a reason for the end of an account's sessions")
    for stored in stored_tokens:
        after_commit.later(db, _WORK_OF_SOME, (stored, why))


def _write_some(items) -> None:
    r = _redis()
    for stored, why in items:
        redis_guard.best_effort("session_end.note",
                                lambda s=stored, w=why: r.set(KEY_OF_ONE + s, w, ex=KEPT_SECONDS))


after_commit.handler(_WORK_OF_SOME, _write_some)


def reason(db, session_token: str) -> Optional[str]:
    """Why the revoked session of ``session_token`` ended, or None when nothing says so. Never raises: a refusal is
    the same refusal without its reason."""
    return reason_of_stored(db, hash_session_token(session_token))


def by_an_administrator(db, stored_token: str) -> bool:
    """Whether what ended the session was an administrator's act alone: the account switched off or locked, or all its
    sessions ended. Not for a password or a second factor changed: the person does that too."""
    return reason_of_stored(db, stored_token) in (OFF, LOCKED, EVERYWHERE)


def reason_of_stored(db, stored_token: str) -> Optional[str]:
    """reason, for the session whose token is stored as ``stored_token``."""
    try:
        return _reason(db, stored_token)
    except Exception as exc:  # noqa: BLE001
        print(f"Warning: why a session ended could not be read ({type(exc).__name__})")
        return None


def _reason(db, stored_token: str) -> Optional[str]:
    from app.core.models import ActiveSession, User
    from app.services.auth_service import admin_locked
    session = (db.query(ActiveSession.user_id, ActiveSession.started_at)
               .filter(ActiveSession.session_token == stored_token).first())
    if session is None:
        return None
    account = db.query(User.is_active, User.is_locked, User.locked_until).filter(User.id == session.user_id).first()
    if account is None:
        return None
    if not account.is_active:
        return OFF
    if admin_locked(account):
        return LOCKED
    return _marked(session.user_id, session.started_at, stored_token)


def _marked(user_id: uuid.UUID, started_at, stored_token: str) -> Optional[str]:
    r = _redis()
    own = redis_guard.best_effort("session_end.reason", lambda: r.get(KEY_OF_ONE + stored_token))
    if own:
        own = own.decode() if isinstance(own, bytes) else own
        return own if own in MARKED else None
    raw = redis_guard.best_effort("session_end.reason", lambda: r.get(KEY + str(user_id)))
    if not raw:
        return None
    mark = json.loads(raw)
    if mark.get("why") not in MARKED or mark.get("kept") == stored_token:
        return None
    if started_at is None or started_at > datetime.fromisoformat(mark["at"]):
        return None
    return mark["why"]


def headers(db, session_token: str) -> Optional[dict]:
    """The refusal's header with the reason, or None."""
    why = reason(db, session_token)
    return {HEADER: why} if why else None
