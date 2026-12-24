"""Whether a request's bearer token belongs to a session that is signed in right now.

The request-body limit (app/core/body_limit.py) gives a body larger than the anonymous limit only to
such a session, because the framework reads a body before the route authenticates anyone. A token's
signature and expiry alone are not enough for that: they also pass a logged-out or revoked session, a
deactivated or administrator-locked account, and a temporary credential that was switched off, has
finished or has run out. So this makes the checks get_current_user makes, and no others. The live sockets
(/ws/monitor) ask the same question every five seconds, all of a process's sockets at once (sessions_live, from
api_server._ws_sessions_ended), and each closes when its answer is no, so a change here also changes when live
sockets close, and is made in sessions_live too:

- the token is signed by this server, has not expired, and names an account and a session;
- the session has not been logged out (the denylist); a regular session's row exists and is not
  revoked; a temporary credential's session row is active and inside the inactivity grace, and the
  credential exists, is active, has not finished (its connection closed) and is inside its
  deactivate_at and expires_at, on a deployment that offers temporary credentials (not under
  DEPLOYMENT_PROFILE=personal);
- the account exists, is active and is not locked by an administrator (an automatic lock after wrong
  passwords never ends a session, so it does not end this either).

An answer from the database is kept for CACHE_SECONDS per session, so a burst of uploads pays for one
lookup. A session ended during that time keeps the larger limit for at most that long; its request is
still refused by the route's own authentication, which this never replaces.

caller_state() gives one of four answers: NO_CREDENTIAL (no bearer token), LIVE, ENDED (a bearer token
that is not a live session, for whatever reason) or UNKNOWN (the database could not be asked; never
cached).
"""
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

NO_CREDENTIAL = "no-credential"
LIVE = "live"
ENDED = "ended"
UNKNOWN = "unknown"

CACHE_SECONDS = 5.0
CACHE_MAX_ENTRIES = 4096


def session_claims(authorization: Optional[bytes]) -> Optional[dict]:
    """The claims of a bearer session token this server signed and that has not expired, or None.
    A token without a session is none (a second-factor pending token carries none), as for
    get_current_user."""
    token = bearer_token(authorization)
    if not token:
        return None
    try:
        from app.core.security import verify_access_token
        payload = verify_access_token(token)
    except Exception:  # noqa: BLE001 -- a broken token is no session, never a 500
        return None
    if isinstance(payload, dict) and payload.get("sub") and payload.get("session_token"):
        return payload
    return None


def bearer_token(authorization: Optional[bytes]) -> Optional[str]:
    """The token of a `Bearer` Authorization header, or None for anything else."""
    if not authorization:
        return None
    try:
        scheme, _, token = authorization.decode("latin-1").strip().partition(" ")
    except Exception:  # noqa: BLE001 -- an undecodable header carries no token
        return None
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _account_of(claims: dict) -> Optional[uuid.UUID]:
    try:
        return uuid.UUID(str(claims.get("sub")))
    except ValueError:
        return None


def session_is_live(db, claims: dict) -> bool:
    """The checks get_current_user makes, as one answer. `claims` come from session_claims."""
    from app.core.models import ActiveSession
    from app.core.session_hash_utils import hash_session_token
    from app.services.auth_service import is_token_denylisted

    session_token, user_id = claims.get("session_token"), _account_of(claims)
    if user_id is None or not session_token or is_token_denylisted(session_token):
        return False
    stored = hash_session_token(session_token)
    if not claims.get("is_temporary", False):
        row = db.query(ActiveSession.revoked).filter(ActiveSession.session_token == stored).first()
        if row is None or row[0]:
            return False
    elif not _temporary_session_stands(db, stored):
        return False
    return _account_stands(db, user_id)


def _temporary_session_stands(db, stored: str) -> bool:
    """session_is_live's checks of a temporary credential's session and of the credential."""
    from app.core import deployment_profile
    from app.core.models import ActiveSession, TemporaryCredential
    if not deployment_profile.temporary_credentials_offered():
        return False
    row = db.query(ActiveSession.last_activity, ActiveSession.temp_credential_id).filter(
        ActiveSession.session_token == stored,
        ActiveSession.is_active == True,  # noqa: E712
    ).first()
    if row is None:
        return False
    now = datetime.now(timezone.utc)
    grace = int(os.getenv("TEMP_CRED_SESSION_GRACE_MINUTES", "65"))
    last_activity = _aware(row[0])
    if last_activity is not None and last_activity < now - timedelta(minutes=grace):
        return False
    cred = db.query(TemporaryCredential.is_active, TemporaryCredential.slot_released_at,
                    TemporaryCredential.deactivate_at, TemporaryCredential.expires_at).filter(
        TemporaryCredential.id == row[1]).first()
    if cred is None or not cred[0] or cred[1] is not None:
        return False
    for limit in (cred[2], cred[3]):
        if limit is not None and now > _aware(limit):
            return False
    return True


def _account_stands(db, user_id) -> bool:
    """session_is_live's checks of the account."""
    from app.core.models import User
    from app.services.auth_service import admin_locked
    user = db.query(User.is_active, User.is_locked, User.locked_until).filter(User.id == user_id).first()
    return user is not None and bool(user.is_active) and not admin_locked(user)


# --------------------------------------------------------------------------- what runs on after the request was let in

# The most renewals one question follows. "Stay signed in" is pressed now and then, and a download asks every 15
# seconds: more than this between two questions is no person, and is answered as an ended session.
RENEWALS_FOLLOWED = 100


def stands_as(db, stored: str, user_id) -> Optional[str]:
    """The session, by its stored token, that the account's session ``stored`` stands as now, or None when it has
    ended: itself while it stands or, once "Stay signed in" has put another in its place (app/services/sign_in.py
    renew, which names it in renewed_as), that one, through as many renewals as there were.

    For what was let in with the session and is asked about again while it runs or waits: a download, an upload whose
    body has just arrived, a transfer or a change of the person's own account that waited for its turn. A renewal ends
    the old session, and the person is still signed in. Never for letting a request in: there the token of a renewed
    session stays refused. A session ended in any other way (signed out, a password changed, an administrator) names
    no other, so nothing brings it back, and a sign-out after the renewal ends the session followed here, also one
    sent with the token from before it (app/api/api_server.py _end_what_it_was_renewed_as).

    The denylist is asked before the row: a renewal commits the rows first and then lists the old token, so a session
    found listed because it was renewed already says so in its row."""
    from app.core.models import ActiveSession
    from app.services.auth_service import is_session_denylisted
    for _ in range(RENEWALS_FOLLOWED):
        listed = is_session_denylisted(stored)
        row = db.query(ActiveSession.revoked, ActiveSession.renewed_as).filter(
            ActiveSession.session_token == stored, ActiveSession.user_id == user_id).first()
        if row is None:
            return None
        if row.revoked and row.renewed_as:
            stored = row.renewed_as
            continue
        return None if listed or row.revoked else stored
    return None


def running_stands_as(db, claims: dict, stored: str) -> Optional[str]:
    """For a download under way: the session it goes on with (stands_as), or None when it has ended or its account no
    longer stands. ``stored`` is what the question before this one answered. A temporary credential's session is never
    renewed: the checks at the door, and the download counts as its use (note_use)."""
    from app.services.auth_service import is_session_denylisted
    user_id = _account_of(claims)
    if user_id is None:
        return None
    temporary = claims.get("is_temporary", False)
    if temporary:
        stands = stored if not is_session_denylisted(stored) and _temporary_session_stands(db, stored) else None
    else:
        stands = stands_as(db, stored, user_id)
    if stands is None or not _account_stands(db, user_id):
        return None
    if temporary:
        note_use(db, stands)
    return stands


# How old the last use on a session's record may be before a transfer under way writes a newer one.
USE_NOTED_SECONDS = 60.0


def note_use(db, stored: str) -> None:
    """Write that the session ``stored`` is in use now, for what runs longer than the time a session may be idle
    (TEMP_CRED_SESSION_GRACE_MINUTES): a temporary credential's download over the web, and a connection over SFTP.
    Without it the session counts as idle from its sign-in on, however busy it is: the check above refuses it, and the
    cleanup that runs every five minutes switches it off, which also ends the credential.

    Only a session still active, in one statement: one that ended a moment ago stays ended. Nothing else is
    lengthened, neither the session's own end nor the credential's. It commits ``db``. Never raises: a use that could
    not be written is written at the next question."""
    from app.core.models import ActiveSession
    now = datetime.utcnow()
    try:
        db.query(ActiveSession).filter(
            ActiveSession.session_token == stored, ActiveSession.is_active == True,  # noqa: E712
            ActiveSession.last_activity < now - timedelta(seconds=USE_NOTED_SECONDS),
        ).update({ActiveSession.last_activity: now}, synchronize_session=False)
        db.commit()
    except Exception as failed:  # noqa: BLE001 -- the transfer goes on
        db.rollback()
        from app.core.safe_log import safe_event
        safe_event("session.use-not-noted", failed)


# The most sessions sessions_live asks the database about in one statement.
SESSIONS_PER_STATEMENT = 5000


def sessions_live(db, claims_list, denylisted) -> list:
    """session_is_live for many sessions at once, with the same answer for each: the open live sockets of a process
    ask it together every five seconds (app/core/live_feed.py). Every session, its temporary credential and its
    account are read in one statement (one for each SESSIONS_PER_STATEMENT sessions); ``denylisted`` holds, for each
    claims, the denylist's answer (auth_service.denylisted_tokens, one MGET for them all). The checks are
    session_is_live's, made on the rows read; a change to one is a change to both (tests/test_live_session.py holds
    the two to the same answer in every case). A session row whose account is not the one the token names (no
    sign-in writes such a row) is asked of session_is_live on its own."""
    from app.core.models import ActiveSession, TemporaryCredential, User
    from app.core.session_hash_utils import hash_session_token
    from app.services.auth_service import admin_locked

    answers = [False] * len(claims_list)
    wanted = {}
    for i, claims in enumerate(claims_list):
        session_token = claims.get("session_token")
        try:
            user_id = uuid.UUID(str(claims.get("sub")))
        except ValueError:
            continue
        if not session_token or denylisted[i]:
            continue
        wanted.setdefault(hash_session_token(session_token), []).append((i, user_id))
    if not wanted:
        return answers

    rows = {}
    hashes = list(wanted)
    for start in range(0, len(hashes), SESSIONS_PER_STATEMENT):
        query = db.query(
            ActiveSession.session_token.label("hash"), ActiveSession.user_id.label("session_user_id"),
            ActiveSession.revoked.label("revoked"), ActiveSession.is_active.label("session_active"),
            ActiveSession.last_activity.label("last_activity"),
            TemporaryCredential.id.label("credential_id"), TemporaryCredential.is_active.label("credential_active"),
            TemporaryCredential.slot_released_at.label("slot_released_at"),
            TemporaryCredential.deactivate_at.label("deactivate_at"),
            TemporaryCredential.expires_at.label("expires_at"),
            User.id.label("account_id"), User.is_active.label("is_active"), User.is_locked.label("is_locked"),
            User.locked_until.label("locked_until"),
        ).select_from(ActiveSession).outerjoin(
            TemporaryCredential, TemporaryCredential.id == ActiveSession.temp_credential_id,
        ).outerjoin(User, User.id == ActiveSession.user_id).filter(
            ActiveSession.session_token.in_(hashes[start:start + SESSIONS_PER_STATEMENT]))
        for row in query.all():
            rows[row.hash] = row

    from app.core import deployment_profile
    # Whether the deployment offers temporary credentials (not under the personal profile): asked once for all the
    # sockets.
    temporary_closed = not deployment_profile.temporary_credentials_offered()
    now = datetime.now(timezone.utc)
    grace = int(os.getenv("TEMP_CRED_SESSION_GRACE_MINUTES", "65"))
    for key, asked in wanted.items():
        row = rows.get(key)
        for i, user_id in asked:
            claims = claims_list[i]
            if row is not None and row.session_user_id != user_id:
                answers[i] = session_is_live(db, claims)
                continue
            answers[i] = _row_is_live(row, bool(claims.get("is_temporary", False)), now, grace, admin_locked,
                                      temporary_closed)
    return answers


def _row_is_live(row, is_temporary: bool, now, grace: int, admin_locked, temporary_closed: bool) -> bool:
    """session_is_live's checks, on a row sessions_live read (None: no session row by that token).
    ``temporary_closed``: the deployment offers no temporary credential (the personal profile)."""
    if row is None:
        return False
    if not is_temporary:
        if row.revoked:
            return False
    else:
        if temporary_closed:
            return False
        # session_is_live reads only an active row: an inactive one is no row at all.
        if not row.session_active:
            return False
        last_activity = _aware(row.last_activity)
        if last_activity is not None and last_activity < now - timedelta(minutes=grace):
            return False
        if row.credential_id is None or not row.credential_active or row.slot_released_at is not None:
            return False
        for limit in (row.deactivate_at, row.expires_at):
            if limit is not None and now > _aware(limit):
                return False
    if row.account_id is None or not row.is_active or admin_locked(row):
        return False
    return True


# How long a download goes on before it asks again whether its session still stands: as long as an open download over
# SFTP does (app/sftp/sftp_server.py, SESSION_RECHECK_SECONDS).
DOWNLOAD_RECHECK_SECONDS = 15.0


class DownloadSession:
    """The session a download was asked with, for the time the download runs: whether it has ended since. A download
    is let in once, at its start, and may run for hours; an account switched off or deleted meanwhile got the rest of
    the file, however long it read, while its uploads and every other request were refused.

    A session renewed meanwhile ("Stay signed in", which a page in a call does by itself) has not ended: the download
    goes on with the session that took its place (stands_as), and ends with that one.

    Asked before each piece, and of the database at most once in DOWNLOAD_RECHECK_SECONDS, on a connection of its own
    that is given back at once: the request's own may be in the middle of something. The token's own end is not asked:
    a download may go on past it. When the database cannot say, the download goes on and asks again after the same
    time: a database that restarts must not end every download under way.

    A temporary credential's session is asked about at the first piece already: let in in its last idle minute, the
    download would find it idle at the first question, before its own use of it was written (note_use).

    ``ask(claims, stored)`` answers with the stored token of the session the download goes on with, or None. A long
    list, which has few parts and may have waited for the first, is asked about at every one: ``every`` 0."""

    def __init__(self, token: str, ask=None, clock=time.monotonic, every: float = None):
        from app.core.session_hash_utils import hash_session_token
        self._claims = session_claims(b"Bearer " + token.encode("latin-1", "replace"))
        self._stored = hash_session_token(self._claims["session_token"]) if self._claims else None
        self._ask, self._clock = ask, clock
        self._every = DOWNLOAD_RECHECK_SECONDS if every is None else every
        self._asked_at = clock()     # the route that serves the download has just asked
        if self._claims and self._claims.get("is_temporary", False):
            self._asked_at -= self._every

    def _due(self) -> bool:
        return self._clock() - self._asked_at >= self._every

    def ended(self) -> bool:
        """Whether the session has ended, where it is time to ask; else False. It waits for the database: from the
        event loop, ask ended_off_loop."""
        if not self._due():
            return False
        try:
            goes_on_with = (self._ask or _ask_for_a_download)(self._claims, self._stored) if self._claims else None
            if goes_on_with is None:
                return True
            self._stored = goes_on_with
            return False
        except Exception as failed:  # noqa: BLE001 -- the database could not say
            from app.core.safe_log import safe_event
            safe_event("download.session-check.failed", failed)
            return False
        finally:
            self._asked_at = self._clock()

    async def ended_off_loop(self) -> bool:
        if not self._due():
            return False             # nearly every piece: no thread for it
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(self.ended)

    def ended_by_an_administrator(self, db) -> bool:
        """For a download that ended() stopped: whether an administrator ended its session (the account switched off
        or locked, every session of it ended), and not the person (app/core/session_end.py). False where nothing says
        so."""
        from app.core import session_end
        return self._stored is not None and session_end.by_an_administrator(db, self._stored)


def _ask_database(claims: dict) -> bool:
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        return session_is_live(db, claims)
    finally:
        db.close()


def _ask_for_a_download(claims: dict, stored: str) -> Optional[str]:
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        return running_stands_as(db, claims, stored)
    finally:
        db.close()


class _Answers:
    """Recent answers per session, for CACHE_SECONDS. Touched only on the event loop."""

    def __init__(self, seconds=CACHE_SECONDS, max_entries=CACHE_MAX_ENTRIES, clock=time.monotonic):
        self.seconds, self.max_entries, self.clock = seconds, max_entries, clock
        self._entries = {}

    def get(self, key):
        entry = self._entries.get(key)
        if entry is None:
            return None
        answer, until = entry
        if self.clock() >= until:
            del self._entries[key]
            return None
        return answer

    def put(self, key, answer):
        if len(self._entries) >= self.max_entries:
            now = self.clock()
            for k in [k for k, (_a, until) in self._entries.items() if until <= now]:
                del self._entries[k]
            while len(self._entries) >= self.max_entries:
                del self._entries[next(iter(self._entries))]   # the oldest first
        self._entries[key] = (answer, self.clock() + self.seconds)

    def clear(self):
        self._entries.clear()

    def __len__(self):
        return len(self._entries)


answers = _Answers()


async def caller_state(authorization: Optional[bytes], ask=None) -> str:
    """NO_CREDENTIAL, LIVE, ENDED or UNKNOWN for a request's Authorization header (see the module
    docstring). `ask(claims) -> bool` runs in a worker thread; it defaults to the database."""
    if bearer_token(authorization) is None:
        return NO_CREDENTIAL
    claims = session_claims(authorization)
    if claims is None:
        return ENDED
    key = (str(claims.get("sub")), str(claims.get("session_token")), bool(claims.get("is_temporary", False)))
    cached = answers.get(key)
    if cached is not None:
        return cached
    from starlette.concurrency import run_in_threadpool
    try:
        live = await run_in_threadpool(ask or _ask_database, claims)
    except Exception:  # noqa: BLE001 -- the database could not say; never cached
        return UNKNOWN
    state = LIVE if live else ENDED
    answers.put(key, state)
    return state
