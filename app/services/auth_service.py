"""
Authentication service for managing users, sessions, and temporary credentials.
Implements secure authentication flows and session management.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
import uuid
import time
import functools

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value
from sqlalchemy import and_, or_, case, func, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from fastapi import HTTPException, status
from app.core.admin_power import acts_as_admin
from app.core.models import (
    User, TemporaryCredential, ActiveSession, AuditLog,
    RateLimitRecord, RoleEnum, Vault
)
from app.core.security import (
    hash_password, verify_password, generate_temporary_credentials,
    verify_temporary_credential, generate_session_token, vault_password_fingerprint
)
from app.core.email_identity import email_in_use, normalize_email, find_user_by_email_as_typed
from app.core.username_identity import find_user_by_username, folded
from app.core.session_hash_utils import hash_session_token
from app.core.database import redis_client, get_db_context
from app.core.safe_log import safe_event
from app.core.config import settings
from app.core import (passkey_sessions, password_rehash, rate_limit_settings, sign_in_lockout, stand_in_hashes,
                      surfaces, vault_attempt_throttle)
from app.core.temp_cred_slot import outstanding_conditions


# --- Best-effort cache guard: read-through, with a PRIVATE failure memory ----------------------
# The auth path's best-effort session-cache writes and the per-request denylist read skip the Redis
# socket while the rate limiter's breaker is open — an outage the limiter has already seen on its own
# calls — so they pay one stall per cooldown instead of one per call. They ALSO keep this private
# failure memory: for the rare case where an outage begins AFTER the limiter's read but before a
# later cache op, the first such op stalls once, opens this memory, and the rest of the cooldown
# skips. What they must never do is write the limiter's breaker (_cb_record_failure /
# _cb_record_success): its threshold is 1, so a single transient cache-write error on a healthy
# Redis would open the shared breaker and fail EVERY fail-open caller (the general-API limiter) open
# for the cooldown, widening the fail-open trigger surface past the released baseline; and a cache
# success could CLOSE a breaker the limiter opened, costing the limiter a fresh stall. So failures
# land here, and the limiter's breaker is only ever read.
# The read-through cache guard now lives in app.core.redis_guard, shared with every other on-loop
# Redis touch (the activity feed, the OTP store's health read, etc.) so the whole cohort has ONE
# private failure memory: the first best-effort failure anywhere makes the rest skip. These names are
# kept as thin delegations so the auth-path call sites and their tests are unchanged. The limiter's
# breaker no longer lapses on a timer (a background probe heals it), so the old "one stall per
# cooldown" note is gone: while the breaker is open every guarded site skips, and the outage costs
# one discovery stall in total.
def _cache_guard_is_open(now: float) -> bool:
    """True while the guard is open: the limiter's breaker is open OR the shared private memory is
    inside its cooldown. Consumers that read this skip their Redis socket while it is True."""
    from app.core import redis_guard
    return redis_guard.guard_is_open(now)


def _cache_guard_private_open(now: float) -> bool:
    """The guard's PRIVATE failure memory ONLY, ignoring the limiter's breaker. For a best-effort op
    that must fire even when the limiter merely blipped — a session force-close must not be suppressed
    because the limiter's breaker opened — yet must still skip repeated stalls during a real cache
    outage (one stall per cooldown, not one per revoked session)."""
    from app.core import redis_guard
    return redis_guard.guard_private_open(now)


def _cache_guard_record_failure(now: float) -> None:
    from app.core import redis_guard
    redis_guard.guard_record_failure(now)


def _cache_guard_record_success() -> None:
    from app.core import redis_guard
    redis_guard.guard_record_success()


# The "no such user" paths verify the supplied password against a stand-in Argon2 hash, so a
# non-existent name costs ~the same as a real one, closing the username-enumeration timing oracle.
# There is one stand-in for each parameter set the stored hashes hold, and a name is given the same
# one every time (app/core/stand_in_hashes.py).


def user_reaches_active_zk_vault(db, user_id) -> bool:
    """True when a user OWNS or is a keyed MEMBER of any active zero-knowledge vault — i.e. an
    unrestricted / all-vaults temporary credential for them would put zero-knowledge content in
    scope. Used to enforce the ZK-in-scope deny policy on the mint paths that don't resolve to a
    per-vault selected list (unrestricted + all-vaults + the admin-for-user unrestricted mint)."""
    from app.core.models import Vault, VaultMemberKey
    if db.query(Vault.id).filter(
            Vault.owner_id == user_id, Vault.type == "zero_knowledge", Vault.is_active == True).first():  # noqa: E712
        return True
    member = (db.query(VaultMemberKey.id)
              .join(Vault, Vault.id == VaultMemberKey.vault_id)
              .filter(VaultMemberKey.user_id == user_id, Vault.type == "zero_knowledge",
                      Vault.is_active == True).first())  # noqa: E712
    return member is not None


# --- Token revocation denylist ---------------------------------------------
# On logout we blacklist the session token in Redis until it would expire anyway, so the
# JWT stops working IMMEDIATELY without having to validate session existence on every
# request (which would also enforce single-session-per-user — a separate, opt-in concern).
# The token is stored hashed so a Redis read can't recover a live token.
def denylist_token(session_token: str, ttl_seconds: int) -> None:
    """Revoke a session token for the remainder of its lifetime (best-effort).

    Behind the read-through cache guard, like is_token_denylisted: while the guard is open skip the
    socket instead of stalling a timeout on the logout path during an outage (the JWT still expires
    on its own). Reads the limiter's breaker, never writes it."""
    if not session_token:
        return
    if _cache_guard_is_open(time.time()):
        return  # guard open: skip the stall; the JWT still expires on its own
    from app.core import redis_guard
    try:
        redis_guard.timed_redis("denylist_token", lambda: redis_client.setex(
            f"denylist:session:{hash_session_token(session_token)}",
            max(1, int(ttl_seconds)),
            "1",
        ))
        _cache_guard_record_success()
    except Exception:
        _cache_guard_record_failure(time.time())  # best-effort: the JWT still expires on its own


def is_token_denylisted(session_token: str) -> bool:
    """True if this token was revoked (logged out): is_session_denylisted, for the token itself."""
    return bool(session_token) and is_session_denylisted(hash_session_token(session_token))


def is_session_denylisted(stored_token: str) -> bool:
    """True if the session whose token is stored as `stored_token` was revoked (logged out). Fails OPEN on a
    Redis error so a Redis outage can't lock everyone out — the token still expires via its own JWT exp.

    This read is on the hot path of EVERY authenticated request, so it goes through the same
    read-through guard the best-effort session-cache writes use: while the guard is open (the rate
    limiter's breaker is open, or this guard's own private failure memory is inside its cooldown),
    skip the socket and fail open at once instead of stalling one socket timeout per request. It reads
    the limiter's breaker but never writes it. Behaviour is unchanged — an outage already fails open
    here — but an authenticated request no longer freezes for the timeout while the cache is down,
    which is what lets the login offload actually keep the server responsive during an outage."""
    now = time.time()
    if _cache_guard_is_open(now):
        return False  # guard open: this check fails open anyway, so skip the stall
    from app.core import redis_guard
    try:
        listed = bool(redis_guard.timed_redis(
            "is_session_denylisted",
            lambda: redis_client.exists(f"denylist:session:{stored_token}")))
        _cache_guard_record_success()
        return listed
    except Exception:
        _cache_guard_record_failure(time.time())
        return False


def denylisted_tokens(session_tokens) -> list:
    """is_token_denylisted for many tokens at once, one answer per token, in one MGET: the live sockets of a process
    ask it together every five seconds (app/core/live_feed.py). The same answers: a denylist key is only ever written
    by denylist_token, as a string, so MGET finds a value exactly where EXISTS finds the key. The same guard, read and
    never written beyond its own memory, and the same failure: OPEN, every answer False."""
    tokens = list(session_tokens)
    answers = [False] * len(tokens)
    asked = [i for i, token in enumerate(tokens) if token]
    if not asked:
        return answers
    if _cache_guard_is_open(time.time()):
        return answers  # guard open: these checks fail open anyway, so skip the stall
    from app.core import redis_guard
    keys = [f"denylist:session:{hash_session_token(tokens[i])}" for i in asked]
    try:
        values = redis_guard.timed_redis("denylisted_tokens", lambda: redis_client.mget(keys))
        _cache_guard_record_success()
    except Exception:
        _cache_guard_record_failure(time.time())
        return answers
    for i, value in zip(asked, values):
        answers[i] = value is not None
    return answers


# --- Account lockout (time-boxed auto-unlock) ------------------------------
# Class id for the per-user temp-credential cap's transaction-scoped advisory lock (paired
# with hashtext(user_id) as the object id). An advisory lock serialises concurrent mints for
# ONE user without locking the users ROW, so it has zero interaction with the KEY SHARE a
# foreign key to that row takes (the audit insert), the ecc_router users-row locks, or the
# SFTP process's audit inserts -- the deadlock a row lock here caused cannot form.
_TEMP_CRED_CAP_ADVISORY_CLASS = 0x7443  # stable, arbitrary, distinct from any other lock class


def _rollback_on_error(method):
    """Make a mint method's locked span TOTAL against lock leaks: ANY exception raised anywhere in
    the wrapped method rolls back self.db before it propagates, so a lock still held at the raise
    (the per-user cap's transaction-scoped advisory lock, or the device row's FOR UPDATE) is released
    then and there instead of living -- idle-in-transaction -- until get_db closes the session back on
    the event loop, where a concurrent on-loop DB write could block on it and freeze the loop. A
    rollback taken before any lock exists, or after the commit, is a harmless no-op, and the success
    path never touches the session. Individual branches may still roll back explicitly for local
    clarity; this is the backstop that no new branch has to remember to add."""
    @functools.wraps(method)
    def _wrapper(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except Exception:
            try:
                self.db.rollback()
            except Exception:
                # The original failure is the one worth surfacing; a rollback that itself fails
                # (e.g. a dead connection) must not mask it. The connection teardown reclaims the lock.
                pass
            raise
    return _wrapper


def account_locked(user) -> bool:
    """Whether the account row carries a lock in force: an administrator's (locked_until NULL,
    permanent until cleared), or a timed one armed by failed sign-ins before those moved to
    sign_in_lockouts (it runs out on its own). Consulted at sign-in. Whether a session already
    signed in may go on is admin_locked's question: only an administrator's lock ends sessions.
    Tolerates a naive (UTC) locked_until column value."""
    if not getattr(user, 'is_locked', False):
        return False
    locked_until = getattr(user, 'locked_until', None)
    if locked_until is None:
        return True  # permanent (admin) lock, or auto-unlock TTL disabled
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) < locked_until


def login_user_key(identifier, ip_address, *, prefixed=True) -> str:
    """The sign-in throttle's per-name bucket: one per name AND source address (the address's
    throttle subject: an IPv6 address grouped to its /64). ``prefixed`` gives the cache key; without
    it, the durable fallback's identifier (its column is bounded). The name is kept as its keyed
    stand-in, never as typed (app/core/name_keys.py)."""
    from app.core.name_keys import name_key
    from app.core.addresses import throttle_subject
    bucket = f"{name_key(identifier)}|{throttle_subject(ip_address)}"
    return f"login_user:{bucket}" if prefixed else bucket[:255]


def counted_name(typed, login_identifier="username") -> str:
    """The name a password sign-in's attempt is counted under, by the sign-in throttle and, for a name that is no
    account, by the locks that mimic an account's: what was typed, folded as the sign-in's lookup folds it, whether or
    not an account was found. A username with its letters A to Z made small (app/core/username_identity.py folded):
    the names that reach one account are one count, and those that reach none are one count the same way, so a
    refusal does not tell an account from a name that is none. Where the method takes an address and an address was
    typed, the address as the address lookup folds it (normalize_email). Never the account's own name: the count of
    an address would then be the count of the username it belongs to, and reaching the throttle under the one would
    tell the other. Its key is a keyed stand-in for the name (login_user_key)."""
    if not isinstance(typed, str):
        return typed
    if login_identifier == "email" or (login_identifier == "either" and "@" in typed):
        return normalize_email(typed) or typed
    return folded(typed)


# The reason an automatic lock's refusal carries into the audit log (the caller sees its own text).
_LOCK_REASONS = {
    "address": "Sign-in refused: too many failed sign-ins to this account from this address",
    "account": "Sign-in refused: too many failed sign-ins to this account from several addresses",
}


def admin_locked(user) -> bool:
    """Whether an administrator has locked the account: locked, with no end time.

    Such a lock stays until an administrator lifts it. A lock with an end time was armed by wrong
    passwords and runs out on its own."""
    return bool(getattr(user, 'is_locked', False)) and getattr(user, 'locked_until', None) is None


# Audit actions for a failed-login lock that is armed, and later released, without anyone acting.
# An administrator's lock and unlock are recorded by the routes that make them. Automatic locks are
# armed in app/core/sign_in_lockout.py; this module still releases a timed lock left on the account row
# from before they moved there.
AUTO_LOCKED_ACTION = sign_in_lockout.AUTO_LOCKED_ACTION
AUTO_UNLOCKED_ACTION = "account_auto_unlocked"


def _utc_now_naive() -> datetime:
    """Now as users.locked_until stores it: UTC with no time zone attached."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _lock_audit_row(db, action: str, user_id, username, ip_address, details: dict) -> AuditLog:
    """An audit row for an automatic lock or unlock, for the caller to add to its transaction so it
    commits with the change it records, or not at all. Built by AuditLogger.build_row, which applies
    what log_action does (name redaction, the request's channel, route and user agent) but leaves the
    commit to the caller: log_action commits on its own."""
    from app.services.audit_logger import AuditLogger
    return AuditLogger(db).build_row(
        action=action, status="success", user_id=user_id, username=username,
        resource_type="user", resource_id=str(user_id), ip_address=ip_address, details=details)


def release_expired_locks(db, *, user=None, ip_address: Optional[str] = None) -> int:
    """Clear the failed-login locks whose time has run out, and record each as account_auto_unlocked.

    Two callers. The periodic cleanup passes no ``user`` and clears every expired lock. A sign-in
    passes the account it is signing in to, so its expired lock is cleared before the password is
    checked, and the row carries that sign-in's address. ``cleared_by`` in the row says which.

    Rows are claimed FOR UPDATE SKIP LOCKED and cleared by id, so the two never both record one
    unlock: whichever claims the row first clears it, and the other finds nothing to do. The caller
    commits, so an unlock and its audit row land together or not at all. An administrator's lock
    (locked_until NULL) is never touched. Returns how many locks were cleared."""
    q = db.query(User.id, User.username, User.locked_until, User.failed_login_attempts).filter(
        User.is_locked == True,  # noqa: E712
        User.locked_until.isnot(None),
        User.locked_until < _utc_now_naive(),
    )
    if user is not None:
        q = q.filter(User.id == user.id)
    expired = q.with_for_update(skip_locked=True).all()
    if not expired:
        return 0
    db.query(User).filter(User.id.in_([r.id for r in expired])).update(
        {"is_locked": False, "failed_login_attempts": 0, "locked_until": None},
        synchronize_session=False,
    )
    for r in expired:
        db.add(_lock_audit_row(db, AUTO_UNLOCKED_ACTION, r.id, r.username, ip_address, {
            "locked_until": _iso(r.locked_until),
            "failed_attempts": r.failed_login_attempts,
            "cleared_by": "timer" if user is None else "sign_in",
        }))
    if user is not None:
        # The update went straight to the table. Bring the caller's copy of the account into step
        # without marking it changed, so nothing writes the old values back.
        for key, value in (("is_locked", False), ("failed_login_attempts", 0), ("locked_until", None)):
            set_committed_value(user, key, value)
    return len(expired)


class AuthenticationError(Exception):
    """Base exception for authentication errors."""
    pass


class InvalidCredentialsError(AuthenticationError):
    """Raised when credentials are invalid."""
    pass


class FreshnessLapsedError(InvalidCredentialsError):
    """A temporary credential (or a device's sync credential) of an account whose sign-in through its single sign-on
    provider has lapsed, or that the provider refused (app/services/sso_freshness.py). Answered like a wrong
    credential; the credential is not spent, and works again after a sign-in through the provider."""
    pass


class SignInThroughProviderError(AuthenticationError):
    """The password was right, and the account signs in only through its identity provider until it has signed in
    there again (app/services/sso_freshness.py held_to_a_provider). Not a wrong credential: nothing is counted
    for it, no session is made, and the person is told what to do (``message``). ``account`` is the account, for
    the record of the refusal."""

    def __init__(self, message: str, account=None):
        super().__init__(message)
        self.message = message
        self.account = account


class AccountLockedError(AuthenticationError):
    """Raised when a sign-in is refused by a lock. Carries locked_until (None = no end) and scope:
    "administrator" (an administrator's lock), "timed" (a timed lock on the account row, from before
    automatic locks moved to their own table), or an automatic lock's "address" or "account" (see
    app/core/sign_in_lockout.py)."""
    def __init__(self, message: str = "Account is locked", locked_until=None, scope: str = "administrator"):
        super().__init__(message)
        self.locked_until = locked_until
        self.scope = scope


class RateLimitExceededError(AuthenticationError):
    """Raised when rate limit is exceeded."""
    def __init__(self, message: str, retry_after: Optional[int] = None, limit: Optional[int] = None, remaining: int = 0):
        super().__init__(message)
        self.retry_after = retry_after
        self.limit = limit
        self.remaining = remaining


class SessionLimitExceededError(AuthenticationError):
    """Raised when maximum active sessions reached."""
    pass


# The FIXED capability set a device sync credential carries on its one granted vault: full
# read+write file/folder sync, and nothing vault-administrative (no permissions, password, expiry,
# key-rotation, or vault-delete power). A device NEVER chooses its own caps — that would be a
# self-escalation surface — so the mint always issues exactly this set (expanded to pull in its
# prerequisite vault.see_info). It is the least privilege bidirectional sync (rclone bisync) needs:
# list + download + upload + rename + delete files, and create/delete folders.
DEVICE_SYNC_VAULT_CAPS = [
    "vault.see_files", "file.download", "file.upload",
    "file.rename", "file.delete", "folder.create", "folder.delete",
]


def _device_mint_refusal(reason: str, http_status: int = status.HTTP_403_FORBIDDEN) -> HTTPException:
    """A typed refusal from the device mint. The `reason` is the single upstream source of the
    honest state the desktop renders: 'grant-needs-reproof' (a rotation voided the proof — re-prove
    once, NEVER a hard deny and NEVER a limiter burn) and 'device-revoked'/'device-expired'/
    'device-secret-stale' are DISTINCT recoverable/terminal states ('sso-freshness-lapsed', recoverable by a
    sign-in through the account's identity provider, carries its own message);
    'no-grant'/'vault-not-standard'/'account-inactive' are
    should-never-happen guards an honest desktop never reaches, so they need no distinct copy. No
    password is ever tested on any of these paths, so none touches the vault-password rate limiter
    and none is a 400/429."""
    return HTTPException(status_code=http_status,
                         detail={"reason": reason, "message": "Device sync credential was refused"})


def _best_effort_cache(code: str, op) -> None:
    """Run a best-effort cache write behind the read-through cache guard, so during a
    Redis outage the auth path pays ONE socket stall per cooldown instead of one per raw call.

    The cache is a convenience over the committed database rows, which are the source of
    truth, so the op is best-effort either way. What the guard adds: while it is open (the rate
    limiter's breaker is open — opened by the limiter's own read, which on the login path runs first —
    or this guard's private memory is inside its cooldown) the socket is skipped entirely, so a login
    no longer stalls once per raw call. The first real failure opens the PRIVATE memory for every raw
    call that follows in the cooldown; a success clears it. It reads the limiter's breaker but never
    writes it — a transient cache-write error on a healthy Redis must not open the shared breaker and
    fail the general-API limiter open. Any error, or an open guard, is swallowed to `code` — the
    cache never fails the request."""
    now = time.time()
    if _cache_guard_is_open(now):
        safe_event(code)
        return
    from app.core import redis_guard
    try:
        redis_guard.timed_redis(code, op)  # instrument the op (the `code` names the path, never the key)
        _cache_guard_record_success()
    except Exception as e:  # noqa: BLE001 — best-effort cache op; the committed DB row is authoritative
        _cache_guard_record_failure(time.time())
        safe_event(code, exc=e)


# How long a fail-closed deny lasts when the DB fallback cannot establish the count: long enough to
# bound a spray during a Redis+DB double failure, short enough that a transient hiccup recovers.
_FAIL_CLOSED_DENY_SECONDS = 5


def _epoch(when: datetime) -> float:
    """A naive-UTC row timestamp as epoch seconds. The column is TIMESTAMP WITHOUT TIME ZONE and
    every value in it is UTC, so the tz is attached rather than guessed from the local zone."""
    return when.replace(tzinfo=timezone.utc).timestamp()


def _window_reset(win_start, window: int, now: datetime) -> float:
    """When the throttle window that began at `win_start` resets, as epoch seconds. A missing
    win_start means the row could not say, so the window is treated as starting now -- the longest
    honest wait, which `retry_after_seconds` then caps at the window."""
    return _epoch(win_start if win_start is not None else now) + window


# Where a session was signed in (ActiveSession.channel).
WEB_CHANNEL = "web"
SFTP_CHANNEL = "sftp"


class AuthService:
    """Service for authentication operations."""
    
    # Where a session was signed in (ActiveSession.channel).
    WEB = WEB_CHANNEL
    SFTP = SFTP_CHANNEL

    def __init__(self, db: Session):
        self.db = db
    
    def create_user(
        self,
        username: str,
        email: Optional[str],
        password: Optional[str] = None,
        role: RoleEnum = RoleEnum.USER,
        created_by: Optional[uuid.UUID] = None,
        before_commit=None,
        takes_a_place: bool = True,
        admin_run_id: Optional[str] = None,
        password_hash: Optional[str] = None,
    ) -> User:
        """
        Create a new user account.

        ``before_commit``, when given, is called with the new account after it is written and before
        the commit, so what the caller records about it (who made it an administrator) lands in the
        same transaction or not at all.

        ``takes_a_place``: the account takes one of the places the plan allows (PLAN_MAX_USERS), last,
        under the places' turn and held to the commit (app/api/api_server.py _enforce_user_cap); refused,
        nothing is written. Only the first administrator, made at the start from the configuration, is
        made without one.

        ``admin_run_id``: the run of the administration on demand the account is made for, a temporary
        administrator (app/core/run_admins.py), whose username must then be of the drawn form. Without it, a
        username that starts with that form's prefix, in any case or width, is refused.

        Args:
            username: Unique username
            email: User email address, or None for an account with no email. Stored canonically
                (trimmed and lowercased); uniqueness is checked case-insensitively, and any number
                of email-less accounts may coexist.
            password: Plain text password (will be hashed), where ``password_hash`` is not given
            password_hash: The password's hash, made beforehand by a caller that must not hash here (on the
                server's event loop, or under a lock)
            role: User role
            created_by: UUID of user creating this account
            
        Returns:
            Created User object
            
        Raises:
            ValueError: If username or email already exists
        """
        # Username and email are checked SEPARATELY, and that is not a stylistic change. The single
        # or_(User.username == username, User.email == email) this replaces compiled to
        # `email IS NULL` whenever email was None — SQLAlchemy renders `col == None` that way — so
        # it matched the FIRST email-less row and made the SECOND email-less account impossible to
        # create, reporting the nonsensical "Email 'None' already exists".
        normalized_email = normalize_email(email)

        # Every path that makes an account comes here (the first administrator from ADMIN_USERNAME included), so
        # the names kept for erased records and for the server's own rows are refused here too, whatever the
        # route's own checks were.
        from app.core import run_admins
        from app.core.person_erase import is_reserved_name, is_server_name
        if is_reserved_name(username):
            raise ValueError(f"Username '{username}' starts with 'erased-', which is kept for erased records")
        if is_server_name(username):
            raise ValueError(f"Username '{username}' is a name the server writes into the records for itself")
        if admin_run_id is None and run_admins.has_prefix(username):
            raise ValueError(f"Username '{username}' starts with '{run_admins.PREFIX}', which is kept for temporary "
                             "administrators")
        if admin_run_id is not None:
            if not run_admins.is_run_id(admin_run_id):
                raise ValueError("A temporary administrator is made for a run: its id is 32 hexadecimal characters")
            if not run_admins.looks_like_one(username):
                raise ValueError(f"Username '{username}' is not a temporary administrator's: such a name is drawn")

        # In any case: "Bob" is not made beside "bob" (app/core/username_identity.py).
        from app.core.username_identity import exists_words, username_holder
        holder = username_holder(self.db, username)
        if holder is not None:
            raise ValueError(exists_words(username, holder))

        # A username that equals some account's email would be an impersonation vector the moment
        # the org sets login_identifier to 'either' (username tried first, then email). Reject it at
        # creation, unconditionally — the policy can be flipped on later, and a pre-existing
        # ambiguous username would silently become live. `email_in_use` folds both sides with the
        # database and treats an absent address as no-collision, so the raw username is the right
        # thing to pass. (The '@'-in-username reject at the schema edge already blocks a real email
        # shape; this also catches a legacy no-`@` address and is the guard that survives if that
        # edge check is ever removed.)
        if email_in_use(self.db, username):
            raise ValueError(f"Username '{username}' conflicts with an existing account's email")

        # Case-insensitive, so `BOB@x.com` cannot be registered alongside `bob@x.com`. An absent
        # address never collides: Postgres treats NULLs as distinct under UNIQUE, and the
        # application check has to agree or email-less accounts would exclude one another.
        if email_in_use(self.db, normalized_email):
            raise ValueError(f"Email '{normalized_email}' already exists")

        if password_hash is None:
            password_hash = hash_password(password)

        # Create user, storing the canonical (trimmed, lowercased) address.
        user = User(
            username=username,
            email=normalized_email,
            password_hash=password_hash,
            role=role,
            created_by=created_by,
            admin_run_id=admin_run_id,
        )
        if created_by is not None:
            # An administrator made the account and wrote its address: confirmed by the vault's own word.
            from app.core import credential_changes, email_confirmation
            email_confirmation.confirm(user)
            user.made_as = credential_changes.made_as(self.db, created_by, credential_changes.utcnow())
        # An administrator wrote the address, or whoever set the server up; or a user who manages users.
        from app.core import unproven_address
        unproven_address.give(user, by=self.db.get(User, created_by) if created_by is not None else None)
        
        self.db.add(user)
        self.db.flush()
        if before_commit is not None:
            before_commit(user)
        if takes_a_place:
            # The place, and the username judged again in any case, under the places' turn held to the commit: an
            # account made meanwhile in another case ("Bob" here, "bob" there) is found, as one made byte for byte
            # is by the flush above. The first administrator, made at the start with no place, is judged by the
            # check above alone.
            from app.api.api_server import _enforce_user_cap
            from app.core import host_accounts
            try:
                _enforce_user_cap(self.db, written=True, account=user)
            except host_accounts.NameTaken as taken:
                raise ValueError(exists_words(username, taken.holder)) from None
        self.db.commit()
        self.db.refresh(user)
        
        return user
    
    def authenticate_user(
        self,
        username: str,
        password: str,
        ip_address: str,
        *,
        login_identifier: str = "username",
        channel: str = "web",
        through_provider: bool = False,
    ) -> Tuple[User, str]:
        """
        Authenticate a user with an identifier and password.

        Args:
            username: The submitted identifier. Despite the name it is a username, an email, or
                either, depending on `login_identifier` — the wire field is still called `username`.
            password: Plain text password
            ip_address: Client IP address
            login_identifier: Org policy for how to resolve the identifier — "username" (default:
                the username with its letters A to Z in any case, app/core/username_identity.py
                find_user_by_username), "email" (the address with its letters A to Z in any case,
                find_user_by_email_as_typed), or "either" (username first, then email). Defaulted so the SFTP
                caller and existing tests are unaffected.
            channel: Where the sign-in happens, WEB (the default) or SFTP. A web sign-in marks the
                account's earlier web sessions inactive; an SFTP sign-in ends no other session.
            through_provider: The password is a further step of a sign-in that came through an identity
                provider (the held sign-in names it). Such a sign-in is not refused for want of one.

        Returns:
            Tuple of (User object, session_token)

        Raises:
            InvalidCredentialsError: If credentials are invalid
            AccountLockedError: If account is locked
            RateLimitExceededError: If rate limit exceeded
            SessionLimitExceededError: If max sessions reached
            SignInThroughProviderError: The password is right and the account signs in through its
                provider only, until it has signed in there again
        """
        # Resolve the submitted identifier to AT MOST ONE account per org policy. This MUST return a
        # User or None and never raise or early-return: every no-match outcome — username miss,
        # email miss, ambiguous `lower(email)` collision, two usernames that differ only in case and
        # neither typed exactly, blank/normalized-away, or a cross-user legacy ambiguity — has to fall
        # through to the dummy-verify block below so response timing and the generic 401 stay identical
        # (the username-enumeration oracle stays closed). Exactly one verify_password() fires per attempt
        # in every mode. A username is found in any case (app/core/username_identity.py).
        if login_identifier == "email":
            user = find_user_by_email_as_typed(self.db, username)  # None on blank/miss/collision
        elif login_identifier == "either":
            user = find_user_by_username(self.db, username)
            if user is None:
                user = find_user_by_email_as_typed(self.db, username)
        else:  # "username"
            user = find_user_by_username(self.db, username)
        # What the attempt counts under (counted_name): the name as typed, folded as the lookups above fold
        # it, whether or not they found an account. So the cases of one name are one count, and a refusal
        # does not tell an account from a name that is none.
        counted = counted_name(username, login_identifier)
        # The security monitor's count of failed sign-ins (alerts for the administrators, never an answer to the
        # caller) is kept per account found, whatever form or case of its name was typed; else per name as counted
        # here. Read by the sign-in route when the attempt fails.
        self.attempt_counted_as = user.username if user is not None else counted

        # Check rate limit, per name (as above) and address. The charge is taken before any password is
        # checked, so parallel guesses cannot pass the limit; a sign-in that succeeds gives it back below, so
        # the throttle counts failed attempts only. A junk or never-resolving identifier is throttled too.
        throttle = self._check_rate_limit(counted, ip_address)

        if not user:
            # A name that is no account is taken as an account's attempt is: one attempt at a time,
            # under a hold on the name in the cache (an account's turn), refused at the same point an
            # account's automatic lock would refuse it, and counted after its stand-in check. So being
            # refused, when, and how long a burst of attempts takes, never tell whether an account
            # exists. The stand-in check equalizes each attempt's timing with the real path: the name is
            # always given the same stand-in hash, with parameters accounts hold, each set as often as
            # they hold it (app/core/stand_in_hashes.py). While the cache cannot be reached the attempt
            # is taken in this transaction instead, which is committed here as an account's failure is,
            # ending its turn.
            try:
                phantom = sign_in_lockout.phantom_attempt(
                    counted, ip_address,
                    lambda: verify_password(password, stand_in_hashes.for_name(counted)), db=self.db)
            except sign_in_lockout.Busy as busy:
                raise RateLimitExceededError(str(busy), retry_after=busy.retry_after)
            self.db.commit()
            if phantom is not None:
                raise AccountLockedError(_LOCK_REASONS[phantom.scope], locked_until=phantom.locked_until,
                                         scope=phantom.scope)
            self._record_failed_login(username, ip_address)
            raise InvalidCredentialsError("Invalid username or password")

        # Attempts on one account take turns (app/core/sign_in_lockout.py): this one waits for the
        # account's turn and keeps it through the lock check, the password check and the counting, until
        # its transaction ends. So each attempt sees what the one before it counted, and however many
        # arrive at once, over the web and SFTP together, no more passwords are checked than the
        # backstop allows in about 24 hours; the others wait instead of being refused, so parallel
        # sign-ins with the right password all succeed. Nothing is counted until a password is wrong,
        # and an attempt that dies part-way leaves nothing behind.
        try:
            sign_in_lockout.take_turn(self.db, user.id)
        except sign_in_lockout.Busy as busy:
            raise RateLimitExceededError(str(busy), retry_after=busy.retry_after)
        try:
            signed_in = self._authenticate_in_turn(user, username, password, ip_address, channel=channel,
                                                   through_provider=through_provider)
        except SignInThroughProviderError:
            # The right password: not a guess, so the throttle gives the attempt back, as for a sign-in.
            self.db.rollback()
            self._give_back(throttle)
            raise
        except Exception:
            # Whatever ended the attempt early ends its turn too, and keeps nothing it had not
            # committed: a failure is committed with its count, a refusal with its releases.
            self.db.rollback()
            raise
        # The right password, and the session is committed: not a guess, so it does not count.
        self._give_back(throttle)
        return signed_in

    def _authenticate_in_turn(self, user: User, username: str, password: str,
                              ip_address: str, channel: str = "web",
                              through_provider: bool = False) -> Tuple[User, str]:
        """authenticate_user for an account, in the account's turn (take_turn), which the transaction's
        end lets go: a refusal commits the releases it made and raises, a wrong password commits its
        count, a right one commits its session.

        The account's turn at its sessions is taken next, and the account is read again in it. What ends the
        account's sessions (a new password, a reset, a sign-out everywhere) takes that turn, so from here to
        this sign-in's commit nothing of the account changes unseen: the password checked is the one that
        stands now, also for an attempt that waited for its turn while the password was changed, and the
        session is written before such a change, which then ends it, or not at all."""
        try:
            sign_in_lockout.take_sessions_turn(self.db, user.id, busy=True)
        except sign_in_lockout.Busy as busy:
            raise RateLimitExceededError(str(busy), retry_after=busy.retry_after)
        refresh = getattr(self.db, "refresh", None)
        if refresh is not None:
            refresh(user)
        # What a sign-in held for a further step is compared with later (app/services/sign_in.py).
        self.sessions_ended_as_read = int(getattr(user, "sessions_ended", 0) or 0)
        # Automatic locks whose time has run out end here, recorded with this sign-in's address:
        # the account row's timed lock from before they moved (an administrator's, with no end,
        # stays), and the address's or the account-wide lock. The releases commit with whatever this
        # sign-in commits next.
        if user.is_locked and not account_locked(user):
            release_expired_locks(self.db, user=user, ip_address=ip_address)
        # An administrator's automatic lock always ends, even one armed with no end (a lockout
        # duration of 0 before 0.33.1, or before the account was made an administrator).
        administrator = sign_in_lockout.is_administrator(user)
        if administrator:
            sign_in_lockout.end_administrators_open_locks(self.db, user_id=user.id)
        sign_in_lockout.release_expired(self.db, user_id=user.id, ip_address=ip_address)

        # An automatic lock refuses the sign-in BEFORE the password is checked: while it lasts,
        # nobody at that address (or, account-wide, anywhere) can go on guessing. A name that is no
        # account is refused the same way above, so this answer does not reveal the account. An
        # account an administrator locked arms no lock of its own, but a count its failures brought to
        # the limit refuses the same way, so its guesses stay bounded too.
        lock = sign_in_lockout.lock_in_force(self.db, user.id, ip_address)
        if lock is None and admin_locked(user):
            lock = sign_in_lockout.count_at_limit(self.db, user.id, ip_address, administrator=administrator)
        if lock is not None:
            self.db.commit()
            raise AccountLockedError(_LOCK_REASONS[lock.scope], locked_until=lock.locked_until,
                                     scope=lock.scope)

        # Verify the password FIRST, before any account-state branch, so a caller who does
        # NOT present valid credentials cannot distinguish existing/active/locked/deactivated
        # accounts by response body or timing. Every non-success outcome returns the
        # SAME generic message to the caller; the specific reason stays in the audit log only.
        if not verify_password(password, user.password_hash):
            # Counted, and the lock it arms armed, in one commit: the next attempt's turn finds it.
            self._record_failed_login(username, ip_address, user)
            raise InvalidCredentialsError("Invalid username or password")

        # Credentials are valid — now enforce account state. (The distinct exception type is
        # for audit / internal handling; the endpoint surfaces a generic message.) A right password is
        # never a guess, so nothing was counted for it.
        # On the administration on demand only those admin_run.may_sign_in admits sign in
        # (app/core/admin_run.py): anyone else gets the answer a wrong password gets, before anything of a
        # sign-in is written (its last sign-in, its other sessions ended, a session of its own).
        # A temporary administrator is refused by its run (app/core/run_admins.py), and its record says so.
        from app.core import admin_run, run_admins
        if not admin_run.may_sign_in(self.db, user):
            self.db.commit()
            raise InvalidCredentialsError(run_admins.NOT_ITS_RUN if run_admins.is_one(user)
                                          else admin_run.NOT_A_MANAGER_REASON)
        if getattr(user, "sso_only", False):
            # The account signs in only through its identity provider (app/core/sso_only.py). Judged after the
            # hash check so the door's timing says nothing; the same generic answer, the reason in the audit log.
            self.db.commit()
            from app.services.sign_in import PROVIDER_ONLY_REASON
            raise InvalidCredentialsError(PROVIDER_ONLY_REASON)
        if account_locked(user):
            self.db.commit()
            raise AccountLockedError("Account is locked", locked_until=user.locked_until,
                                     scope="administrator" if user.locked_until is None else "timed")
        if not user.is_active:
            self.db.commit()
            raise InvalidCredentialsError("Account is not active")
        if not through_provider:
            # Single sign-on: the account's sign-in through its provider has lapsed, or the provider refused the
            # person, and that provider closes the other ways in then (app/services/sso_freshness.py). Judged
            # after the password, in the account's turn, before a session is written. The caller has shown
            # the password, so being told to use the provider tells nobody anything about an account.
            from app.services import sso_freshness
            due = sso_freshness.held_to_a_provider(self.db, user)
            if due is not None:
                message = sso_freshness.way_in_text(self.db, due)
                self.db.commit()
                raise SignInThroughProviderError(message, account=user)

        # Reset failed login attempts: the total, and this address's count toward its lock. Set before
        # the sessions below are written, so they commit with the first of them, in this turn.
        user.failed_login_attempts = 0
        sign_in_lockout.clear_after_success(self.db, user.id, ip_address)
        user.last_login = datetime.now(timezone.utc)

        # One web session at a time: a web sign-in marks the account's earlier web sessions inactive. An
        # SFTP sign-in ends nothing, as a key sign-in never did: SFTP checks is_active on every
        # operation, so ending another session there cut off a client's parallel connections, and a
        # web sign-in cut off the account's SFTP transfers in flight.
        if channel == self.WEB:
            self._terminate_existing_sessions(user.id, commit=False)     # with this sign-in's session, in its turn
            # A password hashed at a lower cost than the hasher's is hashed again, with this sign-in's writes, so
            # it commits with the session below or not at all; a failure to do it never fails the sign-in
            # (app/core/password_rehash.py). At the web only, for now.
            password_rehash.rehash_upward(self.db, user, password)

        # Create new session with an absolute server-side lifetime. Regular logins used to store
        # expires_at = NULL, which cleanup_expired_sessions never sweeps, so abandoned rows
        # accumulated forever. This cap (31 days) sits a margin above the session_timeout maximum
        # (30 days), so the row always outlives any token it backs yet still ages out once nothing
        # renews it.
        session_expires_at = datetime.now(timezone.utc) + timedelta(days=31)
        session_token = self._create_session(user, None, ip_address, expires_at=session_expires_at,
                                             channel=channel)
        self.db.commit()

        return user, session_token

    def authenticate_temporary_credential(
        self,
        temp_username: str,
        credential: str,
        ip_address: str,
        *,
        allow_device_credential: bool = True,
    ) -> Tuple[User, str]:
        """
        Authenticate using temporary one-time credentials.
        
        Args:
            temp_username: Temporary username
            credential: One-time credential string
            ip_address: Client IP address
            
        Returns:
            Tuple of (User object, session_token)
            
        Raises:
            InvalidCredentialsError: If credentials are invalid
            RateLimitExceededError: If rate limit exceeded
            SessionLimitExceededError: If max sessions reached
        """
        # A deployment that offers no temporary credential signs in none, one made before it took the
        # profile included: refused like a wrong one, before it is looked up, so nothing is spent
        # (app/core/deployment_profile.py).
        from app.core import deployment_profile
        if not deployment_profile.temporary_credentials_offered():
            raise InvalidCredentialsError("Invalid temporary credentials")
        # Resolve the credential FIRST so a KNOWN one is throttled in its OWN bucket, not the shared
        # IP/username login bucket — a looping sync client must not spend the human's login budget
        # (that was the defect). Moving the lookup ahead of the throttle opens no unthrottled spray
        # path: an unknown username still hits the IP + username throttle below, and the dummy-verify
        # keeps a not-found response timing-identical, so existence stays non-enumerable.
        temp_cred = self.db.query(TemporaryCredential).filter(
            TemporaryCredential.temp_username == temp_username
        ).first()
        # The throttle bucket depends on the DOOR.
        #
        # WEB door (allow_device_credential=False): EVERY temp_ name — known or unknown, device-linked
        # or not — goes through the full login throttle (login_user:<temp_username> + login_ip:<ip>), the
        # uniform login path. A per-kind bucket here is a status-code oracle: a known name's own
        # bucket never touches login_ip:<ip>, while an unknown name's IP leg does, so priming login_ip:<ip>
        # then made a known name's 401 and an unknown name's 429 an existence classifier. Uniform
        # closes it, and it still never reaches the device bucket, so a web attempt cannot drain a
        # device's SFTP budget and every temp_ name trips at the same count.
        #
        # SFTP door (allow_device_credential=True): the per-kind buckets, so a looping sync client
        # bounds only itself and never spends the owner's per-IP login budget — a device-linked
        # credential in its device bucket, any other known credential (hand-out, or one whose device
        # was DELETED and its link SET NULL) in its per-username bucket, and an UNKNOWN name on the IP
        # + username login throttle. A throttled refusal here stays CHEAP (no verify): burning a dummy
        # argon2 on the unknown IP-leg refusal would (a) invert the gap once a KNOWN name's own bucket
        # trips — the known refusal has no verify while the unknown burns a hash — and (b) turn the
        # limiter into an amplifier, since the per-IP argon2 budget is otherwise bounded at the IP
        # limit per window but a hash on every refused attempt is not. KNOWN-VALUE ORACLE ACCEPTED: a
        # prober who already holds a candidate name can confirm its existence by timing at the SFTP
        # door under a primed IP (a known name reaches the verify — ~0.16 s of Argon2 — while an
        # unknown, once the IP bucket is tripped, refuses in milliseconds). Refusals stay cheap by
        # design (that ~0.16 s gap is far smaller than the amplification a per-refusal hash would
        # cost); the web door is uniform, and the
        # not-found path below still equalises the UNTHROTTLED miss.
        device_id = getattr(temp_cred, "device_id", None) if temp_cred else None
        # A success gives the login charges back (the throttle counts failures), but not a device's:
        # its bucket bounds how often a looping sync client signs in at all.
        throttle = None
        if not allow_device_credential:
            throttle = self._check_rate_limit(temp_username, ip_address)
        elif device_id is not None:
            self._check_device_rate_limit(device_id, ip_address)
        elif temp_cred is not None:
            throttle = self._check_username_rate_limit(temp_username)
        else:
            throttle = self._check_rate_limit(temp_username, ip_address)

        if not temp_cred:
            # Equalize timing with the real verify path so an absent temp_username isn't
            # distinguishable by response time (temp-credential-enumeration oracle). Mirrors
            # authenticate_user's dummy verify. verify_temporary_credential wraps verify_password. A known
            # name checks the credential's own hash, so the stand-ins here stand in for those hashes.
            verify_temporary_credential(
                credential, stand_in_hashes.for_name(temp_username, stand_in_hashes.TEMPORARY_CREDENTIALS))
            self._record_failed_login(temp_username, ip_address)
            raise InvalidCredentialsError("Invalid temporary credentials")

        # Verify the credential FIRST, before any state branch, so a caller who does NOT present a
        # valid credential cannot distinguish a live credential from an inactive/used/expired/
        # deactivated one by response time (same discipline as authenticate_user). Every non-success
        # outcome returns the same generic message; the specific reason is for internal handling only.
        if not verify_temporary_credential(credential, temp_cred.credential_hash):
            self._record_failed_login(temp_username, ip_address)
            raise InvalidCredentialsError("Invalid temporary credentials")

        # A device-minted sync credential (device_id set) is issued for one SFTP sync run and has no
        # legitimate use at an interactive door. The caller says which door this is
        # (allow_device_credential=False for web login); the client cannot influence it. Refused with
        # the SAME generic error, the same failed-login record, and the same throttle charge (already
        # taken at the top) as a wrong credential, so a device-minted username is indistinguishable
        # from any other. Placed AFTER the verify above (a wrong-password probe pays the same argon2
        # cost either way — no timing tell that a username is a sync credential) and BEFORE the
        # is_used claim below (so refusing it never spends the credential the device still needs).
        if not allow_device_credential and temp_cred.device_id is not None:
            self._record_failed_login(temp_username, ip_address)
            # A DISTINCT internal message: the wire body is the login handler's own generic literal
            # (this class always maps to one "Invalid username or password"), so no oracle opens, but
            # the audit row and the security monitor — which record str(exc) — must not file "a live
            # sync credential arrived at the interactive door" as an ordinary mistyped password.
            raise InvalidCredentialsError("device sync credential presented at the web login")

        # Credential is valid — now enforce credential state.
        if not temp_cred.is_active:
            raise InvalidCredentialsError("Temporary credential is no longer active")

        if temp_cred.is_used:
            raise InvalidCredentialsError("Temporary credential has already been used")

        # Check if credential has expired. expires_at is read back from the DB as a naive datetime
        # (TIMESTAMP WITHOUT TIME ZONE), while `now` is tz-aware UTC — comparing them directly raises
        # TypeError, so treat the stored value as UTC.
        now = datetime.now(timezone.utc)
        expires_at = temp_cred.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if now > expires_at:
            temp_cred.is_active = False
            self.db.commit()
            raise InvalidCredentialsError("Temporary credential has expired")

        # A temp credential also carries a stated validity window: deactivate_at (= mint + validity)
        # closes BEFORE the hard expiry expires_at (= mint + total_lifetime). It must stop
        # authenticating once that window ends. Stored naive (UTC).
        deactivate_at = temp_cred.deactivate_at
        if deactivate_at is not None:
            if deactivate_at.tzinfo is None:
                deactivate_at = deactivate_at.replace(tzinfo=timezone.utc)
            if now > deactivate_at:
                temp_cred.is_active = False
                self.db.commit()
                raise InvalidCredentialsError("Temporary credential has expired")

        # The owning account must itself be active and unlocked. Otherwise a disabled/locked
        # principal could still mint a temp session, emit a misleading login-success signal,
        # and BURN this one-time credential. Check BEFORE marking it used so a deactivated
        # owner does not consume it.
        # An automatic lock (wrong passwords for the account's own password) does not stop a
        # temporary credential or a device's sync credential: only an administrator's lock does.
        # Nor does a temporary administrator's (app/core/run_admins.py): none can be made for one,
        # and one written by hand signs in nowhere, as an inactive owner's does.
        from app.core import run_admins
        user = temp_cred.user
        if user is None or not user.is_active or admin_locked(user) or run_admins.is_one(user):
            self._record_failed_login(temp_username, ip_address)
            raise InvalidCredentialsError("Invalid temporary credentials")
        # Single sign-on freshness: the account's sign-in through its provider has lapsed, or the provider refused
        # the person. Before the claim, so the credential is not spent and works again after that sign-in.
        from app.services import sso_freshness
        if sso_freshness.lapsed(self.db, getattr(user, "id", None)) is not None:
            self._record_failed_login(temp_username, ip_address)
            raise FreshnessLapsedError("the account's sign-in through its identity provider has lapsed")

        # Atomically claim the one-time credential. A conditional UPDATE guarded by
        # rowcount (UPDATE ... WHERE is_used = false) takes a row lock, so two
        # concurrent logins for the same credential are serialised at the DB: exactly
        # one flips is_used false->true and proceeds; the loser matches zero rows and
        # is rejected. This replaces the check-then-set (is_used read far above, set
        # here, committed later) that let a login racing the legitimate user obtain a
        # second live session from a single one-time credential — which also defeated
        # the single-active-session tripwire, since the whole flow gates on this claim.
        used_at = datetime.now(timezone.utc)
        claimed = self.db.query(TemporaryCredential).filter(
            TemporaryCredential.id == temp_cred.id,
            TemporaryCredential.is_used == False,  # noqa: E712
        ).update(
            {TemporaryCredential.is_used: True, TemporaryCredential.used_at: used_at},
            synchronize_session=False,
        )
        if not claimed:
            raise InvalidCredentialsError("Temporary credential has already been used")

        # Tag the principal with this credential's least-privilege scope so both
        # the web (get_current_user re-attaches on JWT replay) and SFTP paths
        # enforce it. NULL scope = legacy = unrestricted.
        from app.core.temp_scope import attach_scope
        attach_scope(self.db, user, temp_cred)

        # Check if there's already an active session for this temp credential
        existing_session = self.db.query(ActiveSession).filter(
            and_(
                ActiveSession.temp_credential_id == temp_cred.id,
                ActiveSession.is_active == True
            )
        ).first()
        
        if existing_session:
            raise SessionLimitExceededError(
                "This temporary credential already has an active session"
            )
        
        # Create new session with expiration
        session_token = self._create_session(
            user,
            temp_cred.id,
            ip_address,
            expires_at=temp_cred.expires_at,
            channel=self.SFTP if allow_device_credential else self.WEB,
        )
        
        self.db.commit()
        self._give_back(throttle)
        
        return user, session_token
    
    @_rollback_on_error
    def create_temporary_credential(
        self,
        user_id: uuid.UUID,
        validity_minutes: Optional[int] = None,
        total_lifetime_minutes: Optional[int] = None,
        note: Optional[str] = None,
        can_create_temp_credentials: bool = False,
        scope: Optional[dict] = None,
        vault_access_mode: str = 'selected',
        selected_vaults: Optional[list] = None,
        parent_scope: Optional[dict] = None,
        parent_vault_mode: Optional[str] = None,
        parent_vault_ids: Optional[list] = None,
        parent_vault_caps: Optional[dict] = None,
        parent_vault_scope: Optional[dict] = None,
        created_by_temp_credential_id: Optional[uuid.UUID] = None,
        created_by_user_id: Optional[uuid.UUID] = None,
        passcode_same_for_all: bool = False,
        judged_again=None,
    ) -> dict:
        """
        Create temporary one-time credentials for a user. Refused (403, ``sso_freshness_lapsed``) while the account's
        sign-in through its single sign-on provider has lapsed or the provider refused the person.

        ⚠️ SECURITY NOTE: Password is returned ONLY ONCE in this response.
        It is hashed with bcrypt and stored as credential_hash.
        Password cannot be retrieved later (one-way hashing).

        Args:
            user_id: User UUID
            validity_minutes: Optional override for how long the credential
                stays valid before it is deactivated. Falls back to
                settings.temp_cred_validity_minutes when not provided.
            judged_again: Optional check of whoever asks, run right before the credential is written.
            total_lifetime_minutes: Optional override for the hard expiry /
                total lifetime. Falls back to
                settings.temp_cred_total_lifetime_minutes, or to the validity
                window when only the validity is customized. Never shorter than
                the validity window.

        Returns:
            Dictionary with temporary credentials information
        """
        # A deployment that offers no temporary credentials makes none, through any route
        # (app/core/deployment_profile.py: temporary_credentials_offered).
        from app.core import deployment_profile
        if not deployment_profile.temporary_credentials_offered():
            raise HTTPException(status_code=403, detail=deployment_profile.NO_TEMPORARY_CREDENTIALS)
        from app.services import sso_freshness
        lapse = sso_freshness.lapsed(self.db, user_id)
        if lapse is not None:
            raise HTTPException(status_code=403, detail={"reason": "sso_freshness_lapsed",
                                                         "message": sso_freshness.refusal_text(lapse)})
        # Resolve the effective lifetimes, honoring caller overrides over the
        # configured defaults.
        if validity_minutes is not None and validity_minutes > 0:
            validity = validity_minutes
        else:
            validity = settings.temp_cred_validity_minutes

        if total_lifetime_minutes is not None and total_lifetime_minutes > 0:
            total_lifetime = total_lifetime_minutes
        elif validity_minutes is not None and validity_minutes > 0:
            # Caller customized the validity but not the hard expiry: match them
            # so the credential is not deleted before its validity window ends.
            total_lifetime = validity
        else:
            total_lifetime = settings.temp_cred_total_lifetime_minutes

        # The hard expiry must never precede the deactivation time.
        total_lifetime = max(total_lifetime, validity)

        # Generate credentials (16-char password, bcrypt hash)
        temp_username, credential_string, credential_hash = generate_temporary_credentials()

        # Calculate expiration times
        now = datetime.now(timezone.utc)
        deactivate_at = now + timedelta(minutes=validity)
        expires_at = now + timedelta(minutes=total_lifetime)
        
        # Resolve the least-privilege scope. None = legacy/unrestricted. When a
        # temp session delegates (parent_scope set), intersect so the child can
        # never exceed its parent.
        from app.core.temp_scope import intersect_scope, expand_vault_caps
        from app.core.id_scope import normalize_id_scope, intersect_id_scope
        from app.services.vault_service import id_ancestry
        is_delegated = parent_scope is not None
        if scope is None and not is_delegated:
            # The no-scope path is LEGACY UNRESTRICTED: the credential reaches everything the
            # minting account can. A caller that also sends a vault restriction list is contradicting
            # itself -- it asked to limit the credential to those vaults but, honored as-is, the list
            # is silently dropped (the per-vault resolve below only runs when effective_scope is not
            # None) and the caller gets a credential far broader than requested. The realistic harm
            # is a delegation surprise: handing that credential to someone else believing it is
            # vault-limited. The vault UI never produces this shape (it always sends a scope
            # alongside selected_vaults), so reject it rather than return an over-broad credential.
            if selected_vaults:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=("A vault restriction list was sent without a scope. Include a scope to "
                            "restrict the credential to those vaults, or omit the list for an "
                            "unrestricted credential."),
                )
            effective_scope = None
            mode = 'selected'
        else:
            requested = scope if scope is not None else parent_scope
            effective_scope = intersect_scope(parent_scope, requested)
            mode = 'all' if vault_access_mode == 'all' else 'selected'
            if is_delegated and parent_vault_mode == 'selected':
                mode = 'selected'  # a child cannot broaden vault access to 'all'

        # The same contradiction as the no-scope case, in its other form: 'all' vault access reaches
        # every vault the account can, so the per-vault resolve below (gated on mode == 'selected')
        # drops any supplied restriction list entirely and the credential ends up broader than the
        # list asks. The vault UI clears selected_vaults whenever the mode is 'all', so this shape
        # is API-only; reject it rather than silently ignore the restriction. (A delegated child is
        # forced to 'selected' above, so this only fires on a non-delegated all-mode mint.)
        if mode == 'all' and selected_vaults:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=("A vault restriction list was sent with all-vault access mode. Use "
                        "'selected' mode to restrict the credential to those vaults, or omit the "
                        "list for all-vault access."),
            )

        # Org policy: may a zero-knowledge vault be in a temp credential's scope at all? Read once here
        # and reused below (the selected-mode per-vault loop + the passcode block).
        from app.core import settings_store
        from app.core import temp_passcode_policy as _tpp
        _pol_raw = settings_store.global_settings(self.db)
        _tp_policy = _tpp.effective_policy(_pol_raw)

        # Per-user cap on ACTIVE temporary credentials: a single account cannot
        # hold unbounded temp creds. Count only credentials that are BOTH is_active AND not yet expired
        # (expiry is lazy — is_active flips only on the next auth attempt or the cleanup sweep — so
        # counting is_active alone would over-count). expires_at is naive UTC, so compare with a naive
        # utcnow(). 0 = unlimited. An admin ACCOUNT is exempt (mirrors the vault-count / storage-budget
        # exemption). The exemption keys on the OWNING account (user_id), not on whether this is a
        # direct or a delegated mint: a temp session's child credential carries the same user_id, so an
        # admin's own delegation is exempt too, while every NON-admin account stays capped whether it
        # mints directly or through a delegated child — which is the delegation-abuse vector the finding
        # cares about (a non-admin cannot amplify past the cap by minting children).
        _max_temp = _tp_policy.get("max_temp_creds_per_user", 0)
        _capped = False
        if _max_temp > 0:
            _owner = self.db.query(User).filter(User.id == user_id).first()
            _capped = not (_owner is not None and acts_as_admin(_owner))

        def _held_to_the_cap(in_turn: bool) -> None:
            if not _capped:
                return
            if in_turn:
                # Serialize concurrent mints for THIS user across the cap COUNT and the INSERT+commit
                # below (no commit intervenes), so two at the boundary cannot both pass. Taken only once
                # the vaults' passwords are checked and the passcodes hashed: each of those may wait for
                # its turn at the password hashes, and this user's other mints would wait for this lock
                # meanwhile, each with a thread and a connection. A
                # transaction-scoped ADVISORY lock (auto-released on commit/rollback) -- not a row
                # lock -- does this without touching the users row, so it never conflicts with the FK
                # KEY SHARE the 'temp_credential_created' audit insert takes on that row. A different
                # user hashes to a different key (same-user only); an uncapped deployment (max 0)
                # takes no lock. lock_timeout is set at the engine level (see database.py).
                from sqlalchemy import text as _sql_text
                self.db.execute(
                    _sql_text("SELECT pg_advisory_xact_lock(:cls, hashtext(:uid))"),
                    {"cls": _TEMP_CRED_CAP_ADVISORY_CLASS, "uid": str(user_id)})
                settings_store.forget(self.db)
            _active_temp = self.db.query(TemporaryCredential).filter(
                TemporaryCredential.user_id == user_id,
                *outstanding_conditions(TemporaryCredential, datetime.utcnow()),
            ).count()
            if _active_temp >= _max_temp:
                # ROLL BACK before raising: this runs in the offload thread and may still hold the
                # advisory lock (and an open transaction); without the rollback the lock would
                # live until get_db's finally closes the session ON THE EVENT LOOP, and a
                # concurrent on-loop DB write could block on it and freeze the loop.
                self.db.rollback()
                # 409 (not 400): the request is well-formed; it conflicts with the current state
                # (already at the active-credential cap). Matches the per-user vault-count cap so
                # the two resource-count limits answer with the same status.
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(f"You already have the maximum of {_max_temp} active temporary "
                            f"credential(s). Revoke one, or ask an administrator to raise the limit."))

        _held_to_the_cap(in_turn=False)     # before any vault's password is checked

        # Resolve each selected grant before any database mutation. Every later
        # persistence decision consumes this canonical plan.
        selected_access_plans = []
        if effective_scope is not None and mode == 'selected':
            # A minter may only grant temporary access to a vault the OWNING account can itself
            # READ. Enforced per selected vault below, BEFORE the password-proof loop, so a
            # non-member can never turn that proof into a vault-password oracle (a correct password
            # would mint 200, a wrong one 400 — a boolean oracle for any vault's password, by id).
            # Resolve the owning account + a permission service once. Local import avoids an
            # import cycle with app.core.authorization.
            from app.core.authorization import PermissionService as _PermissionService
            from app.core.models import VaultPermissionEnum as _VaultPermissionEnum
            _mint_perm = _PermissionService(self.db)
            minting_user = self.db.query(User).filter(User.id == user_id).first()
            parent_ids = {str(v) for v in (parent_vault_ids or [])}
            if parent_vault_scope is not None and not isinstance(parent_vault_scope, dict):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="The parent credential has an invalid stored vault scope.",
                )
            parent_scope_map = parent_vault_scope or {}
            parent_caps_map = parent_vault_caps if isinstance(parent_vault_caps, dict) else {}
            for sv in (selected_vaults or []):
                if not isinstance(sv, dict) or not sv.get('vault_id'):
                    continue
                try:
                    vault_uuid = uuid.UUID(str(sv.get('vault_id')))
                except (ValueError, AttributeError, TypeError):
                    continue
                vid = str(vault_uuid)
                if is_delegated and parent_vault_mode == 'selected' and vid not in parent_ids:
                    continue
                vault = self.db.query(Vault).filter(Vault.id == vault_uuid).first()
                # A secure room's vault is never in a temporary credential: its files are reached in the web app,
                # signed in as oneself (app/core/rooms.py). Skipped like a vault that does not exist.
                if vault is None or getattr(vault, 'room_id', None) is not None:
                    continue
                # Membership pre-check: the owning account must be able to READ this vault. A vault
                # the account cannot read is SKIPPED — treated exactly like a nonexistent id above —
                # so this closes BOTH the mint-time vault-password oracle (for a non-member a wrong
                # OR right password never reaches the proof loop, so the response never depends on
                # it) AND any vault-existence differential (existing-but-forbidden and nonexistent
                # both simply drop out of the selection identically). allow_share stays False — a
                # read-only share is not a basis to mint SFTP/delegation credentials for the vault.
                if (minting_user is None
                        or not _mint_perm.can_access_vault(
                            minting_user, vault_uuid, _VaultPermissionEnum.READ)):
                    continue
                # Org policy may forbid a zero-knowledge vault in a temp credential's scope
                # entirely (a scoped ZK cred still forces the holder to enter the account master
                # passphrase). This is the SINGLE enforcement point for selected grants, so
                # self-service and delegated-child mints both honor it before anything is
                # persisted. The admin-for-user path (no scope) is guarded at its own endpoint,
                # and the unrestricted/all-vaults path is guarded just below.
                if (
                    not _tp_policy['temp_cred_allow_zk_vaults']
                    and getattr(vault, 'type', 'standard') == 'zero_knowledge'
                ):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=("Zero-knowledge vaults can't be included in a temporary "
                                f"credential by organization policy (vault '{vault.name}')."),
                    )

                raw_scope_ids = sv.get('scope_ids')
                if raw_scope_ids is not None and not isinstance(raw_scope_ids, dict):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="scope_ids must be null or an object.",
                    )
                scope_ids = normalize_id_scope(raw_scope_ids)
                caps = expand_vault_caps(sv.get('caps') or [])
                if is_delegated:
                    if parent_vault_mode == 'all':
                        parent_caps = set((parent_scope or {}).get('vault_caps_default', []))
                        parent_scope_ids = None
                    else:
                        parent_caps = set(parent_caps_map.get(vid, []))
                        parent_scope_ids = parent_scope_map.get(vid)
                        if parent_scope_ids is not None and not isinstance(parent_scope_ids, dict):
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="The parent credential has an invalid stored vault scope.",
                            )
                        parent_scope_ids = normalize_id_scope(parent_scope_ids)
                    caps = [cap for cap in caps if cap in parent_caps]
                    scope_ids = intersect_id_scope(
                        parent_scope_ids,
                        scope_ids,
                        lambda cid, v=vault_uuid: id_ancestry(self.db, v, cid),
                    )
                selected_access_plans.append({
                    'request': sv,
                    'vault': vault,
                    'vault_uuid': vault_uuid,
                    'vault_id': vid,
                    'caps': caps,
                    'scope_ids': scope_ids,
                })

            # A wrapped ZK key unlocks the whole vault, so object-level grant maps
            # are rejected even when they normalize to an empty or stale set.
            # Scan before duplicate rejection so input order cannot change the result.
            for plan in selected_access_plans:
                if (
                    getattr(plan['vault'], 'type', 'standard') == 'zero_knowledge'
                    and plan['scope_ids'] is not None
                ):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=("Zero-knowledge vault temporary access must use whole-vault "
                                "scope; file and folder restrictions are not supported."),
                    )
            plan_ids = [plan['vault_id'] for plan in selected_access_plans]
            if len(plan_ids) != len(set(plan_ids)):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="A vault may only be selected once per temporary credential.",
                )

        # A parent whose ZK object grant blocks account key release must not shed
        # that negative boundary by delegating only its otherwise-valid ZK grants.
        # Read the parent rows from the database; request-derived scope maps are not
        # authoritative for this cutoff. Standard-only delegation remains available.
        if created_by_temp_credential_id is not None:
            from app.core.zk_temp_access import credential_has_zk_object_conflict

            if credential_has_zk_object_conflict(
                self.db, created_by_temp_credential_id
            ):
                child_can_reach_zk = (
                    effective_scope is None
                    or mode == 'all'
                    or any(
                        getattr(plan['vault'], 'type', 'standard') == 'zero_knowledge'
                        for plan in selected_access_plans
                    )
                )
                if child_can_reach_zk:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=("A delegated credential cannot include zero-knowledge "
                                "vaults while its parent has object-scoped zero-knowledge access."),
                    )
        # An UNRESTRICTED (effective_scope is None) or ALL-vaults credential does NOT pass through the
        # per-vault selected loop below, yet it reaches every vault the account can access — including
        # zero-knowledge. Enforce the deny here too, fail-closed, before anything is persisted, when the
        # minting account owns or is a keyed member of any active ZK vault. (Selected-mode ZK entries
        # are rejected per-vault in the proof loop; the admin-for-user unrestricted mint is guarded at
        # its own endpoint.)
        if (effective_scope is None or mode == 'all') and not _tp_policy['temp_cred_allow_zk_vaults'] \
                and user_reaches_active_zk_vault(self.db, user_id):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=("Zero-knowledge vaults can't be included in a temporary credential by "
                        "organization policy. Mint a credential scoped to specific standard vaults instead."))

        # A SCOPED 'selected'-mode credential scoped to the vaults page but with no vaults that
        # will actually resolve to an access grant can reach nothing — reject rather than silently
        # mint a dead credential. Keyed on the 'vaults' page (the only signal that governs
        # selected-mode reachability — vault_caps_default is unused in 'selected' mode) and on the
        # vaults that will really persist (a valid id, and for a delegated child one the parent
        # itself holds), so a dashboard/temp-creds-only credential and a request full of unusable
        # ids are both judged correctly.
        #
        # The `effective_scope is not None` term is load-bearing twice over. Mechanically it keeps
        # `.get('pages', [])` off a None. Semantically: a legacy request (no scope, no delegating
        # parent) mints an UNRESTRICTED credential and skips the per-vault resolve entirely, so any
        # selected_vaults it carried are ignored — such a credential is not dead, it is the
        # opposite, and this check would be the wrong shape for it.
        #
        # That combination is still a poor request to honour quietly: the caller sent a restriction
        # list and received a credential reaching everything the account does, zero-knowledge
        # vaults included. Note the zero-knowledge deny above does NOT cover this by default —
        # allow_zk_vaults() returns True unless an organization has explicitly stored False — so
        # under the shipped policy nothing narrows that credential. Rejecting the combination would
        # be a behaviour change on a legacy API shape and is deliberately not made here; it is
        # recorded as a known sharp edge rather than fixed in passing.
        if mode == 'selected' and effective_scope is not None and 'vaults' in effective_scope.get('pages', []):
            if not selected_access_plans:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="This credential is scoped to vaults but no reachable vaults are "
                           "selected — select at least one vault, or switch to 'All vaults'.",
                )

        # Proof-of-knowledge gate: minting a 'selected'-scope credential that includes a
        # password-protected vault REQUIRES that vault's CURRENT password (passed per-vault
        # as selected_vaults[].password). SFTP has no per-vault prompt channel, so the
        # credential itself must embody the proof — without this gate a temp credential
        # would be an SFTP bypass of the vault password. Verified BEFORE anything is
        # persisted, so a bad/absent password mints nothing. We also capture a fingerprint
        # of the proven password hash so SFTP can later detect a rotation and void the proof
        # (a delegated child re-proves too — proof must always bind to the LIVE password,
        # never inherited stale).
        pw_fingerprints = {}  # str(vault_id) -> fingerprint of the proven password hash
        if mode == 'selected' and selected_access_plans:
            for plan in selected_access_plans:
                # The resolve pass above already canonicalized the id (so these keys match the
                # persist loop), resolved a non-null vault, and applied the organization's
                # zero-knowledge policy. This loop only proves vault passwords.
                vault = plan['vault']
                if not vault.password_hash:
                    continue  # not password-protected — nothing to prove
                # Throttle wrong mint-password attempts on the SAME failure-only, fixed-window
                # (vault, account) counter get_vault uses, so the mint proof is not an unthrottled
                # brute-force surface (reachable only by a member, after the pre-check above).
                _rl_key = f"rate_limit:vault:{plan['vault_id']}:{user_id}"
                _rl_limit = rate_limit_settings.vault_attempts_limit(minting_user)
                _rl_window = rate_limit_settings.effective("rate_limit_vault_window_seconds")
                # Shared fail-closed counter: Redis when healthy, the durable DB fallback during a
                # Redis outage — never a skip, which would leave the mint password proof unthrottled.
                if vault_attempt_throttle.over_limit(_rl_key, _rl_limit, _rl_window):
                    self.db.rollback()  # end the transaction before raising (offload thread)
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Too many vault password attempts. Please try again later.",
                    )
                supplied = plan['request'].get('password')
                # A wrong one is counted there, on the shared (vault, account) counter.
                if vault_attempt_throttle.wrong_password(_rl_key, _rl_window, supplied, vault.password_hash):
                    self.db.rollback()  # end the transaction before raising (offload thread)
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=(f"Vault '{vault.name}' is password-protected — its correct "
                                "password is required to grant access via a temporary credential."),
                    )
                pw_fingerprints[plan['vault_id']] = vault_password_fingerprint(vault.password_hash)

        # --- Temporary passcodes (standard, password-protected vaults only) -----------------------
        # A passcode is a SECOND server-side access gate that opens a vault in place of its real
        # password for the holder of this credential — it does NOT re-encrypt content. Policy-gated
        # and fail-closed: computed BEFORE anything is persisted, so a policy violation mints nothing.
        # The plaintext is returned ONCE (like the credential password) and never stored.
        passcode_plans = {}   # str(vault_id) -> {hash, kind, max_uses, expires_at}
        passcode_reveal = []  # [{vault_id, passcode, kind}] returned once to the minter
        # Gate on the SAME condition as the persist loop below (effective_scope is not None) so a
        # passcode is only computed/revealed when a grant row will actually be written to carry its
        # verifier — never reveal a passcode that isn't persisted.
        if effective_scope is not None and mode == 'selected' and selected_access_plans:
            requested = [plan for plan in selected_access_plans
                         if plan['request'].get('issue_passcode')]
            if requested:
                from app.core.password_policy import password_policy_errors
                from app.core.security import generate_passcode
                policy = _tp_policy  # resolved unconditionally above
                if not policy['temp_passcodes_enabled']:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Temporary vault passcodes are disabled by the administrator.")
                if policy['temp_passcode_single_vault_only'] and len(requested) > 1:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="A temporary passcode may only cover a single vault (organization policy).")
                # Complexity config for CUSTOM passcodes (generated ones are always high-entropy),
                # mapped onto the account password_policy validator so both share one implementation.
                complexity_cfg = {
                    "password_min_length": policy['temp_passcode_min_length'],
                    "require_uppercase": policy['temp_passcode_require_uppercase'],
                    "require_lowercase": policy['temp_passcode_require_lowercase'],
                    "require_numbers": policy['temp_passcode_require_numbers'],
                    "require_special": policy['temp_passcode_require_special'],
                }
                # "Same passcode for all": one secret (a supplied custom value, else generated),
                # stored as N independent verifiers.
                shared_plain = shared_kind = None
                if passcode_same_for_all:
                    _custom = next((plan['request'].get('passcode') for plan in requested
                                    if plan['request'].get('passcode')), None)
                    if _custom:
                        shared_plain, shared_kind = _custom, 'custom'
                    else:
                        shared_plain, shared_kind = generate_passcode(policy['temp_passcode_min_length']), 'generated'
                for plan in requested:
                    sv = plan['request']
                    vid = plan['vault_id']
                    vault = plan['vault']
                    if getattr(vault, 'type', 'standard') == 'zero_knowledge':
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=(f"Vault '{vault.name}' is zero-knowledge — temporary passcodes "
                                    "aren't available for it. Add a member or use a disposable "
                                    "standard vault."))
                    if not vault.password_hash:
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=(f"Vault '{vault.name}' has no password, so a passcode gate does "
                                    "not apply."))
                    # Resolve the plaintext + kind for THIS vault.
                    if passcode_same_for_all:
                        plain, kind = shared_plain, shared_kind
                    elif sv.get('passcode'):
                        plain, kind = sv.get('passcode'), 'custom'
                    else:
                        plain, kind = generate_passcode(policy['temp_passcode_min_length']), 'generated'
                    if kind == 'custom':
                        if not policy['temp_passcode_allow_custom']:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Custom temporary passcodes are not allowed; use a generated one.")
                        if not isinstance(plain, str):
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="A custom passcode must be a string.")
                        errs = password_policy_errors(plain, complexity_cfg)
                        if errs:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Passcode must " + "; ".join(errs) + ".")
                    # One-time vs multi-use: per-vault override, else the org default.
                    one_time = sv.get('one_time')
                    if one_time is None:
                        one_time = policy['temp_passcode_one_time_default']
                    max_uses = 1 if one_time else None
                    # Expiry = the credential's validity end, capped by the org max-lifetime if set.
                    p_expires = deactivate_at
                    _max_life = policy['temp_passcode_max_lifetime_minutes']
                    if _max_life and _max_life > 0:
                        p_expires = min(p_expires, now + timedelta(minutes=_max_life))
                    passcode_plans[vid] = {
                        "hash": hash_password(plain), "kind": kind,
                        "max_uses": max_uses, "expires_at": p_expires,
                    }
                    passcode_reveal.append({"vault_id": vid, "passcode": plain, "kind": kind})

        # The caller's session, read again with the account's turn held until the commit below: what ends the
        # account's sessions and takes its credentials away then finds this one, or the session is refused here.
        if judged_again is not None:
            judged_again()
        _held_to_the_cap(in_turn=True)

        # Persist the credential and every selected grant in one database transaction.
        # Redis is written only after the relational state is complete.
        temp_cred = TemporaryCredential(
            user_id=user_id,
            minted_with_admin_power=self._minted_with_admin_power(user_id, created_by_temp_credential_id),
            temp_username=temp_username,
            credential_hash=credential_hash,
            password_shown=True,  # User receives password in this response (never stored for re-reveal)
            deactivate_at=deactivate_at,
            expires_at=expires_at,
            note=(note.strip() if note else None),
            can_create_temp_credentials=bool(can_create_temp_credentials),
            scope=effective_scope,
            vault_access_mode=mode,
            created_by_temp_credential_id=created_by_temp_credential_id,
        )
        from app.core.models import TempCredentialVaultAccess
        try:
            self.db.add(temp_cred)
            self.db.flush()
            if effective_scope is not None and mode == 'selected':
                for plan in selected_access_plans:
                    _pp = passcode_plans.get(plan['vault_id']) or {}
                    self.db.add(TempCredentialVaultAccess(
                        temp_credential_id=temp_cred.id,
                        vault_id=plan['vault_uuid'],
                        vault_caps=plan['caps'],
                        scope_ids=plan['scope_ids'],
                        # Binds the SFTP proof to the password proven above (NULL for
                        # non-password vaults); re-checked against the live hash on access.
                        vault_password_fingerprint=pw_fingerprints.get(plan['vault_id']),
                        # Optional passcode verifier (NULL = no passcode). Computed + policy-checked above.
                        passcode_hash=_pp.get('hash'),
                        passcode_kind=_pp.get('kind'),
                        passcode_max_uses=_pp.get('max_uses'),
                        passcode_expires_at=_pp.get('expires_at'),
                        created_by=created_by_user_id,
                    ))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.db.refresh(temp_cred)

        # The committed row is the credential: every sign-in and request reads it. Nothing keeps a copy
        # of it in Redis.
        return {
            'id': str(temp_cred.id),
            'temp_username': temp_username,
            'credential': credential_string,  # ⚠️ ONLY TIME password is returned!
            # Emit UTC timestamps with a trailing 'Z' so JavaScript's Date()
            # parses them. created_at is naive (DB default) so we append 'Z';
            # deactivate_at/expires_at are tz-aware UTC, so their isoformat()
            # already ends in '+00:00' — normalize that to 'Z' instead of
            # appending a second suffix (which produced an invalid '+00:00Z').
            'created_at': temp_cred.created_at.isoformat() + 'Z',
            'deactivate_at': deactivate_at.isoformat().replace('+00:00', 'Z'),
            'expires_at': expires_at.isoformat().replace('+00:00', 'Z'),
            'validity_minutes': validity,
            'total_lifetime_minutes': total_lifetime,
            'note': (note.strip() if note else None),
            'can_create_temp_credentials': bool(can_create_temp_credentials),
            'scope': effective_scope,
            'vault_access_mode': mode,
            # Any temporary vault passcodes minted with this credential — shown ONCE (like the
            # credential password). Empty when no passcode was requested. [{vault_id, passcode, kind}].
            'passcodes': passcode_reveal,
            'warning': '⚠️ COPY THIS PASSWORD NOW - It cannot be retrieved later!',
            'password_length': len(credential_string),
            'password_policy': 'One-time viewing only. Password is hashed and cannot be retrieved after creation.'
        }

    @_rollback_on_error
    def mint_device_sync_credential(self, device, vault_id, validity_minutes=None, *, secret_hash=None) -> dict:
        """Mint a single-use SFTP sync credential for a registered device, authorized by a device
        GRANT rather than an interactive vault-password proof.

        This is deliberately a SEPARATE path from create_temporary_credential, not a branch through
        it: it NEVER enters the password-VERIFY branch and NEVER touches the per-vault rate limiter
        (a device carries no password), and its scope is fixed server-side (a device cannot choose
        its caps — no self-escalation). The transfer path is otherwise identical to today's temp
        cred, so a device sync behaves exactly like a password-proved one at the SFTP server; only
        HOW it was authorized differs.

        Allows the mint IFF all five predicates hold (else a typed refusal; no password is ever
        supplied, no limiter is ever touched):
          1. an ACTIVE device_grants row for (device, vault)              -> else 'no-grant'
          2. the vault is Standard (never zero-knowledge)                 -> else 'vault-not-standard'
          3. the owning account is active and not locked                 -> else 'account-inactive'
          4. the device is live (is_active + not expired)                -> else 'device-revoked'/'device-expired'
             and ``secret_hash``, the stored form of the secret the request came with, would still let it in
             -> else 'device-secret-stale'
          5. the grant's frozen vault_password_fingerprint still equals the vault's LIVE fingerprint
             -> else the DISTINCT, non-retrying 'grant-needs-reproof' (a rotation voided the proof).

        For a password-protected vault, predicate 5's matched fingerprint is copied from the grant
        straight onto the issued credential's TempCredentialVaultAccess row, so the transfer-time
        proof (_vault_password_proven) passes WITHOUT a fresh password test. Skipping the password
        VERIFY must not skip the fingerprint RECORD, or a password vault would be silently invisible
        over SFTP.

        Returns the credential dict (shown once). The route adds the host key + host/port."""
        # A deployment that offers no SFTP mints no sync credential either (app/core/deployment_profile.py).
        from app.core import deployment_profile
        if deployment_profile.sftp_closed():
            raise HTTPException(status_code=403, detail={"reason": "sftp-not-offered",
                                                         "message": deployment_profile.SFTP_OFF})
        from app.core.models import Device, DeviceGrant, TempCredentialVaultAccess
        from app.core.temp_scope import expand_vault_caps, normalize_scope

        # Predicate 4 (device live) UNDER A ROW LOCK — taken BEFORE any predicate and held through the
        # cred INSERT + commit below, so the whole check→mint is atomic against a concurrent revoke.
        # Lock the device row FOR UPDATE and re-read its state here: a racing revoke/delete of the same
        # device either commits first (this mint then blocks on the lock, re-reads is_active=False and
        # refuses) or blocks until this mint commits (the revoke's collection then sees this cred and
        # deactivates it). Without the lock, under READ COMMITTED a mint could slip a live cred past a
        # revoke that had already collected — the revoked device's cred would then keep working to its
        # TTL. The lock releases only at commit, so the check→insert window never reopens.
        # populate_existing() is NOT optional here: get_current_device_principal already loaded this
        # device on the way in (same request Session), so without it a query matching the cached
        # instance returns the STALE pre-lock attributes — the FOR UPDATE lock would be taken but
        # is_active would keep the value the resolver read, and a mint racing a revoke would slip a
        # live cred past. populate_existing() overwrites the instance with the locked row's committed
        # state, matching the vault-allocation lock (_lock_vault_for_allocation).
        device = (self.db.query(Device).filter(Device.id == device.id)
                  .populate_existing().with_for_update().first())
        if device is None:
            raise _device_mint_refusal("device-revoked")  # deleted out from under us
        if not device.is_active:
            raise _device_mint_refusal("device-revoked")
        # Re-assert SUSPENDED under the lock too, not just is_active — a suspend (the softened
        # reuse response) leaves is_active True, so without this a suspend that commits while this
        # mint waits on the row lock would be missed and a live cred issued after the suspend
        # deactivated the device's in-flight creds (the same race, through the suspend door). The
        # under-lock terminal-state set must match the resolver's: revoked + suspended + expired.
        if getattr(device, "suspended", False):
            raise _device_mint_refusal("device-suspended")
        # device.expires_at is stored naive-UTC (like temp_cred.expires_at), so compare with a naive
        # utcnow() — an aware value here would raise on the comparison.
        if device.expires_at is not None and device.expires_at <= datetime.utcnow():
            raise _device_mint_refusal("device-expired")
        # The secret again, too, with the question the request was let in by (app/api/api_server.py
        # get_current_device_principal): the device's present one, or the one before it inside the grace window, which
        # is there for a request under way as the device changes its own. An owner's restore gives the outgoing secret
        # no grace: a request that came with it before the device was suspended and restored got a credential still.
        if secret_hash is not None and device.secret_hash != secret_hash:
            from app.api.api_server import _device_prev_secret_within_grace
            if device.prev_secret_hash != secret_hash or not _device_prev_secret_within_grace(device):
                raise _device_mint_refusal("device-secret-stale")

        # Predicate 1 (an active grant for exactly this device+vault).
        grant = self.db.query(DeviceGrant).filter(
            DeviceGrant.device_id == device.id,
            DeviceGrant.vault_id == vault_id,
            DeviceGrant.is_active == True,  # noqa: E712
        ).first()
        if grant is None:
            raise _device_mint_refusal("no-grant")

        # Predicate 2 (a Standard, existing vault). A grant to a since-deleted vault is effectively
        # no grant; a zero-knowledge vault is never SFTP-syncable (its keys are never server-side)
        # so the device path refuses it outright — no ZK material is ever reached.
        vault = self.db.query(Vault).filter(Vault.id == vault_id).first()
        if vault is None:
            raise _device_mint_refusal("no-grant")
        if getattr(vault, 'type', 'standard') == 'zero_knowledge':
            raise _device_mint_refusal("vault-not-standard")

        # Predicate 3 (the owning account is active and not locked by an administrator; an
        # automatic lock after wrong passwords never freezes a device).
        owner = self.db.query(User).filter(User.id == device.user_id).first()
        if owner is None or not owner.is_active or admin_locked(owner):
            raise _device_mint_refusal("account-inactive")
        # The owning account's sign-in through its single sign-on provider has lapsed, or the provider refused the
        # person: recoverable by that sign-in, so its own reason (the message names the provider).
        from app.services import sso_freshness
        lapse = sso_freshness.lapsed(self.db, getattr(owner, "id", None))
        if lapse is not None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail={"reason": "sso-freshness-lapsed", "message": sso_freshness.refusal_text(lapse)})

        # Predicate 5 (the grant is still proven). The grant's frozen fingerprint must still equal
        # the vault's LIVE password fingerprint; a server-side add/change/rotation of the vault
        # password changes it -> mismatch -> 'grant-needs-reproof' (a DISTINCT, non-retrying reason;
        # the desktop shows "re-prove once", never a hard deny). No password is tested; the limiter
        # is never touched. For a no-password vault both sides are None and this passes. This mirrors
        # the SFTP-side re-check (_vault_password_proven), so mint-time and transfer-time agree.
        live_fp = vault_password_fingerprint(vault.password_hash) if vault.password_hash else None
        if grant.vault_password_fingerprint != live_fp:
            raise _device_mint_refusal("grant-needs-reproof")

        # Per-device outstanding-credential cap: a SEPARATE bound from the per-user interactive cap
        # (create_temporary_credential's max_temp_creds_per_user), so a compromised device is bounded
        # on its own and neither path can starve or exhaust the other. 0 = unlimited. "Outstanding"
        # is the ONE shared slot predicate (app/core/temp_cred_slot.outstanding_conditions), so the
        # mint and the pre-flight count the same set: a credential holds a slot from mint until its
        # connection FINISHES (the close hook sets slot_released_at) or its VALIDITY window ends
        # (deactivate_at) -- NOT at first-auth. is_used is deliberately out of it: a spent cred stays
        # IN USE while its connection is open, and the validity bound (not the 65-min hard expiry)
        # frees a SIGKILLed one, which is what closes the measured unspent-credential amplifier.
        cap = getattr(settings, "max_device_sync_creds_per_device", 0) or 0
        if cap > 0:
            active_for_device = self.db.query(TemporaryCredential).filter(
                TemporaryCredential.device_id == device.id,
                *outstanding_conditions(TemporaryCredential, datetime.utcnow()),
            ).count()
            if active_for_device >= cap:
                # ROLL BACK before raising: the mint holds the device row FOR UPDATE and runs in the
                # offload thread, so without this the row lock would live until get_db's finally
                # closes the session on the event loop (the latent twin of the per-user cap deadlock).
                self.db.rollback()
                # 409 (well-formed request, conflicts with current state), mirroring the per-user
                # cap's status. NOT a password/limiter path.
                raise _device_mint_refusal("device-cred-cap", http_status=status.HTTP_409_CONFLICT)

        # ---- Mint. A single-use, short-TTL SFTP credential, same lifetimes as the interactive path.
        # The client MAY request a shorter validity so the credential stops authenticating sooner —
        # a tighter usable window if the transfer finishes early or the cred is intercepted. It is
        # CLAMPED to [1, server default]: it can only SHORTEN, never extend past the server's
        # configured ceiling, so a device can never mint a longer-lived credential than the
        # interactive path. None (the default) uses the server value unchanged.
        server_validity = settings.temp_cred_validity_minutes
        if validity_minutes is not None:
            validity = max(1, min(int(validity_minutes), server_validity))
        else:
            validity = server_validity
        total_lifetime = max(settings.temp_cred_total_lifetime_minutes, validity)
        temp_username, credential_string, credential_hash = generate_temporary_credentials()
        now = datetime.now(timezone.utc)
        deactivate_at = now + timedelta(minutes=validity)
        expires_at = now + timedelta(minutes=total_lifetime)

        # A non-NULL selected-mode scope so the SFTP layer treats this as a scoped credential and
        # enforces the per-vault caps + the fingerprint (a NULL scope would be legacy/unrestricted).
        scope = normalize_scope({"pages": ["vaults"]})
        caps = expand_vault_caps(DEVICE_SYNC_VAULT_CAPS)

        temp_cred = TemporaryCredential(
            user_id=device.user_id,
            minted_with_admin_power=self._minted_with_admin_power(device.user_id, None),
            temp_username=temp_username,
            credential_hash=credential_hash,
            password_shown=True,
            deactivate_at=deactivate_at,
            expires_at=expires_at,
            note=None,
            can_create_temp_credentials=False,
            scope=scope,
            vault_access_mode='selected',
            device_id=device.id,  # the revocation cascade's primary join key — every device mint stamps it.
        )
        try:
            self.db.add(temp_cred)
            self.db.flush()
            self.db.add(TempCredentialVaultAccess(
                temp_credential_id=temp_cred.id,
                vault_id=vault.id,
                vault_caps=caps,
                scope_ids=None,  # the whole vault (device sync is not file/folder-restricted)
                # The grant's fingerprint (== live_fp by predicate 5) recorded WITHOUT a password
                # test, so _vault_password_proven accepts this cred at transfer for a password vault.
                # NULL for a no-password vault.
                vault_password_fingerprint=grant.vault_password_fingerprint,
                created_by=device.user_id,
            ))
            # Record device sync activity on the successful mint — part of THIS atomic commit, on the
            # device row already locked above. Naive-UTC, matching the device's other timestamps.
            device.last_seen = datetime.utcnow()
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self.db.refresh(temp_cred)

        return {
            'id': str(temp_cred.id),
            'temp_username': temp_username,
            'credential': credential_string,  # ⚠️ ONLY TIME the password is returned!
            'created_at': temp_cred.created_at.isoformat() + 'Z',
            'deactivate_at': deactivate_at.isoformat().replace('+00:00', 'Z'),
            'expires_at': expires_at.isoformat().replace('+00:00', 'Z'),
            'validity_minutes': validity,
            'total_lifetime_minutes': total_lifetime,
            'vault_id': str(vault.id),
            'warning': '⚠️ COPY THIS PASSWORD NOW - It cannot be retrieved later!',
        }

    def _minted_with_admin_power(self, account_id, parent_credential_id) -> bool:
        """Whether administrator power applies to the session making a credential for ``account_id`` now: the
        account's, on this surface, and its parent credential's when a credential makes one (a credential made
        without it passes none on)."""
        owner = self.db.query(User).filter(User.id == account_id).first()
        if owner is None or not acts_as_admin(owner):
            return False
        if parent_credential_id is not None:
            parent = self.db.query(TemporaryCredential).filter(TemporaryCredential.id == parent_credential_id).first()
            if parent is not None and parent.minted_with_admin_power is False:
                return False
        return True

    def terminate_session(self, session_token: str):
        """
        Terminate a session.
        
        Args:
            session_token: the plaintext session token to terminate
        """
        session = self.db.query(ActiveSession).filter(
            ActiveSession.session_token == hash_session_token(session_token)
        ).first()

        if session:
            self._terminate_session(session)
    
    def cleanup_expired_sessions(self):
        """Clean up expired sessions and temporary credentials."""
        now = datetime.now(timezone.utc)
        
        # Expire sessions
        expired_sessions = self.db.query(ActiveSession).filter(
            and_(
                ActiveSession.is_active == True,
                ActiveSession.expires_at.isnot(None),
                ActiveSession.expires_at < now
            )
        ).all()
        
        for session in expired_sessions:
            self._terminate_session(session)
        
        # Deactivate temporary credentials after validity period
        expired_temp_creds = self.db.query(TemporaryCredential).filter(
            and_(
                TemporaryCredential.is_active == True,
                TemporaryCredential.deactivate_at < now
            )
        ).all()
        
        for temp_cred in expired_temp_creds:
            temp_cred.is_active = False
        
        # Delete old temporary credentials
        old_temp_creds = self.db.query(TemporaryCredential).filter(
            TemporaryCredential.expires_at < now
        ).all()
        
        for temp_cred in old_temp_creds:
            # Terminate associated sessions
            for session in temp_cred.sessions:
                if session.is_active:
                    self._terminate_session(session)
            
            # Delete the credential
            self.db.delete(temp_cred)
        
        self.db.commit()
    
    def create_sftp_key_session(self, user: User, ip_address: str) -> str:
        """Create an SFTP session for a user authenticated via SSH public key.

        No password is involved (paramiko has already verified the client holds the
        private key before this is called). Like an SFTP password sign-in, this does NOT
        terminate the user's other sessions, so a service account may hold concurrent
        SFTP connections. Revoked like any session (lock/deactivate publishes a
        force-close; the SFTP layer re-checks is_active/is_locked every op). Stamps the account's last
        sign-in like every other door (committed with the session row).

        It ends as late as a password's session does: the SFTP layer asks for that end at every operation, and a
        connection in use is never ended as idle (app/core/live_session.py note_use)."""
        from app.services.sign_in import SESSION_ROW_LIFETIME
        now = datetime.now(timezone.utc)
        user.last_login = now
        return self._create_session(user, None, ip_address, expires_at=now + SESSION_ROW_LIFETIME, channel=self.SFTP)

    def _create_session(
        self,
        user: User,
        temp_credential_id: Optional[uuid.UUID],
        ip_address: str,
        expires_at: Optional[datetime] = None,
        channel: Optional[str] = None,
        commit: bool = True,
        passkey: Optional[str] = passkey_sessions.NO_PASSKEY,
    ) -> str:
        """Create a new active session, signed in on ``channel`` (WEB or SFTP), with ``passkey`` (its id), without
        one, or, in the place of a session that does not say, None (app/core/passkey_sessions.py).

        ``commit=False`` writes the row without committing it: the caller commits it with the rest of its
        transaction (a renewal commits the new session and the end of the old one together). No cache entry is
        made for a row that may never exist."""
        session_token = generate_session_token()
        # On the administration on demand a session ends no later than its run (app/core/admin_run.py).
        from app.core import admin_run
        expires_at = admin_run.cap(expires_at)

        # Store the token's SHA-256 hash at rest, not the token itself: a database read then yields
        # no usable session credential. The plaintext is returned to the caller (and embedded in the
        # JWT) and never persisted; verification hashes the presented token to match this row.
        session = ActiveSession(
            session_token=hash_session_token(session_token),
            user_id=user.id,
            temp_credential_id=temp_credential_id,
            ip_address=ip_address,
            expires_at=expires_at,
            channel=channel,
            surface=surfaces.current_surface(),
            passkey_id=passkey,
        )

        # The committed row is the session: every request reads it by the token's hash. Nothing keeps a
        # copy of it in Redis.
        self.db.add(session)
        if not commit:
            self.db.flush()
            return session_token
        self.db.commit()
        self.db.refresh(session)

        return session_token

    def _terminate_session(self, session: ActiveSession):
        """Terminate a session."""
        session.is_active = False
        self.db.commit()
    
    def _terminate_existing_sessions(self, user_id: uuid.UUID, commit: bool = True):
        """Mark the account's other web sessions inactive (never a temporary credential's, never an
        SFTP session): a web sign-in with a password keeps one web session at a time. A session written
        by an earlier release (no channel) counts as a web one. ``commit=False`` leaves the commit to the
        caller: a commit here would end the caller's turns before its own session is written."""
        existing_sessions = self.db.query(ActiveSession).filter(
            and_(
                ActiveSession.user_id == user_id,
                ActiveSession.is_active == True,
                ActiveSession.temp_credential_id.is_(None),
                or_(ActiveSession.channel.is_(None), ActiveSession.channel == self.WEB),
            )
        ).all()
        
        for session in existing_sessions:
            if commit:
                self._terminate_session(session)
            else:
                session.is_active = False
    
    def _global_setting(self, key, default):
        """A positive-integer override from the admin SystemSetting('global') blob, or `default`
        (the env value) when absent / non-positive / unreadable. Lets the admin Settings UI tune the
        login limits without a redeploy. FAILS SAFE to `default` so a settings-read hiccup (e.g. a
        pre-migration DB) can never break login."""
        from app.core import settings_store
        try:
            blob = settings_store.global_settings(self.db)
            n = int(blob.get(key)) if blob else 0
            return n if n > 0 else default
        except Exception:  # noqa: BLE001 — fail safe to the env default; login must not break
            return default

    def _check_rate_limit(self, identifier: str, ip_address: str):
        """
        Check the login rate limit (per-username AND per-IP).

        Auth must FAIL CLOSED on a Redis outage: a throttle that silently
        disappears would let an attacker brute-force at will (the correct
        password is still distinguishable, so session-creation failing later
        doesn't close the oracle). We therefore call the Redis limiter with
        fail_open=False and, if Redis is unavailable, fall back to a durable
        DB-backed throttle instead of waving the request through. The DB account
        lockout (failed_login_attempts -> is_locked) remains the final backstop.

        Raises RateLimitExceededError if the limit is exceeded; returns rate
        limit info (for response headers) otherwise.
        """
        from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable

        # The admin 'Max Login Attempts' / 'Login window' settings override the env defaults when
        # configured (bounded + fail-safe-to-deployment via the rate-limit registry).
        user_limit = rate_limit_settings.effective("max_login_attempts")
        ip_limit = user_limit * 2  # 2x threshold for IPs
        window = rate_limit_settings.effective("rate_limit_login_window_seconds")

        try:
            return self._redis_rate_limit(
                rate_limiter, identifier, ip_address, user_limit, ip_limit, window
            )
        except RateLimiterUnavailable:
            # Redis is down. Do NOT disable throttling — fall back to the DB.
            return self._db_fallback_rate_limit(
                identifier, ip_address, user_limit, ip_limit, window
            )

    def _check_device_rate_limit(self, device_id, ip_address):
        """Throttle device-sync auth in the DEVICE's own bucket, keyed by device id — never the
        shared IP/username login bucket — so a looping sync client bounds only itself and a second
        device is unaffected by the first. Same fail-closed posture as the login throttle: on a Redis
        outage it drops to the durable DB fallback, also keyed by device, so an outage cannot silently
        revert to IP-keying. `ip_address` is accepted for signature symmetry and audit parity; the
        bucket is deliberately NOT keyed on it (that is the point — devices behind one egress IP must
        not share a bucket)."""
        from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable, retry_after_seconds
        limit = rate_limit_settings.effective("rate_limit_device_sync_attempts")
        window = rate_limit_settings.effective("rate_limit_device_sync_window_seconds")

        try:
            allowed, remaining, reset = rate_limiter.check_rate_limit(
                f"device_sync:{device_id}", limit, window,
                prefix="rate_limit", fail_open=False,
            )
            if not allowed:
                retry_after = retry_after_seconds(reset, window)
                # Same wording as the per-username login throttle: the web-login 429 handler echoes
                # this message, and a device-specific one there would tell a prober the username is a
                # sync credential. SFTP surfaces AUTH_FAILED uniformly, so it reveals nothing either way.
                raise RateLimitExceededError(
                    f"Too many login attempts. Please try again in {retry_after} seconds.",
                    retry_after=retry_after, limit=limit, remaining=0,
                )
            return {'limit': limit, 'remaining': remaining, 'reset': reset}
        except RateLimiterUnavailable:
            # Redis down -> the durable DB throttle, still keyed by DEVICE (a distinct action from the
            # login fallbacks), so the outage does not collapse the per-device bound onto the IP one.
            allowed, retry = self._db_throttle_hit(str(device_id), "device_sync", limit, window)
            if not allowed:
                raise RateLimitExceededError(
                    f"Too many login attempts. Please try again in {retry} seconds.",
                    retry_after=retry, limit=limit, remaining=0,
                )
            return {'limit': limit, 'remaining': max(0, limit - 1),
                    'reset': int(time.time()) + window}

    # The typed pre-flight vocabulary. A device asks "can I sync right now?" and gets ONE of these,
    # about ITS OWN state only -- never anything that distinguishes another device's or a vault's
    # existence (the auth resolver already collapses unknown/foreign/retired-past-grace secrets to
    # one 401 before any of this runs). Precedence is documented on device_sync_preflight.
    PREFLIGHT_OK = "ok"
    PREFLIGHT_SFTP_NOT_OFFERED = "sftp-not-offered"
    PREFLIGHT_SERVER_NOT_READY = "server-not-ready"
    PREFLIGHT_GRANT_NEEDED = "grant-needed"
    PREFLIGHT_CAP_REACHED = "cap-reached"
    PREFLIGHT_RATE_LIMITED = "rate-limited"

    def device_sync_rate_state(self, device_id) -> Tuple[bool, int]:
        """PEEK the device's own SFTP-auth throttle bucket -- is it over its limit right now, and
        for how long -- WITHOUT charging it. The read-only twin of _check_device_rate_limit: same
        bucket key (device_sync:<device_id>), same limit/window, same Redis->DB fail-closed posture
        (peek Redis while the breaker is closed, else the durable RateLimitRecord peek keyed by
        DEVICE), so the pre-flight reports exactly the throttle a real SFTP auth would meet, one step
        early and without spending a slot. That bucket is charged at the SFTP door, never at the
        mint, so a mint-time caller has no other way to learn its sync-auth standing.
        Returns (rate_limited, retry_after_seconds)."""
        from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable
        limit = rate_limit_settings.effective("rate_limit_device_sync_attempts")
        window = rate_limit_settings.effective("rate_limit_device_sync_window_seconds")
        try:
            return rate_limiter.peek_rate_limit(
                f"device_sync:{device_id}", limit, window, prefix="rate_limit")
        except RateLimiterUnavailable:
            # Redis unavailable (breaker open, or the peek itself errored) -> the durable DB counter,
            # still keyed by DEVICE, read WITHOUT incrementing, so an outage cannot silently
            # under-report the block or collapse the per-device bound onto the IP one.
            return self._db_throttle_peek(str(device_id), "device_sync", limit, window)

    def device_sync_preflight(self, device, *, server_ready: bool) -> dict:
        """A typed, non-enumerating "can this device sync?" answer about THIS device ONLY. Reads
        only: never mints, never charges the device bucket, never writes the breaker.

        `server_ready` is the caller's PURE-READ verdict on infrastructure (the Redis breaker via
        redis_circuit_open(), the SFTP host key, the DB) -- computed in the route so this method
        stays a pure DB+peek reader. Precedence, most-blocking first, so the desktop is told the ONE
        thing to act on:

          1. sftp-not-offered -- the deployment offers no SFTP at all (app/core/deployment_profile.py),
             in the mint's own words: the reason and message its 403 carries. It will never sync, so
             it comes ahead of server-not-ready: such a deployment may have no host key, which would
             otherwise read as a transient fault and keep the desktop waiting for a sync that never
             comes. The same for every caller, so it says nothing about this device.
          2. server-not-ready -- the deployment is degraded (breaker open / host key missing / DB
             down). Transient infra beats any authz answer: never send a device chasing a grant it
             already holds, or hammering, while the server cannot serve. Replaces today's untyped 500.
          3. grant-needed     -- this device has ZERO active grants, so there is nothing to sync. It
             reveals only the device's own grant COUNT (already visible to it via /device/grants):
             it names no vault and never says whether any vault exists, so it leaks no more than the
             mint's own 'no-grant', which is identical for a missing and for an ungranted vault.
          4. cap-reached      -- the device is at its per-device outstanding-credential cap; another
             mint would 409. A HARDER stop than a rate limit (slots free only as creds are spent or
             expire), and the honest answer when throttled SFTP auth has let unspent creds pile up
             against the cap -- so it is reported AHEAD of rate-limited, the signal the desktop backs
             off minting on.
          5. rate-limited     -- the device's SFTP-auth bucket is over its limit; carries the DEVICE
             bucket's own retry-after (never the IP bucket's).
          6. ok               -- has a grant, under the cap, under the rate limit, server ready.
        """
        from app.core import deployment_profile
        from app.core.models import DeviceGrant

        if deployment_profile.sftp_closed():
            return {"status": self.PREFLIGHT_SFTP_NOT_OFFERED, "message": deployment_profile.SFTP_OFF}

        if not server_ready:
            return {"status": self.PREFLIGHT_SERVER_NOT_READY}

        has_grant = self.db.query(DeviceGrant.id).filter(
            DeviceGrant.device_id == device.id,
            DeviceGrant.is_active == True,  # noqa: E712
        ).first() is not None
        if not has_grant:
            return {"status": self.PREFLIGHT_GRANT_NEEDED}

        # The SAME shared slot predicate the mint's cap check uses (outstanding_conditions), so the
        # pre-flight says cap-reached exactly when the next mint would 409. 0 = unlimited.
        cap = getattr(settings, "max_device_sync_creds_per_device", 0) or 0
        if cap > 0:
            outstanding = self.db.query(TemporaryCredential).filter(
                TemporaryCredential.device_id == device.id,
                *outstanding_conditions(TemporaryCredential, datetime.utcnow()),
            ).count()
            if outstanding >= cap:
                return {"status": self.PREFLIGHT_CAP_REACHED}

        rate_limited, retry_after = self.device_sync_rate_state(device.id)
        if rate_limited:
            return {"status": self.PREFLIGHT_RATE_LIMITED, "retry_after": retry_after}

        return {"status": self.PREFLIGHT_OK}

    def _check_username_rate_limit(self, username: str):
        """Throttle a KNOWN temp_ credential that has no live device in its OWN per-username bucket
        (`login_user:<username>`) at the login per-username limit — and NEVER charge the shared
        `login_ip:<ip>` bucket. A hand-out credential, or one whose device was deleted (device_id SET
        NULL), is still bounded, just in a bucket of its own, so a client looping on it cannot spend
        the human's per-IP login budget and lock the owner out. Same fail-closed posture as the login
        throttle: on a Redis outage it drops to the durable DB fallback, keyed by username."""
        from app.core.name_keys import name_key
        from app.core.rate_limiter import rate_limiter, RateLimiterUnavailable, retry_after_seconds
        user_limit = rate_limit_settings.effective("max_login_attempts")
        window = rate_limit_settings.effective("rate_limit_login_window_seconds")
        entry = str(uuid.uuid4())
        bucket = f"login_user:{name_key(username)}"
        try:
            allowed, remaining, reset = rate_limiter.check_rate_limit(
                bucket, user_limit, window,
                prefix="rate_limit", fail_open=False, entry_id=entry,
            )
            if not allowed:
                retry_after = retry_after_seconds(reset, window)
                raise RateLimitExceededError(
                    f"Too many login attempts. Please try again in {retry_after} seconds.",
                    retry_after=retry_after, limit=user_limit, remaining=0,
                )
            return {'limit': user_limit, 'remaining': remaining, 'reset': reset,
                    'charges': [("cache", bucket, entry)]}
        except RateLimiterUnavailable:
            allowed, retry, charge = self._db_throttle_charge(name_key(username), "login_user", user_limit, window)
            if not allowed:
                raise RateLimitExceededError(
                    f"Too many login attempts. Please try again in {retry} seconds.",
                    retry_after=retry, limit=user_limit, remaining=0,
                )
            return {'limit': user_limit, 'remaining': max(0, user_limit - 1),
                    'reset': int(time.time()) + window, 'charges': [("database",) + charge]}

    def _redis_rate_limit(self, rate_limiter, identifier, ip_address,
                          user_limit, ip_limit, window):
        """Primary, Redis-backed sliding-window throttle (fail closed)."""
        from app.core.rate_limiter import retry_after_seconds
        # Per-name limit, from this address: the same limit from somewhere else is a separate
        # budget, so guessing from one address cannot throttle the account's owner signing in from
        # another. Guessing from many addresses at once meets the account-wide lock. Each charge is named,
        # so a sign-in that succeeds can give it back (_give_back).
        charges = []
        user_bucket, user_entry = login_user_key(identifier, ip_address), str(uuid.uuid4())
        allowed_user, remaining_user, reset_user = rate_limiter.check_rate_limit(
            user_bucket, user_limit, window,
            prefix="rate_limit", fail_open=False, entry_id=user_entry,
        )
        if not allowed_user:
            retry_after = retry_after_seconds(reset_user, window)
            raise RateLimitExceededError(
                f"Too many login attempts. Please try again in {retry_after} seconds.",
                retry_after=retry_after, limit=user_limit, remaining=0,
            )

        charges.append(("cache", user_bucket, user_entry))

        # Per-IP limit (2x threshold), kept under the address's throttle subject.
        from app.core.addresses import throttle_subject
        ip_bucket, ip_entry = f"login_ip:{throttle_subject(ip_address)}", str(uuid.uuid4())
        allowed_ip, remaining_ip, reset_ip = rate_limiter.check_rate_limit(
            ip_bucket, ip_limit, window,
            prefix="rate_limit", fail_open=False, entry_id=ip_entry,
        )
        if not allowed_ip:
            retry_after = retry_after_seconds(reset_ip, window)
            raise RateLimitExceededError(
                f"Too many login attempts from this IP. Try again in {retry_after} seconds.",
                retry_after=retry_after, limit=ip_limit, remaining=0,
            )
        charges.append(("cache", ip_bucket, ip_entry))

        # Return rate limit info for response headers (use more restrictive limit).
        return {'limit': user_limit, 'remaining': remaining_user, 'reset': reset_user, 'charges': charges}

    def _db_fallback_rate_limit(self, identifier, ip_address,
                                user_limit, ip_limit, window):
        """DB-backed throttle used only when Redis is unavailable, so a Redis
        outage cannot silently disable login throttling."""
        allowed_user, retry_user, user_charge = self._db_throttle_charge(
            login_user_key(identifier, ip_address, prefixed=False), "login_user", user_limit, window
        )
        if not allowed_user:
            raise RateLimitExceededError(
                f"Too many login attempts. Please try again in {retry_user} seconds.",
                retry_after=retry_user, limit=user_limit, remaining=0,
            )

        from app.core.addresses import throttle_subject
        allowed_ip, retry_ip, ip_charge = self._db_throttle_charge(
            throttle_subject(ip_address), "login_ip", ip_limit, window
        )
        if not allowed_ip:
            raise RateLimitExceededError(
                f"Too many login attempts from this IP. Try again in {retry_ip} seconds.",
                retry_after=retry_ip, limit=ip_limit, remaining=0,
            )

        return {'limit': user_limit, 'remaining': max(0, user_limit - 1),
                'reset': int(time.time()) + window,
                'charges': [("database",) + user_charge, ("database",) + ip_charge]}

    @classmethod
    def _give_back(cls, throttle) -> None:
        """A sign-in succeeded: give back the login throttle's charges its attempt made (the info
        _check_rate_limit or _check_username_rate_limit returned), so the throttle counts failed
        attempts only. Since 0.33.0 the smart lockout bounds guessing per account and per address, and
        a right password is not a guess: counting them refused the sixth sign-in in five minutes, and
        the eleventh from one address, to people who typed their password right. Best-effort: a charge
        that cannot be given back stays counted until its window passes it."""
        from app.core.rate_limiter import rate_limiter
        for charge in (throttle or {}).get("charges") or ():
            try:
                if charge[0] == "cache":
                    rate_limiter.release(charge[1], charge[2], prefix="rate_limit")
                else:
                    cls._db_throttle_release(*charge[1:])
            except Exception:  # noqa: BLE001 - never fail a sign-in that has succeeded
                pass

    @classmethod
    def _db_throttle_hit(cls, identifier: str, action: str, limit: int, window: int):
        """_db_throttle_charge without the charge: (allowed, retry_after_seconds)."""
        return cls._db_throttle_charge(identifier, action, limit, window)[:2]

    @staticmethod
    def _db_throttle_release(identifier: str, action: str, window_start) -> None:
        """Give back one attempt _db_throttle_charge counted in the window that started at
        ``window_start``: one fewer in that window, never below zero. A window that has started over
        since holds none of it, and is left alone. Own short-lived session, like the charge;
        best-effort."""
        try:
            tbl = RateLimitRecord.__table__
            with get_db_context() as db:
                db.execute(tbl.update().where(
                    tbl.c.identifier == identifier, tbl.c.action == action,
                    tbl.c.window_start == window_start, tbl.c.attempt_count > 0,
                ).values(attempt_count=tbl.c.attempt_count - 1))
        except Exception:  # noqa: BLE001 - a charge not given back stays counted, as before
            pass

    @staticmethod
    def _db_throttle_charge(identifier: str, action: str, limit: int, window: int):
        """Count one login attempt against a fixed DB window (RateLimitRecord).

        Returns (allowed, retry_after_seconds, charge; see below). Coarser than the Redis sliding
        window but durable, so throttling survives a Redis outage. Implemented as
        a single atomic INSERT ... ON CONFLICT (identifier, action) DO UPDATE so
        concurrent attempts can't create duplicate rows that split the count (the
        fallback is precisely the path that must hold up under a brute-force
        burst). Runs in its OWN short-lived session so its commit/rollback can
        never touch the surrounding auth transaction, and the attempt is counted
        regardless of whether that auth transaction later succeeds.

        Fails CLOSED (deny with a SHORT retry) on its own error. This fallback
        runs precisely when Redis is already down, so a simultaneous DB-throttle
        failure must not silently disable login throttling (which would let one IP
        spray across usernames unbounded). The retry is short so a transient DB
        hiccup briefly denies and recovers, rather than blocking legitimate users
        for the whole window; the DB account lockout remains the final backstop.

        Timestamps are naive UTC to match the column type (TIMESTAMP WITHOUT TIME
        ZONE) and so the window comparison happens entirely inside Postgres.

        Returns (allowed, retry_after_seconds, charge): ``charge`` is (identifier, action,
        window_start) for an allowed attempt, which _db_throttle_release gives back, else None.
        """
        from app.core.rate_limiter import retry_after_seconds
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=window)
        # A short deny used when the fallback can't establish the count -- long enough to bound a
        # spray during the Redis+DB double-failure, short enough that a transient hiccup recovers.
        fail_closed_retry = retry_after_seconds(_epoch(now) + _FAIL_CLOSED_DENY_SECONDS,
                                                window, _epoch(now))
        try:
            tbl = RateLimitRecord.__table__
            # On conflict: if the stored window has expired, restart it (count=1,
            # window_start=now); otherwise increment within the current window.
            expired = tbl.c.window_start < cutoff
            stmt = (
                pg_insert(tbl)
                .values(
                    id=uuid.uuid4(), identifier=identifier, action=action,
                    attempt_count=1, window_start=now, last_attempt=now,
                )
                .on_conflict_do_update(
                    index_elements=[tbl.c.identifier, tbl.c.action],
                    set_={
                        "attempt_count": case((expired, 1), else_=tbl.c.attempt_count + 1),
                        "window_start": case((expired, now), else_=tbl.c.window_start),
                        "last_attempt": now,
                    },
                )
                .returning(tbl.c.attempt_count, tbl.c.window_start)
            )
            from app.core import redis_guard
            with get_db_context() as db:
                # Elapsed-only warning (function + seconds, never the query) so a slow paused-Redis
                # attempt that dropped to this DB fallback can be attributed to its path.
                row = redis_guard.timed_db(
                    "_db_throttle_hit", lambda: db.execute(stmt).first())  # commits on exit
            if row is None:
                return False, fail_closed_retry, None
            count, win_start = row[0], row[1]
            if count > limit:
                return False, retry_after_seconds(_window_reset(win_start, window, now), window,
                                                  _epoch(now)), None
            return True, 0, (identifier, action, win_start)
        except Exception:
            # Fail CLOSED: with Redis already down, silently allowing here would
            # disable login throttling entirely. Deny briefly; the DB account
            # lockout remains the final backstop.
            return False, fail_closed_retry, None

    @staticmethod
    def _db_throttle_peek(identifier: str, action: str, limit: int, window: int) -> Tuple[bool, int]:
        """Read-only twin of _db_throttle_hit: is (identifier, action) at/over its limit in the
        current DB window, WITHOUT counting an attempt? SELECTs the one RateLimitRecord row and
        applies the predicate the charging path would reach AFTER its increment -- the next charge is
        refused iff the in-window count is already >= limit -- so a peek and the real attempt that
        follows it agree. A row whose window has expired reads as not-limited (the next charge
        restarts it at 1). Fails CLOSED (limited, a short retry) on its own error, exactly as
        _db_throttle_hit does: this path runs precisely when Redis is already down, and a silent
        'not limited' here would under-report a real block. A pure SELECT in its own short-lived
        session -- no write, nothing to commit."""
        from app.core.rate_limiter import retry_after_seconds
        from sqlalchemy import select
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=window)
        fail_closed_retry = retry_after_seconds(_epoch(now) + _FAIL_CLOSED_DENY_SECONDS,
                                                window, _epoch(now))
        try:
            tbl = RateLimitRecord.__table__
            stmt = select(tbl.c.attempt_count, tbl.c.window_start).where(
                tbl.c.identifier == identifier, tbl.c.action == action)
            from app.core import redis_guard
            with get_db_context() as db:
                # Elapsed-only warning (function + seconds, never the query), matching _db_throttle_hit,
                # so a slow paused-Redis peek that dropped to this DB read is attributable to its path.
                row = redis_guard.timed_db("_db_throttle_peek", lambda: db.execute(stmt).first())
            if row is None:
                return False, 0
            count, win_start = row[0], row[1]
            if win_start is None or win_start < cutoff:
                return False, 0
            if count >= limit:
                return True, retry_after_seconds(_window_reset(win_start, window, now), window,
                                                 _epoch(now))
            return False, 0
        except Exception:
            # Fail CLOSED, like _db_throttle_hit: with Redis already down, a silent 'not limited'
            # would let the pre-flight wave through a device the throttle is meant to hold back.
            return True, fail_closed_retry

    def _record_failed_login(
        self,
        identifier: str,
        ip_address: str,
        user: Optional[User] = None,
    ):
        """Record a failed login attempt, and for an account count it toward the automatic locks
        (app/core/sign_in_lockout.py), arming any its counts reach, in one commit. A sign-in calls it in
        the account's turn, so the next attempt finds it."""
        # Note: Rate limiting is handled by the RateLimiter class in _check_rate_limit
        # which uses sorted sets for sliding window algorithm.
        # We don't need to manually increment Redis counters here.
        
        # Update user failed attempts if user exists
        if user:
            # Counted in the database. `user.failed_login_attempts += 1` wrote back one more than
            # the value this request had loaded, so failures arriving together each wrote the same
            # number and all but one were lost. This UPDATE adds one to whatever is stored. It is
            # the total since the last successful sign-in, shown to administrators; it arms nothing.
            # Anything pending on the row is written first, so the increment lands on top of it.
            self.db.flush()
            users = User.__table__
            row = self.db.execute(
                update(users).where(users.c.id == user.id)
                .values(failed_login_attempts=func.coalesce(users.c.failed_login_attempts, 0) + 1)
                .returning(users.c.failed_login_attempts)
            ).first()
            if row is None:  # the account was deleted meanwhile; there is nothing to count or lock
                self.db.commit()
                return
            set_committed_value(user, "failed_login_attempts", row[0])

            # The counts that lock: this address's, and the account's across every address. Each
            # arms its lock at its limit and records account_auto_locked with the scope, in this
            # transaction (app/core/sign_in_lockout.py). Neither touches users.is_locked, which is
            # an administrator's alone, so sessions already signed in carry on. An account an
            # administrator locked is out of use already, and gains no automatic lock on top; its
            # failures are still counted, and a count at its limit refuses its next password unchecked
            # (sign_in_lockout.count_at_limit), so they are bounded all the same.
            sign_in_lockout.record_failure(self.db, user, ip_address, arm=not admin_locked(user))

            self.db.commit()
