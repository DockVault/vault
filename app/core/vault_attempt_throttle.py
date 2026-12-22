"""Fail-closed, failure-only attempt throttle for the vault-password / passcode gate.

The gate counts WRONG attempts per (vault, account) in a fixed window and refuses once the limit is
reached. It runs synchronously on the event loop, so a bare Redis touch pays the socket timeout on
the loop during an outage -- and it must NOT skip: skipping would leave vault-password guessing
unthrottled for the whole outage (a HIGH). So it mirrors the login throttle: Redis while the guard is
closed, the durable RateLimitRecord DB fallback while the guard (the limiter's breaker or the shared
private memory) is open or on a Redis error, and fail-closed (refuse) if the DB is unreachable too.

Failure-only semantics are preserved by splitting the count into a read-only CHECK (``over_limit``)
and an increment-only BURN (``burn``) -- only a wrong attempt burns, exactly as the Redis path does.
Every check of a vault's, a file's or a folder's password and of a temporary passcode shares this one
helper: the vault-access gate, a file's and a folder's own password, the device-grant proof, the
temp-credential mint proof, and the unlock of a vault's names (app/core/vault_unlock_receipts.py). It
reads the shared guard but, like every read-through consumer, records a failure only to the guard's
PRIVATE memory, never the limiter's breaker.

The Redis counter and the RateLimitRecord DB counter are SEPARATE stores with independent windows, so
across an outage transition (a live Redis count, then the breaker opens and counting moves to the DB)
a guesser can accumulate up to roughly 2x the limit before being refused -- the same bound the login
throttle accepts for the same reason. The window is short and the DB account/vault backstops remain,
so this is an accepted degradation, not a bypass.

ONE WRONG PASSWORD COUNTS ONCE. A program that keeps sending the password a vault used to have (a page left
open, a sync job, a script) guesses nothing, and counted at every request it locked its own person out in
seconds. So beside the count, for as long as the count, each wrong attempt leaves a short keyed mark of
itself (``mark``): the same one again is refused as the first was, at once and without the cost of a
password hash, and only a different one is counted. Marking and counting are one step in Redis, so five
equal attempts at the same moment count one and five different ones count five. A mark covers the password
hash it was refused against, so one from before a password change says nothing about the password now. It
is four bytes under a key of its own: it confirms no guess for someone who can read the store without the
deployment's secret, and a different password shares it once in four thousand million times (refused until
the window ends). An attempt that could not be checked (no memory for the hash at that moment) is counted and
leaves no mark: the same password may be right. In the DB fallback there are no marks, and every wrong attempt
counts. All of it is one call, ``wrong_password``.

A REFUSAL THAT SAYS NOTHING OF THE PASSWORD (a temporary passcode that is off, expired or used up) is no wrong
attempt and never counts as one. How often it was refused is still counted, under a key of its own
(``refused_times``), so that the audit log can say so now and then instead of at every try (``worth_a_row``).
"""
import hashlib
import hmac
import os
import time
import uuid
from datetime import datetime, timedelta

from sqlalchemy import case, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.database import redis_client, get_db_context
from app.core.models import RateLimitRecord
from app.core import redis_guard, security

_ACTION = "vault_attempt"

_MARK_LABEL = "|vault-attempt-mark"
_MARK_BYTES = 4

# Count a mark's use, and with its first use one wrong attempt; both keys live exactly as long as each other.
_BURN = """
local times = redis.call('HINCRBY', KEYS[2], ARGV[1], 1)
if times == 1 then
    redis.call('INCR', KEYS[1])
    redis.call('EXPIRE', KEYS[1], ARGV[2])
    redis.call('EXPIRE', KEYS[2], ARGV[2])
end
return times
"""

# Count one refusal; the key goes a window after its first.
_AGAIN = """
local times = redis.call('INCR', KEYS[1])
if times == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return times
"""


def _marks_key(rate_key: str) -> str:
    return rate_key + ":refused"


def mark(rate_key: str, supplied, stored) -> str:
    """The short stand-in for one attempt: ``supplied`` against the hash ``stored`` (None when there was none to
    check), for this vault, file or folder and this account (all in ``rate_key``)."""
    from app.core.config import settings
    key = ((getattr(settings, "jwt_secret_key", "") or "").strip() + _MARK_LABEL).encode("utf-8")
    parts = [("" if part is None else str(part)).encode("utf-8", "surrogatepass")
             for part in (rate_key, supplied, stored)]
    message = b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    return hmac.new(key, message, hashlib.sha256).digest()[:_MARK_BYTES].hex()


def refused_before(rate_key: str, attempt: str) -> bool:
    """True if this very attempt (``mark``) was refused in this window: refuse it again without hashing. Asked
    after ``over_limit``, whose answer stands first. Redis alone knows; during an outage nothing was refused
    before, and the attempt is checked and counted as any other."""
    now = time.time()
    if redis_guard.guard_is_open(now):
        return False
    try:
        known = redis_guard.timed_redis(
            "vault_attempt_throttle.refused_before", lambda: redis_client.hexists(_marks_key(rate_key), attempt))
        redis_guard.guard_record_success()
        return bool(known)
    except Exception:  # noqa: BLE001 -- the private failure is recorded; the password is checked
        redis_guard.guard_record_failure(time.time())
        return False


def wrong_password(rate_key: str, window: int, supplied, stored) -> int:
    """Check ``supplied`` against the hash ``stored``: 0 when it is right, else counted here, and how many times it
    was refused in the window, this one included. None for either is a wrong attempt without a hash. Asked after
    ``over_limit``. It takes a password hash's time, so on the event loop it is called through a thread."""
    attempt = os.urandom(_MARK_BYTES).hex()                 # of no password: counted, and never met again
    if supplied is None or isinstance(supplied, str):
        its_mark = mark(rate_key, supplied, stored)
        if not supplied or stored is None or refused_before(rate_key, its_mark):
            attempt = its_mark
        else:
            matches = security.password_matches(supplied, stored)
            if matches:
                return 0
            if matches is False:
                attempt = its_mark
    return burn(rate_key, window, attempt)


def refused_times(key: str, window: int) -> int:
    """Count one refusal that says nothing of the password given, and return how many there were under ``key`` in the
    window, this one included. For the audit log alone: nothing is refused by this count. The database counts while
    Redis is away; 1 when neither can, so the refusal is recorded."""
    now = time.time()
    if not redis_guard.guard_is_open(now):
        try:
            times = redis_guard.timed_redis(
                "vault_attempt_throttle.refused_times", lambda: redis_client.eval(_AGAIN, 1, key, int(window)))
            redis_guard.guard_record_success()
            return int(times)
        except Exception:  # noqa: BLE001 -- private failure, then the DB count
            redis_guard.guard_record_failure(time.time())
    try:
        _db_burn(key, window)
        return max(1, _db_count(key, window))
    except Exception:  # noqa: BLE001 -- see the docstring
        return 1


def worth_a_row(times: int) -> bool:
    """Whether the refusal that is the ``times``-th of one attempt is written to the audit log: the first, then
    the tenth, the hundredth and so on. A repeat is no longer stopped by the limit, so a row for each would let
    one forgotten program fill the log."""
    while times >= 10 and times % 10 == 0:
        times //= 10
    return times == 1


def over_limit(rate_key: str, limit: int, window: int) -> bool:
    """True if (vault, account) is at or over ``limit`` wrong attempts in the window.

    Redis while the guard is closed; the DB fallback when it is open or on a Redis error. Read-only
    (never counts the check itself). Fail-closed: if the DB is also unreachable, report over-limit so
    the gate refuses rather than letting guessing run unthrottled during a double outage."""
    now = time.time()
    if not redis_guard.guard_is_open(now):
        try:
            attempts = redis_guard.timed_redis(
                "vault_attempt_throttle.over_limit", lambda: redis_client.get(rate_key))
            redis_guard.guard_record_success()
            return bool(attempts) and int(attempts) >= limit
        except Exception:  # noqa: BLE001 — record the private failure and drop to the DB fallback
            redis_guard.guard_record_failure(time.time())
    try:
        return _db_count(rate_key, window) >= limit
    except Exception:  # noqa: BLE001 — Redis AND the DB are unreachable: refuse (never unthrottle)
        return True


def burn(rate_key: str, window: int, attempt: str) -> int:
    """Count one WRONG attempt, unless ``attempt`` (its ``mark``) was counted in this window already. Returns how
    many times it was refused in the window, this one included. Redis while the guard is closed; the DB
    increment when it is open or on a Redis error. A lost burn cannot unthrottle on its own -- ``over_limit``
    fail-closes when the DB is unreachable -- so a DB burn error is swallowed."""
    now = time.time()
    if not redis_guard.guard_is_open(now):
        try:
            times = redis_guard.timed_redis(
                "vault_attempt_throttle.burn",
                lambda: redis_client.eval(_BURN, 2, rate_key, _marks_key(rate_key), attempt, int(window)))
            redis_guard.guard_record_success()
            return int(times)
        except Exception:  # noqa: BLE001 — private failure, then the DB burn
            redis_guard.guard_record_failure(time.time())
    try:
        _db_burn(rate_key, window)
    except Exception:  # noqa: BLE001 — see the docstring: the check fail-closes on DB unavailability
        pass
    return 1


def _db_count(rate_key: str, window: int) -> int:
    """Current wrong-attempt count for (rate_key, window) from RateLimitRecord; 0 if none or the
    window has expired. Naive UTC to match the TIMESTAMP WITHOUT TIME ZONE column. Raises on a DB
    error so ``over_limit`` can fail closed."""
    cutoff = datetime.utcnow() - timedelta(seconds=window)
    tbl = RateLimitRecord.__table__
    with get_db_context() as db:
        row = redis_guard.timed_db(
            "vault_attempt_throttle._db_count",
            lambda: db.execute(
                select(tbl.c.attempt_count, tbl.c.window_start)
                .where(tbl.c.identifier == rate_key, tbl.c.action == _ACTION)
            ).first())
    if row is None:
        return 0
    count, window_start = row[0], row[1]
    if window_start is None or window_start < cutoff:
        return 0  # the window lapsed; the stale row will be restarted on the next burn
    return count or 0


def _db_burn(rate_key: str, window: int) -> None:
    """Increment the wrong-attempt count for (rate_key) in a fixed DB window, atomically. On conflict:
    restart the window if it has expired, else increment within it. One canonical row per
    (identifier, action) via the unique constraint, so concurrent burns cannot split the count."""
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=window)
    tbl = RateLimitRecord.__table__
    expired = tbl.c.window_start < cutoff
    stmt = (
        pg_insert(tbl)
        .values(id=uuid.uuid4(), identifier=rate_key, action=_ACTION,
                attempt_count=1, window_start=now, last_attempt=now)
        .on_conflict_do_update(
            index_elements=[tbl.c.identifier, tbl.c.action],
            set_={
                "attempt_count": case((expired, 1), else_=tbl.c.attempt_count + 1),
                "window_start": case((expired, now), else_=tbl.c.window_start),
                "last_attempt": now,
            },
        )
    )
    with get_db_context() as db:
        redis_guard.timed_db("vault_attempt_throttle._db_burn", lambda: db.execute(stmt))
